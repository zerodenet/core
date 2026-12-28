use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Duration;

use tracing::info;
use zero_config::{ModeConfig, RuntimeConfig};
use zero_core::Address;
use zero_router::RouteAction;

use super::error::EngineError;
use super::groups::OutboundGroupStateStore;
use super::health::{OutboundHealth, PassiveRelayHealth, ProbeTriggerRegistry};
use super::observability::EngineEventLog;
use super::observability::EngineStats;
use super::plan::{
    resolve_target_chains, resolve_target_id, EnginePlan, ResolvedLeafOutbound, ResolvedOutbound,
    TargetId,
};
use super::principal::{
    PrincipalCancellationRegistry, PrincipalDeviceRegistry, PrincipalPolicyRegistry,
    PrincipalQuotaRegistry,
};
use super::session::{CompletedSessionHistory, FlowHook, FlowHookChain, SessionRegistry};

mod configuration;
mod diagnostics;
pub use diagnostics::ParsedTraceRoute;
mod endpoint;
mod observability;
pub(crate) mod packet_route;
mod passive_health;
mod policy;
pub mod shared_probe;
pub use packet_route::{PacketRouteControl, PacketRouteLease};
pub use policy::OutboundHealthObservation;
mod route;
mod session;
pub use session::{PrincipalRevokeReport, SessionIdentity};
mod snapshot;
mod traffic;

pub(crate) use endpoint::Fact as EndpointFact;
pub use endpoint::{
    EndpointAdmission, EndpointChange, EndpointControlObservation, EndpointQueryError,
    EngineEndpointQueryGuard, EngineEndpointRow, EngineEndpointRows,
};
pub use route::{IpRouteCache, RouteEvaluation};
pub use snapshot::{ConfigurationPublication, EngineRuntimeSnapshot};

#[derive(Debug, Clone)]
pub struct Engine {
    runtime_snapshot: Arc<std::sync::RwLock<Arc<EngineRuntimeSnapshot>>>,
    mode: Arc<std::sync::Mutex<ModeConfig>>,
    next_session_id: Arc<AtomicU64>,
    next_dial_generation: Arc<AtomicU64>,
    session_registry: Arc<SessionRegistry>,
    endpoint_facts: Arc<endpoint::EndpointFacts>,
    packet_routes: Arc<packet_route::PacketRoutes>,
    principal_cancellations: Arc<PrincipalCancellationRegistry>,
    principal_devices: Arc<PrincipalDeviceRegistry>,
    principal_policies: Arc<PrincipalPolicyRegistry>,
    principal_quotas: Arc<PrincipalQuotaRegistry>,
    completed_sessions: Arc<CompletedSessionHistory>,
    event_log: Arc<EngineEventLog>,
    stats: Arc<EngineStats>,
    traffic: Arc<crate::observability::traffic::TrafficRegistry>,
    device_load: Arc<std::sync::Mutex<Option<zero_api::DeviceLoadSnapshot>>>,
    dns_queries: Arc<crate::observability::DnsQueryHistory>,
    pub(crate) probe_trigger_registry: Arc<ProbeTriggerRegistry>,
    flow_hook: Arc<std::sync::RwLock<Option<Arc<FlowHookChain>>>>,
    flow_completion_sink: Arc<std::sync::RwLock<Option<FlowCompletionSink>>>,
    pub(crate) outbound_health: Arc<OutboundHealth>,
    pub(crate) passive_relay_health: Arc<PassiveRelayHealth>,
    /// Explicit library override; normal execution reads the published config.
    udp_upstream_idle_timeout: Option<Duration>,
    /// Reload notification channel: wakes the proxy's main loop when
    /// `reload_config` atomically swaps the plan / router / config.
    reload_notify: Arc<std::sync::Mutex<Vec<std::sync::mpsc::Sender<()>>>>,
    /// Concrete domain wake-up state consumed directly by the existing host.
    reload_changes: zero_runtime::configuration::ConfigurationReconcileNotifications,
    /// Source path of the running config.  When set, `reload_config`
    /// writes the new config back to this path so it survives restarts.
    config_source: Arc<zero_runtime::configuration::ConfigurationSource>,
    /// Process start time (UNIX epoch milliseconds), captured on Engine::new.
    pub(crate) started_at_unix_ms: u64,
    /// Monotonic per-process committed configuration generation (starts at 1,
    /// incremented on each committed reload or mode change).
    config_generation: Arc<AtomicU64>,
    /// ID of the OS process hosting this engine.
    pub(crate) pid: u32,
    /// External sink status injected by the event dispatcher.
    /// Updated via `update_sink_status()` when the dispatcher runs.
    sink_status: Arc<std::sync::Mutex<Vec<zero_api::SinkStatus>>>,
    /// Weak-friendly live status provider for the outbound reverse control link.
    control_link_status: Arc<std::sync::Mutex<Option<ControlLinkStatusProvider>>>,
    /// Process-immutable lowercase hex SHA-256 of the running executable image,
    /// captured once at startup before any external replacement.
    binary_sha256: Arc<std::sync::OnceLock<String>>,
    /// Atomic pairing of historical `last_config_apply` and live unresolved
    /// rollback impairment so rejected/no-op operations never clear live faults.
    config_apply_state: Arc<std::sync::Mutex<ConfigApplyRuntimeState>>,
}

/// Live runtime fault caused by an unresolved configuration rollback failure
/// or unconfirmed recovery. Tracked independently from `last_config_apply`
/// (which records only the most recent completed external config operation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigRollbackImpairment {
    /// Rollback explicitly failed and the runtime has not yet been confirmed
    /// restored or replaced by a subsequent valid configuration.
    Failed,
    /// Rollback or resource retirement remains unconfirmed; recovery work is
    /// still pending until confirmed or replaced.
    Unconfirmed,
}

/// Explicit state-machine transition for [`ConfigRollbackImpairment`] when
/// recording a completed configuration apply outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigRollbackImpairmentUpdate {
    /// Leave any existing live rollback impairment unchanged (e.g. prepare
    /// rejections with `rollback_status=not_needed` or partial rollbacks).
    Preserve,
    /// Record an active unresolved rollback impairment.
    Set(ConfigRollbackImpairment),
    /// Clear any active rollback impairment after confirmed full recovery or a
    /// full successful configuration apply.
    Clear,
}

#[derive(Debug, Clone, Default)]
struct ConfigApplyRuntimeState {
    last_config_apply: Option<zero_api::ConfigApplyHealthSnapshot>,
    rollback_impairment: Option<ConfigRollbackImpairment>,
}

#[derive(Clone)]
struct ControlLinkStatusProvider(
    Arc<dyn Fn() -> Option<zero_api::ControlLinkStatus> + Send + Sync>,
);

impl std::fmt::Debug for ControlLinkStatusProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ControlLinkStatusProvider(..)")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteDecision {
    Route(String),
    Direct,
    Reject,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteTrace {
    pub decision: RouteDecision,
    pub mode: String,
    pub route_mode: zero_router::RouteMode,
    pub matched_rule: Option<crate::MatchedRouteRule>,
}

impl RouteDecision {
    fn into_route_action(self) -> RouteAction {
        match self {
            Self::Route(tag) => RouteAction::Route(tag),
            Self::Direct => RouteAction::Direct,
            Self::Reject => RouteAction::Reject,
        }
    }
}

impl From<&RouteAction> for RouteDecision {
    fn from(value: &RouteAction) -> Self {
        match value {
            RouteAction::Route(tag) => Self::Route(tag.clone()),
            RouteAction::Direct => Self::Direct,
            RouteAction::Reject => Self::Reject,
        }
    }
}

/// Current UNIX epoch in milliseconds.
fn started_at_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

impl Engine {
    pub fn new(config: RuntimeConfig) -> Result<Self, EngineError> {
        Self::from_prepared(zero_runtime::configuration::PreparedConfiguration::prepare(
            config,
        )?)
    }

    /// Construct the domain kernel from actual host-prepared resource values.
    /// This does not create a RuntimeHost or start a Proxy for embedded callers.
    pub fn from_prepared(
        prepared: zero_runtime::configuration::PreparedConfiguration,
    ) -> Result<Self, EngineError> {
        let zero_runtime::configuration::PreparedConfiguration {
            config,
            routing,
            source,
        } = prepared;
        let router = routing.router.clone();
        let bypass = routing.bypass.clone();
        let next_dial_generation = Arc::new(AtomicU64::new(1));
        let mut plan = EnginePlan::build(&config)?;
        plan.reconcile_direct_dial_generations(None, &next_dial_generation);
        let plan = Arc::new(plan);
        let outbound_group_state = OutboundGroupStateStore::for_plan(&plan, None);

        let event_log_capacity = config.runtime.event_log_capacity;
        let event_log = EngineEventLog::shared(event_log_capacity);
        event_log.configure_subscriber_limits(
            config.runtime.effective_event_log_stats_max_bytes(),
            crate::observability::SubscriberLimits::from_runtime(&config.runtime),
        )?;

        info!(
            build_id = env!("CARGO_PKG_VERSION"),
            event_log_capacity, "engine started"
        );
        event_log.push_engine_started(env!("CARGO_PKG_VERSION"));

        let mode = Arc::new(std::sync::Mutex::new(config.mode.clone()));
        let principal_policies = Arc::new(PrincipalPolicyRegistry::from_config(&config));
        let principal_quota_state_path = config
            .runtime
            .principal_quota_state_path
            .as_deref()
            .map(std::path::PathBuf::from)
            .map(|path| {
                if path.is_absolute() {
                    path
                } else {
                    config
                        .source_dir()
                        .unwrap_or_else(|| std::path::Path::new("."))
                        .join(path)
                }
            });
        let principal_quotas = Arc::new(PrincipalQuotaRegistry::open_with_runtime(
            principal_quota_state_path,
            source.clone(),
            &config.runtime,
        )?);
        let stats = EngineStats::shared();
        let packet_route_limit = config.runtime.effective_packet_route_max_routes();
        let engine = Self {
            runtime_snapshot: Arc::new(std::sync::RwLock::new(Arc::new(EngineRuntimeSnapshot {
                baseline: std::sync::RwLock::new(Arc::new(snapshot::CommittedBaseline)),
                publication: ConfigurationPublication::committed(),
                endpoint_intents: Arc::new(
                    endpoint::EndpointIntents::for_config(&config, None).map_err(|error| {
                        EngineError::InvalidPlan {
                            message: error.message,
                        }
                    })?,
                ),
                dns_dispatch: routing.dns_dispatch,
                config: Arc::new(config),
                resource_config: None,
                plan,
                router,
                bypass,
                outbound_group_state,
            }))),
            mode,
            next_session_id: Arc::new(AtomicU64::new(1)),
            next_dial_generation,
            session_registry: SessionRegistry::shared(),
            endpoint_facts: Arc::new(endpoint::EndpointFacts::default()),
            packet_routes: Arc::new(packet_route::PacketRoutes::new(packet_route_limit)),
            principal_cancellations: Arc::new(PrincipalCancellationRegistry::default()),
            principal_devices: Arc::new(PrincipalDeviceRegistry::default()),
            principal_policies,
            principal_quotas,
            completed_sessions: CompletedSessionHistory::shared(),
            event_log,
            device_load: Arc::default(),
            dns_queries: crate::observability::DnsQueryHistory::shared(),
            traffic: Arc::new(crate::observability::traffic::TrafficRegistry::new(
                stats.live_counter_sources().0,
                stats.live_counter_sources().1,
            )),
            stats,
            probe_trigger_registry: ProbeTriggerRegistry::shared(),
            outbound_health: Arc::new(OutboundHealth::new()),
            passive_relay_health: Arc::new(PassiveRelayHealth::default()),
            flow_hook: Arc::new(std::sync::RwLock::new(None)),
            flow_completion_sink: Arc::new(std::sync::RwLock::new(None)),
            udp_upstream_idle_timeout: None,
            reload_notify: Arc::new(std::sync::Mutex::new(Vec::new())),
            reload_changes: Default::default(),
            config_source: source,
            started_at_unix_ms: started_at_unix_ms(),
            config_generation: Arc::new(AtomicU64::new(1)),
            pid: std::process::id(),
            sink_status: Arc::new(std::sync::Mutex::new(Vec::new())),
            control_link_status: Arc::new(std::sync::Mutex::new(None)),
            binary_sha256: Arc::new(std::sync::OnceLock::new()),
            config_apply_state: Arc::new(std::sync::Mutex::new(ConfigApplyRuntimeState::default())),
        };
        engine.stats.reconcile_outbounds(&engine.config());
        engine.traffic.reconcile(&engine.config());
        Ok(engine)
    }

    pub fn from_path(path: impl AsRef<Path>) -> Result<Self, EngineError> {
        let source = Arc::new(zero_runtime::configuration::ConfigurationSource::new(
            path.as_ref().to_owned(),
        ));
        source.verify_initial_recovery(path.as_ref())?;
        let config = source.load_initial_configuration(path)?;
        let prepared =
            zero_runtime::configuration::PreparedConfiguration::prepare_startup(config, source)?;
        let engine = Self::from_prepared(prepared)?;
        engine.config_source.complete_recovered_boot()?;
        Ok(engine)
    }

    pub fn new_with_config_path(
        config: RuntimeConfig,
        path: impl AsRef<Path>,
    ) -> Result<Self, EngineError> {
        let source = Arc::new(zero_runtime::configuration::ConfigurationSource::new(
            path.as_ref().to_owned(),
        ));
        let prepared =
            zero_runtime::configuration::PreparedConfiguration::prepare_startup(config, source)?;
        let engine = Self::from_prepared(prepared)?;
        engine.config_source.complete_recovered_boot()?;
        Ok(engine)
    }

    pub fn config(&self) -> Arc<RuntimeConfig> {
        self.runtime_snapshot().config.clone()
    }

    pub fn runtime_snapshot(&self) -> Arc<EngineRuntimeSnapshot> {
        self.runtime_snapshot
            .read()
            .expect("runtime snapshot lock poisoned")
            .clone()
    }

    /// The config file path used to start or reload this engine.
    pub fn config_path(&self) -> Option<&std::path::Path> {
        self.config_source.path()
    }

    /// Monotonic committed configuration generation for this process instance.
    pub fn config_generation(&self) -> u64 {
        self.config_generation
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Record the running executable's lowercase hex SHA-256 digest once at
    /// startup. Subsequent calls are ignored so the captured image digest
    /// remains immutable for the lifetime of this process.
    pub fn set_binary_sha256(&self, sha256: String) {
        let _ = self.binary_sha256.set(sha256);
    }

    /// Lowercase hex SHA-256 of the running executable image, if captured at
    /// startup.
    pub fn binary_sha256(&self) -> Option<&str> {
        self.binary_sha256.get().map(String::as_str)
    }

    /// Record the sanitized status of the most recent configuration apply/reload.
    /// Live rollback impairment is updated conservatively: `succeeded=true`
    /// clears prior impairment, `failed`/`unconfirmed` sets live impairment,
    /// and `not_needed`/`restored`/unknown preserve any existing live fault.
    pub fn record_config_apply(&self, snapshot: zero_api::ConfigApplyHealthSnapshot) {
        let update = if snapshot.succeeded {
            ConfigRollbackImpairmentUpdate::Clear
        } else {
            match snapshot.rollback_status {
                Some(zero_api::ConfigRollbackStatus::Failed) => {
                    ConfigRollbackImpairmentUpdate::Set(ConfigRollbackImpairment::Failed)
                }
                Some(zero_api::ConfigRollbackStatus::Unconfirmed) => {
                    ConfigRollbackImpairmentUpdate::Set(ConfigRollbackImpairment::Unconfirmed)
                }
                _ => ConfigRollbackImpairmentUpdate::Preserve,
            }
        };
        self.record_config_apply_outcome(snapshot, update);
    }

    /// Atomically record `last_config_apply` and apply an explicit live
    /// rollback-impairment transition. Always sanitizes `snapshot.error` and
    /// enforces `retryable = false` for failed operations while any live
    /// rollback impairment remains active.
    pub fn record_config_apply_outcome(
        &self,
        mut snapshot: zero_api::ConfigApplyHealthSnapshot,
        impairment_update: ConfigRollbackImpairmentUpdate,
    ) {
        snapshot.error = snapshot
            .error
            .map(|error| zero_api::sanitize_diagnostic_summary(&error));
        let mut state = self
            .config_apply_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match impairment_update {
            ConfigRollbackImpairmentUpdate::Preserve => {}
            ConfigRollbackImpairmentUpdate::Set(impairment) => {
                state.rollback_impairment = Some(impairment);
            }
            ConfigRollbackImpairmentUpdate::Clear => {
                state.rollback_impairment = None;
            }
        }
        if !snapshot.succeeded && state.rollback_impairment.is_some() {
            snapshot.retryable = false;
        }
        state.last_config_apply = Some(snapshot);
    }

    /// Snapshot of the most recent configuration apply/reload outcome, if any.
    pub fn last_config_apply(&self) -> Option<zero_api::ConfigApplyHealthSnapshot> {
        self.config_apply_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .last_config_apply
            .clone()
    }

    /// Live unresolved configuration rollback impairment, independent of
    /// subsequent rejected or no-op `last_config_apply` records.
    pub fn config_rollback_impairment(&self) -> Option<ConfigRollbackImpairment> {
        self.config_apply_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .rollback_impairment
    }

    /// Atomically read both `last_config_apply` and live `rollback_impairment`.
    pub fn config_apply_runtime_state(
        &self,
    ) -> (
        Option<zero_api::ConfigApplyHealthSnapshot>,
        Option<ConfigRollbackImpairment>,
    ) {
        let state = self
            .config_apply_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (state.last_config_apply.clone(), state.rollback_impairment)
    }

    pub(crate) fn advance_config_generation(&self) -> u64 {
        self.config_generation
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
            + 1
    }

    /// The runtime-owned deployment source used by accepted configuration work.
    pub fn configuration_source(&self) -> &zero_runtime::configuration::ConfigurationSource {
        &self.config_source
    }

    /// Clone the same actual source owner for host resource preparation.
    pub fn configuration_source_owner(
        &self,
    ) -> Arc<zero_runtime::configuration::ConfigurationSource> {
        self.config_source.clone()
    }

    /// Finalize quota persistence after actual session settlement. Embedded
    /// callers can close this owner without constructing or starting a Proxy.
    pub fn shutdown_principal_quota_state(&self) -> std::io::Result<()> {
        self.principal_quotas.shutdown()
    }

    /// Hosted persistence progresses and acknowledges its actual blocking task.
    pub fn shutdown_principal_quota_state_async(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + Send + '_>> {
        // Qualify Send in the owning crate once. Proxy/application futures
        // retain a pointer rather than exporting the entire writer state.
        Box::pin(self.principal_quotas.shutdown_async())
    }

    /// Actual registration return, persistence worker join and original-file
    /// closure, independent of a retained terminal persistence failure.
    pub fn principal_quota_retirement_complete(&self) -> bool {
        self.principal_quotas.retirement_complete()
    }

    /// UNIX epoch milliseconds when this engine was created.
    pub fn started_at_unix_ms(&self) -> u64 {
        self.started_at_unix_ms
    }

    pub fn core_instance_id(&self) -> &str {
        self.event_log.core_instance_id()
    }

    pub fn operation_id(&self, requested: Option<&str>) -> String {
        requested
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{:032x}", rand::random::<u128>()))
    }

    pub fn plan(&self) -> Arc<EnginePlan> {
        self.runtime_snapshot().plan.clone()
    }

    pub fn with_udp_upstream_idle_timeout(mut self, timeout: Duration) -> Self {
        self.udp_upstream_idle_timeout = Some(timeout);
        self
    }

    pub fn with_flow_hook(self, hook: impl FlowHook + 'static) -> Self {
        let mut chain = FlowHookChain::empty();
        chain.push(Arc::new(hook));
        *self.flow_hook.write().expect("flow hook lock poisoned") = Some(Arc::new(chain));
        self
    }

    pub fn with_flow_hook_chain(self, chain: FlowHookChain) -> Self {
        self.replace_flow_hook_chain((!chain.is_empty()).then_some(chain));
        self
    }

    /// Replace the active flow-hook chain for future lifecycle callbacks.
    ///
    /// Existing callbacks already in progress retain their cloned chain.
    pub fn replace_flow_hook_chain(&self, chain: Option<FlowHookChain>) {
        *self.flow_hook.write().expect("flow hook lock poisoned") = chain.map(Arc::new);
    }

    /// Persist completed-flow events synchronously before they are exposed to
    /// the in-memory event log. The sink must return `delivered=true` only
    /// after its durable write has completed.
    pub fn with_flow_completion_sink(
        self,
        sink: Arc<dyn zero_api::EventSink + Send + Sync>,
    ) -> Self {
        self.replace_flow_completion_sink(Some(sink));
        self
    }

    /// Replace the synchronous completed-flow persistence sink.
    ///
    /// The replacement is visible to subsequently completed sessions. A
    /// caller that manages a reporter must prepare the new sink before
    /// publishing this pointer and keep the previous sink alive until its
    /// reporter has drained.
    pub fn replace_flow_completion_sink(
        &self,
        sink: Option<Arc<dyn zero_api::EventSink + Send + Sync>>,
    ) {
        *self
            .flow_completion_sink
            .write()
            .expect("flow completion sink lock poisoned") = sink.map(FlowCompletionSink);
    }

    pub fn udp_upstream_idle_timeout(&self) -> Duration {
        self.udp_upstream_idle_timeout_in_snapshot(&self.runtime_snapshot())
    }

    pub(crate) fn udp_upstream_idle_timeout_in_snapshot(
        &self,
        snapshot: &EngineRuntimeSnapshot,
    ) -> Duration {
        self.udp_upstream_idle_timeout.unwrap_or_else(|| {
            Duration::from_secs(snapshot.config().runtime.udp_upstream_idle_timeout_seconds)
        })
    }

    pub fn mode_kind(&self) -> &'static str {
        self.mode.lock().unwrap_or_else(|e| e.into_inner()).kind()
    }

    pub fn current_mode(&self) -> ModeConfig {
        self.mode.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Atomically switch the global proxy mode at runtime.
    pub fn set_mode(&self, new_mode: ModeConfig) {
        let mut mode = self.mode.lock().unwrap_or_else(|e| e.into_inner());
        *mode = new_mode.clone();
        drop(mode);
        self.commit_mode_change(new_mode.clone());
        info!(mode = new_mode.kind(), "proxy mode switched");
    }

    pub fn route_for(&self, address: &Address) -> RouteAction {
        self.route_decision(address, None).into_route_action()
    }

    pub fn route_decision(&self, address: &Address, sni: Option<&str>) -> RouteDecision {
        self.route_decision_with_inbound(address, sni, None)
    }

    pub fn route_decision_with_inbound(
        &self,
        address: &Address,
        sni: Option<&str>,
        inbound_tag: Option<&str>,
    ) -> RouteDecision {
        self.route_trace_with_inbound(address, sni, inbound_tag)
            .decision
    }

    pub fn route_trace_with_inbound(
        &self,
        address: &Address,
        sni: Option<&str>,
        inbound_tag: Option<&str>,
    ) -> RouteTrace {
        self.route_trace_with_inbound_and_resolved_ips(address, sni, inbound_tag, &[])
    }

    pub fn route_trace_with_inbound_and_resolved_ips(
        &self,
        address: &Address,
        sni: Option<&str>,
        inbound_tag: Option<&str>,
        resolved_ips: &[IpAddr],
    ) -> RouteTrace {
        let snapshot = self.runtime_snapshot();
        self.route_trace_in_snapshot_with_inbound_and_resolved_ips(
            &snapshot,
            address,
            sni,
            inbound_tag,
            resolved_ips,
        )
    }

    pub fn route_trace_in_snapshot_with_inbound_and_resolved_ips(
        &self,
        snapshot: &EngineRuntimeSnapshot,
        address: &Address,
        sni: Option<&str>,
        inbound_tag: Option<&str>,
        resolved_ips: &[IpAddr],
    ) -> RouteTrace {
        self.evaluate_route_in_snapshot(snapshot, address, sni, inbound_tag, resolved_ips)
            .trace
    }

    pub fn route_requires_resolved_ip(&self) -> bool {
        let snapshot = self.runtime_snapshot();
        self.route_requires_resolved_ip_in_snapshot(&snapshot)
    }

    pub fn route_requires_resolved_ip_in_snapshot(&self, snapshot: &EngineRuntimeSnapshot) -> bool {
        let mode = self.current_mode();
        (!matches!(mode, ModeConfig::Direct) && snapshot.bypass.requires_resolved_ip())
            || (matches!(mode, ModeConfig::Rule) && snapshot.router.requires_resolved_ip())
    }

    pub fn resolve_route_decision(
        &self,
        action: RouteDecision,
    ) -> Result<(ResolvedOutbound<'static>, Option<Arc<EnginePlan>>), EngineError> {
        let snapshot = self.runtime_snapshot();
        self.resolve_route_decision_in_snapshot(&snapshot, action)
    }

    pub fn resolve_route_decision_in_snapshot(
        &self,
        snapshot: &EngineRuntimeSnapshot,
        action: RouteDecision,
    ) -> Result<(ResolvedOutbound<'static>, Option<Arc<EnginePlan>>), EngineError> {
        match action {
            RouteDecision::Direct => Ok((
                ResolvedOutbound::Single(ResolvedLeafOutbound::Direct {
                    tag: None,
                    dial_policy: zero_traits::DialPolicy::default(),
                    dial_generation: 0,
                }),
                None,
            )),
            RouteDecision::Reject => Ok((
                ResolvedOutbound::Single(ResolvedLeafOutbound::Block { tag: None }),
                None,
            )),
            RouteDecision::Route(tag) => {
                let (resolved, plan) = self.resolve_target_in_snapshot(snapshot, &tag)?;
                Ok((resolved, Some(plan)))
            }
        }
    }

    pub fn resolve_route_action(
        &self,
        action: &RouteAction,
    ) -> Result<(ResolvedOutbound<'static>, Option<Arc<EnginePlan>>), EngineError> {
        self.resolve_route_decision(action.into())
    }

    pub fn resolve_target_id(
        &self,
        target_id: TargetId,
    ) -> Option<(ResolvedOutbound<'static>, Arc<EnginePlan>)> {
        let snapshot = self.runtime_snapshot();
        self.resolve_target_id_in_snapshot(&snapshot, target_id)
    }

    pub fn resolve_target_id_in_snapshot(
        &self,
        snapshot: &EngineRuntimeSnapshot,
        target_id: TargetId,
    ) -> Option<(ResolvedOutbound<'static>, Arc<EnginePlan>)> {
        let plan = snapshot.plan.clone();
        // SAFETY: plan is returned in the tuple.  The resolved outbound
        // borrows from data inside `plan`, which stays alive as long as
        // the caller holds the returned `Arc<EnginePlan>`.
        let resolved: ResolvedOutbound<'static> = unsafe {
            std::mem::transmute(
                snapshot
                    .admit_endpoint_outbound(resolve_target_id(
                        &plan,
                        &snapshot.outbound_group_state,
                        target_id,
                    )?)
                    .ok()?,
            )
        };
        Some((resolved, plan))
    }

    /// Strictly side-effect-free single-outbound resolution for read-only
    /// diagnostics. Never advances load-balance cursors or mutates group state,
    /// including through nested groups.
    pub fn resolve_diagnostic_single_outbound_in_snapshot(
        &self,
        snapshot: &EngineRuntimeSnapshot,
        target_id: TargetId,
    ) -> Result<(ResolvedOutbound<'static>, Arc<EnginePlan>), crate::DiagnosticSingleOutboundError>
    {
        let plan = snapshot.plan.clone();
        let resolved = crate::plan::resolve_single_outbound_readonly(
            &plan,
            &snapshot.outbound_group_state,
            target_id,
        )?;
        let admitted = snapshot
            .admit_endpoint_outbound(resolved)
            .map_err(|_| crate::DiagnosticSingleOutboundError::EndpointUnadmitted)?;
        // SAFETY: `plan` is returned alongside `admitted`, keeping all borrowed
        // tag slices inside `plan` alive for as long as the tuple lives.
        let resolved: ResolvedOutbound<'static> = unsafe { std::mem::transmute(admitted) };
        Ok((resolved, plan))
    }

    pub fn resolve_target_chains(&self, target_id: TargetId) -> Vec<Vec<TargetId>> {
        let snapshot = self.runtime_snapshot();
        resolve_target_chains(&snapshot.plan, &snapshot.outbound_group_state, target_id)
    }

    pub fn resolve_target_chains_in_snapshot(
        &self,
        snapshot: &EngineRuntimeSnapshot,
        target_id: TargetId,
    ) -> Vec<Vec<TargetId>> {
        resolve_target_chains(&snapshot.plan, &snapshot.outbound_group_state, target_id)
    }

    pub fn target_tag(&self, target_id: TargetId) -> Option<String> {
        let plan = self.plan();
        plan.target(target_id).map(|target| target.tag().to_owned())
    }

    pub fn target_tag_in_snapshot(
        &self,
        snapshot: &EngineRuntimeSnapshot,
        target_id: TargetId,
    ) -> Option<String> {
        snapshot
            .plan
            .target(target_id)
            .map(|target| target.tag().to_owned())
    }

    fn resolve_target_in_snapshot(
        &self,
        snapshot: &EngineRuntimeSnapshot,
        tag: &str,
    ) -> Result<(ResolvedOutbound<'static>, Arc<EnginePlan>), EngineError> {
        let plan = snapshot.plan.clone();
        let Some(target_id) = plan.target_id(tag) else {
            return Err(EngineError::MissingRouteTarget {
                tag: tag.to_owned(),
            });
        };
        // SAFETY: plan is returned alongside, keeping data alive.
        let resolved: ResolvedOutbound<'static> = unsafe {
            std::mem::transmute(snapshot.admit_endpoint_outbound(
                resolve_target_id(&plan, &snapshot.outbound_group_state, target_id).ok_or_else(
                    || EngineError::MissingRouteTarget {
                        tag: tag.to_owned(),
                    },
                )?,
            )?)
        };
        Ok((resolved, plan))
    }
}

#[derive(Clone)]
struct FlowCompletionSink(Arc<dyn zero_api::EventSink + Send + Sync>);

impl std::fmt::Debug for FlowCompletionSink {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_tuple("FlowCompletionSink")
            .field(&self.0.name())
            .finish()
    }
}
