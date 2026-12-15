//! Startup preparation and confirmed failure cleanup.
mod assembly;
mod dns;
mod observers;
#[cfg(all(test, feature = "raw-ip-runtime"))]
mod tests;
use super::{logging::log_started, state::OrchestrationState};
use crate::groups::UrlTestRuntime;
use crate::runtime::route_runtime::{InboundListenerRuntimeFactory, SharedIngressRuntimeServices};
use crate::runtime::{listeners, Proxy};
use tokio::sync::watch;
use tracing::{error, info};
use zero_engine::EngineError;

type TunStart<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), EngineError>> + Send + 'a>>;

impl OrchestrationState {
    #[cfg(test)]
    pub(super) async fn new(proxy: &Proxy) -> Result<Self, EngineError> {
        let mut state = Self::assemble(proxy)?;
        if let Err(error) = state.start(proxy).await {
            eprintln!("actual orchestration startup failure before original cleanup: {error:?}");
            return Err(state.finish(proxy, Err(error)).await.unwrap_err());
        }
        Ok(state)
    }

    pub(super) async fn start(&mut self, proxy: &Proxy) -> Result<(), EngineError> {
        self.start_with_tun(proxy, |config| {
            proxy.reconcile_configured_tun_for_config(config)
        })
        .await
    }

    async fn start_with_tun<'a, F>(
        &mut self,
        proxy: &Proxy,
        reconcile_tun: impl Fn(std::sync::Arc<zero_config::RuntimeConfig>) -> F + Sync,
    ) -> Result<(), EngineError>
    where
        F: std::future::Future<Output = Result<(), EngineError>> + Send + 'a,
    {
        let operation = |config| -> TunStart<'a> { Box::pin(reconcile_tun(config)) };
        self.start_with_tun_operation(proxy, &operation).await
    }

    // Keep the large startup state machine monomorphic across injected waits.
    async fn start_with_tun_operation<'a>(
        &mut self,
        proxy: &Proxy,
        reconcile_tun: &(dyn Fn(std::sync::Arc<zero_config::RuntimeConfig>) -> TunStart<'a> + Sync),
    ) -> Result<(), EngineError> {
        self.services.shutdown().await?;
        self.services.begin_run().await?;
        self.retire_previous_listeners(proxy).await?;
        self.listeners.begin_generation();
        self.publish_starting(proxy, &self.applied_snapshot);
        self.preparing_inbounds.ensure_open()?;
        proxy.inbound_owners.open_bind_admission()?;
        let snapshot = self.applied_snapshot.clone();
        let config = snapshot.resource_config().clone();
        proxy.protocols.validate_dial_environment(&config)?;
        #[cfg(feature = "raw-ip-runtime")]
        let prepared_network_generation = proxy.egress_interface.generation();
        let components = proxy
            .protocols
            .prepare_device_components(config.clone())
            .map_err(|error| EngineError::Io(std::io::Error::other(error)))?;
        #[cfg(test)]
        eprintln!("actual startup early phase: cold described; before DNS retirement");
        dns::prepare(proxy, &snapshot, &components).await?;
        self.preparing_inbounds.ensure_open()?;
        // Reuse the existing orchestration grace period. The migrated Direct
        // component starts no I/O or tasks; this is not a new admission budget.
        #[cfg(feature = "raw-ip-runtime")]
        if config.runtime.tun.is_some() {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
            let mut prepared = proxy
                .protocols
                .prepare_resource_start(config.clone(), deadline)
                .await?;
            let refresh = match reconcile_tun(config.clone()).await {
                Ok(()) => true,
                Err(error) => {
                    // Only an attributed original Source with a safe retained
                    // Component cause can degrade. Its actual failed native
                    // owner remains in Source custody, outside this cold plan.
                    super::supervision::listener_failure(proxy, error)?;
                    // Failed preparation/cleanup can also change tunnel routes.
                    // Refresh only the same never-built component recipes, not
                    // the failed Source; never start with a stale network fact.
                    proxy.egress_interface.generation() != prepared_network_generation
                }
            };
            if refresh {
                // Authorization has a separate budget. The original StopOld
                // receipt remains held; BuildNew gets a fresh ordinary deadline.
                proxy
                    .protocols
                    .refresh_prepared_device_components(
                        &mut prepared,
                        tokio::time::Instant::now() + std::time::Duration::from_secs(5),
                    )
                    .await?;
            }
            prepared
                .start(tokio::time::Instant::now() + std::time::Duration::from_secs(5))
                .await
                .map_err(std::io::Error::other)?;
        } else {
            proxy
                .protocols
                .start_components(
                    config.clone(),
                    tokio::time::Instant::now() + std::time::Duration::from_secs(5),
                )
                .await?;
        }
        #[cfg(not(feature = "raw-ip-runtime"))]
        proxy
            .protocols
            .start_components(
                config.clone(),
                tokio::time::Instant::now() + std::time::Duration::from_secs(5),
            )
            .await?;
        // Old listeners and native component owners have actually retired at
        // the preceding gates. Reuse the same persistent control owners only
        // after each confirms its own real Scope/users/ACK receipts.
        proxy
            .retired_datagrams
            .reopen_after_retirement()
            .map_err(std::io::Error::other)?;
        proxy
            .packet_close_owner
            .reopen_after_retirement()
            .await
            .map_err(std::io::Error::other)?;
        proxy
            .host
            .reopen_control_after_retirement(&config.runtime)
            .await?;
        self.preparing_inbounds.ensure_open()?;
        // A cold diagnostic may have temporarily owned and then closed the
        // initially prepared plan while startup awaited the catalog gate.
        // Capture the actual retained started generation after that gate.
        #[cfg(test)]
        eprintln!("actual startup early phase: ordinary components started; before deferred graph");
        let tcp_services = proxy.tcp_runtime_services_for_snapshot(snapshot.clone());
        #[cfg(feature = "raw-ip-runtime")]
        proxy
            .protocols
            .start_device_resources(
                &config,
                &tcp_services,
                tokio::time::Instant::now() + std::time::Duration::from_secs(5),
                self.preparing_inbounds.cancellation(),
            )
            .await?;
        #[cfg(feature = "raw-ip-runtime")]
        Self::bind_retained_packet_sources(proxy, &config, &tcp_services, &self.active_inbounds)?;
        self.urltest_runtime = UrlTestRuntime::new(tcp_services.clone());
        self.inbound_runtime_factory = InboundListenerRuntimeFactory::new(
            SharedIngressRuntimeServices::new(tcp_services),
            proxy.inbound_owners.clone(),
        )
        .with_preparing(self.preparing_inbounds.clone());
        #[cfg(feature = "managed-stream-runtime")]
        let prepared_services = proxy.protocols.prepare_inbound_services(&config)?;
        #[cfg(not(feature = "raw-ip-runtime"))]
        reconcile_tun(config.clone()).await?;
        #[cfg(feature = "raw-ip-runtime")]
        if config.runtime.tun.is_none() {
            reconcile_tun(config.clone()).await?;
        }
        #[cfg(feature = "raw-ip-runtime")]
        let prepared_generation = proxy.egress_interface.generation();
        #[cfg(feature = "raw-ip-runtime")]
        let prepared_outbound_devices = proxy
            .protocols
            .prepare_devices(
                &config,
                proxy.tcp_runtime_services_for_snapshot(snapshot.clone()),
                self.preparing_inbounds.cancellation(),
            )
            .await?;
        #[cfg(feature = "raw-ip-runtime")]
        proxy
            .protocols
            .stage_device_publication(&config, prepared_outbound_devices)?;
        #[cfg(feature = "raw-ip-runtime")]
        {
            self.device_generation = prepared_generation;
            // Leave startup notifications queued. A topology change racing
            // preparation completion must stay visible to the runtime loop.
        }
        #[cfg(test)]
        eprintln!(
            "actual startup early phase: device invocation installed; before actual listener bind"
        );
        // The shutdown branch retains this exact phase even after we detach
        // it from the runtime factory below. Reloads never inherit this gate.
        let preparing = self.preparing_inbounds.clone();
        let (publish, start) = watch::channel(false);
        let check_listeners = self.start_inbounds(proxy, start).await?;
        #[cfg(feature = "managed-stream-runtime")]
        self.services
            .replace(
                prepared_services,
                proxy.tcp_runtime_services_for_snapshot(snapshot.clone()),
                self.shutdown_rx.clone(),
            )
            .await?;
        self.preparing_inbounds.ensure_open()?;
        proxy
            .protocols
            .scan_components(
                &config,
                tokio::time::Instant::now() + std::time::Duration::from_secs(5),
            )
            .await?;
        #[cfg(test)]
        eprintln!("actual startup early phase: all listeners ready; before candidate commit");
        #[cfg(all(test, feature = "managed-stream-runtime"))]
        let action = super::tests::startup_admission::checkpoint().await;
        preparing.ensure_open()?;
        check_listeners().map_err(std::io::Error::other)?;
        proxy
            .protocols
            .commit_components(&config, || {
                #[cfg(all(test, feature = "managed-stream-runtime"))]
                action.commit()?;
                Ok(())
            })
            .map_err(|error| EngineError::Io(std::io::Error::other(error)))?;
        #[cfg(all(test, feature = "managed-stream-runtime"))]
        action.after_commit()?;
        #[cfg(feature = "raw-ip-runtime")]
        proxy.protocols.finish_device_publication(&config).await?;
        self.inbound_runtime_factory = self.inbound_runtime_factory.clone().without_preparing();
        self.preparing_inbounds = Default::default();
        proxy
            .inbound_owners
            .restore_system_tcp(
                &proxy.protocols,
                &config,
                proxy.tcp_runtime_services_for_snapshot(snapshot.clone()),
            )
            .await?;
        self.start_urltests();
        self.publish_endpoint_facts(proxy);
        log_started(proxy, snapshot.config());
        self.services.accept().await;
        #[cfg(feature = "raw-ip-runtime")]
        {
            proxy.publish_reconciled_device_generation(self.device_generation);
            proxy.set_device_reconciliation_active(true);
        }
        #[cfg(all(test, feature = "managed-stream-runtime"))]
        super::tests::startup_admission::before_publish().await;
        preparing.ensure_open()?;
        // Serialize this short final publication with host shutdown as well.
        proxy
            .host
            .apply()
            .commit(|| {
                check_listeners()?;
                publish.send_replace(true);
                #[cfg(all(test, feature = "managed-stream-runtime"))]
                super::tests::startup_admission::published(0);
                proxy.mark_orchestration_ready();
                #[cfg(all(test, feature = "managed-stream-runtime"))]
                super::tests::startup_admission::published(1);
                Ok(())
            })
            .map_err(|error| EngineError::Io(std::io::Error::other(error)))
    }

    async fn start_inbounds(
        &mut self,
        proxy: &Proxy,
        start: watch::Receiver<bool>,
    ) -> Result<impl Fn() -> Result<(), String> + 'static, EngineError> {
        let mut gated = Vec::new();
        let source_dir = self.source_dir.clone();
        let snapshot = self.applied_snapshot.clone();
        for inbound in &snapshot.config().inbounds {
            if !zero_engine::EndpointAdmission::from_snapshot(&snapshot)
                .listener_enabled(&inbound.tag)
            {
                continue;
            }
            let (tx, _) = watch::channel(false);
            self.listener_stops.insert(inbound.tag.clone(), tx.clone());
            let bound = listeners::bind_inbound_listener(
                &proxy.protocols,
                &self.inbound_runtime_factory,
                source_dir.as_deref(),
                inbound,
                tx.clone(),
            )
            .await;
            #[cfg(feature = "test-support")]
            if let Err(error) = &bound {
                proxy.observe_startup_bind_failure(inbound, error);
            }
            let mut bound = bound?;
            let admission = bound.primary_tcp().map(|view| {
                #[cfg(all(test, feature = "managed-stream-runtime"))]
                super::tests::startup_admission::observe(view);
                view.defer_routed_accept(start.clone())
            });
            let owner = listeners::spawn_inbound_listener(
                &proxy.protocols,
                source_dir.as_deref(),
                &self.inbound_runtime_factory,
                inbound,
                bound,
                tx,
                &mut self.listeners,
            )?;
            owner.wait_ready().await?;
            if let Some(open) = admission {
                gated.push((owner, open));
            }
            #[cfg(all(test, feature = "managed-stream-runtime"))]
            super::tests::startup_admission::after_listener().await;
        }
        // Readiness is a past acknowledgement. Recheck the original Source
        // and native gate at startup only, never on each accept or reload.
        Ok(move || {
            for (owner, open) in &gated {
                if owner.live_tcp_addr().is_none() || !open() {
                    return Err(format!(
                        "cold TCP listener {:?} stopped before publication",
                        owner.identity()
                    ));
                }
            }
            Ok(())
        })
    }

    fn start_urltests(&mut self) {
        for group_id in self.urltest_runtime.group_ids() {
            let runtime = self.urltest_runtime.clone();
            let shutdown = self.shutdown_rx.clone();
            self.urltests.push(async move {
                info!(group_id = group_id.index(), "urltest runtime task started");
                let result = runtime.run_urltest_group(group_id, shutdown).await;
                match &result {
                    Ok(()) => info!(
                        group_id = group_id.index(),
                        reason = "urltest_task_returned",
                        "urltest runtime task returned"
                    ),
                    Err(urltest_error) => error!(
                        group_id = group_id.index(),
                        reason = "urltest_task_error",
                        error = %urltest_error,
                        "urltest runtime task failed"
                    ),
                }
                result
            });
        }
    }
}
