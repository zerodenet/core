use std::collections::HashMap;
use std::path::PathBuf;

use tokio::sync::watch;
use tracing::info;
use zero_config::InboundConfig;

use crate::groups::UrlTestRuntime;
use crate::runtime::route_runtime::InboundListenerRuntimeFactory;

pub(super) struct OrchestrationState {
    pub(super) preparing_inbounds:
        std::sync::Arc<crate::runtime::inbound_owners::PreparingInbounds>,
    #[cfg(feature = "raw-ip-runtime")]
    pub(super) egress_updates: watch::Receiver<u64>,
    #[cfg(feature = "raw-ip-runtime")]
    pub(super) device_generation: u64,
    #[cfg(feature = "raw-ip-runtime")]
    pub(super) device_retry_at: Option<(u64, tokio::time::Instant)>,
    #[cfg(feature = "raw-ip-runtime")]
    pub(super) device_retry_delay: std::time::Duration,
    #[cfg(feature = "raw-ip-runtime")]
    pub(super) outbound_devices: crate::inventory::ProtocolInventory,
    #[cfg(feature = "raw-ip-runtime")]
    pub(super) draining_device_borrowers: bool,
    pub(super) engine: zero_engine::Engine,
    pub(super) finished: bool,
    pub(super) orchestration_ready: watch::Sender<bool>,
    pub(super) shutdown_tx: watch::Sender<bool>,
    pub(super) shutdown_rx: watch::Receiver<bool>,
    pub(super) listeners: crate::runtime::inbound_owners::ListenerObservers,
    pub(super) expected_listener_exits: usize,
    pub(super) listener_stops: HashMap<String, watch::Sender<bool>>,
    pub(super) active_inbounds: HashMap<String, InboundConfig>,
    pub(super) urltests: crate::runtime::urltest_schedule::Schedules,
    pub(super) services: crate::runtime::inbound_service::InboundServices,
    pub(super) reload_changes: zero_runtime::configuration::ConfigurationReconcileChanges,
    pub(super) source_dir: Option<PathBuf>,
    pub(super) urltest_runtime: UrlTestRuntime,
    pub(super) inbound_runtime_factory: InboundListenerRuntimeFactory,
    pub(super) applied_snapshot: std::sync::Arc<zero_engine::EngineRuntimeSnapshot>,
    pub(super) pending_dns_reload: Option<super::pending_dns::PendingDnsReload>,
    pub(super) configured_tun_failures:
        tokio::sync::broadcast::Receiver<crate::inbound::tun::completion::ConfiguredTunFailure>,
}

impl OrchestrationState {
    pub(super) fn stop_urltest_schedules(&mut self) {
        // These futures are polled by the orchestrator itself; do not wait
        // for them while the orchestrator drains an accepted transaction.
        self.engine.probe_trigger_registry().clear();
        self.urltests.clear();
    }

    pub(super) fn propagate_shutdown(&self) {
        // Dynamic API Sources share the actual observer set but have no
        // configured listener stop sender. Fence/notify every original before
        // waiting on that set, including interrupted orchestration cleanup.
        self.inbound_runtime_factory.owners().request_stop_all();
        #[cfg(feature = "raw-ip-runtime")]
        if !self.draining_device_borrowers {
            self.outbound_devices.request_device_shutdown();
        }
        self.orchestration_ready.send_replace(false);
        let _ = self.shutdown_tx.send(true);
        for tx in self.listener_stops.values() {
            let _ = tx.send(true);
        }
        info!(
            listener_tasks = self.listeners.len(),
            urltest_tasks = self.urltests.len(),
            reason = "proxy_shutdown",
            "propagated proxy shutdown to background tasks"
        );
    }
}
