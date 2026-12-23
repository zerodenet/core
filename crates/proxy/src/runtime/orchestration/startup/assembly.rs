//! Assemble the same Host observers and configuration snapshot before startup.
use super::*;
use crate::groups::UrlTestRuntime;
use std::collections::HashMap;
use tokio::sync::watch;

impl OrchestrationState {
    pub(in crate::runtime::orchestration) fn assemble(proxy: &Proxy) -> Result<Self, EngineError> {
        let listeners = proxy.inbound_owners.take_listener_observers()?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        // Subscribe before capturing: a later direct Engine reload is queued
        // for reconciliation instead of being lost during startup awaits.
        let reload_changes = proxy.engine.subscribe_configuration_reconcile();
        let applied_snapshot = proxy.engine.runtime_snapshot();
        let source_dir = applied_snapshot
            .config()
            .source_dir()
            .map(|path| path.to_path_buf());
        let tcp_services = proxy.tcp_runtime_services_for_snapshot(applied_snapshot.clone());
        let urltest_runtime = UrlTestRuntime::new(tcp_services.clone());
        let preparing_inbounds =
            std::sync::Arc::new(crate::runtime::inbound_owners::PreparingInbounds::default());
        let inbound_runtime_factory = InboundListenerRuntimeFactory::new(
            SharedIngressRuntimeServices::new(tcp_services),
            proxy.inbound_owners.clone(),
        )
        .with_preparing(preparing_inbounds.clone());
        #[cfg(feature = "raw-ip-runtime")]
        let egress_updates = proxy.egress_interface.subscribe_generation();
        #[cfg(feature = "raw-ip-runtime")]
        let device_generation = proxy.egress_interface.generation();
        let state = Self {
            preparing_inbounds,
            #[cfg(feature = "raw-ip-runtime")]
            egress_updates,
            #[cfg(feature = "raw-ip-runtime")]
            device_generation,
            #[cfg(feature = "raw-ip-runtime")]
            device_retry_at: None,
            #[cfg(feature = "raw-ip-runtime")]
            device_retry_delay: std::time::Duration::from_millis(500),
            #[cfg(feature = "raw-ip-runtime")]
            outbound_devices: proxy.protocols.clone(),
            #[cfg(feature = "raw-ip-runtime")]
            draining_device_borrowers: false,
            engine: proxy.engine.clone(),
            finished: false,
            orchestration_ready: proxy.orchestration_ready.clone(),
            shutdown_tx,
            shutdown_rx,
            listeners,
            expected_listener_exits: 0,
            listener_stops: HashMap::new(),
            active_inbounds: applied_snapshot
                .config()
                .inbounds
                .iter()
                .filter(|inbound| {
                    zero_engine::EndpointAdmission::from_snapshot(&applied_snapshot)
                        .listener_enabled(&inbound.tag)
                })
                .map(|inbound| (inbound.tag.clone(), inbound.clone()))
                .collect(),
            urltests: Default::default(),
            services: proxy.inbound_services.clone(),
            reload_changes,
            source_dir,
            urltest_runtime,
            inbound_runtime_factory,
            applied_snapshot,
            pending_dns_reload: None,
            configured_tun_failures: proxy.configured_tun_failures.subscribe(),
            inbound_recovery: Default::default(),
        };

        Ok(state)
    }
}
