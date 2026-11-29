//! Scoped fault decisions never consume the original close or task receipts.
use std::sync::Arc;
use zero_core::component::ComponentInstanceId;
use zero_engine::EngineError;
use zero_platform_tokio::contract::{ChannelError, Impact, Reason, Stage};
use zero_runtime::component::catalog::supervision::SupervisionFailure;

use crate::runtime::Proxy;

pub(in crate::runtime) fn component_failure(
    proxy: &Proxy,
    failure: SupervisionFailure,
) -> Result<(), EngineError> {
    let isolated = failure.isolated
        && proxy
            .inbound_owners
            .stop_faulted_dependencies(&proxy.protocols);
    tracing::error!(
        core_instance_id = proxy.core_instance_id(),
        config_revision = proxy.config_revision(),
        instance = ?failure.instance, kind = ?failure.kind,
        stage = ?failure.source.stage, reason = ?failure.source.reason,
        impact = ?failure.source.impact, delivery = ?failure.source.delivery,
        decision = if isolated { "isolate_component" } else { "stop_host" },
        source = ?failure.source,
        "component supervision fault disposition"
    );
    if isolated {
        Ok(())
    } else {
        Err(std::io::Error::other(failure.source).into())
    }
}

pub(super) fn listener_failure(proxy: &Proxy, error: EngineError) -> Result<(), EngineError> {
    match crate::runtime::inbound_owners::observed_failure_identity(&error) {
        Some(instance) => source_failure(proxy, instance, Arc::new(error), "listener_task_exit"),
        None => {
            tracing::error!(
                core_instance_id = proxy.core_instance_id(),
                config_revision = proxy.config_revision(),
                decision = "stop_host", source = ?error,
                "unattributed listener supervision failure"
            );
            Err(error)
        }
    }
}

fn source_failure(
    proxy: &Proxy,
    instance: ComponentInstanceId,
    source: Arc<EngineError>,
    kind: &'static str,
) -> Result<(), EngineError> {
    // This boundary describes a known Source main exit. Preserve its original
    // chain: catalog policy rejects any nested Host fault before fencing it.
    let released = crate::runtime::inbound_owners::observed_failure_identity(&source)
        == Some(instance)
        && crate::runtime::inbound_owners::observed_failure_released(&source);
    let mut error =
        ChannelError::new(Stage::Close, Reason::Io, Impact::Component).with_source(source);
    error.component = Some(instance.component);
    let error = Arc::new(error);
    if released && zero_runtime::component::catalog::supervision::safely_component_scoped(&error) {
        tracing::debug!(
            ?instance,
            kind,
            decision = "retired_source_confirmed",
            "original terminal already confirmed Source closure; ignoring delayed notification"
        );
        return Ok(());
    }
    let isolated = proxy
        .inbound_owners
        .isolate_source_failure(instance, error.clone())
        && proxy
            .protocols
            .isolate_source_dependents(instance, error.clone())
        && proxy
            .inbound_owners
            .stop_faulted_dependencies(&proxy.protocols);
    tracing::error!(
        core_instance_id = proxy.core_instance_id(),
        config_revision = proxy.config_revision(),
        ?instance, kind, stage = ?error.stage, reason = ?error.reason,
        impact = ?error.impact, delivery = ?error.delivery,
        decision = if isolated { "isolate_source" } else { "stop_host" },
        source = ?error,
        "Source supervision fault disposition"
    );
    if isolated {
        Ok(())
    } else {
        Err(std::io::Error::other(error).into())
    }
}

pub(super) fn configured_tun_failure(
    proxy: &Proxy,
    result: Result<
        crate::inbound::tun::completion::ConfiguredTunFailure,
        tokio::sync::broadcast::error::RecvError,
    >,
) -> Result<(), EngineError> {
    use tokio::sync::broadcast::error::RecvError;
    match result {
        Ok(failure) => source_failure(
            proxy,
            failure.instance,
            failure.source,
            "configured_tun_task_exit",
        ),
        // The notification is not custody. Original Source faults remain in the
        // registry and its live listener observer will deliver them separately.
        Err(RecvError::Lagged(skipped)) => {
            tracing::warn!(
                skipped,
                "TUN fault notification lagged; original listener supervision retains custody"
            );
            Ok(())
        }
        Err(RecvError::Closed) => Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "configured TUN fault publisher closed",
        )
        .into()),
    }
}
