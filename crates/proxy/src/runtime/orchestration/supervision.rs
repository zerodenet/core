//! Scoped fault decisions never consume the original close or task receipts.
use std::sync::Arc;
use zero_core::component::ComponentInstanceId;
use zero_engine::EngineError;
use zero_platform_tokio::contract::{ChannelError, Impact, Reason, Stage};
use zero_runtime::component::catalog::supervision::SupervisionFailure;

use crate::runtime::Proxy;

fn format_cause_chain(source: &(dyn std::error::Error + 'static)) -> String {
    let mut parts = Vec::new();
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(source);
    let mut depth = 0usize;
    while let Some(err) = current {
        if depth >= 16 {
            parts.push("...".to_owned());
            break;
        }
        parts.push(err.to_string());
        if let Some(inner) = err
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
        {
            current = Some(inner);
        } else {
            current = err.source();
        }
        depth += 1;
    }
    parts.join(" -> ")
}

pub(in crate::runtime) fn component_failure(
    proxy: &Proxy,
    failure: SupervisionFailure,
) -> Result<(), EngineError> {
    let cause_chain = format_cause_chain(&failure.source);
    if !failure.isolated
        && matches!(
            failure.kind,
            zero_runtime::component::catalog::supervision::SupervisionFailureKind::Host
        )
        && zero_runtime::component::catalog::supervision::safely_component_scoped(&failure.source)
    {
        if let Some(instance) = failure.instance {
            if failure
                .source
                .component
                .is_none_or(|component| component == instance.component)
                && proxy
                    .inbound_owners
                    .isolate_source_failure(instance, failure.source.clone())
            {
                let isolated = proxy
                    .protocols
                    .isolate_source_dependents(instance, failure.source.clone())
                    && proxy
                        .inbound_owners
                        .stop_faulted_dependencies(&proxy.protocols);
                tracing::error!(
                    core_instance_id = proxy.core_instance_id(),
                    instance = ?failure.instance, kind = ?failure.kind,
                    stage = ?failure.source.stage, reason = ?failure.source.reason,
                    impact = ?failure.source.impact, delivery = ?failure.source.delivery,
                    decision = if isolated { "isolate_source" } else { "stop_host" },
                    cause_chain = %cause_chain,
                    source = ?failure.source,
                    "component supervision fault disposition"
                );
                if isolated {
                    return Ok(());
                }
                return Err(std::io::Error::other(failure.source).into());
            }
        }
    }
    let isolated = failure.isolated
        && proxy
            .inbound_owners
            .stop_faulted_dependencies(&proxy.protocols);
    tracing::error!(
        core_instance_id = proxy.core_instance_id(),
        instance = ?failure.instance, kind = ?failure.kind,
        stage = ?failure.source.stage, reason = ?failure.source.reason,
        impact = ?failure.source.impact, delivery = ?failure.source.delivery,
        decision = if isolated { "isolate_component" } else { "stop_host" },
        cause_chain = %cause_chain,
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
