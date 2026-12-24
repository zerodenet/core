//! Scoped fault decisions never consume the original close or task receipts.
use std::sync::Arc;
use zero_api::InboundListenerFailureSnapshot;
use zero_core::component::ComponentInstanceId;
use zero_engine::EngineError;
use zero_platform_tokio::contract::ChannelError;
use zero_runtime::component::catalog::supervision::SupervisionFailure;

use crate::runtime::inbound_operation::diagnostics::{
    extract_failure_diagnostics, FailureDiagnostics, InboundOperation,
};
use crate::runtime::Proxy;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::runtime) enum SourceFailureDisposition {
    ComponentIsolated,
    RetiredConfirmed,
    Isolated {
        instance: ComponentInstanceId,
        tag: Option<String>,
        auto_recover: bool,
    },
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

struct InboundAttribution {
    tag: Option<String>,
    protocol: Option<String>,
    transport: Option<String>,
    listen_address: Option<String>,
    listen_port: Option<u16>,
}

fn resolve_inbound_attribution(proxy: &Proxy, instance: ComponentInstanceId) -> InboundAttribution {
    let tag = proxy.inbound_owners.tag_for_instance(instance);
    let mut protocol = None;
    let mut transport = None;
    let mut listen_address = None;
    let mut listen_port = None;

    if let Some(ref tag) = tag {
        let config = proxy.engine.config();
        if let Some(cfg) = config.inbounds.iter().find(|i| &i.tag == tag) {
            protocol = Some(cfg.protocol.protocol_name().to_owned());
            transport = Some(cfg.transport_label().to_owned());
            listen_address = Some(cfg.listen.address.clone());
            listen_port = Some(cfg.listen.port);
        }
        if let Some(owner) = proxy.inbound_owners.owner(tag) {
            if let Some(bound) = owner.bound_address() {
                listen_address = Some(bound.ip().to_string());
                listen_port = Some(bound.port());
            }
        }
    }

    InboundAttribution {
        tag,
        protocol,
        transport,
        listen_address,
        listen_port,
    }
}

fn failure_snapshot(diag: &FailureDiagnostics) -> InboundListenerFailureSnapshot {
    InboundListenerFailureSnapshot {
        operation: diag.operation.as_str().to_owned(),
        stage: diag.stage_str().to_owned(),
        reason: diag.reason_str().to_owned(),
        impact: diag.impact_str().to_owned(),
        io_kind: diag.io_kind_str(),
        os_error: diag.os_error,
        summary: diag.cause_chain.clone(),
        recorded_at_unix_ms: now_unix_ms(),
    }
}

pub(in crate::runtime) fn component_failure(
    proxy: &Proxy,
    failure: SupervisionFailure,
) -> Result<SourceFailureDisposition, EngineError> {
    let diag = extract_failure_diagnostics(&failure.source, InboundOperation::ListenerExit);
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
            {
                if proxy.inbound_owners.failure_released(instance) {
                    tracing::debug!(
                        ?instance,
                        decision = "retired_source_confirmed",
                        "ignoring delayed component notification"
                    );
                    return Ok(SourceFailureDisposition::RetiredConfirmed);
                }
                if !proxy
                    .inbound_owners
                    .isolate_runtime_source_failure(instance, failure.source.clone())
                {
                    return Err(std::io::Error::other(failure.source).into());
                }
                let attribution = resolve_inbound_attribution(proxy, instance);
                if let Some(ref tag) = attribution.tag {
                    proxy.inbound_owners.record_listener_failure(
                        tag,
                        instance,
                        failure_snapshot(&diag),
                    );
                }
                let isolated = proxy
                    .protocols
                    .isolate_source_dependents(instance, failure.source.clone())
                    && proxy
                        .inbound_owners
                        .stop_faulted_dependencies(&proxy.protocols);
                let externally_isolated = proxy.inbound_owners.is_externally_isolated(instance);
                tracing::error!(
                    externally_isolated,
                    core_instance_id = proxy.core_instance_id(),
                    inbound_tag = attribution.tag.as_deref().unwrap_or("unknown"),
                    protocol = attribution.protocol.as_deref().unwrap_or("unknown"),
                    transport = attribution.transport.as_deref().unwrap_or("unknown"),
                    listen_address = attribution.listen_address.as_deref().unwrap_or("unknown"),
                    listen_port = attribution.listen_port,
                    instance = ?failure.instance,
                    kind = ?failure.kind,
                    operation = diag.operation.as_str(),
                    stage = ?diag.stage,
                    reason = ?diag.reason,
                    impact = ?diag.impact,
                    delivery = ?diag.delivery,
                    io_kind = ?diag.io_kind,
                    os_error = diag.os_error,
                    decision = if isolated { "isolate_source" } else { "stop_host" },
                    cause_chain = %diag.cause_chain,
                    "component supervision fault disposition"
                );
                if isolated {
                    return Ok(SourceFailureDisposition::Isolated {
                        instance,
                        tag: attribution.tag,
                        auto_recover: !externally_isolated,
                    });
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
        instance = ?failure.instance,
        kind = ?failure.kind,
        operation = diag.operation.as_str(),
        stage = ?diag.stage,
        reason = ?diag.reason,
        impact = ?diag.impact,
        delivery = ?diag.delivery,
        io_kind = ?diag.io_kind,
        os_error = diag.os_error,
        decision = if isolated { "isolate_component" } else { "stop_host" },
        cause_chain = %diag.cause_chain,
        "component supervision fault disposition"
    );
    if isolated {
        Ok(SourceFailureDisposition::ComponentIsolated)
    } else {
        Err(std::io::Error::other(failure.source).into())
    }
}

pub(super) fn listener_failure(
    proxy: &Proxy,
    error: EngineError,
) -> Result<SourceFailureDisposition, EngineError> {
    match crate::runtime::inbound_owners::observed_failure_identity(&error) {
        Some(instance) => source_failure(proxy, instance, Arc::new(error), "listener_task_exit"),
        None => {
            let diag = extract_failure_diagnostics(&error, InboundOperation::ListenerExit);
            tracing::error!(
                core_instance_id = proxy.core_instance_id(),
                operation = diag.operation.as_str(),
                stage = ?diag.stage,
                reason = ?diag.reason,
                impact = ?diag.impact,
                io_kind = ?diag.io_kind,
                os_error = diag.os_error,
                decision = "stop_host",
                cause_chain = %diag.cause_chain,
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
) -> Result<SourceFailureDisposition, EngineError> {
    // This boundary describes a known Source main exit. Preserve its original
    // chain and structured classification: catalog policy rejects any nested
    // Host fault before fencing it.
    let released = crate::runtime::inbound_owners::observed_failure_identity(&source)
        == Some(instance)
        && crate::runtime::inbound_owners::observed_failure_released(&source);
    let diag = extract_failure_diagnostics(source.as_ref(), InboundOperation::ListenerExit);
    let mut error = ChannelError::new(diag.stage, diag.reason, diag.impact).with_source(source);
    error.delivery = diag.delivery;
    error.component = Some(instance.component);
    let error = Arc::new(error);
    if released && zero_runtime::component::catalog::supervision::safely_component_scoped(&error) {
        tracing::debug!(
            ?instance,
            kind,
            operation = diag.operation.as_str(),
            stage = ?diag.stage,
            reason = ?diag.reason,
            decision = "retired_source_confirmed",
            "original terminal already confirmed Source closure; ignoring delayed notification"
        );
        return Ok(SourceFailureDisposition::RetiredConfirmed);
    }
    let attribution = resolve_inbound_attribution(proxy, instance);
    if let Some(ref tag) = attribution.tag {
        proxy
            .inbound_owners
            .record_listener_failure(tag, instance, failure_snapshot(&diag));
    }
    let isolated = proxy
        .inbound_owners
        .isolate_runtime_source_failure(instance, error.clone())
        && proxy
            .protocols
            .isolate_source_dependents(instance, error.clone())
        && proxy
            .inbound_owners
            .stop_faulted_dependencies(&proxy.protocols);
    let externally_isolated = proxy.inbound_owners.is_externally_isolated(instance);
    tracing::error!(
        core_instance_id = proxy.core_instance_id(),
        inbound_tag = attribution.tag.as_deref().unwrap_or("unknown"),
        protocol = attribution.protocol.as_deref().unwrap_or("unknown"),
        transport = attribution.transport.as_deref().unwrap_or("unknown"),
        listen_address = attribution.listen_address.as_deref().unwrap_or("unknown"),
        listen_port = attribution.listen_port,
        ?instance,
        kind,
        operation = diag.operation.as_str(),
        stage = ?error.stage,
        reason = ?error.reason,
        impact = ?error.impact,
        delivery = ?error.delivery,
        io_kind = ?diag.io_kind,
        os_error = diag.os_error,
        externally_isolated,
        decision = if isolated { "isolate_source" } else { "stop_host" },
        cause_chain = %diag.cause_chain,
        "Source supervision fault disposition"
    );
    if isolated {
        Ok(SourceFailureDisposition::Isolated {
            instance,
            tag: attribution.tag,
            auto_recover: !externally_isolated,
        })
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
        )
        .map(|_| ()),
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
