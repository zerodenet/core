//! One bounded projection for owned and prepaid diagnostics. Engine-only
//! callers lack a Host and intentionally omit the capability and the field.
use std::{io, mem::size_of, time::SystemTime};
use zero_api::resource_usage::{
    Instance, Rejections, ResourceKind, ResourceRow, ResourceUsage, StreamPhases, MAX_ROWS,
};
use zero_platform_tokio::resource_metrics::{Kind, Registry, Sample, UPPER_US};
use zero_runtime::configuration::ControlBudgetPermit;

pub(super) fn snapshot(
    proxy: &crate::Proxy,
    workspace: Option<&mut ControlBudgetPermit>,
) -> io::Result<ResourceUsage> {
    let roots = proxy.protocols.runtime_host().original_budgets();
    project(
        roots.carrier.metrics(),
        proxy.engine().started_at_unix_ms(),
        workspace,
    )
}

fn project(
    registry: &Registry,
    engine_started_at_unix_ms: u64,
    workspace: Option<&mut ControlBudgetPermit>,
) -> io::Result<ResourceUsage> {
    let count = registry.len_hint().min(MAX_ROWS);
    if let Some(workspace) = workspace {
        workspace.grow(count * (size_of::<Sample>() + size_of::<ResourceRow>()))?;
    }
    let (samples, truncated) = registry.snapshot(count)?;
    let mut rows = Vec::new();
    rows.try_reserve_exact(count).map_err(io::Error::other)?;
    rows.extend(samples.into_iter().map(row));
    Ok(ResourceUsage {
        version: 1,
        engine_started_at_unix_ms,
        sampled_at_unix_ms: SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_millis() as u64,
        bucket_upper_us: UPPER_US,
        truncated,
        rows,
    })
}

fn instance(id: zero_core::component::ComponentInstanceId) -> Instance {
    Instance {
        component: id.component.0,
        generation: id.generation.0,
    }
}

fn row(sample: Sample) -> ResourceRow {
    let kind = match sample.kind {
        Kind::HostCarrier => ResourceKind::HostCarrier,
        Kind::Stream => ResourceKind::Stream,
        Kind::DnsQuery => ResourceKind::DnsQuery,
        Kind::DnsBlocking => ResourceKind::DnsBlocking,
        Kind::DohDriverTask => ResourceKind::DohDriverTask,
        Kind::DnsQueryScope => ResourceKind::DnsQueryScope,
        Kind::DnsBlockingScope => ResourceKind::DnsBlockingScope,
        Kind::DohDriverScope => ResourceKind::DohDriverScope,
        Kind::DohDriver => ResourceKind::DohDriver,
        Kind::Inbound => ResourceKind::Inbound,
        Kind::Task => ResourceKind::Task,
        Kind::Control => ResourceKind::Control,
    };
    let [capacity, local_grant, stopped, wait_timeout] = sample.rejections;
    ResourceRow {
        owner_id: sample.owner,
        kind,
        instance: sample.instance.map(instance),
        retired: sample.retired,
        limit: sample.limit,
        current: sample.current,
        peak: sample.peak,
        rejected: Rejections {
            capacity,
            local_grant,
            stopped,
            wait_timeout,
        },
        last_rejected_by: sample.last_rejected_by.map(instance),
        phases: sample.phases.map(
            |[opening, active_published, closing_native, awaiting_caller_ack]| StreamPhases {
                opening,
                active_published,
                closing_native,
                awaiting_caller_ack,
            },
        ),
        admission_wait_us: sample.admission,
        native_close_us: sample.phases.map(|_| sample.native_close),
        caller_ack_us: sample.phases.map(|_| sample.caller_ack),
    }
}
