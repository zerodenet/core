//! Pause/quiescence census and diagnostic reporting for the raw-IP wire loop.
use tokio::sync::watch;

use super::receive::ReadMemory;
use super::RawIpInboundEndpoint;

pub(super) struct PauseMetrics {
    pub(super) receiving_active: bool,
    pub(super) pending_deliveries: usize,
    pub(super) fragments_pending: usize,
    pub(super) endpoint_fragments_pending: usize,
    pub(super) responses_len: usize,
    pub(super) packets_used: usize,
    pub(super) proxied_len: usize,
    pub(super) proxy_tasks_len: usize,
    pub(super) protocol_idle: bool,
}

impl PauseMetrics {
    fn local_idle(&self) -> bool {
        !self.receiving_active
            && self.pending_deliveries == 0
            && self.fragments_pending == 0
            && self.endpoint_fragments_pending == 0
            && self.responses_len == 0
            && self.packets_used == 0
            && self.proxied_len == 0
            && self.proxy_tasks_len == 0
            && self.protocol_idle
    }
}

pub(super) enum PauseStep {
    /// Wire is still draining; keep polling active arms and optionally wait on `waiting_memory`.
    Draining(Option<zero_tun::packet_memory::NativeReadGrant>),
    /// Pause acknowledged and resumed cleanly (or deadline expired before pause began).
    Resumed,
    /// Shutdown arrived while parked after pause acknowledgement.
    Shutdown,
}

#[expect(
    clippy::too_many_arguments,
    reason = "pause quiescence inspects each live original queue/owner explicitly"
)]
pub(super) async fn evaluate_pause(
    request: u64,
    pause_observed: &mut Option<u64>,
    metrics: PauseMetrics,
    endpoint: Option<&RawIpInboundEndpoint>,
    proxy_reads: &[Option<zero_tun::packet_memory::NativeReadGrant>],
    facts: &zero_core::packet::PacketFacts,
    read_memory: &ReadMemory,
    buffer: &mut Option<zero_tun::packet_memory::NativeReadBuffer>,
    decode: &mut Option<zero_tun::packet_memory::NativeReadBuffer>,
    shutdown: &mut watch::Receiver<bool>,
    cancel: &zero_platform_tokio::contract::CancellationToken,
    checkpoint: &zero_platform_tokio::contract::packet::PacketSourceCheckpoint,
) -> PauseStep {
    if *shutdown.borrow() || cancel.is_cancelled() {
        return PauseStep::Shutdown;
    }
    if checkpoint.request_deadline(request).is_none() {
        return PauseStep::Resumed;
    }

    let mut idle = metrics.local_idle();

    if let Some(endpoint) = endpoint {
        idle &= endpoint.packets.is_empty();
        let devices = endpoint.peers.borrow().devices.clone();
        for peer_device in devices {
            #[cfg(test)]
            eprintln!(
                "actual Packet wire before stack census: source={:?} request={request} device={}",
                facts.inbound, peer_device.incarnation
            );
            let quiet = peer_device.quiescent().await;
            #[cfg(test)]
            eprintln!(
                "actual Packet wire after stack census: source={:?} request={request} device={} quiet={quiet}",
                facts.inbound, peer_device.incarnation
            );
            #[cfg(test)]
            if !quiet {
                eprintln!(
                    "actual Packet wire stack pause rejected: source={:?} request={} device={}",
                    facts.inbound, request, peer_device.incarnation
                );
            }
            idle &= quiet;
        }
    }

    #[cfg(test)]
    if !idle {
        eprintln!(
            "actual Packet wire pause rejected: source={:?} request={} receiving={} pending_deliveries={} fragments={} endpoint_fragments={} responses={} packets_used={} proxied={} proxy_tasks={} protocol={} reads_returned={}",
            facts.inbound,
            request,
            metrics.receiving_active,
            metrics.pending_deliveries,
            metrics.fragments_pending,
            metrics.endpoint_fragments_pending,
            metrics.responses_len,
            metrics.packets_used,
            metrics.proxied_len,
            metrics.proxy_tasks_len,
            metrics.protocol_idle,
            read_memory.0.iter().all(|read| read.workspace_returned())
        );
    }

    let mut waiting_memory = None;
    if idle {
        drop(buffer.take());
        drop(decode.take());
        waiting_memory = read_memory
            .0
            .iter()
            .chain(std::iter::once(&read_memory.1))
            .chain(proxy_reads.iter().flatten())
            .find(|read| !read.workspace_returned())
            .cloned();
        idle &= waiting_memory.is_none();
    }

    if !idle && *pause_observed != Some(request) {
        tracing::debug!(
            inbound = ?facts.inbound,
            request,
            receiving = metrics.receiving_active,
            pending_deliveries = metrics.pending_deliveries,
            fragments = metrics.fragments_pending,
            endpoint_fragments = metrics.endpoint_fragments_pending,
            responses = metrics.responses_len,
            packets_used = metrics.packets_used,
            proxied = metrics.proxied_len,
            proxy_tasks = metrics.proxy_tasks_len,
            protocol_idle = metrics.protocol_idle,
            unreturned_reads = read_memory
                .0
                .iter()
                .chain(std::iter::once(&read_memory.1))
                .chain(proxy_reads.iter().flatten())
                .filter(|read| !read.workspace_returned())
                .count(),
            "Packet wire pause remains charged"
        );
        *pause_observed = Some(request);
    }

    let expired = checkpoint
        .request_deadline(request)
        .is_none_or(|end| tokio::time::Instant::now() >= end);
    if idle || expired {
        if !idle {
            let stack_blockers = endpoint.map(|endpoint| {
                endpoint
                    .peers
                    .borrow()
                    .devices
                    .iter()
                    .map(|peer_device| {
                        let diag = peer_device.diagnostics_snapshot();
                        (diag.incarnation, diag.quiescence_blocker)
                    })
                    .collect::<Vec<_>>()
            });
            tracing::warn!(
                inbound = ?facts.inbound,
                request,
                receiving = metrics.receiving_active,
                pending_deliveries = metrics.pending_deliveries,
                fragments = metrics.fragments_pending,
                endpoint_fragments = metrics.endpoint_fragments_pending,
                responses = metrics.responses_len,
                packets_used = metrics.packets_used,
                proxied = metrics.proxied_len,
                proxy_tasks = metrics.proxy_tasks_len,
                protocol_idle = metrics.protocol_idle,
                ?stack_blockers,
                "Packet wire pause expired before reaching quiescence"
            );
        }
        checkpoint.acknowledge(request, idle);
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return PauseStep::Shutdown,
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return PauseStep::Shutdown;
                }
            }
            _ = checkpoint.resumed(request) => {}
        }
        return PauseStep::Resumed;
    }

    // Do not park the only wire which can drain its accepted returns,
    // protocol continuation and reader deliveries. No new proxy read
    // starts after generation cancellation; their actual joins and ACKs
    // are consumed by the existing select arm in wire::run.
    PauseStep::Draining(waiting_memory)
}
