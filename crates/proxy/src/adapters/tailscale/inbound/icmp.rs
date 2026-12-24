//! Routed ICMP Echo relay for Tailscale inbound (Exit Node / Subnet Router ping).

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{
        atomic::{AtomicBool, AtomicU16, Ordering},
        Arc,
    },
    time::Duration,
};

use tokio::sync::{mpsc, oneshot, Semaphore};
use zero_core::component::ComponentInstanceId;
use zero_platform_tokio::{
    contract::{scope::TaskJoinWitness, CancellationToken, Reason},
    controlled_icmp::ControlledIcmpSocket,
    EgressInterface,
};
use zero_stack::packet;

use super::super::transport::HostTaskSpawner;
use crate::{
    component::{background::BackgroundNetwork, instance::HostIcmpProbeGrant},
    inventory::PacketRouteTarget,
    runtime::route_runtime::{InboundRouteRuntimeFactory, SharedIngressRuntimeServices},
};

pub(super) const MAX_INBOUND_ICMP_PROBES: usize = 16;
const ECHO_TIMEOUT: Duration = Duration::from_secs(3);
static NEXT_PROBE_ID: AtomicU16 = AtomicU16::new(1);

pub(super) struct InboundIcmpRelay {
    inbound_tag: String,
    network: Option<Arc<BackgroundNetwork>>,
    inbound_enabled: Arc<AtomicBool>,
    instance: ComponentInstanceId,
    mtu: u16,
    outbound_tx: mpsc::Sender<Vec<u8>>,
    grant: Option<HostIcmpProbeGrant>,
    slots: Arc<Semaphore>,
    spawner: Arc<HostTaskSpawner>,
    cancel: CancellationToken,
}

pub(super) struct InboundIcmpParams {
    pub(super) inbound_tag: String,
    pub(super) network: Option<Arc<BackgroundNetwork>>,
    pub(super) inbound_enabled: Arc<AtomicBool>,
    pub(super) instance: ComponentInstanceId,
    pub(super) mtu: u16,
    pub(super) outbound_tx: mpsc::Sender<Vec<u8>>,
    pub(super) grant: Option<HostIcmpProbeGrant>,
    pub(super) spawner: Arc<HostTaskSpawner>,
    pub(super) cancel: CancellationToken,
}

impl InboundIcmpRelay {
    pub(super) fn new(params: InboundIcmpParams) -> Self {
        Self {
            inbound_tag: params.inbound_tag,
            network: params.network,
            inbound_enabled: params.inbound_enabled,
            instance: params.instance,
            mtu: params.mtu,
            outbound_tx: params.outbound_tx,
            grant: params.grant,
            slots: Arc::new(Semaphore::new(MAX_INBOUND_ICMP_PROBES)),
            spawner: params.spawner,
            cancel: params.cancel,
        }
    }

    pub(super) fn dispatch(&self, raw_packet: &[u8]) {
        if !self.inbound_enabled.load(Ordering::Acquire) {
            return;
        }
        let Some(request) = packet::parse_icmp_echo_request(raw_packet) else {
            return;
        };
        let unicast = match request.destination {
            IpAddr::V4(ip) => !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast(),
            IpAddr::V6(ip) => !ip.is_unspecified() && !ip.is_multicast(),
        };
        if !unicast {
            send_icmp_error(&self.outbound_tx, raw_packet, self.mtu, true);
            return;
        }

        let Some(services) = self
            .network
            .as_ref()
            .and_then(|net| net.current_services().ok())
            .and_then(|src| src.runtime_services().ok())
        else {
            return;
        };
        let route = InboundRouteRuntimeFactory::new(
            SharedIngressRuntimeServices::new(services),
            self.inbound_tag.clone(),
        )
        .with_inbound_instance(self.instance);
        let candidates = route
            .packet_route_target(request.destination, packet::ip_protocol(raw_packet))
            .into_candidates();
        let mut allowed_direct = false;
        for target in candidates {
            match target {
                PacketRouteTarget::DirectEcho { dial_policy }
                    if dial_policy == zero_traits::DialPolicy::default() =>
                {
                    allowed_direct = true;
                    break;
                }
                PacketRouteTarget::Block => {
                    send_icmp_error(&self.outbound_tx, raw_packet, self.mtu, false);
                    return;
                }
                _ => {}
            }
        }
        if !allowed_direct {
            send_icmp_error(&self.outbound_tx, raw_packet, self.mtu, false);
            return;
        }

        let Ok(permit) = self.slots.clone().try_acquire_owned() else {
            send_icmp_error(&self.outbound_tx, raw_packet, self.mtu, true);
            return;
        };
        let Some(grant) = self.grant.clone() else {
            send_icmp_error(&self.outbound_tx, raw_packet, self.mtu, true);
            return;
        };
        let egress = match route.icmp_egress(request.destination) {
            Ok(egress) => egress,
            Err(err) => {
                tracing::debug!(
                    %err,
                    destination = %request.destination,
                    "tailscale inbound ICMP echo blocked: underlay egress unavailable"
                );
                send_icmp_error(&self.outbound_tx, raw_packet, self.mtu, true);
                return;
            }
        };
        let packet_bytes = raw_packet.to_vec();
        let mtu = self.mtu;
        let outbound_tx = self.outbound_tx.clone();
        let cancel = self.cancel.clone();
        let (witness_tx, witness_rx) = oneshot::channel::<TaskJoinWitness>();

        let spawned = self.spawner.spawn_tracked(
            "tailscale-inbound-icmp",
            Box::pin(async move {
                let _permit = permit;
                let caller = tokio::select! { biased;
                    _ = cancel.cancelled() => return,
                    res = witness_rx => match res {
                        Ok(witness) => witness,
                        Err(_) => return,
                    },
                };
                let result = run_probe(
                    &packet_bytes,
                    mtu,
                    egress.as_ref(),
                    grant,
                    caller,
                    cancel.clone(),
                )
                .await;
                match result {
                    Ok(Some(reply)) => {
                        let _ = outbound_tx.send(reply).await;
                    }
                    Ok(None) => {}
                    Err(err) => {
                        tracing::debug!(%err, "tailscale inbound ICMP echo probe unavailable");
                        send_icmp_error(&outbound_tx, &packet_bytes, mtu, true);
                    }
                }
            }),
        );
        match spawned {
            Ok((_task_id, witness)) => {
                let _ = witness_tx.send(witness);
            }
            Err(err) => {
                tracing::debug!(%err, "failed to spawn tailscale inbound ICMP echo probe");
            }
        }
    }
}

async fn run_probe(
    raw_packet: &[u8],
    mtu: u16,
    egress: Option<&EgressInterface>,
    grant: HostIcmpProbeGrant,
    caller: TaskJoinWitness,
    cancel: CancellationToken,
) -> io::Result<Option<Vec<u8>>> {
    let Some(request) = packet::parse_icmp_echo_request(raw_packet) else {
        return Ok(None);
    };
    let bind = match request.destination {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let mut socket = grant
        .bind_for_task(bind, egress, &caller)
        .map_err(io::Error::other)?;

    let operation = tokio::select! { biased;
        _ = cancel.cancelled() => Ok(None),
        res = exchange(&mut socket, raw_packet, mtu) => res,
    };

    let mut close_attempts = 0;
    let closed = loop {
        close_attempts += 1;
        match grant.close(&socket) {
            Ok(receipt) if receipt.matches(&socket) => break Ok(()),
            Ok(_) => {
                break Err(io::Error::other(
                    "ICMP close receipt differs from the original probe",
                ));
            }
            Err(error)
                if error.reason == Reason::Capacity && close_attempts < MAX_INBOUND_ICMP_PROBES =>
            {
                tokio::task::yield_now().await;
            }
            Err(error) => break Err(io::Error::other(error)),
        }
    };
    match (operation, closed) {
        (result, Ok(())) => result,
        (Ok(_), Err(error)) => Err(error),
        (Err(operation), Err(close)) => Err(io::Error::other(format!(
            "{operation}; original ICMP close also failed: {close}"
        ))),
    }
}

async fn exchange(
    socket: &mut ControlledIcmpSocket,
    raw_packet: &[u8],
    mtu: u16,
) -> io::Result<Option<Vec<u8>>> {
    let Some(request) = packet::parse_icmp_echo_request(raw_packet) else {
        return Ok(None);
    };
    let local = socket.connect(request.destination).await?;
    let probe_id = NEXT_PROBE_ID.fetch_add(1, Ordering::Relaxed);
    let Some(message) = packet::build_icmp_echo_probe(&request, probe_id, local) else {
        return Ok(None);
    };
    socket.send(&message).await?;
    let reply_id = socket.reply_identifier(probe_id)?;
    let deadline = tokio::time::Instant::now() + ECHO_TIMEOUT;
    let mut buffer = vec![0_u8; usize::from(mtu).max(1_280)];
    loop {
        let received = tokio::time::timeout_at(deadline, socket.recv_from(&mut buffer)).await;
        let (size, source) = match received {
            Ok(Ok(value)) => value,
            Ok(Err(error)) => return Err(error),
            Err(_) => return Ok(None),
        };
        if source != request.destination {
            continue;
        }
        if let Some(reply) = packet::build_icmp_echo_reply(
            &request,
            reply_id,
            &buffer[..size],
            local,
            usize::from(mtu),
        ) {
            return Ok(Some(reply));
        }
    }
}

fn send_icmp_error(
    outbound_tx: &mpsc::Sender<Vec<u8>>,
    raw_packet: &[u8],
    mtu: u16,
    unavailable: bool,
) {
    if let Some(spec) = packet::IcmpErrorSpec::for_packet(raw_packet, usize::from(mtu), unavailable)
    {
        let mut reply = vec![0_u8; spec.length()];
        if spec.write_into(&mut reply).is_ok() {
            let _ = outbound_tx.try_send(reply);
        }
    }
}
