//! Original endpoint driver; owned buffers remain live through its actual send.
use super::*;

struct EndpointQueues {
    raw_packets: mpsc::Receiver<zero_stack::packet_output::ObservedPacket>,
    forwarded_packets: mpsc::Receiver<ForwardedPackets>,
    closed: Arc<AtomicBool>,
}

impl Drop for EndpointQueues {
    fn drop(&mut self) {
        // Release queued buffers and account drops immediately on exit or cancel.
        self.closed.store(true, Ordering::Release);
        self.raw_packets.close();
        self.forwarded_packets.close();
        while let Ok(packet) = self.raw_packets.try_recv() {
            if let Some(observer) = packet.observer {
                observer.dropped_reason(zero_traits::PacketDropReason::QueueClosed);
            }
        }
        while let Ok(packets) = self.forwarded_packets.try_recv() {
            if let Some(observer) = &packets.observer {
                for _ in packets.packets {
                    observer.dropped_reason(zero_traits::PacketDropReason::QueueClosed);
                }
            }
        }
    }
}

pub(super) async fn run_endpoint_stack(stack: EndpointStack) -> Result<(), EngineError> {
    let EndpointStack {
        peer,
        mut endpoint,
        tcp,
        udp,
        raw_packets,
        forwarded_packets,
        closed,
        returns,
    } = stack;
    let mut queues = EndpointQueues {
        raw_packets,
        forwarded_packets,
        closed: closed.clone(),
    };
    let mut sweep = tokio::time::interval(Duration::from_secs(5));
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut next_tcp_sweep = Instant::now() + Duration::from_secs(60);
    loop {
        tokio::select! {
            _ = sweep.tick() => {
                let now = Instant::now();
                returns.expire();
                udp.cleanup_expired(now);
                if now >= next_tcp_sweep {
                    tcp.cleanup_idle(Duration::from_secs(600)).await;
                    next_tcp_sweep = Instant::now() + Duration::from_secs(60);
                }
            },
            packet = queues.raw_packets.recv() => {
                let Some(zero_stack::packet_output::ObservedPacket { packet, observer }) = packet else { break; };
                let packets = if packet::ip_protocol(&packet) == Some(packet::IPPROTO_TCP) {
                    tcp.fragment_outbound_packet_batch(packet).await.map_err(std::io::Error::other)?
                } else { zero_traits::PacketBatch::one(packet) };
                for packet in packets {
                    if !send_endpoint_packet(&mut endpoint, EndpointPacket { peer, packet, observer: observer.clone(), closed: closed.clone(), return_channel: None }).await {
                        closed.store(true, Ordering::Release);
                        return Ok(());
                    }
                }
            }
            packets = queues.forwarded_packets.recv() => {
                let Some(ForwardedPackets { packets, observer, return_channel }) = packets else { break; };
                for packet in packets {
                    if return_channel.is_closed() { if let Some(observer) = &observer { observer.dropped_reason(zero_traits::PacketDropReason::QueueClosed); } continue; }
                    if !send_endpoint_packet(&mut endpoint, EndpointPacket { peer, packet, observer: observer.clone(), closed: closed.clone(), return_channel: Some(return_channel.clone()) }).await {
                        closed.store(true, Ordering::Release);
                        return Ok(());
                    }
                }
            }
        }
    }
    closed.store(true, Ordering::Release);
    Ok(())
}

async fn send_endpoint_packet(
    endpoint: &mut watch::Receiver<mpsc::Sender<EndpointPacket>>,
    packet: EndpointPacket,
) -> bool {
    loop {
        let sender = endpoint.borrow_and_update().clone();
        let permit = tokio::select! {
            biased;
            permit = sender.reserve() => Some(permit),
            changed = endpoint.changed() => match changed {
                Ok(()) => None,
                Err(_) => return sender.send(packet).await.is_ok(),
            },
        };
        match permit {
            Some(Ok(permit)) => {
                permit.send(packet);
                return true;
            }
            Some(Err(_)) => {
                if endpoint.changed().await.is_err() {
                    return false;
                }
            }
            None => continue,
        }
    }
}
