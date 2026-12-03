//! Atomic client reply classification and delivery under one connection lock.
use super::*;
impl ClientTcpStack {
    /// Real tuple correlation remains atomic for ordinary library delivery.
    pub async fn feed_correlated(&self, raw_packet: &[u8]) -> bool {
        let locked = self.connections.lock().await;
        #[cfg(feature = "packet-memory")]
        let _memory_notifications = self.outbound.defer_memory_notifications();
        let mut connections = locked;
        self.feed_correlated_locked(&mut connections, raw_packet)
    }
    pub(super) fn feed_correlated_locked(
        &self,
        connections: &mut HashMap<ConnKey, Conn>,
        raw_packet: &[u8],
    ) -> bool {
        let Some(tcp) = packet::parse_tcp(raw_packet) else {
            return false;
        };
        let key = key_from_parsed(&tcp);
        let rev = key_reversed(&key);
        let Some(conn) = connections.get_mut(&key) else {
            return false;
        };
        self.control_packets.ensure_worker();
        if let Some(observer) = &conn.observer {
            observer.received(raw_packet.len());
        }
        conn.last_active = Instant::now();
        if tcp.rst {
            if super::super::rst_sequence_acceptable(conn, &tcp) {
                conn.send_control.observe_reset();
                connections.remove(&key);
            } else if conn.state == TcpState::Established {
                self.send_ack(conn, rev);
            }
            return true;
        }
        let peer_window = packet::tcp_window(raw_packet).unwrap_or(0);
        match conn.state {
            TcpState::SynSent => {
                let expected_ack = conn.snd_nxt.load(Ordering::Acquire);
                if !tcp.syn || !tcp.ack_flag || tcp.ack != expected_ack {
                    return true;
                }
                conn.rcv_nxt
                    .store(tcp.seq.wrapping_add(1), Ordering::Release);
                conn.peer_mss = packet::tcp_mss(raw_packet)
                    .filter(|mss| *mss > 0)
                    .unwrap_or_else(|| default_peer_mss(tcp.src.ip));
                let peer_ws = packet::tcp_window_scale(raw_packet);
                conn.send_control
                    .observe_syn_ack(tcp.ack, peer_window, peer_ws, expected_ack);
                conn.state = TcpState::Established;
                let write = TcpWrite::new(
                    self.outbound.clone(),
                    self.control_packets.clone(),
                    &key,
                    conn,
                    conn.peer_mss.min(self.mss),
                );
                let stream = UserTcpStream::new(Arc::clone(&conn.receive_buffer), write);
                let ack = packet::TcpPacketSpec {
                    source: rev.0,
                    destination: rev.2,
                    source_port: rev.1,
                    destination_port: rev.3,
                    sequence: expected_ack,
                    acknowledgment: conn.rcv_nxt.load(Ordering::Acquire),
                    flags: tcp_flags::ACK,
                    window: conn.receive_buffer.window(),
                    mss: None,
                    window_scale: None,
                    payload: &[],
                };
                self.control_packets
                    .clone()
                    .with_observer(conn.observer.clone())
                    .try_send_spec(ack);
                if let Some(waiter) = conn.connect_waiter.take() {
                    let _ = waiter.send(stream);
                }
            }
            TcpState::Established => {
                if tcp.ack_flag {
                    conn.send_control.observe_ack(
                        tcp.ack,
                        peer_window,
                        conn.snd_nxt.load(Ordering::Acquire),
                    );
                }
                if tcp.syn {
                    self.send_ack(conn, rev);
                    return true;
                }
                let (needs_ack, accepted_fin) = accept_client_segment(conn, &tcp);
                if needs_ack {
                    self.send_ack(conn, rev);
                }
                if accepted_fin
                    && conn.fin_sent.load(Ordering::Acquire)
                    && tcp.ack_flag
                    && tcp.ack == conn.snd_nxt.load(Ordering::Acquire)
                {
                    conn.send_control.stop();
                    connections.remove(&key);
                }
            }
            TcpState::CloseWait => {
                if tcp.ack_flag {
                    conn.send_control.observe_ack(
                        tcp.ack,
                        peer_window,
                        conn.snd_nxt.load(Ordering::Acquire),
                    );
                }
                if tcp.ack_flag
                    && conn.fin_sent.load(Ordering::Acquire)
                    && tcp.ack == conn.snd_nxt.load(Ordering::Acquire)
                {
                    conn.send_control.stop();
                    connections.remove(&key);
                    return true;
                }
                if tcp.fin || tcp.syn {
                    self.send_ack(conn, rev);
                }
            }
            TcpState::SynReceived => {}
        }
        true
    }
}
