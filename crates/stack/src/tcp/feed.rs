use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Instant;

use tracing::warn;

use super::{
    accept_client_segment, default_peer_mss, endpoint_to_sockaddr, key_from_parsed, key_reversed,
    next_iss, output, packet, rst_sequence_acceptable, stack::run_retransmission_worker,
    stack::ReadyConn, stream::TcpWrite, tcp_flags, Conn, TcpReceiveBuffer, TcpSendControl,
    TcpState, UserTcpStack, UserTcpStream, MAX_TCP_CONNECTIONS, MAX_TCP_HALF_OPEN_CONNECTIONS,
    NEXT_CONNECTION_ID, TCP_RECEIVE_BUFFER_BYTES, TCP_SCALED_RECEIVE_BUFFER_BYTES,
    TCP_SCALED_RECEIVE_SHIFT,
};

impl UserTcpStack {
    /// Feed authenticated IP input with protocol-neutral peer provenance.
    pub async fn feed_with_peer(&self, packet: &[u8], peer_identity: Option<Arc<str>>) {
        if !self.control_packets.ensure_worker() {
            return; // No original worker was admitted by this actual owner.
        }
        if packet::ip_protocol(packet) != Some(packet::IPPROTO_TCP) {
            return;
        }
        let tcp = match packet::parse_tcp(packet) {
            Some(t) => t,
            None => return,
        };
        let tcp_window = packet::tcp_window(packet).unwrap_or(0);
        let advertised_mss = packet::tcp_mss(packet);
        let advertised_ws = packet::tcp_window_scale(packet);
        let key = key_from_parsed(&tcp);
        let rev = key_reversed(&key);

        let locked = self.connections.lock().await;
        let _accept_notifications = self.accept_wake.defer();
        #[cfg(feature = "packet-memory")]
        let _memory_notifications = self.outbound.defer_memory_notifications();
        let mut conns = locked;

        // Provenance belongs to the admitted flow; another authenticated peer
        // must not consume or reset an existing connection with the same tuple.
        if conns
            .get(&key)
            .is_some_and(|conn| conn.peer_identity != peer_identity)
        {
            return;
        }

        // ── RST: validate sequence (RFC 5961) before tearing down ──
        if tcp.rst {
            if let Some(conn) = conns.get(&key) {
                if rst_sequence_acceptable(conn, &tcp) {
                    conn.send_control.observe_reset();
                    conns.remove(&key);
                } else if conn.state == TcpState::Established {
                    // Challenge ACK for out-of-window RST without killing the live flow.
                    let ack = packet::TcpPacketSpec {
                        source: rev.0,
                        destination: rev.2,
                        source_port: rev.1,
                        destination_port: rev.3,
                        sequence: conn.snd_nxt.load(Ordering::Acquire),
                        acknowledgment: conn.rcv_nxt.load(Ordering::Acquire),
                        flags: tcp_flags::ACK,
                        window: conn.receive_buffer.window(),
                        mss: None,
                        window_scale: None,
                        payload: &[],
                    };
                    self.send_response(ack);
                }
            }
            return;
        }

        // Allow a fresh SYN to replace a lingering CloseWait (after our FIN) or
        // stale SynReceived entry with a different ISN on a reused 4-tuple.
        if tcp.syn && !tcp.ack_flag {
            let replace_stale = conns.get(&key).is_some_and(|conn| match conn.state {
                TcpState::SynReceived => {
                    tcp.seq.wrapping_add(1) != conn.rcv_nxt.load(Ordering::Acquire)
                }
                TcpState::CloseWait => conn.fin_sent.load(Ordering::Acquire),
                TcpState::SynSent | TcpState::Established => false,
            });
            if replace_stale {
                if let Some(stale) = conns.remove(&key) {
                    stale.send_control.stop();
                }
            }
        }

        // ── Existing connection ──
        if let Some(conn) = conns.get_mut(&key) {
            conn.last_active = Instant::now();

            match conn.state {
                TcpState::SynSent => return,
                TcpState::SynReceived => {
                    if tcp.syn
                        && !tcp.ack_flag
                        && tcp.seq.wrapping_add(1) == conn.rcv_nxt.load(Ordering::Acquire)
                    {
                        conn.send_control.retry_now();
                        return;
                    }

                    let expected_ack = conn.snd_nxt.load(Ordering::Acquire);
                    let expected_sequence = conn.rcv_nxt.load(Ordering::Acquire);
                    if !tcp.ack_flag
                        || tcp.syn
                        || tcp.ack != expected_ack
                        || tcp.seq != expected_sequence
                    {
                        return;
                    }
                    conn.send_control
                        .observe_ack(tcp.ack, tcp_window, expected_ack);
                    conn.state = TcpState::Established;
                    tracing::trace!(?key, "user TCP handshake established");

                    let write = TcpWrite::new(
                        self.outbound.clone(),
                        self.control_packets.clone(),
                        &key,
                        conn,
                        conn.peer_mss.min(self.mss),
                    );
                    let mut stream = UserTcpStream::new(Arc::clone(&conn.receive_buffer), write);
                    stream.peer_identity = conn.peer_identity.clone();

                    let src = endpoint_to_sockaddr(&tcp.src);
                    let dst = endpoint_to_sockaddr(&tcp.dst);
                    if let Err(error) = self.accept_tx.try_send(ReadyConn {
                        key,
                        id: conn.id,
                        stream,
                        src,
                        dst,
                    }) {
                        warn!("tcp accept channel rejected connection: {error}");
                        conn.send_control.stop();
                        conns.remove(&key);
                        return;
                    }
                    tracing::trace!(?key, "user TCP connection queued for accept");

                    let (needs_ack, _) = accept_client_segment(conn, &tcp);
                    if needs_ack {
                        let ack = packet::TcpPacketSpec {
                            source: rev.0,
                            destination: rev.2,
                            source_port: rev.1,
                            destination_port: rev.3,
                            sequence: conn.snd_nxt.load(Ordering::Acquire),
                            acknowledgment: conn.rcv_nxt.load(Ordering::Acquire),
                            flags: tcp_flags::ACK,
                            window: conn.receive_buffer.window(),
                            mss: None,
                            window_scale: None,
                            payload: &[],
                        };
                        self.send_response(ack);
                    }
                }
                TcpState::Established => {
                    if tcp.ack_flag {
                        conn.send_control.observe_ack(
                            tcp.ack,
                            tcp_window,
                            conn.snd_nxt.load(Ordering::Acquire),
                        );
                    }
                    let (needs_ack, accepted_fin) = accept_client_segment(conn, &tcp);

                    if needs_ack {
                        let ack = packet::TcpPacketSpec {
                            source: rev.0,
                            destination: rev.2,
                            source_port: rev.1,
                            destination_port: rev.3,
                            sequence: conn.snd_nxt.load(Ordering::Acquire),
                            acknowledgment: conn.rcv_nxt.load(Ordering::Acquire),
                            flags: tcp_flags::ACK,
                            window: conn.receive_buffer.window(),
                            mss: None,
                            window_scale: None,
                            payload: &[],
                        };
                        self.send_response(ack);
                    }
                    if accepted_fin
                        && conn.fin_sent.load(Ordering::Acquire)
                        && tcp.ack_flag
                        && tcp.ack == conn.snd_nxt.load(Ordering::Acquire)
                    {
                        conn.send_control.stop();
                        conns.remove(&key);
                    }
                }
                TcpState::CloseWait => {
                    if tcp.ack_flag {
                        conn.send_control.observe_ack(
                            tcp.ack,
                            tcp_window,
                            conn.snd_nxt.load(Ordering::Acquire),
                        );
                    }
                    if tcp.ack_flag
                        && conn.fin_sent.load(Ordering::Acquire)
                        && tcp.ack == conn.snd_nxt.load(Ordering::Acquire)
                    {
                        conn.send_control.stop();
                        conns.remove(&key);
                        return;
                    }
                    // Waiting for proxy to finish.  ACK any retransmitted FINs.
                    if tcp.fin {
                        let fin_ack = packet::TcpPacketSpec {
                            source: rev.0,
                            destination: rev.2,
                            source_port: rev.1,
                            destination_port: rev.3,
                            sequence: conn.snd_nxt.load(Ordering::Acquire),
                            acknowledgment: conn.rcv_nxt.load(Ordering::Acquire),
                            flags: tcp_flags::ACK,
                            window: conn.receive_buffer.window(),
                            mss: None,
                            window_scale: None,
                            payload: &[],
                        };
                        self.send_response(fin_ack);
                    }
                }
            }
            return;
        }

        // ── New connection: must be SYN ──
        if !tcp.syn {
            tracing::trace!(?key, "user TCP packet did not match an existing connection");
            return;
        }

        let half_open = conns
            .values()
            .filter(|connection| connection.state == TcpState::SynReceived)
            .count();
        if conns.len() >= MAX_TCP_CONNECTIONS || half_open >= MAX_TCP_HALF_OPEN_CONNECTIONS {
            warn!(
                active_connections = conns.len(),
                half_open_connections = half_open,
                "user TCP connection limit reached"
            );
            self.send_response(packet::TcpPacketSpec {
                source: rev.0,
                destination: rev.2,
                source_port: rev.1,
                destination_port: rev.3,
                sequence: 0,
                acknowledgment: tcp.seq.wrapping_add(1),
                flags: tcp_flags::RST | tcp_flags::ACK,
                window: 0,
                mss: None,
                window_scale: None,
                payload: &[],
            });
            return;
        }

        tracing::trace!(?key, "user TCP SYN created a connection");

        let iss = next_iss();
        let initial_rcv_nxt = tcp.seq.wrapping_add(1);
        let snd_nxt = Arc::new(AtomicU32::new(iss.wrapping_add(1)));
        let peer_mss = advertised_mss
            .filter(|mss| *mss > 0)
            .unwrap_or_else(|| default_peer_mss(tcp.src.ip));
        let effective_mss = peer_mss.min(self.mss);
        let send_control = Arc::new(TcpSendControl::new(iss, tcp_window, effective_mss));
        let rcv_nxt = Arc::new(AtomicU32::new(initial_rcv_nxt));
        let fin_sent = Arc::new(AtomicBool::new(false));
        let (receive_buffer, reply_ws) = if let Some(client_ws) = advertised_ws {
            send_control.set_peer_window_scale(client_ws);
            (
                Arc::new(TcpReceiveBuffer::new_scaled(
                    TCP_SCALED_RECEIVE_BUFFER_BYTES,
                    TCP_SCALED_RECEIVE_SHIFT,
                )),
                Some(TCP_SCALED_RECEIVE_SHIFT),
            )
        } else {
            (
                Arc::new(TcpReceiveBuffer::new(TCP_RECEIVE_BUFFER_BYTES)),
                None,
            )
        };

        // SYN-ACK with MSS (and RFC 7323 Window Scale when offered by client).
        let syn_ack = match output::CachedPacket::build(
            packet::TcpPacketSpec {
                source: rev.0,
                destination: rev.2,
                source_port: rev.1,
                destination_port: rev.3,
                sequence: iss,
                acknowledgment: initial_rcv_nxt,
                flags: tcp_flags::SYN | tcp_flags::ACK,
                window: receive_buffer.syn_window(),
                mss: Some(self.mss),
                window_scale: reply_ws,
                payload: &[],
            },
            &self.outbound,
        ) {
            Ok(packet) => packet,
            Err(source) => {
                self.control_packets.reject_storage(source);
                return;
            }
        };

        let connection_id = NEXT_CONNECTION_ID.fetch_add(1, Ordering::Relaxed);
        conns.insert(
            key,
            Conn {
                id: connection_id,
                state: TcpState::SynReceived,
                snd_nxt,
                send_control: Arc::clone(&send_control),
                rcv_nxt,
                receive_buffer,
                last_active: Instant::now(),
                fin_sent,
                peer_mss,
                path_mtu: None,
                connect_waiter: None,
                peer_identity,
                observer: None,
            },
        );
        send_control.track_segment(iss.wrapping_add(1), syn_ack.clone());
        if !self.task_spawner.spawn(run_retransmission_worker(
            Arc::downgrade(&self.connections),
            key,
            connection_id,
            Arc::clone(&send_control),
            self.outbound.downgrade(),
        )) {
            conns.remove(&key);
            return; // Host denied before any SYN-ACK was submitted.
        }
        self.control_packets.try_send_cached(&syn_ack);
    }
}
