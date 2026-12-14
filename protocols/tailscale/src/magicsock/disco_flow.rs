//! Disco message dispatch, ping/CallMeMaybe scheduling, and packet routing helpers.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Instant;

use rand::RngCore;
use wireguard::runtime::TunnelAction;

use crate::disco::DiscoMessage;
use crate::key::{DiscoPublic, NodePublic};

use super::{MagicAction, Magicsock, ENDPOINTS_FRESH_DURATION, PING_MIN_INTERVAL};

const DERP_MAGIC_IPV4: Ipv4Addr = Ipv4Addr::new(127, 3, 3, 40);

pub(crate) fn derp_magic_socket_addr(region_id: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(DERP_MAGIC_IPV4), region_id)
}

pub(crate) fn is_geneve_peer_relay(datagram: &[u8]) -> bool {
    datagram.len() >= 8 && matches!([datagram[2], datagram[3]], [0x7A, 0x11] | [0x7A, 0x12])
}

impl Magicsock {
    pub(crate) fn emit_peer_wg_actions(
        &mut self,
        now: Instant,
        peer_key: NodePublic,
        wg_actions: Vec<TunnelAction>,
        out: &mut Vec<MagicAction>,
        trigger_discovery: bool,
        fallback_udp: Option<SocketAddr>,
    ) {
        let mut sent_any_untrusted = false;

        for action in wg_actions {
            match action {
                TunnelAction::ReceiveIp { packet, source } => {
                    out.push(MagicAction::ReceiveIp {
                        peer: peer_key,
                        packet: packet.to_vec(),
                        source,
                    });
                }
                TunnelAction::SendNetwork(buf) => {
                    let data = buf.to_vec();
                    let Some(peer) = self.peers.get_mut(&peer_key) else {
                        continue;
                    };
                    peer.last_send = Some(now);

                    if let Some(best) = peer.best_addr {
                        if peer.is_trusted(now) {
                            out.push(MagicAction::SendUdp { dst: best, data });
                            continue;
                        }
                    }

                    sent_any_untrusted = true;

                    let udp_target = peer.best_addr.or(fallback_udp).or_else(|| {
                        peer.is_wireguard_only
                            .then(|| peer.first_static_endpoint())
                            .flatten()
                    });
                    let derp_region = if peer.is_wireguard_only {
                        None
                    } else {
                        peer.effective_derp()
                    };

                    match (udp_target, derp_region) {
                        (Some(dst), Some(region_id)) => {
                            out.push(MagicAction::SendUdp {
                                dst,
                                data: data.clone(),
                            });
                            self.active_derp_last_used.insert(region_id, now);
                            out.push(MagicAction::SendDerp {
                                region_id,
                                dst: peer_key,
                                data,
                            });
                        }
                        (Some(dst), None) => {
                            out.push(MagicAction::SendUdp { dst, data });
                        }
                        (None, Some(region_id)) => {
                            self.active_derp_last_used.insert(region_id, now);
                            out.push(MagicAction::SendDerp {
                                region_id,
                                dst: peer_key,
                                data,
                            });
                        }
                        (None, None) => {}
                    }
                }
            }
        }

        if trigger_discovery && sent_any_untrusted {
            self.send_disco_pings_and_cmm(now, peer_key, out);
        }
    }

    pub(crate) fn send_disco_pings_and_cmm(
        &mut self,
        now: Instant,
        peer_key: NodePublic,
        out: &mut Vec<MagicAction>,
    ) {
        let (disco_key, due_addrs, has_any_candidates, derp_region, cmm_due) = {
            let Some(peer) = self.peers.get(&peer_key) else {
                return;
            };
            if peer.is_wireguard_only {
                return;
            }
            let Some(disco_key) = peer.disco_key else {
                return;
            };
            let due = peer.endpoints_due_for_ping(now);
            let has_candidates = !peer.candidates.is_empty();
            let derp = peer.effective_derp();
            let cmm_due = peer
                .last_cmm_sent
                .is_none_or(|t| now.saturating_duration_since(t) >= PING_MIN_INTERVAL);
            (disco_key, due, has_candidates, derp, cmm_due)
        };

        let mut sent_ping = false;
        for addr in due_addrs {
            if self.send_single_ping_udp(now, peer_key, disco_key, addr, out) {
                sent_ping = true;
            }
        }

        let should_send_cmm = sent_ping || (!has_any_candidates && cmm_due);
        if should_send_cmm {
            self.maybe_request_stun(now, out);
            if let Some(region_id) = derp_region {
                self.send_call_me_maybe_derp(now, peer_key, disco_key, region_id, out);
            }
        }
    }

    pub(crate) fn send_single_ping_udp(
        &mut self,
        now: Instant,
        peer_key: NodePublic,
        disco_key: DiscoPublic,
        dst: SocketAddr,
        out: &mut Vec<MagicAction>,
    ) -> bool {
        let mut tx_id = [0u8; 12];
        rand::rng().fill_bytes(&mut tx_id);
        let msg = DiscoMessage::Ping {
            tx_id,
            node_key: Some(self.our_node_key),
            padding: 0,
        };
        let Ok(sealed) = self.disco.seal(disco_key, &msg) else {
            return false;
        };
        if let Some(peer) = self.peers.get_mut(&peer_key) {
            peer.record_ping_sent(dst, tx_id, now);
        }
        out.push(MagicAction::SendUdp { dst, data: sealed });
        true
    }

    pub(crate) fn send_call_me_maybe_derp(
        &mut self,
        now: Instant,
        peer_key: NodePublic,
        disco_key: DiscoPublic,
        region_id: u16,
        out: &mut Vec<MagicAction>,
    ) {
        let my_number = self.advertised_socket_addrs();
        if my_number.is_empty() {
            return;
        }
        let msg = DiscoMessage::CallMeMaybe { my_number };
        let Ok(sealed) = self.disco.seal(disco_key, &msg) else {
            return;
        };
        if let Some(peer) = self.peers.get_mut(&peer_key) {
            peer.last_cmm_sent = Some(now);
        }
        self.active_derp_last_used.insert(region_id, now);
        out.push(MagicAction::SendDerp {
            region_id,
            dst: peer_key,
            data: sealed,
        });
    }

    pub(crate) fn maybe_request_stun(&mut self, now: Instant, out: &mut Vec<MagicAction>) {
        let stale = self
            .last_stun
            .is_none_or(|t| now.saturating_duration_since(t) >= ENDPOINTS_FRESH_DURATION);
        if !stale {
            return;
        }
        let rate_ok = self
            .last_stun_request
            .is_none_or(|t| now.saturating_duration_since(t) >= PING_MIN_INTERVAL);
        if rate_ok {
            self.last_stun_request = Some(now);
            out.push(MagicAction::NeedStunProbe);
        }
    }

    pub(crate) fn handle_udp_disco(
        &mut self,
        now: Instant,
        source: SocketAddr,
        datagram: &[u8],
        out: &mut Vec<MagicAction>,
    ) {
        let known_disco = &self.disco_to_nodes;
        let Ok((sender_disco, msg)) = self
            .disco
            .open(datagram, |sender| known_disco.contains_key(&sender))
        else {
            return;
        };

        let matching_nodes = self
            .disco_to_nodes
            .get(&sender_disco)
            .cloned()
            .unwrap_or_default();
        if matching_nodes.is_empty() {
            return;
        }

        match msg {
            DiscoMessage::Ping {
                tx_id, node_key, ..
            } => {
                let pong = DiscoMessage::Pong { tx_id, src: source };
                if let Ok(sealed) = self.disco.seal(sender_disco, &pong) {
                    out.push(MagicAction::SendUdp {
                        dst: source,
                        data: sealed,
                    });
                }

                let target_nodes: Vec<NodePublic> = match node_key {
                    Some(nk) if matching_nodes.contains(&nk) => vec![nk],
                    _ => matching_nodes,
                };

                if target_nodes.len() == 1 {
                    self.addr_to_node.insert(source, target_nodes[0]);
                }

                let mut to_ping_back = Vec::new();
                for nk in target_nodes {
                    if let Some(peer) = self.peers.get_mut(&nk) {
                        peer.note_observed_endpoint(source);
                        let need_probe = !peer.is_trusted(now) || peer.best_addr != Some(source);
                        let ping_due = peer
                            .candidates
                            .get(&source)
                            .and_then(|c| c.last_ping_sent)
                            .is_none_or(|t| now.saturating_duration_since(t) >= PING_MIN_INTERVAL);
                        if need_probe && ping_due {
                            to_ping_back.push(nk);
                        }
                    }
                }

                for nk in to_ping_back {
                    self.send_single_ping_udp(now, nk, sender_disco, source, out);
                }
            }
            DiscoMessage::Pong { tx_id, .. } => {
                for nk in matching_nodes {
                    if let Some(peer) = self.peers.get_mut(&nk) {
                        if let Some(confirmed) = peer.handle_pong(tx_id, now) {
                            self.addr_to_node.insert(confirmed, nk);
                            self.mark_snapshot_dirty();
                            break;
                        }
                    }
                }
            }
            DiscoMessage::CallMeMaybe { .. } => {
                // CallMeMaybe is accepted ONLY via DERP (section 5.2).
            }
        }
    }

    pub(crate) fn handle_derp_disco(
        &mut self,
        now: Instant,
        region_id: u16,
        src_node: NodePublic,
        datagram: &[u8],
        out: &mut Vec<MagicAction>,
    ) {
        let expected_disco = self.peers.get(&src_node).and_then(|peer| peer.disco_key);
        let Some(expected_disco) = expected_disco else {
            return;
        };

        let Ok((sender_disco, msg)) = self.disco.open(datagram, |sender| sender == expected_disco)
        else {
            return;
        };

        match msg {
            DiscoMessage::Ping { tx_id, .. } => {
                let pong = DiscoMessage::Pong {
                    tx_id,
                    src: derp_magic_socket_addr(region_id),
                };
                if let Ok(sealed) = self.disco.seal(sender_disco, &pong) {
                    out.push(MagicAction::SendDerp {
                        region_id,
                        dst: src_node,
                        data: sealed,
                    });
                }
            }
            DiscoMessage::Pong { tx_id, .. } => {
                if let Some(peer) = self.peers.get_mut(&src_node) {
                    peer.pending_pings.remove(&tx_id);
                }
            }
            DiscoMessage::CallMeMaybe { my_number } => {
                if my_number.is_empty() {
                    return;
                }
                let due = if let Some(peer) = self.peers.get_mut(&src_node) {
                    peer.apply_call_me_maybe(&my_number);
                    peer.endpoints_due_for_ping(now)
                } else {
                    return;
                };
                for addr in due {
                    self.send_single_ping_udp(now, src_node, sender_disco, addr, out);
                }
            }
        }
    }
}
