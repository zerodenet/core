use super::*;
use crate::engine::PeerTimerPhase;
use crate::validation::{validate_outbound, OutboundInput, PeerInput};
use crate::x25519::{PublicKey, StaticSecret};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::time::Duration;

fn tunnel_with_keepalive(private: u8, remote: u8, keepalive_secs: u16) -> PeerTunnel {
    let key = STANDARD.encode([private; 32]);
    let remote = STANDARD.encode(PublicKey::from(&StaticSecret::from([remote; 32])).as_bytes());
    let peers = [PeerInput {
        public_key: &remote,
        pre_shared_key: None,
        endpoint: "127.0.0.1:51820",
        allowed_ips: &["0.0.0.0/0"],
        keepalive_secs,
        reserved: &[],
    }];
    let profile = validate_outbound(OutboundInput {
        private_key: &key,
        addresses: &["10.0.0.1/32"],
        mtu: 1420,
        peers: &peers,
    })
    .unwrap();
    PeerTunnel::from_validated(&profile, 0).unwrap()
}

fn tunnel(private: u8, remote: u8) -> PeerTunnel {
    tunnel_with_keepalive(private, remote, 20)
}

fn sample_ipv4_packet() -> Vec<u8> {
    let mut packet = vec![0; 20];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&20_u16.to_be_bytes());
    packet[8] = 64;
    packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
    packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
    packet
}

fn complete_handshake(client: &mut PeerTunnel, server: &mut PeerTunnel) {
    let source = Some("127.0.0.1:51820".parse().unwrap());
    let initiation = wire(client.initiate_handshake().unwrap());
    let resp_recv = server
        .receive_datagram_with_authentication(source, &initiation)
        .unwrap();
    assert!(resp_recv.authenticated);
    assert!(!resp_recv.authenticated_data);
    let response = wire(resp_recv.actions);

    let ka_recv = client
        .receive_datagram_with_authentication(source, &response)
        .unwrap();
    assert!(ka_recv.authenticated);
    assert!(!ka_recv.authenticated_data);
    let keepalive = wire(ka_recv.actions);
    assert_eq!(keepalive.len(), 32);

    let done = server
        .receive_datagram_with_authentication(source, &keepalive)
        .unwrap();
    assert!(done.authenticated);
    assert!(done.authenticated_data);
    assert!(done.actions.is_empty());
}

fn wire(actions: Vec<TunnelAction>) -> zero_traits::PacketBuffer {
    match actions.into_iter().next().unwrap() {
        TunnelAction::SendNetwork(packet) => packet,
        _ => panic!("expected protocol network packet"),
    }
}

#[test]
fn repeated_expired_timer_results_allow_handshake_and_ip_exchange() {
    let mut client = tunnel(11, 22);
    let mut server = tunnel(22, 11);
    assert!(client.timer_enabled());
    // Inject the exact timer result without waiting 90/540 wall-clock seconds.
    for _ in 0..2320 {
        assert!(client
            .collect_timer_result(Err(WireGuardError::ConnectionExpired))
            .unwrap()
            .is_empty());
    }
    assert!(client.time_since_last_handshake().is_none());
    let source = Some("127.0.0.1:51820".parse().unwrap());
    let initiation = wire(client.initiate_handshake().unwrap());
    let response = wire(server.receive_datagram(source, &initiation).unwrap());
    let keepalive = wire(client.receive_datagram(source, &response).unwrap());
    assert!(server
        .receive_datagram(source, &keepalive)
        .unwrap()
        .is_empty());
    assert!(client.time_since_last_handshake().is_some());
    assert!(client.timer_enabled());
    assert!(server.timer_enabled());
    let mut packet = vec![0; 20];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&20_u16.to_be_bytes());
    packet[8] = 64;
    packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
    packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
    let encrypted = wire(client.send_ip_packet(&packet).unwrap());
    let recovered = server.receive_datagram(source, &encrypted).unwrap();
    assert!(
        matches!(recovered.as_slice(), [TunnelAction::ReceiveIp { packet: actual, .. }] if actual.as_ref() == packet)
    );
}

#[test]
#[ignore = "uses the pinned engine's real 90-second handshake expiration clock"]
fn actual_engine_expiration_parks_until_authenticated_input_or_outgoing_demand() {
    let mut client = tunnel_with_keepalive(11, 22, 0);
    let mut server = tunnel_with_keepalive(22, 11, 0);
    client.initiate_handshake().unwrap();
    server.initiate_handshake().unwrap();
    std::thread::sleep(std::time::Duration::from_secs(91));
    assert!(client.tick().unwrap().is_empty());
    assert!(server.tick().unwrap().is_empty());
    assert!(!client.timer_enabled());
    assert!(!server.timer_enabled());
    assert!(server.receive_datagram(None, &[0; 16]).is_err());
    assert!(!server.timer_enabled());

    let initiation = wire(client.initiate_handshake().unwrap());
    assert!(client.timer_enabled());
    let source = Some("127.0.0.1:51820".parse().unwrap());
    let response = wire(server.receive_datagram(source, &initiation).unwrap());
    assert!(server.timer_enabled());
    let keepalive = wire(client.receive_datagram(source, &response).unwrap());
    server.receive_datagram(source, &keepalive).unwrap();
    assert!(client.time_since_last_handshake().is_some());
    assert!(server.time_since_last_handshake().is_some());
}

#[test]
fn idle_keepalive_peer_proactively_rekeys_before_180s_cliff() {
    let source = Some("127.0.0.1:51820".parse().unwrap());
    let mut client = tunnel_with_keepalive(11, 22, 20);
    let mut server = tunnel_with_keepalive(22, 11, 20);
    complete_handshake(&mut client, &mut server);
    assert_eq!(
        client.timer_phase(),
        (PeerTimerPhase::Active, "authenticated_handshake_response")
    );

    let mut rekeys_completed = 0usize;
    let mut keepalives_received = 0usize;
    for step in 1..=12 {
        client.advance_clock_for_test(Duration::from_secs(20));
        server.advance_clock_for_test(Duration::from_secs(20));
        let actions = client.tick().unwrap();
        assert_eq!(
            actions.len(),
            1,
            "expected keepalive or rekey at step {step}"
        );
        let packet = wire(actions);
        if packet.len() == 32 {
            let recv = server
                .receive_datagram_with_authentication(source, &packet)
                .unwrap();
            assert!(recv.authenticated);
            assert!(recv.authenticated_data);
            assert!(server.time_since_last_authenticated_keepalive().is_some());
            keepalives_received += 1;
        } else {
            assert_eq!(
                packet.len(),
                148,
                "expected HandshakeInit rekey at step {step}"
            );
            assert_eq!(
                client.timer_phase(),
                (PeerTimerPhase::Retrying, "rekey_after_time")
            );
            let resp_recv = server
                .receive_datagram_with_authentication(source, &packet)
                .unwrap();
            assert!(resp_recv.authenticated);
            assert!(!resp_recv.authenticated_data);
            let response = wire(resp_recv.actions);

            let ka_recv = client
                .receive_datagram_with_authentication(source, &response)
                .unwrap();
            assert!(ka_recv.authenticated);
            assert!(!ka_recv.authenticated_data);
            let confirm = wire(ka_recv.actions);
            assert_eq!(confirm.len(), 32);
            let done = server
                .receive_datagram_with_authentication(source, &confirm)
                .unwrap();
            assert!(done.authenticated_data);
            assert_eq!(
                client.timer_phase(),
                (PeerTimerPhase::Active, "authenticated_handshake_response")
            );
            rekeys_completed += 1;
        }
        assert!(
            client.time_since_last_handshake().unwrap() < Duration::from_secs(180),
            "idle keepalive peer crossed 180s handshake threshold at step {step}"
        );
    }
    assert!(keepalives_received >= 10);
    assert_eq!(
        rekeys_completed, 2,
        "expected proactive rekey at 120s and 240s"
    );

    // Verify responder-side fallback rekey at 165s when initiator goes quiet.
    let mut quiet_initiator = tunnel_with_keepalive(31, 32, 0);
    let mut keepalive_responder = tunnel_with_keepalive(32, 31, 20);
    complete_handshake(&mut quiet_initiator, &mut keepalive_responder);
    keepalive_responder.advance_clock_for_test(Duration::from_secs(20));
    let first_ka = wire(keepalive_responder.tick().unwrap());
    assert_eq!(first_ka.len(), 32);
    keepalive_responder.advance_clock_for_test(Duration::from_secs(145));
    let responder_rekey = wire(keepalive_responder.tick().unwrap());
    assert_eq!(responder_rekey.len(), 148);
    assert_eq!(
        keepalive_responder.timer_phase(),
        (PeerTimerPhase::Retrying, "responder_keepalive_rekey")
    );
}

#[test]
fn keepalive_peer_recovers_while_idle_after_rekey_attempts_exhausted() {
    let source = Some("127.0.0.1:51820".parse().unwrap());
    let mut client = tunnel_with_keepalive(41, 42, 20);
    let mut server = tunnel_with_keepalive(42, 41, 20);
    complete_handshake(&mut client, &mut server);

    // Trigger proactive rekey at 120s after at least one keepalive was sent.
    client.advance_clock_for_test(Duration::from_secs(20));
    let _ = wire(client.tick().unwrap());
    client.advance_clock_for_test(Duration::from_secs(100));
    let dropped_rekey = wire(client.tick().unwrap());
    assert_eq!(dropped_rekey.len(), 148);
    assert_eq!(
        client.timer_phase(),
        (PeerTimerPhase::Retrying, "rekey_after_time")
    );

    // Simulate outer UDP outage for 91s until REKEY_ATTEMPT_TIME is exhausted.
    client.advance_clock_for_test(Duration::from_secs(91));
    assert!(client.tick().unwrap().is_empty());
    assert_eq!(
        client.timer_phase(),
        (PeerTimerPhase::KeepaliveProbing, "rekey_attempts_exhausted")
    );
    assert!(client.timer_enabled());
    let delay = client.next_timer_delay().unwrap();
    assert!(
        delay > Duration::from_secs(18) && delay <= Duration::from_secs(20),
        "expected ~20s bounded probe delay, got {delay:?}"
    );

    // No 5s retry storm while expired and probing.
    for _ in 0..3 {
        client.advance_clock_for_test(Duration::from_secs(5));
        assert!(client.tick().unwrap().is_empty());
    }

    // At +20s, a single HandshakeInit probe is emitted while remaining in KeepaliveProbing.
    client.advance_clock_for_test(Duration::from_secs(5));
    let probe1 = wire(client.tick().unwrap());
    assert_eq!(probe1.len(), 148);
    assert_eq!(client.timer_phase().0, PeerTimerPhase::KeepaliveProbing);
    assert!(
        client.next_timer_delay().unwrap() > Duration::from_secs(18),
        "unanswered probe must wait full keepalive interval"
    );

    // Network restores while still idle: next keepalive probe recovers handshake with 0 business traffic.
    client.advance_clock_for_test(Duration::from_secs(20));
    server.advance_clock_for_test(Duration::from_secs(231));
    let probe2 = wire(client.tick().unwrap());
    assert_eq!(probe2.len(), 148);
    let resp = wire(server.receive_datagram(source, &probe2).unwrap());
    let confirm = wire(client.receive_datagram(source, &resp).unwrap());
    assert_eq!(confirm.len(), 32);
    assert!(server
        .receive_datagram(source, &confirm)
        .unwrap()
        .is_empty());

    assert_eq!(
        client.timer_phase(),
        (
            PeerTimerPhase::Active,
            "authenticated_handshake_response_revived"
        )
    );
    assert!(client.time_since_last_handshake().unwrap() < Duration::from_secs(5));

    // Inner IP traffic flows immediately after idle auto-recovery.
    let ip = sample_ipv4_packet();
    let encrypted = wire(client.send_ip_packet(&ip).unwrap());
    let received = server.receive_datagram(source, &encrypted).unwrap();
    assert!(matches!(
        received.as_slice(),
        [TunnelAction::ReceiveIp { packet, .. }] if packet.as_ref() == ip
    ));
}

#[test]
fn first_outbound_packet_revives_parked_and_probing_peers_immediately() {
    let source = Some("127.0.0.1:51820".parse().unwrap());
    let ip = sample_ipv4_packet();

    for keepalive_secs in [0_u16, 20_u16] {
        let mut client = tunnel_with_keepalive(51 + keepalive_secs as u8, 52, keepalive_secs);
        let mut server = tunnel_with_keepalive(52, 51 + keepalive_secs as u8, keepalive_secs);
        let _ = wire(client.initiate_handshake().unwrap());
        client.advance_clock_for_test(Duration::from_secs(91));
        assert!(client.tick().unwrap().is_empty());
        let expected_expired_phase = if keepalive_secs == 0 {
            PeerTimerPhase::ParkedExpired
        } else {
            PeerTimerPhase::KeepaliveProbing
        };
        assert_eq!(
            client.timer_phase(),
            (expected_expired_phase, "rekey_attempts_exhausted")
        );

        // Even mid-interval (3s after expiration), business demand immediately initiates handshake.
        client.advance_clock_for_test(Duration::from_secs(3));
        let init = wire(client.send_ip_packet(&ip).unwrap());
        assert_eq!(init.len(), 148);
        assert_eq!(
            client.timer_phase(),
            (PeerTimerPhase::Retrying, "outbound_demand_revived")
        );

        let resp = wire(server.receive_datagram(source, &init).unwrap());
        let after_resp = client.receive_datagram(source, &resp).unwrap();
        assert_eq!(
            client.timer_phase(),
            (PeerTimerPhase::Active, "authenticated_handshake_response")
        );
        let mut delivered_ip = false;
        for action in after_resp {
            if let TunnelAction::SendNetwork(packet) = action {
                for server_action in server.receive_datagram(source, &packet).unwrap() {
                    if let TunnelAction::ReceiveIp { packet: plain, .. } = server_action {
                        assert_eq!(plain.as_ref(), ip.as_slice());
                        delivered_ip = true;
                    }
                }
            }
        }
        assert!(
            delivered_ip,
            "queued first business packet must drain on revival"
        );
    }
}

#[test]
fn offline_peer_probes_at_bounded_keepalive_rate_and_parks_without_keepalive() {
    // Offline peer with keepalive_secs = 20: keep the initial cadence, then back off even without demand.
    let mut offline_ka = tunnel_with_keepalive(61, 62, 20);
    let _ = wire(offline_ka.initiate_handshake().unwrap());
    offline_ka.advance_clock_for_test(Duration::from_secs(91));
    assert!(offline_ka.tick().unwrap().is_empty());
    assert_eq!(
        offline_ka.timer_phase(),
        (PeerTimerPhase::KeepaliveProbing, "rekey_attempts_exhausted")
    );

    let mut probes = Vec::new();
    for elapsed in 1..=600 {
        offline_ka.advance_clock_for_test(Duration::from_secs(1));
        if offline_ka.next_timer_delay() == Some(Duration::ZERO) {
            let actions = offline_ka.tick().unwrap();
            assert_eq!(actions.len(), 1);
            probes.push(elapsed);
        }
    }
    assert_eq!(&probes[..6], &[20, 40, 60, 80, 100, 120]);
    assert!(probes
        .windows(2)
        .all(|p| (20..=60).contains(&(p[1] - p[0]))));
    assert!(probes.windows(2).any(|p| p[1] - p[0] >= 54));
    assert!(offline_ka.recovery_schedule().is_some());
    assert_eq!(offline_ka.timer_phase().0, PeerTimerPhase::KeepaliveProbing);

    // Offline peer with keepalive_secs = 0: parks completely after 90s with 0 probes.
    let mut offline_no_ka = tunnel_with_keepalive(63, 64, 0);
    let _ = wire(offline_no_ka.initiate_handshake().unwrap());
    offline_no_ka.advance_clock_for_test(Duration::from_secs(91));
    assert!(offline_no_ka.tick().unwrap().is_empty());
    assert_eq!(
        offline_no_ka.timer_phase(),
        (PeerTimerPhase::ParkedExpired, "rekey_attempts_exhausted")
    );
    assert!(!offline_no_ka.timer_enabled());
    assert_eq!(offline_no_ka.next_timer_delay(), None);
}

#[test]
fn unexpected_timer_failures_still_propagate_and_wire_errors_remain_rejected() {
    let mut peer = tunnel(11, 22);
    for error in [
        WireGuardError::LockFailed,
        WireGuardError::NoCurrentSession,
        WireGuardError::InvalidPacket,
    ] {
        assert_eq!(
            peer.collect_timer_result(Err(error)),
            Err(TunnelError::Engine)
        );
    }
    assert!(peer.receive_datagram(None, &[0; 16]).is_err());
    assert!(peer.collect_timer_result(Ok(None)).unwrap().is_empty());
    // A fresh peer may emit a handshake for its configured persistent keepalive.
    assert!(peer
        .tick()
        .unwrap()
        .iter()
        .all(|action| matches!(action, TunnelAction::SendNetwork(_))));
}

#[test]
fn repeated_exhaustion_coalesces_busy_demand_until_one_authenticated_probe() {
    let ip = sample_ipv4_packet();
    for ka in [0, 20] {
        let mut client = tunnel_with_keepalive(71, 72, ka);
        let mut server = tunnel_with_keepalive(72, 71, ka);
        let mut healthy = tunnel(73, 74);
        let mut other = tunnel(74, 73);
        let _ = wire(client.initiate_handshake().unwrap());
        for round in 1..=2 {
            client.advance_clock_for_test(Duration::from_secs(91));
            assert!(client.tick().unwrap().is_empty());
            if round == 1 {
                let _ = wire(client.send_ip_packet(&ip).unwrap());
            }
        }
        if ka == 0 {
            assert!(!client.timer_enabled());
        }
        complete_handshake(&mut healthy, &mut other);
        for (round, cap) in [10, 20, 40, 60, 60].into_iter().enumerate() {
            let (failures, delay) = client.recovery_schedule().unwrap();
            assert_eq!(failures, 2 + round as u32);
            assert!(
                delay <= Duration::from_secs(cap) && delay > Duration::from_secs(cap * 9 / 10 - 1)
            );
            for _ in 0..32 {
                assert_eq!(client.send_ip_packet(&ip), Err(TunnelError::PeerBackoff));
                assert!(client.reinitiate_handshake().unwrap().is_empty());
                assert!(client.tick().unwrap().is_empty());
            }
            assert!(client.next_timer_delay().unwrap() <= delay);
            client.advance_clock_for_test(delay + Duration::from_millis(1));
            let probe = wire(client.tick().unwrap());
            assert!(client.tick().unwrap().is_empty());
            let _ = wire(healthy.send_ip_packet(&ip).unwrap());
            if round == 4 {
                let src = Some("127.0.0.1:51820".parse().unwrap());
                let response = wire(server.receive_datagram(src, &probe).unwrap());
                let _ = wire(client.receive_datagram(src, &response).unwrap());
                assert_eq!(client.timer_phase().0, PeerTimerPhase::Active);
                assert!(client.recovery_schedule().is_none());
                let _ = wire(client.send_ip_packet(&ip).unwrap());
            }
        }
    }
}

#[test]
fn expired_probe_followed_by_incoming_handshake_revives_to_active_without_retry_storm() {
    let source = Some("127.0.0.1:51820".parse().unwrap());
    let mut client = tunnel_with_keepalive(81, 82, 20);
    let mut server = tunnel_with_keepalive(82, 81, 20);

    // Exhaust the first handshake attempt window and emit an expired keepalive probe.
    let _ = wire(client.initiate_handshake().unwrap());
    client.advance_clock_for_test(Duration::from_secs(91));
    assert!(client.tick().unwrap().is_empty());
    assert_eq!(
        client.timer_phase(),
        (PeerTimerPhase::KeepaliveProbing, "rekey_attempts_exhausted")
    );

    client.advance_clock_for_test(Duration::from_secs(20));
    let expired_probe = wire(client.tick().unwrap());
    assert_eq!(expired_probe.len(), 148);
    // Advance past rekey_timeout so a leaked initiator timer would fire immediately on revival.
    client.advance_clock_for_test(Duration::from_secs(10));

    // Remote peer initiates a fresh valid handshake to the expired peer.
    let remote_init = wire(server.initiate_handshake().unwrap());
    let resp_recv = client
        .receive_datagram_with_authentication(source, &remote_init)
        .unwrap();
    assert!(resp_recv.authenticated);
    let response = wire(resp_recv.actions);

    // Revival must enter Active immediately (not Retrying) with cleared failure/backoff state.
    assert_eq!(
        client.timer_phase(),
        (
            PeerTimerPhase::Active,
            "authenticated_handshake_init_revived"
        )
    );
    let obs = client.timer_observation();
    assert_eq!(obs.phase, PeerTimerPhase::Active);
    assert_eq!(obs.consecutive_failed_rounds, 0);
    assert!(!obs.backoff_active);
    assert_eq!(obs.next_probe_in, None);
    // No immediate spurious rekey_timeout_retry storm.
    assert!(client.tick().unwrap().is_empty());

    // Remote confirms responder session; session stays alive past the 90s rekey-attempt mark.
    let confirm = wire(server.receive_datagram(source, &response).unwrap());
    assert!(client
        .receive_datagram(source, &confirm)
        .unwrap()
        .is_empty());
    client.advance_clock_for_test(Duration::from_secs(95));
    server.advance_clock_for_test(Duration::from_secs(95));
    assert_eq!(client.timer_phase().0, PeerTimerPhase::Active);
    let ip = sample_ipv4_packet();
    let encrypted = wire(client.send_ip_packet(&ip).unwrap());
    let received = server.receive_datagram(source, &encrypted).unwrap();
    assert!(matches!(
        received.as_slice(),
        [TunnelAction::ReceiveIp { packet, .. }] if packet.as_ref() == ip
    ));
}

#[test]
fn crossed_handshake_responder_promotion_clears_pending_initiator_and_survives_90s() {
    let source = Some("127.0.0.1:51820".parse().unwrap());
    let mut client = tunnel_with_keepalive(83, 84, 0);
    let mut server = tunnel_with_keepalive(84, 83, 0);

    // Client initiates first (delayed in flight), leaving client in Retrying.
    let delayed_client_init = wire(client.initiate_handshake().unwrap());
    assert_eq!(client.timer_phase().0, PeerTimerPhase::Retrying);

    // Crossed initiation from server arrives while client still has an in-flight initiator.
    let server_init = wire(server.initiate_handshake().unwrap());
    let client_resp = wire(client.receive_datagram(source, &server_init).unwrap());
    // While awaiting confirmation, crossed initiator remains intact so either side can win.
    assert_eq!(client.timer_phase().0, PeerTimerPhase::Retrying);

    // Server confirms responder session with its encrypted keepalive.
    let confirm = wire(server.receive_datagram(source, &client_resp).unwrap());
    assert_eq!(confirm.len(), 32);
    assert!(client
        .receive_datagram(source, &confirm)
        .unwrap()
        .is_empty());

    // Responder promotion must disarm the superseded initiator retry timer so Active is reached
    // and the 90s rekey-attempt timer does not destroy the live session.
    assert_eq!(
        client.timer_phase(),
        (PeerTimerPhase::Active, "authenticated_handshake_init")
    );
    client.advance_clock_for_test(Duration::from_secs(10));
    assert!(
        client.tick().unwrap().is_empty(),
        "confirmed responder session must not emit spurious handshake retries"
    );

    client.advance_clock_for_test(Duration::from_secs(85));
    server.advance_clock_for_test(Duration::from_secs(95));
    assert!(client.tick().unwrap().is_empty());
    assert_eq!(client.timer_phase().0, PeerTimerPhase::Active);

    let ip = sample_ipv4_packet();
    let encrypted = wire(client.send_ip_packet(&ip).unwrap());
    let received = server.receive_datagram(source, &encrypted).unwrap();
    assert!(matches!(
        received.as_slice(),
        [TunnelAction::ReceiveIp { packet, .. }] if packet.as_ref() == ip
    ));

    // A late in-flight HandshakeResp for the disarmed crossed initiation must still be accepted
    // cleanly rather than failing with UnexpectedPacket.
    let late_server_resp = wire(
        server
            .receive_datagram(source, &delayed_client_init)
            .unwrap(),
    );
    let late_confirm = wire(client.receive_datagram(source, &late_server_resp).unwrap());
    assert_eq!(late_confirm.len(), 32);
    assert!(server
        .receive_datagram(source, &late_confirm)
        .unwrap()
        .is_empty());
    assert_eq!(client.timer_phase().0, PeerTimerPhase::Active);
}

#[test]
fn timer_observation_tracks_failure_rounds_backoff_and_recovery() {
    let source = Some("127.0.0.1:51820".parse().unwrap());
    let ip = sample_ipv4_packet();
    let mut client = tunnel_with_keepalive(85, 86, 20);
    let mut server = tunnel_with_keepalive(86, 85, 20);

    let initial = client.timer_observation();
    assert_eq!(initial.phase, PeerTimerPhase::Active);
    assert_eq!(initial.consecutive_failed_rounds, 0);
    assert!(!initial.backoff_active);
    assert_eq!(initial.next_probe_in, None);

    // First round exhaustion: failures=1, not yet in backoff, keepalive probe scheduled.
    let _ = wire(client.initiate_handshake().unwrap());
    client.advance_clock_for_test(Duration::from_secs(91));
    assert!(client.tick().unwrap().is_empty());
    let first_exhaust = client.timer_observation();
    assert_eq!(first_exhaust.phase, PeerTimerPhase::KeepaliveProbing);
    assert_eq!(first_exhaust.reason, "rekey_attempts_exhausted");
    assert_eq!(first_exhaust.consecutive_failed_rounds, 1);
    assert!(!first_exhaust.backoff_active);
    assert!(first_exhaust.next_probe_in.is_some());

    // Second round exhaustion enters backoff with failures=2 and bounded silence probe.
    let _ = wire(client.send_ip_packet(&ip).unwrap());
    client.advance_clock_for_test(Duration::from_secs(91));
    assert!(client.tick().unwrap().is_empty());
    let backoff = client.timer_observation();
    assert_eq!(backoff.phase, PeerTimerPhase::KeepaliveProbing);
    assert_eq!(backoff.reason, "handshake_backoff");
    assert_eq!(backoff.consecutive_failed_rounds, 2);
    assert!(backoff.backoff_active);
    let probe_delay = backoff.next_probe_in.expect("backoff probe scheduled");
    assert!(probe_delay <= Duration::from_secs(10));

    // Advance to probe and complete authenticated handshake; observation resets cleanly.
    client.advance_clock_for_test(probe_delay + Duration::from_millis(1));
    let probe = wire(client.tick().unwrap());
    let response = wire(server.receive_datagram(source, &probe).unwrap());
    let _ = wire(client.receive_datagram(source, &response).unwrap());
    let recovered = client.timer_observation();
    assert_eq!(recovered.phase, PeerTimerPhase::Active);
    assert_eq!(recovered.consecutive_failed_rounds, 0);
    assert!(!recovered.backoff_active);
    assert_eq!(recovered.next_probe_in, None);
}

#[test]
fn cold_and_warm_traffic_first_exhaustion_without_intermediate_tick_exposes_failed_round() {
    let source = Some("127.0.0.1:51820".parse().unwrap());
    let ip = sample_ipv4_packet();

    for warm in [false, true] {
        let mut client =
            tunnel_with_keepalive(91 + u8::from(warm) * 2, 92 + u8::from(warm) * 2, 20);
        let mut server =
            tunnel_with_keepalive(92 + u8::from(warm) * 2, 91 + u8::from(warm) * 2, 20);

        if warm {
            complete_handshake(&mut client, &mut server);
            // Send unanswered outbound data and wait past new_handshake_timeout to enter Retrying.
            let _dropped_data = wire(client.send_ip_packet(&ip).unwrap());
            client.advance_clock_for_test(Duration::from_secs(16));
            let _dropped_rekey = wire(client.tick().unwrap());
            assert_eq!(
                client.timer_phase(),
                (PeerTimerPhase::Retrying, "unanswered_outbound_data")
            );
        } else {
            let _dropped_init = wire(client.initiate_handshake().unwrap());
            assert_eq!(client.timer_phase().0, PeerTimerPhase::Retrying);
        }

        // Retry for 14 x 6s dropping all initiations, then advance 7s so REKEY_ATTEMPT_TIME elapses.
        for _ in 0..14 {
            client.advance_clock_for_test(Duration::from_secs(6));
            let retry = wire(client.tick().unwrap());
            assert_eq!(retry.len(), 148);
            assert_eq!(client.timer_observation().consecutive_failed_rounds, 0);
        }
        client.advance_clock_for_test(Duration::from_secs(7));
        assert_eq!(client.next_timer_delay(), Some(Duration::ZERO));

        // Outbound business packet arrives BEFORE tick(): defer_outbound() exhausts the round
        // and handle_outgoing_packet() immediately revives in the same call without ever
        // exposing an intermediate KeepaliveProbing/ParkedExpired observation.
        let revived_init = wire(client.send_ip_packet(&ip).unwrap());
        assert_eq!(revived_init.len(), 148);
        let obs = client.timer_observation();
        assert_eq!(obs.phase, PeerTimerPhase::Retrying);
        assert_eq!(obs.reason, "outbound_demand_revived");
        assert_eq!(obs.consecutive_failed_rounds, 1);
        assert!(!obs.backoff_active);
        assert_eq!(obs.next_probe_in, None);

        // Deliver the revived initiation to the real remote peer and complete authenticated recovery.
        server.advance_clock_for_test(Duration::from_secs(120));
        let response = wire(server.receive_datagram(source, &revived_init).unwrap());
        let after_resp = client.receive_datagram(source, &response).unwrap();
        let recovered = client.timer_observation();
        assert_eq!(recovered.phase, PeerTimerPhase::Active);
        assert_eq!(recovered.reason, "authenticated_handshake_response");
        assert_eq!(recovered.consecutive_failed_rounds, 0);
        assert!(!recovered.backoff_active);
        assert_eq!(recovered.next_probe_in, None);

        let mut delivered_ip = false;
        for action in after_resp {
            if let TunnelAction::SendNetwork(packet) = action {
                for server_action in server.receive_datagram(source, &packet).unwrap() {
                    if let TunnelAction::ReceiveIp { packet: plain, .. } = server_action {
                        assert_eq!(plain.as_ref(), ip.as_slice());
                        delivered_ip = true;
                    }
                }
            }
        }
        assert!(
            delivered_ip,
            "queued inner IP must be delivered after traffic-first revival (warm={warm})"
        );
    }
}
