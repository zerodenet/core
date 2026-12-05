use super::{ipv4_packet, network_packets, outer};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use wireguard::{
    runtime::{DeviceIdentity, DynamicDevice, PeerConfig, PeerTunnel, TunnelAction, TunnelError},
    validation::{IpNetwork, Key, NetworkError, DEFAULT_MTU, MAX_MTU, MIN_IPV4_MTU},
};

fn raw_key(byte: u8) -> Key {
    Key::from_bytes([byte; 32])
}

fn net_v4(a: u8, b: u8, c: u8, d: u8, prefix: u8) -> IpNetwork {
    IpNetwork::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), prefix).unwrap()
}

fn device(seed: u8) -> DynamicDevice {
    DynamicDevice::new(&raw_key(seed), DEFAULT_MTU).unwrap()
}

fn establish_dynamic(
    initiator: &mut DynamicDevice,
    responder: &mut DynamicDevice,
    source_to_responder: Option<SocketAddr>,
    source_to_initiator: Option<SocketAddr>,
) {
    let responder_key = responder.public_key();
    let initiator_key = initiator.public_key();

    let init_wire = network_packets(initiator.initiate_handshake(&responder_key).unwrap());
    assert_eq!(init_wire.len(), 1);

    let resp_dispatch = responder
        .receive_datagram(source_to_responder, &init_wire[0])
        .unwrap();
    assert_eq!(resp_dispatch.peer_key, Some(initiator_key));
    assert!(resp_dispatch.authenticated);
    let resp_wire = network_packets(resp_dispatch.actions);
    assert_eq!(resp_wire.len(), 1);

    let confirm_dispatch = initiator
        .receive_datagram(source_to_initiator, &resp_wire[0])
        .unwrap();
    assert_eq!(confirm_dispatch.peer_key, Some(responder_key));
    assert!(confirm_dispatch.authenticated);
    let confirm_wire = network_packets(confirm_dispatch.actions);
    assert!(!confirm_wire.is_empty());

    for datagram in confirm_wire {
        let confirmed = responder
            .receive_datagram(source_to_responder, &datagram)
            .unwrap();
        assert_eq!(confirmed.peer_key, Some(initiator_key));
        assert!(confirmed.authenticated);
    }
}

#[test]
fn raw_key_and_ip_network_constructors_validate_inputs() {
    let bytes = [0x42_u8; 32];
    let key = Key::from_bytes(bytes);
    assert_eq!(key.as_bytes(), &bytes);

    let v4 = IpNetwork::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)), 32).unwrap();
    assert_eq!(v4.address(), IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)));
    assert_eq!(v4.prefix_len(), 32);
    assert_eq!(
        IpNetwork::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)), 33),
        Err(NetworkError::InvalidPrefix)
    );

    let v6 = IpNetwork::new(
        IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1)),
        128,
    )
    .unwrap();
    assert_eq!(v6.prefix_len(), 128);
    assert_eq!(
        IpNetwork::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 129),
        Err(NetworkError::InvalidPrefix)
    );
}

#[test]
fn device_identity_and_peer_tunnel_new_support_keepalive_updates() {
    let identity_a = DeviceIdentity::new(&raw_key(11));
    let identity_b = DeviceIdentity::new(&raw_key(12));
    let pub_a = Key::from_bytes(identity_a.public_key());
    let pub_b = Key::from_bytes(identity_b.public_key());

    assert_eq!(
        PeerTunnel::new(
            &identity_a,
            DEFAULT_MTU,
            PeerConfig {
                public_key: &pub_a,
                pre_shared_key: None,
                keepalive_secs: 0,
            },
        )
        .err(),
        Some(TunnelError::SelfPeer)
    );

    let mut tunnel_a = PeerTunnel::new(
        &identity_a,
        DEFAULT_MTU,
        PeerConfig {
            public_key: &pub_b,
            pre_shared_key: None,
            keepalive_secs: 0,
        },
    )
    .unwrap();
    let mut tunnel_b = PeerTunnel::new(
        &identity_b,
        DEFAULT_MTU,
        PeerConfig {
            public_key: &pub_a,
            pre_shared_key: None,
            keepalive_secs: 0,
        },
    )
    .unwrap();

    // Enabling persistent keepalive schedules an immediate tick action.
    tunnel_a.set_persistent_keepalive(25);
    assert_eq!(tunnel_a.next_timer_delay(), Some(Duration::ZERO));
    let init = network_packets(tunnel_a.tick().unwrap());
    assert_eq!(init.len(), 1);
    let resp = network_packets(tunnel_b.receive_datagram(None, &init[0]).unwrap());
    assert_eq!(resp.len(), 1);
    let _confirm = network_packets(tunnel_a.receive_datagram(None, &resp[0]).unwrap());

    // Disabling persistent keepalive clears the immediate timer.
    tunnel_a.set_persistent_keepalive(0);
    assert!(tunnel_a
        .next_timer_delay()
        .is_some_and(|delay| delay > Duration::ZERO));
}

#[test]
fn dynamic_device_multi_peer_handshake_and_data_with_known_and_opaque_sources() {
    let mut hub = device(20);
    let mut peer_a = device(21);
    let mut peer_b = device(22);

    let hub_pub = Key::from_bytes(hub.public_key());
    let a_pub = Key::from_bytes(peer_a.public_key());
    let b_pub = Key::from_bytes(peer_b.public_key());

    assert_eq!(
        hub.upsert_peer(
            PeerConfig {
                public_key: &hub_pub,
                pre_shared_key: None,
                keepalive_secs: 0,
            },
            vec![net_v4(100, 64, 0, 1, 32)],
        ),
        Err(TunnelError::SelfPeer)
    );

    assert_eq!(
        hub.upsert_peer(
            PeerConfig {
                public_key: &a_pub,
                pre_shared_key: None,
                keepalive_secs: 0,
            },
            vec![net_v4(100, 64, 0, 2, 32)],
        ),
        Ok(false)
    );
    assert_eq!(
        hub.upsert_peer(
            PeerConfig {
                public_key: &b_pub,
                pre_shared_key: None,
                keepalive_secs: 0,
            },
            vec![net_v4(100, 64, 0, 3, 32)],
        ),
        Ok(false)
    );
    assert_eq!(hub.peer_count(), 2);
    assert!(hub.contains_peer(&peer_a.public_key()));
    assert!(hub.contains_peer(&peer_b.public_key()));
    assert_eq!(hub.peer_keys().len(), 2);

    for peer in [&mut peer_a, &mut peer_b] {
        assert_eq!(
            peer.upsert_peer(
                PeerConfig {
                    public_key: &hub_pub,
                    pre_shared_key: None,
                    keepalive_secs: 0,
                },
                vec![net_v4(100, 64, 0, 1, 32)],
            ),
            Ok(false)
        );
    }

    // Peer A uses a real SocketAddr; Peer B uses an opaque source (None).
    let src_a = Some(outer(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))));
    let src_hub = Some(outer(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))));
    establish_dynamic(&mut peer_a, &mut hub, src_a, src_hub);
    establish_dynamic(&mut peer_b, &mut hub, None, None);

    assert!(hub
        .time_since_last_handshake(&peer_a.public_key())
        .is_some());
    assert!(hub
        .time_since_last_handshake(&peer_b.public_key())
        .is_some());
    assert!(hub.next_timer_delay().is_some());

    // Exchange bidirectional IPv4 payloads with both peers.
    for (peer, peer_ip, source) in [
        (&mut peer_a, Ipv4Addr::new(100, 64, 0, 2), src_a),
        (&mut peer_b, Ipv4Addr::new(100, 64, 0, 3), None),
    ] {
        let req = ipv4_packet(peer_ip, Ipv4Addr::new(100, 64, 0, 1), b"hello hub");
        let (target, actions) = peer
            .send_ip_packet_for_destination(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)), &req)
            .unwrap();
        assert_eq!(target, hub.public_key());
        let wire = network_packets(actions);
        let dispatch = hub.receive_datagram(source, &wire[0]).unwrap();
        assert_eq!(dispatch.peer_key, Some(peer.public_key()));
        assert!(dispatch.authenticated);
        assert_eq!(dispatch.source_rejected_packets, 0);
        assert!(dispatch.actions.iter().any(|action| {
            matches!(action, TunnelAction::ReceiveIp { packet, source }
                if packet == &req && *source == IpAddr::V4(peer_ip))
        }));

        let reply = ipv4_packet(Ipv4Addr::new(100, 64, 0, 1), peer_ip, b"hello peer");
        let (reply_peer, reply_actions) = hub
            .send_ip_packet_for_destination(IpAddr::V4(peer_ip), &reply)
            .unwrap();
        assert_eq!(reply_peer, peer.public_key());
        let reply_wire = network_packets(reply_actions);
        let peer_dispatch = peer.receive_datagram(None, &reply_wire[0]).unwrap();
        assert_eq!(peer_dispatch.peer_key, Some(hub.public_key()));
        assert!(peer_dispatch.authenticated);
        assert!(peer_dispatch.actions.iter().any(|action| {
            matches!(action, TunnelAction::ReceiveIp { packet, .. } if packet == &reply)
        }));
    }
}

#[test]
fn dynamic_upsert_preserves_session_on_route_or_keepalive_change_and_replaces_on_psk_change() {
    let mut left = device(31);
    let mut right = device(32);
    let left_pub = Key::from_bytes(left.public_key());
    let right_pub = Key::from_bytes(right.public_key());
    let psk_a = raw_key(0xaa);
    let psk_b = raw_key(0xbb);

    left.upsert_peer(
        PeerConfig {
            public_key: &right_pub,
            pre_shared_key: Some(&psk_a),
            keepalive_secs: 0,
        },
        vec![net_v4(10, 0, 0, 2, 32)],
    )
    .unwrap();
    right
        .upsert_peer(
            PeerConfig {
                public_key: &left_pub,
                pre_shared_key: Some(&psk_a),
                keepalive_secs: 0,
            },
            vec![net_v4(10, 0, 0, 1, 32)],
        )
        .unwrap();

    establish_dynamic(&mut left, &mut right, None, None);

    // Upsert with same PSK, updated AllowedIPs and keepalive preserves session.
    let preserved = right
        .upsert_peer(
            PeerConfig {
                public_key: &left_pub,
                pre_shared_key: Some(&psk_a),
                keepalive_secs: 25,
            },
            vec![net_v4(10, 0, 0, 1, 32), net_v4(10, 1, 0, 0, 24)],
        )
        .unwrap();
    assert!(preserved);
    assert!(right
        .time_since_last_handshake(&left.public_key())
        .is_some());

    // Active session still decrypts data from the newly added subnet immediately.
    let packet = ipv4_packet(
        Ipv4Addr::new(10, 1, 0, 9),
        Ipv4Addr::new(10, 0, 0, 2),
        b"preserved",
    );
    let wire = network_packets(left.send_ip_packet(&right.public_key(), &packet).unwrap());
    let dispatch = right.receive_datagram(None, &wire[0]).unwrap();
    assert_eq!(dispatch.peer_key, Some(left.public_key()));
    assert_eq!(dispatch.source_rejected_packets, 0);
    assert!(dispatch.actions.iter().any(|action| {
        matches!(action, TunnelAction::ReceiveIp { packet: rx, .. } if rx == &packet)
    }));

    // Newly enabled persistent keepalive triggers a keepalive packet on tick_all.
    let ticked = right.tick_all();
    assert_eq!(ticked.len(), 1);
    assert_eq!(ticked[0].0, left.public_key());
    assert!(!ticked[0].1.is_empty());

    // Changing PSK replaces the tunnel, purges old indices, and drops old data.
    let preserved_after_psk = right
        .upsert_peer(
            PeerConfig {
                public_key: &left_pub,
                pre_shared_key: Some(&psk_b),
                keepalive_secs: 0,
            },
            vec![net_v4(10, 0, 0, 1, 32)],
        )
        .unwrap();
    assert!(!preserved_after_psk);
    assert!(right
        .time_since_last_handshake(&left.public_key())
        .is_none());

    let stale = ipv4_packet(
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(10, 0, 0, 2),
        b"stale session",
    );
    let stale_wire = network_packets(left.send_ip_packet(&right.public_key(), &stale).unwrap());
    assert_eq!(
        right.receive_datagram(None, &stale_wire[0]).err(),
        Some(TunnelError::UnknownPeer)
    );
}

#[test]
fn removing_peer_purges_indices_and_rejects_old_data() {
    let mut left = device(41);
    let mut right = device(42);
    let left_pub = Key::from_bytes(left.public_key());
    let right_pub = Key::from_bytes(right.public_key());

    left.upsert_peer(
        PeerConfig {
            public_key: &right_pub,
            pre_shared_key: None,
            keepalive_secs: 0,
        },
        vec![net_v4(10, 0, 0, 2, 32)],
    )
    .unwrap();
    right
        .upsert_peer(
            PeerConfig {
                public_key: &left_pub,
                pre_shared_key: None,
                keepalive_secs: 0,
            },
            vec![net_v4(10, 0, 0, 1, 32)],
        )
        .unwrap();

    establish_dynamic(&mut left, &mut right, None, None);

    assert!(right.remove_peer(&left.public_key()));
    assert!(!right.remove_peer(&left.public_key()));
    assert!(!right.contains_peer(&left.public_key()));
    assert_eq!(right.peer_count(), 0);

    let packet = ipv4_packet(
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(10, 0, 0, 2),
        b"after removal",
    );
    let wire = network_packets(left.send_ip_packet(&right.public_key(), &packet).unwrap());
    assert_eq!(
        right.receive_datagram(None, &wire[0]).err(),
        Some(TunnelError::UnknownPeer)
    );
    assert_eq!(
        right.tick_peer(&left.public_key()).err(),
        Some(TunnelError::UnknownPeer)
    );
}

#[test]
fn receive_datagram_from_peer_accepts_matching_peer_and_rejects_mismatch() {
    let mut hub = device(50);
    let mut peer_a = device(51);
    let mut peer_b = device(52);
    let hub_pub = Key::from_bytes(hub.public_key());
    let a_pub = Key::from_bytes(peer_a.public_key());
    let b_pub = Key::from_bytes(peer_b.public_key());

    hub.upsert_peer(
        PeerConfig {
            public_key: &a_pub,
            pre_shared_key: None,
            keepalive_secs: 0,
        },
        vec![net_v4(100, 64, 1, 1, 32)],
    )
    .unwrap();
    hub.upsert_peer(
        PeerConfig {
            public_key: &b_pub,
            pre_shared_key: None,
            keepalive_secs: 0,
        },
        vec![net_v4(100, 64, 1, 2, 32)],
    )
    .unwrap();
    for peer in [&mut peer_a, &mut peer_b] {
        peer.upsert_peer(
            PeerConfig {
                public_key: &hub_pub,
                pre_shared_key: None,
                keepalive_secs: 0,
            },
            vec![net_v4(100, 64, 1, 254, 32)],
        )
        .unwrap();
    }

    // Mismatched HandshakeInit is rejected without authenticating.
    let init_a = network_packets(peer_a.initiate_handshake(&hub.public_key()).unwrap());
    assert_eq!(
        hub.receive_datagram_from_peer(&peer_b.public_key(), None, &init_a[0])
            .err(),
        Some(TunnelError::UnknownPeer)
    );

    // Matching HandshakeInit succeeds and establishes both sessions.
    let resp_a = hub
        .receive_datagram_from_peer(&peer_a.public_key(), None, &init_a[0])
        .unwrap();
    assert_eq!(resp_a.peer_key, Some(peer_a.public_key()));
    assert!(resp_a.authenticated);
    let resp_wire = network_packets(resp_a.actions);
    let confirm_a = peer_a
        .receive_datagram_from_peer(&hub.public_key(), None, &resp_wire[0])
        .unwrap();
    for datagram in network_packets(confirm_a.actions) {
        let done = hub
            .receive_datagram_from_peer(&peer_a.public_key(), None, &datagram)
            .unwrap();
        assert_eq!(done.peer_key, Some(peer_a.public_key()));
    }
    establish_dynamic(&mut peer_b, &mut hub, None, None);

    // Data from peer_a delivered under expected peer_b must be rejected
    // without consuming peer_a's replay counter, so delivering it under peer_a
    // afterwards still succeeds.
    let payload = ipv4_packet(
        Ipv4Addr::new(100, 64, 1, 1),
        Ipv4Addr::new(100, 64, 1, 254),
        b"derp checked",
    );
    let wire_a = network_packets(peer_a.send_ip_packet(&hub.public_key(), &payload).unwrap());
    assert_eq!(
        hub.receive_datagram_from_peer(&peer_b.public_key(), None, &wire_a[0])
            .err(),
        Some(TunnelError::UnknownPeer)
    );
    let accepted = hub
        .receive_datagram_from_peer(&peer_a.public_key(), None, &wire_a[0])
        .unwrap();
    assert_eq!(accepted.peer_key, Some(peer_a.public_key()));
    assert!(accepted.actions.iter().any(|action| {
        matches!(action, TunnelAction::ReceiveIp { packet, .. } if packet == &payload)
    }));
}

#[test]
fn longest_prefix_routing_and_allowed_ips_source_filtering() {
    let mut hub = device(60);
    let mut subnet_peer = device(61);
    let host_peer = device(62);
    let hub_pub = Key::from_bytes(hub.public_key());
    let subnet_pub = Key::from_bytes(subnet_peer.public_key());
    let host_pub = Key::from_bytes(host_peer.public_key());

    hub.upsert_peer(
        PeerConfig {
            public_key: &subnet_pub,
            pre_shared_key: None,
            keepalive_secs: 0,
        },
        vec![net_v4(10, 20, 0, 0, 16)],
    )
    .unwrap();
    hub.upsert_peer(
        PeerConfig {
            public_key: &host_pub,
            pre_shared_key: None,
            keepalive_secs: 0,
        },
        vec![net_v4(10, 20, 3, 4, 32)],
    )
    .unwrap();

    // Longest-prefix routing prefers /32 host over /16 subnet.
    assert_eq!(
        hub.peer_for_destination(IpAddr::V4(Ipv4Addr::new(10, 20, 3, 4))),
        Some(host_peer.public_key())
    );
    assert_eq!(
        hub.peer_for_destination(IpAddr::V4(Ipv4Addr::new(10, 20, 3, 5))),
        Some(subnet_peer.public_key())
    );
    assert_eq!(
        hub.peer_for_destination(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        None
    );

    assert!(hub.allows_authenticated_source(
        &host_peer.public_key(),
        IpAddr::V4(Ipv4Addr::new(10, 20, 3, 4))
    ));
    assert!(!hub.allows_authenticated_source(
        &subnet_peer.public_key(),
        IpAddr::V4(Ipv4Addr::new(10, 20, 3, 4))
    ));
    assert!(hub.allows_authenticated_source(
        &subnet_peer.public_key(),
        IpAddr::V4(Ipv4Addr::new(10, 20, 3, 5))
    ));

    // Verify wire-level AllowedIPs enforcement rejects spoofed source IP.
    subnet_peer
        .upsert_peer(
            PeerConfig {
                public_key: &hub_pub,
                pre_shared_key: None,
                keepalive_secs: 0,
            },
            vec![net_v4(10, 20, 0, 1, 32)],
        )
        .unwrap();
    establish_dynamic(&mut subnet_peer, &mut hub, None, None);

    let spoofed = ipv4_packet(
        Ipv4Addr::new(10, 20, 3, 4),
        Ipv4Addr::new(10, 20, 0, 1),
        b"spoofed host",
    );
    let wire = network_packets(
        subnet_peer
            .send_ip_packet(&hub.public_key(), &spoofed)
            .unwrap(),
    );
    let dispatch = hub.receive_datagram(None, &wire[0]).unwrap();
    assert_eq!(dispatch.peer_key, Some(subnet_peer.public_key()));
    assert!(dispatch.authenticated);
    assert_eq!(dispatch.source_rejected_packets, 1);
    assert!(dispatch.actions.is_empty());

    // MTU validation and runtime updates.
    assert_eq!(
        DynamicDevice::new(&raw_key(60), MIN_IPV4_MTU - 1).err(),
        Some(TunnelError::InvalidMtu)
    );
    assert_eq!(
        hub.set_mtu(MAX_MTU + 1).err(),
        Some(TunnelError::InvalidMtu)
    );
    hub.set_mtu(1_280).unwrap();
    assert_eq!(hub.mtu(), 1_280);
}
