use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use wireguard::x25519::{PublicKey, StaticSecret};
use wireguard::{
    runtime::{PeerTunnel, PreparedInbound, PreparedOutbound, TunnelAction, TunnelError},
    validation::{validate_outbound, InboundInput, InboundPeerInput, OutboundInput, PeerInput},
};

#[test]
fn protocol_engine_static_secret_is_zeroized_on_drop() {
    // x25519-dalek attaches zeroize(drop) to StaticSecret behind its feature.
    // This bound fails to compile if a dependency update drops that feature.
    fn requires_zeroize<T: zeroize::Zeroize>() {}
    requires_zeroize::<StaticSecret>();
    assert!(std::mem::needs_drop::<StaticSecret>());
}

fn key(byte: u8) -> String {
    STANDARD.encode([byte; 32])
}

fn public_key(private: u8) -> String {
    let secret = StaticSecret::from([private; 32]);
    STANDARD.encode(PublicKey::from(&secret).as_bytes())
}

fn outer(ip: IpAddr) -> SocketAddr {
    SocketAddr::new(ip, 51_820)
}

fn tunnel(private: u8, peer_private: u8, address: &str) -> PeerTunnel {
    let private_key = key(private);
    let public_key = public_key(peer_private);
    let peer = PeerInput {
        public_key: &public_key,
        pre_shared_key: None,
        endpoint: "127.0.0.1:51820",
        allowed_ips: &["0.0.0.0/0"],
        keepalive_secs: 25,
        reserved: &[],
    };
    let addresses = [address];
    let peers = [peer];
    let profile = validate_outbound(OutboundInput {
        private_key: &private_key,
        addresses: &addresses,
        mtu: 1_420,
        peers: &peers,
    })
    .unwrap();
    PeerTunnel::from_validated(&profile, 0).unwrap()
}

fn ipv4_packet(source: Ipv4Addr, destination: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let length = 20 + payload.len();
    let mut packet = vec![0_u8; length];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(length as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    packet[20..].copy_from_slice(payload);
    packet
}

fn ipv6_packet(source: Ipv6Addr, destination: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0_u8; 40 + payload.len()];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    packet[6] = 17;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&source.octets());
    packet[24..40].copy_from_slice(&destination.octets());
    packet[40..].copy_from_slice(payload);
    packet
}

fn network_packets(actions: Vec<TunnelAction>) -> Vec<Vec<u8>> {
    actions
        .into_iter()
        .filter_map(|action| match action {
            TunnelAction::SendNetwork(packet) => Some(packet.into_vec()),
            TunnelAction::ReceiveIp { .. } => None,
        })
        .collect()
}

#[test]
fn peers_handshake_and_exchange_encrypted_ipv4_payload_both_ways() {
    let mut a = tunnel(1, 2, "10.0.0.1/32");
    let mut b = tunnel(2, 1, "10.0.0.2/32");
    let a_ip = Ipv4Addr::new(10, 0, 0, 1);
    let b_ip = Ipv4Addr::new(10, 0, 0, 2);
    let request = ipv4_packet(a_ip, b_ip, b"request payload");
    let response = ipv4_packet(b_ip, a_ip, b"response payload");

    let initiation = network_packets(a.send_ip_packet(&request).unwrap());
    assert_eq!(initiation.len(), 1);
    assert_eq!(&initiation[0][..4], &1_u32.to_le_bytes());

    let handshake_response = network_packets(
        b.receive_datagram(Some(outer(IpAddr::V4(a_ip))), &initiation[0])
            .unwrap(),
    );
    assert_eq!(handshake_response.len(), 1);
    assert_eq!(&handshake_response[0][..4], &2_u32.to_le_bytes());

    let queued = network_packets(
        a.receive_datagram(Some(outer(IpAddr::V4(b_ip))), &handshake_response[0])
            .unwrap(),
    );
    assert!(a.time_since_last_handshake().is_some());
    assert!(queued
        .iter()
        .any(|packet| packet.starts_with(&4_u32.to_le_bytes())));
    let mut delivered = Vec::new();
    for packet in &queued {
        delivered.extend(
            b.receive_datagram(Some(outer(IpAddr::V4(a_ip))), packet)
                .unwrap(),
        );
    }
    assert!(delivered.iter().any(|action| matches!(
        action,
        TunnelAction::ReceiveIp { packet, source }
            if packet == &request && *source == IpAddr::V4(a_ip)
    )));

    let reply = network_packets(b.send_ip_packet(&response).unwrap());
    assert_eq!(reply.len(), 1);
    let decrypted = a
        .receive_datagram(Some(outer(IpAddr::V4(b_ip))), &reply[0])
        .unwrap();
    assert!(decrypted.iter().any(|action| matches!(
        action,
        TunnelAction::ReceiveIp { packet, source }
            if packet == &response && *source == IpAddr::V4(b_ip)
    )));
}

#[test]
fn peers_handshake_and_exchange_encrypted_ipv6_payload_both_ways() {
    let mut a = tunnel(9, 10, "fd00::9/128");
    let mut b = tunnel(10, 9, "fd00::a/128");
    let a_ip: Ipv6Addr = "fd00::9".parse().unwrap();
    let b_ip: Ipv6Addr = "fd00::a".parse().unwrap();
    let request = ipv6_packet(a_ip, b_ip, b"ipv6 request payload");
    let response = ipv6_packet(b_ip, a_ip, b"ipv6 response payload");

    let initiation = network_packets(a.send_ip_packet(&request).unwrap());
    let handshake_response = network_packets(
        b.receive_datagram(Some(outer(IpAddr::V6(a_ip))), &initiation[0])
            .unwrap(),
    );
    let queued = network_packets(
        a.receive_datagram(Some(outer(IpAddr::V6(b_ip))), &handshake_response[0])
            .unwrap(),
    );
    let mut delivered = Vec::new();
    for packet in &queued {
        delivered.extend(
            b.receive_datagram(Some(outer(IpAddr::V6(a_ip))), packet)
                .unwrap(),
        );
    }
    assert!(delivered.iter().any(|action| matches!(
        action,
        TunnelAction::ReceiveIp { packet, source }
            if packet == &request && *source == IpAddr::V6(a_ip)
    )));

    let reply = network_packets(b.send_ip_packet(&response).unwrap());
    let decrypted = a
        .receive_datagram(Some(outer(IpAddr::V6(b_ip))), &reply[0])
        .unwrap();
    assert!(decrypted.iter().any(|action| matches!(
        action,
        TunnelAction::ReceiveIp { packet, source }
            if packet == &response && *source == IpAddr::V6(b_ip)
    )));
}

#[test]
fn simultaneous_initiations_keep_both_transport_sessions() {
    let mut a = tunnel(1, 2, "10.0.0.1/32");
    let mut b = tunnel(2, 1, "10.0.0.2/32");
    let a_ip = Ipv4Addr::new(10, 0, 0, 1);
    let b_ip = Ipv4Addr::new(10, 0, 0, 2);
    let a_data = ipv4_packet(a_ip, b_ip, b"from a");
    let b_data = ipv4_packet(b_ip, a_ip, b"from b");

    // Deliver both initiations before either response. Each peer now has
    // a responder session awaiting confirmation and an initiation in flight.
    let a_init = network_packets(a.send_ip_packet(&a_data).unwrap()).remove(0);
    let b_init = network_packets(b.send_ip_packet(&b_data).unwrap()).remove(0);
    let a_response = network_packets(a.receive_datagram(None, &b_init).unwrap()).remove(0);
    let b_response = network_packets(b.receive_datagram(None, &a_init).unwrap()).remove(0);
    let a_encrypted = network_packets(a.receive_datagram(None, &b_response).unwrap());
    let b_encrypted = network_packets(b.receive_datagram(None, &a_response).unwrap());

    for (sender_packets, recipient, expected) in
        [(a_encrypted, &mut b, a_data), (b_encrypted, &mut a, b_data)]
    {
        let mut packets = sender_packets.iter();
        let keepalive = packets.next().expect("confirmation keepalive");
        assert!(recipient
            .receive_datagram(None, keepalive)
            .unwrap()
            .is_empty());
        let encrypted = packets.next().expect("queued IP packet");
        let delivered = recipient.receive_datagram(None, encrypted).unwrap();
        assert!(matches!(
            delivered.as_slice(),
            [TunnelAction::ReceiveIp { packet, .. }] if packet.as_ref() == expected
        ));
        assert!(packets.next().is_none());
    }
}

#[test]
fn transport_data_is_padded_and_replay_is_rejected() {
    let mut a = tunnel(3, 4, "10.0.0.3/32");
    let mut b = tunnel(4, 3, "10.0.0.4/32");
    let a_ip = Ipv4Addr::new(10, 0, 0, 3);
    let b_ip = Ipv4Addr::new(10, 0, 0, 4);
    let request = ipv4_packet(a_ip, b_ip, b"odd length");
    let initiation = network_packets(a.send_ip_packet(&request).unwrap());
    let response = network_packets(b.receive_datagram(None, &initiation[0]).unwrap());
    let packets = network_packets(a.receive_datagram(None, &response[0]).unwrap());
    let data = packets
        .iter()
        .find(|packet| packet.starts_with(&4_u32.to_le_bytes()) && packet.len() > 32)
        .unwrap();

    assert_eq!((data.len() - 32) % 16, 0);
    assert!(data.len() >= request.len() + 32);
    b.receive_datagram(None, data).unwrap();
    assert_eq!(b.receive_datagram(None, data), Err(TunnelError::Engine));
}

#[test]
fn authenticated_datagrams_allow_endpoint_roaming_but_replay_does_not() {
    let mut a = tunnel(43, 44, "10.0.0.43/32");
    let mut b = tunnel(44, 43, "10.0.0.44/32");
    let a_ip = Ipv4Addr::new(10, 0, 0, 43);
    let b_ip = Ipv4Addr::new(10, 0, 0, 44);
    let request = ipv4_packet(a_ip, b_ip, b"roaming");

    let initiation = network_packets(a.send_ip_packet(&request).unwrap());
    let received = b
        .receive_datagram_with_authentication(None, &initiation[0])
        .unwrap();
    assert!(received.authenticated);
    let response = network_packets(received.actions);
    let received = a
        .receive_datagram_with_authentication(None, &response[0])
        .unwrap();
    assert!(received.authenticated);
    let queued = network_packets(received.actions);
    let data = queued
        .iter()
        .find(|packet| packet.starts_with(&4_u32.to_le_bytes()) && packet.len() > 32)
        .unwrap();

    assert!(
        b.receive_datagram_with_authentication(None, data)
            .unwrap()
            .authenticated
    );
    assert_eq!(
        b.receive_datagram_with_authentication(None, data).err(),
        Some(TunnelError::Engine)
    );
    let mut forged = data.clone();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    assert_eq!(
        b.receive_datagram_with_authentication(None, &forged).err(),
        Some(TunnelError::Engine)
    );
}

#[test]
fn transport_data_counter_at_local_rejection_limit_is_rejected() {
    let mut receiver = tunnel(4, 3, "10.0.0.4/32");
    let mut datagram = vec![0_u8; 32];
    datagram[..4].copy_from_slice(&4_u32.to_le_bytes());
    datagram[8..16].copy_from_slice(&(1_u64 << 32).to_le_bytes());
    assert_eq!(
        receiver.receive_datagram(None, &datagram),
        Err(TunnelError::MessageLimit)
    );
    datagram[8..16].copy_from_slice(&((1_u64 << 32) - 1).to_le_bytes());
    assert_ne!(
        receiver.receive_datagram(None, &datagram),
        Err(TunnelError::MessageLimit)
    );
}

#[test]
fn oversized_inner_packet_fails_before_encryption() {
    let mut tunnel = tunnel(5, 6, "10.0.0.5/32");
    assert_eq!(tunnel.send_ip_packet(&[]), Err(TunnelError::EmptyPacket));
    assert_eq!(
        tunnel.send_ip_packet(&vec![0_u8; 1_421]),
        Err(TunnelError::PacketTooLarge)
    );
}

#[test]
fn prepared_profile_owns_peer_route_and_keys_after_input_is_dropped() {
    let profile = {
        let private_key = key(7);
        let public_key = public_key(8);
        let addresses = ["10.0.0.7/32"];
        let allowed_ips = ["10.0.0.8/32"];
        let peers = [PeerInput {
            public_key: &public_key,
            pre_shared_key: None,
            endpoint: "127.0.0.1:51820",
            allowed_ips: &allowed_ips,
            keepalive_secs: 25,
            reserved: &[],
        }];
        PreparedOutbound::from_input(OutboundInput {
            private_key: &private_key,
            addresses: &addresses,
            mtu: 1_420,
            peers: &peers,
        })
        .unwrap()
    };
    let remote = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8));
    assert_eq!(profile.peer_for_destination(remote), Some(0));
    assert_eq!(
        profile.local_address_for(remote),
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7)))
    );
    assert!(profile.allows_authenticated_source(0, remote));
    assert_eq!(
        profile.peer(0).unwrap().endpoint(),
        Some(("127.0.0.1", 51820))
    );
    assert!(!network_packets(
        PeerTunnel::from_prepared(&profile, 0)
            .unwrap()
            .initiate_handshake()
            .unwrap()
    )
    .is_empty());
    assert!(matches!(
        PeerTunnel::from_prepared(&profile, 1),
        Err(TunnelError::UnknownPeer)
    ));
}

#[test]
fn inbound_device_demultiplexes_handshake_and_checks_authenticated_inner_source() {
    let server_private = key(31);
    let client_public = public_key(32);
    let inbound_peer = [InboundPeerInput {
        public_key: &client_public,
        pre_shared_key: None,
        allowed_ips: &["10.0.0.2/32"],
        keepalive_secs: 0,
        reserved: &[],
    }];
    let mut server = PreparedInbound::from_input(InboundInput {
        addresses: &[],
        private_key: &server_private,
        mtu: 1420,
        peers: &inbound_peer,
    })
    .unwrap()
    .into_device()
    .unwrap();
    let mut client = tunnel(32, 31, "10.0.0.2/32");
    let client_ip = Ipv4Addr::new(10, 0, 0, 2);
    let server_ip = Ipv4Addr::new(10, 0, 0, 1);
    let outer_ip = Ipv4Addr::new(192, 0, 2, 32);
    let request = ipv4_packet(client_ip, server_ip, b"hello");

    let initiation = network_packets(client.send_ip_packet(&request).unwrap());
    let dispatch = server
        .receive_datagram(outer(IpAddr::V4(outer_ip)), &initiation[0])
        .unwrap();
    assert_eq!(dispatch.peer_index, Some(0));
    assert!(dispatch.authenticated);
    let handshake_response = network_packets(dispatch.actions);
    let queued = network_packets(
        client
            .receive_datagram(Some(outer(IpAddr::V4(server_ip))), &handshake_response[0])
            .unwrap(),
    );
    let mut delivered = Vec::new();
    for datagram in queued {
        let dispatch = server
            .receive_datagram(outer(IpAddr::V4(outer_ip)), &datagram)
            .unwrap();
        assert_eq!(dispatch.peer_index, Some(0));
        delivered.extend(dispatch.actions);
    }
    assert!(delivered.iter().any(|action| matches!(action,
        TunnelAction::ReceiveIp { packet, source }
            if packet == &request && *source == IpAddr::V4(client_ip)
    )));

    let forged_source = ipv4_packet(Ipv4Addr::new(10, 0, 0, 99), server_ip, b"spoofed");
    let encrypted = network_packets(client.send_ip_packet(&forged_source).unwrap());
    let dropped = server
        .receive_datagram(outer(IpAddr::V4(outer_ip)), &encrypted[0])
        .unwrap();
    assert!(dropped.actions.is_empty());
    assert_eq!(dropped.source_rejected_packets, 1);
    assert_eq!(server.peer_for_destination(IpAddr::V4(client_ip)), Some(0));
    assert_eq!(server.peer_for_destination(IpAddr::V4(server_ip)), None);
}

#[test]
fn inbound_device_rejects_unknown_peer_handshake() {
    let server_private = key(41);
    let known_public = public_key(42);
    let inbound_peer = [InboundPeerInput {
        public_key: &known_public,
        pre_shared_key: None,
        allowed_ips: &["10.0.0.2/32"],
        keepalive_secs: 0,
        reserved: &[],
    }];
    let mut server = PreparedInbound::from_input(InboundInput {
        addresses: &[],
        private_key: &server_private,
        mtu: 1420,
        peers: &inbound_peer,
    })
    .unwrap()
    .into_device()
    .unwrap();
    let mut unknown = tunnel(43, 41, "10.0.0.3/32");
    let initiation = network_packets(unknown.initiate_handshake().unwrap());
    assert!(matches!(
        server.receive_datagram(outer(IpAddr::V4(Ipv4Addr::LOCALHOST)), &initiation[0]),
        Err(TunnelError::UnknownPeer)
    ));
}

#[test]
fn opaque_outer_carrier_rejects_handshakes_at_cookie_threshold() {
    let server_private = key(93);
    let client_public = public_key(94);
    let peers = [InboundPeerInput {
        public_key: &client_public,
        pre_shared_key: None,
        allowed_ips: &["10.0.0.2/32"],
        keepalive_secs: 0,
        reserved: &[],
    }];
    let mut server = PreparedInbound::from_input(InboundInput {
        addresses: &[],
        private_key: &server_private,
        mtu: 1420,
        peers: &peers,
    })
    .unwrap()
    .into_device()
    .unwrap();
    let mut outbound = tunnel(93, 94, "10.0.0.1/32");
    let mut client = tunnel(94, 93, "10.0.0.2/32");
    let initiation = network_packets(outbound.initiate_handshake().unwrap()).remove(0);
    let response = network_packets(client.receive_datagram(None, &initiation).unwrap()).remove(0);
    assert_eq!(response[0], 2);
    // Real, MAC-authenticated responses exercise the same opaque-source gate.
    // Replaying an already-consumed/unknown response avoids doing two hundred
    // expensive initiation decryptions inside a one-second wall-clock window.
    for _ in 0..100 {
        let _ = server.receive_datagram_with_source(None, &response);
        let _ = outbound.receive_datagram(None, &response);
    }
    assert!(matches!(
        server.receive_datagram_with_source(None, &response),
        Err(TunnelError::RateLimited)
    ));
    assert!(matches!(
        outbound.receive_datagram(None, &response),
        Err(TunnelError::RateLimited)
    ));

    std::thread::sleep(std::time::Duration::from_millis(1_100));
    assert_ne!(
        server.receive_datagram_with_source(None, &response).err(),
        Some(TunnelError::RateLimited)
    );
    assert_ne!(
        outbound.receive_datagram(None, &response).err(),
        Some(TunnelError::RateLimited)
    );
}

#[test]
fn inbound_device_routes_transport_packets_to_each_authenticated_peer() {
    let server_private = key(71);
    let first_public = public_key(72);
    let second_public = public_key(73);
    let peers = [
        InboundPeerInput {
            public_key: &first_public,
            pre_shared_key: None,
            allowed_ips: &["10.0.0.2/32"],
            keepalive_secs: 0,
            reserved: &[],
        },
        InboundPeerInput {
            public_key: &second_public,
            pre_shared_key: None,
            allowed_ips: &["10.0.0.3/32"],
            keepalive_secs: 0,
            reserved: &[],
        },
    ];
    let mut server = PreparedInbound::from_input(InboundInput {
        addresses: &[],
        private_key: &server_private,
        mtu: 1420,
        peers: &peers,
    })
    .unwrap()
    .into_device()
    .unwrap();
    let destination = Ipv4Addr::new(10, 0, 0, 1);
    for (peer_index, private, address) in [
        (0, 72, Ipv4Addr::new(10, 0, 0, 2)),
        (1, 73, Ipv4Addr::new(10, 0, 0, 3)),
    ] {
        let mut client = tunnel(private, 71, &format!("{address}/32"));
        let request = ipv4_packet(address, destination, b"peer-specific payload");
        let initiation = network_packets(client.send_ip_packet(&request).unwrap());
        let response = server
            .receive_datagram(outer(IpAddr::V4(Ipv4Addr::LOCALHOST)), &initiation[0])
            .unwrap();
        assert_eq!(response.peer_index, Some(peer_index));
        let response = network_packets(response.actions);
        let queued = network_packets(client.receive_datagram(None, &response[0]).unwrap());
        let mut delivered_payload = false;
        for datagram in queued {
            let delivered = server
                .receive_datagram(outer(IpAddr::V4(Ipv4Addr::LOCALHOST)), &datagram)
                .unwrap();
            assert_eq!(delivered.peer_index, Some(peer_index));
            delivered_payload |= delivered.actions.iter().any(|action| {
                matches!(action,
                    TunnelAction::ReceiveIp { packet, source }
                        if packet == &request && *source == IpAddr::V4(address)
                )
            });
        }
        assert!(delivered_payload);
    }
}

#[test]
fn non_zero_reserved_bytes_round_trip_and_isolate_peers() {
    let server_private = key(91);
    let client_a_private = key(92);
    let client_b_private = key(93);
    let server_public = public_key(91);
    let client_a_public = public_key(92);
    let client_b_public = public_key(93);
    let reserved_a = [0x12, 0x34, 0x56];
    let reserved_b = [0x78, 0x9a, 0xbc];

    let inbound_peers = [
        InboundPeerInput {
            public_key: &client_a_public,
            pre_shared_key: None,
            allowed_ips: &["10.90.0.2/32"],
            keepalive_secs: 0,
            reserved: &reserved_a,
        },
        InboundPeerInput {
            public_key: &client_b_public,
            pre_shared_key: None,
            allowed_ips: &["10.90.0.3/32"],
            keepalive_secs: 0,
            reserved: &reserved_b,
        },
    ];
    let mut server = PreparedInbound::from_input(InboundInput {
        addresses: &["10.90.0.1/32"],
        private_key: &server_private,
        mtu: 1420,
        peers: &inbound_peers,
    })
    .unwrap()
    .into_device()
    .unwrap();

    let client_a_peers = [PeerInput {
        public_key: &server_public,
        pre_shared_key: None,
        endpoint: "127.0.0.1:51820",
        allowed_ips: &["0.0.0.0/0"],
        keepalive_secs: 0,
        reserved: &reserved_a,
    }];
    let client_a_profile = validate_outbound(OutboundInput {
        private_key: &client_a_private,
        addresses: &["10.90.0.2/32"],
        mtu: 1420,
        peers: &client_a_peers,
    })
    .unwrap();
    let mut client_a = PeerTunnel::from_validated(&client_a_profile, 0).unwrap();

    // Client A's handshake initiation must stamp reserved_a into wire bytes [1..4].
    let req_a = ipv4_packet(
        Ipv4Addr::new(10, 90, 0, 2),
        Ipv4Addr::new(10, 90, 0, 1),
        b"reserved-a-hello",
    );
    let init_a = network_packets(client_a.send_ip_packet(&req_a).unwrap());
    assert_eq!(&init_a[0][1..4], &reserved_a);

    // Mismatched reserved bytes (neither [0,0,0] nor peer's configured reserved) must be rejected.
    let mut forged_reserved = init_a[0].clone();
    forged_reserved[1..4].copy_from_slice(&[0xde, 0xad, 0xbe]);
    assert_eq!(
        server
            .receive_datagram(outer(IpAddr::V4(Ipv4Addr::LOCALHOST)), &forged_reserved)
            .err(),
        Some(TunnelError::InvalidWirePacket)
    );
    // Peer B's reserved bytes must NOT be accepted for Peer A's handshake!
    let mut cross_peer_reserved = init_a[0].clone();
    cross_peer_reserved[1..4].copy_from_slice(&reserved_b);
    assert!(server
        .receive_datagram(outer(IpAddr::V4(Ipv4Addr::LOCALHOST)), &cross_peer_reserved)
        .is_err());

    // Valid reserved_a handshake succeeds, and server response also carries reserved_a.
    let resp_dispatch = server
        .receive_datagram(outer(IpAddr::V4(Ipv4Addr::LOCALHOST)), &init_a[0])
        .unwrap();
    assert_eq!(resp_dispatch.peer_index, Some(0));
    assert!(resp_dispatch.authenticated);
    let resp_pkts = network_packets(resp_dispatch.actions);
    assert_eq!(&resp_pkts[0][1..4], &reserved_a);

    // Client A also accepts WARP-style zeroed reserved [0,0,0] on replies (and matching reserved_a).
    let mut warp_zero_reply = resp_pkts[0].clone();
    warp_zero_reply[1..4].copy_from_slice(&[0, 0, 0]);
    let queued = network_packets(
        client_a
            .receive_datagram(
                Some(outer(IpAddr::V4(Ipv4Addr::LOCALHOST))),
                &warp_zero_reply,
            )
            .unwrap(),
    );
    assert!(!queued.is_empty());
    for pkt in &queued {
        assert_eq!(&pkt[1..4], &reserved_a);
    }

    // Encrypted data packets carrying reserved_a decrypt cleanly on server.
    let mut delivered = false;
    for pkt in queued {
        let dispatch = server
            .receive_datagram(outer(IpAddr::V4(Ipv4Addr::LOCALHOST)), &pkt)
            .unwrap();
        assert_eq!(dispatch.peer_index, Some(0));
        assert!(dispatch.authenticated_data);
        delivered |= dispatch.actions.iter().any(
            |action| matches!(action, TunnelAction::ReceiveIp { packet, .. } if packet == &req_a),
        );
    }
    assert!(delivered);

    // Server -> Client A data carries reserved_a and decrypts cleanly on Client A.
    let reply_a = ipv4_packet(
        Ipv4Addr::new(10, 90, 0, 1),
        Ipv4Addr::new(10, 90, 0, 2),
        b"reserved-a-reply",
    );
    let server_out = network_packets(server.send_ip_packet(0, &reply_a).unwrap());
    assert_eq!(&server_out[0][1..4], &reserved_a);
    let client_in = client_a
        .receive_datagram(Some(outer(IpAddr::V4(Ipv4Addr::LOCALHOST))), &server_out[0])
        .unwrap();
    assert!(client_in.iter().any(
        |action| matches!(action, TunnelAction::ReceiveIp { packet, .. } if packet == &reply_a)
    ));

    // Client A rejects data packets with wrong non-zero reserved bytes.
    let mut bad_client_in = server_out[0].clone();
    bad_client_in[1..4].copy_from_slice(&reserved_b);
    assert_eq!(
        client_a
            .receive_datagram(Some(outer(IpAddr::V4(Ipv4Addr::LOCALHOST))), &bad_client_in)
            .err(),
        Some(TunnelError::InvalidWirePacket)
    );

    // Unused variable guard for client_b_private.
    let _ = client_b_private;
}

#[path = "runtime/multi_peer.rs"]
mod multi_peer;

#[path = "runtime/buffer.rs"]
mod buffer;

#[path = "runtime/dynamic.rs"]
mod dynamic;
