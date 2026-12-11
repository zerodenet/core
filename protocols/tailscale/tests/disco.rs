use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tailscale::disco::{
    is_disco_packet, looks_like_disco_prefix, sender_key, DiscoCodec, DiscoError, DiscoMessage,
    MAGIC, MIN_PACKET_LEN, MIN_PREFIX_LEN,
};
use tailscale::key::{DiscoPrivate, DiscoPublic, NodePublic};

fn decode_hex_spaced(s: &str) -> Vec<u8> {
    let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    hex::decode(compact).unwrap()
}

fn sample_node_key() -> NodePublic {
    let mut raw = [0u8; 32];
    raw[1] = 1;
    raw[2] = 2;
    raw[30] = 30;
    raw[31] = 31;
    NodePublic::from_bytes(raw)
}

#[test]
fn disco_plaintext_matches_upstream_vectors() {
    let tx_id = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    let node_key = sample_node_key();

    let cases: &[(&str, DiscoMessage, &str)] = &[
        (
            "ping",
            DiscoMessage::Ping {
                tx_id,
                node_key: None,
                padding: 0,
            },
            "01 00 01 02 03 04 05 06 07 08 09 0a 0b 0c",
        ),
        (
            "ping_with_nodekey",
            DiscoMessage::Ping {
                tx_id,
                node_key: Some(node_key),
                padding: 0,
            },
            "01 00 01 02 03 04 05 06 07 08 09 0a 0b 0c \
             00 01 02 00 00 00 00 00 00 00 00 00 00 00 00 00 \
             00 00 00 00 00 00 00 00 00 00 00 00 00 00 1e 1f",
        ),
        (
            "ping_with_padding",
            DiscoMessage::Ping {
                tx_id,
                node_key: None,
                padding: 3,
            },
            "01 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 00 00 00",
        ),
        (
            "ping_with_padding_and_nodekey",
            DiscoMessage::Ping {
                tx_id,
                node_key: Some(node_key),
                padding: 3,
            },
            "01 00 01 02 03 04 05 06 07 08 09 0a 0b 0c \
             00 01 02 00 00 00 00 00 00 00 00 00 00 00 00 00 \
             00 00 00 00 00 00 00 00 00 00 00 00 00 00 1e 1f 00 00 00",
        ),
        (
            "pong_v4",
            DiscoMessage::Pong {
                tx_id,
                src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(2, 3, 4, 5)), 1234),
            },
            "02 00 01 02 03 04 05 06 07 08 09 0a 0b 0c \
             00 00 00 00 00 00 00 00 00 00 ff ff 02 03 04 05 04 d2",
        ),
        (
            "pong_v6",
            DiscoMessage::Pong {
                tx_id,
                src: SocketAddr::new(IpAddr::V6("fed0::12".parse::<Ipv6Addr>().unwrap()), 6666),
            },
            "02 00 01 02 03 04 05 06 07 08 09 0a 0b 0c \
             fe d0 00 00 00 00 00 00 00 00 00 00 00 00 00 12 1a 0a",
        ),
        (
            "call_me_maybe_empty",
            DiscoMessage::CallMeMaybe { my_number: vec![] },
            "03 00",
        ),
        (
            "call_me_maybe_endpoints",
            DiscoMessage::CallMeMaybe {
                my_number: vec![
                    "1.2.3.4:567".parse().unwrap(),
                    "[2001::3456]:789".parse().unwrap(),
                ],
            },
            "03 00 \
             00 00 00 00 00 00 00 00 00 00 ff ff 01 02 03 04 02 37 \
             20 01 00 00 00 00 00 00 00 00 00 00 00 00 34 56 03 15",
        ),
    ];

    for (name, msg, expected_hex) in cases {
        let encoded = msg.encode();
        let expected = decode_hex_spaced(expected_hex);
        assert_eq!(encoded, expected, "encode mismatch for {name}");
        let decoded = DiscoMessage::decode(&encoded).unwrap();
        assert_eq!(&decoded, msg, "decode mismatch for {name}");
    }
}

#[test]
fn disco_plaintext_edge_cases() {
    let tx_id = [9u8; 12];

    // Ping with 32+ zero bytes and no NodeKey treats zeroes as padding, not NodeKey.
    let padded = DiscoMessage::Ping {
        tx_id,
        node_key: None,
        padding: 40,
    };
    let wire = padded.encode();
    assert_eq!(DiscoMessage::decode(&wire).unwrap(), padded);

    // Ping with explicit zero NodeKey omits it on wire.
    let zero_nk = DiscoMessage::Ping {
        tx_id,
        node_key: Some(NodePublic::default()),
        padding: 0,
    };
    assert_eq!(zero_nk.encode().len(), 14);

    // CallMeMaybe with bad length or non-zero version returns empty list per upstream.
    assert_eq!(
        DiscoMessage::decode(&[0x03, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
            .unwrap(),
        DiscoMessage::CallMeMaybe { my_number: vec![] }
    );
    assert_eq!(
        DiscoMessage::decode(&[0x03, 0x00, 1, 2, 3]).unwrap(),
        DiscoMessage::CallMeMaybe { my_number: vec![] }
    );

    // Trailing bytes on Pong are ignored for forward compatibility.
    let mut pong_wire = DiscoMessage::Pong {
        tx_id,
        src: "10.0.0.1:41641".parse().unwrap(),
    }
    .encode();
    pong_wire.extend_from_slice(&[0xAA, 0xBB, 0xCC]);
    assert_eq!(
        DiscoMessage::decode(&pong_wire).unwrap(),
        DiscoMessage::Pong {
            tx_id,
            src: "10.0.0.1:41641".parse().unwrap(),
        }
    );

    // Peer-relay types (0x04..=0x09) report UnknownMessageType cleanly.
    assert_eq!(
        DiscoMessage::decode(&[0x07, 0x00, 1, 2, 3]),
        Err(DiscoError::UnknownMessageType(0x07))
    );
}

#[test]
fn disco_codec_seal_open_roundtrip_and_wire_sizes() {
    let alice_priv = DiscoPrivate::generate();
    let bob_priv = DiscoPrivate::generate();
    let alice_pub = alice_priv.public();
    let bob_pub = bob_priv.public();

    let mut alice = DiscoCodec::new(alice_priv);
    let mut bob = DiscoCodec::new(bob_priv);

    // Unpadded Ping with NodeKey must be exactly 124 bytes on the wire.
    let ping = DiscoMessage::Ping {
        tx_id: [0x42; 12],
        node_key: Some(sample_node_key()),
        padding: 0,
    };
    let wire = alice.seal(bob_pub, &ping).unwrap();
    assert_eq!(wire.len(), 124);
    assert!(is_disco_packet(&wire));
    assert!(looks_like_disco_prefix(&wire));
    assert_eq!(sender_key(&wire), Some(alice_pub));

    let (sender, decoded) = bob.open(&wire, |k| k == alice_pub).unwrap();
    assert_eq!(sender, alice_pub);
    assert_eq!(decoded, ping);

    // Pong and CallMeMaybe roundtrip.
    let pong = DiscoMessage::Pong {
        tx_id: [0x42; 12],
        src: "198.51.100.7:54321".parse().unwrap(),
    };
    let pong_wire = bob.seal(alice_pub, &pong).unwrap();
    let (sender, decoded) = alice.open(&pong_wire, |k| k == bob_pub).unwrap();
    assert_eq!(sender, bob_pub);
    assert_eq!(decoded, pong);

    let cmm = DiscoMessage::CallMeMaybe {
        my_number: vec![
            "203.0.113.5:41641".parse().unwrap(),
            "[2001:db8::1]:41641".parse().unwrap(),
        ],
    };
    let cmm_wire = alice.seal(bob_pub, &cmm).unwrap();
    let (sender, decoded) = bob.open(&cmm_wire, |k| k == alice_pub).unwrap();
    assert_eq!(sender, alice_pub);
    assert_eq!(decoded, cmm);
}

#[test]
fn disco_nacl_box_matches_standard_libsodium_vector() {
    // Official NaCl / libsodium crypto_box test vector (clamped X25519 keys,
    // XSalsa20Poly1305 with 16-byte tag prepended).
    let alice_sk = DiscoPrivate::from_bytes(
        hex::decode("68f208412d8dd5db9d0c6d18512e86f0ec75665ab841372d57b042b27ef89d4c")
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let bob_sk = DiscoPrivate::from_bytes(
        hex::decode("b581fb5ae182a16f603f39270d4e3b95bc008310b727a11dd4e784a0044d461b")
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let bob_pk = DiscoPublic::from_bytes(
        hex::decode("e8980c86e032f1eb2975052e8d65bddd15c3b59641174ec9678a53789d92c754")
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(bob_sk.public(), bob_pk);

    let nonce: [u8; 24] = hex::decode("69696ee955b62b73cd62bda875fc73d68219e0036b7a0b37")
        .unwrap()
        .try_into()
        .unwrap();

    // Verify wire structure and deterministic encryption/decryption using known keys.
    let mut alice = DiscoCodec::new(alice_sk);
    let mut bob = DiscoCodec::new(bob_sk);
    let msg = DiscoMessage::Ping {
        tx_id: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
        node_key: None,
        padding: 0,
    };
    let wire = alice.seal_with_nonce(bob_pk, nonce, &msg).unwrap();
    assert_eq!(&wire[..6], &MAGIC);
    assert_eq!(&wire[6..38], alice.public_key().as_bytes());
    assert_eq!(&wire[38..62], &nonce);
    // Ciphertext length = 16B tag + 14B plaintext = 30 bytes.
    assert_eq!(wire.len(), MIN_PACKET_LEN + 16 + 14);

    // Cross-check directly against crypto_box::SalsaBox expected bytes.
    use crypto_box::aead::Aead;
    let direct_box = crypto_box::SalsaBox::new(
        &crypto_box::PublicKey::from(*bob_pk.as_bytes()),
        &crypto_box::SecretKey::from(
            <[u8; 32]>::try_from(
                hex::decode("68f208412d8dd5db9d0c6d18512e86f0ec75665ab841372d57b042b27ef89d4c")
                    .unwrap(),
            )
            .unwrap(),
        ),
    );
    let expected_ct = direct_box
        .encrypt(
            crypto_box::Nonce::from_slice(&nonce),
            msg.encode().as_slice(),
        )
        .unwrap();
    assert_eq!(&wire[62..], expected_ct.as_slice());

    let (sender, opened) = bob.open(&wire, |_| true).unwrap();
    assert_eq!(sender, alice.public_key());
    assert_eq!(opened, msg);
}

#[test]
fn disco_codec_filters_unknown_senders_and_manages_cache() {
    let alice_priv = DiscoPrivate::generate();
    let bob_priv = DiscoPrivate::generate();
    let carol_priv = DiscoPrivate::generate();
    let alice_pub = alice_priv.public();
    let bob_pub = bob_priv.public();
    let carol_pub = carol_priv.public();

    let mut alice = DiscoCodec::new(alice_priv);
    let mut bob = DiscoCodec::new(bob_priv);
    let mut carol = DiscoCodec::new(carol_priv);

    let msg = DiscoMessage::Ping {
        tx_id: [7; 12],
        node_key: None,
        padding: 0,
    };
    let wire = alice.seal(bob_pub, &msg).unwrap();

    // Unknown sender must be rejected before populating the SalsaBox cache.
    assert_eq!(
        bob.open(&wire, |_| false),
        Err(DiscoError::UnknownSender(alice_pub))
    );
    assert_eq!(bob.cached_peers(), 0);

    // Allowing sender populates cache; tampering fails with Crypto.
    assert!(bob.open(&wire, |k| k == alice_pub).is_ok());
    assert_eq!(bob.cached_peers(), 1);

    let mut tampered = wire.clone();
    *tampered.last_mut().unwrap() ^= 0xFF;
    assert_eq!(bob.open(&tampered, |_| true), Err(DiscoError::Crypto));

    // Carol cannot open a packet sealed to Bob.
    assert_eq!(carol.open(&wire, |_| true), Err(DiscoError::Crypto));

    // Cache eviction and retain.
    let _ = bob.seal(carol_pub, &msg).unwrap();
    assert_eq!(bob.cached_peers(), 2);
    bob.evict(&alice_pub);
    assert_eq!(bob.cached_peers(), 1);
    bob.retain(|k| *k != carol_pub);
    assert_eq!(bob.cached_peers(), 0);
}

#[test]
fn disco_prefix_and_error_checks() {
    let mut bob = DiscoCodec::new(DiscoPrivate::generate());

    assert!(!looks_like_disco_prefix(&[0u8; 38]));
    assert!(!is_disco_packet(&[0u8; 62]));

    let mut prefix_only = vec![0u8; MIN_PREFIX_LEN];
    prefix_only[..6].copy_from_slice(&MAGIC);
    assert!(looks_like_disco_prefix(&prefix_only));
    assert!(!is_disco_packet(&prefix_only));

    assert_eq!(bob.open(&[0u8; 3], |_| true), Err(DiscoError::ShortPacket));
    assert_eq!(bob.open(&[0u8; 80], |_| true), Err(DiscoError::BadMagic));
    assert_eq!(
        bob.open(&prefix_only, |_| true),
        Err(DiscoError::ShortPacket)
    );

    // Zero sender key rejected.
    let mut zero_sender = vec![0u8; MIN_PACKET_LEN + 16];
    zero_sender[..6].copy_from_slice(&MAGIC);
    assert_eq!(bob.open(&zero_sender, |_| true), Err(DiscoError::ZeroKey));

    // Sealing to zero peer key rejected.
    assert_eq!(
        bob.seal(
            DiscoPublic::default(),
            &DiscoMessage::CallMeMaybe { my_number: vec![] }
        ),
        Err(DiscoError::ZeroKey)
    );
}
