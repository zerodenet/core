use tailscale::key::{
    clamp, parse_hex32, random_nl_public, ChallengePublic, DiscoPrivate, DiscoPublic, KeyError,
    MachinePrivate, MachinePublic, NlPublic, NodePrivate, NodePublic,
};

#[test]
fn public_key_parse_display_case_insensitive_and_serde() {
    let raw = [0xab; 32];
    let hex_lower = "ab".repeat(32);
    let hex_upper = "AB".repeat(32);

    let m = MachinePublic::from_bytes(raw);
    assert_eq!(m.to_string(), format!("mkey:{hex_lower}"));
    assert_eq!(format!("MKEY:{hex_upper}").parse::<MachinePublic>(), Ok(m));
    assert_eq!(MachinePublic::from_untyped_hex(&hex_upper), Ok(m));
    assert_eq!(m.untyped_hex(), hex_lower);
    assert!(!m.is_zero());
    assert!(MachinePublic::default().is_zero());

    let n = NodePublic::from_bytes(raw);
    assert_eq!(n.to_string(), format!("nodekey:{hex_lower}"));
    assert_eq!(format!("NodeKey:{hex_upper}").parse::<NodePublic>(), Ok(n));

    let d = DiscoPublic::from_bytes(raw);
    assert_eq!(d.to_string(), format!("discokey:{hex_lower}"));
    assert_eq!(
        format!("DISCOKEY:{hex_upper}").parse::<DiscoPublic>(),
        Ok(d)
    );

    let nl = NlPublic::from_bytes(raw);
    assert_eq!(nl.to_string(), format!("nlpub:{hex_lower}"));
    assert_eq!(format!("nlpub:{hex_lower}").parse::<NlPublic>(), Ok(nl));

    let ch = ChallengePublic::from_bytes(raw);
    assert_eq!(ch.to_string(), format!("chalpub:{hex_lower}"));
    assert_eq!(
        format!("CHALPUB:{hex_upper}").parse::<ChallengePublic>(),
        Ok(ch)
    );

    let json = serde_json::to_string(&n).expect("serialize node key");
    assert_eq!(json, format!("\"nodekey:{hex_lower}\""));
    let decoded: NodePublic = serde_json::from_str(&json).expect("deserialize node key");
    assert_eq!(decoded, n);
}

#[test]
fn public_key_rejects_wrong_prefix_and_bad_hex() {
    let hex = "01".repeat(32);
    assert_eq!(
        format!("nodekey:{hex}").parse::<MachinePublic>(),
        Err(KeyError::Prefix)
    );
    assert_eq!(
        format!("mkey:{}", "01".repeat(31)).parse::<MachinePublic>(),
        Err(KeyError::Hex)
    );
    assert_eq!(
        format!("mkey:{}", "zz".repeat(32)).parse::<MachinePublic>(),
        Err(KeyError::Hex)
    );
    assert_eq!(parse_hex32("deadbeef"), Err(KeyError::Hex));
}

#[test]
fn private_key_clamping_dh_roundtrip_and_redacted_debug() {
    let raw = [0xff; 32];
    let clamped = clamp(raw);
    assert_eq!(clamped[0] & 0b0000_0111, 0);
    assert_eq!(clamped[31] & 0b1100_0000, 0b0100_0000);

    let a = MachinePrivate::from_bytes(raw);
    assert_eq!(a.to_bytes(), clamped);
    let encoded = a.to_text();
    assert!(encoded.starts_with("privkey:"));
    let parsed: MachinePrivate = encoded.parse().expect("parse machine private");
    assert_eq!(parsed.to_bytes(), a.to_bytes());
    assert_eq!(parsed.public(), a.public());

    let debug = format!("{a:?}");
    assert!(debug.contains("[REDACTED]"));
    assert!(!debug.contains(&encoded["privkey:".len()..]));

    let b = MachinePrivate::generate();
    assert_eq!(
        a.shared_secret(b.public().as_bytes()),
        b.shared_secret(a.public().as_bytes())
    );

    let disco = DiscoPrivate::generate();
    let disco_text = disco.to_text();
    assert!(disco_text.starts_with("discoprivkey:"));
    let disco_parsed: DiscoPrivate = disco_text.parse().expect("parse disco private");
    assert_eq!(disco_parsed.public(), disco.public());
}

#[test]
fn node_key_wireguard_conversion_and_random_nl_public() {
    let node = NodePrivate::generate();
    assert_eq!(node.to_wireguard_key().as_bytes(), &node.to_bytes());
    assert_eq!(
        node.public().to_wireguard_key().as_bytes(),
        node.public().as_bytes()
    );

    let nl1 = random_nl_public();
    let nl2 = random_nl_public();
    assert!(!nl1.is_zero());
    assert_ne!(nl1, nl2);
}
