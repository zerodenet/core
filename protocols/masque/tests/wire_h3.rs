//! Unit tests for MASQUE wire codecs, HTTP/3 framing, Static QPACK, Huffman,
//! Capsules, URI templates, and QUIC datagram framing.

use masque::h3::{
    decode_field_section, decode_frame, decode_settings_payload, encode_control_stream_init,
    encode_data_frame, encode_field_section, encode_frame, encode_headers_frame,
    encode_settings_frame, huffman, is_grease_id, is_ignorable_frame_type, H3Error, H3Frame,
    H3Settings, QpackError, FRAME_DATA, FRAME_HEADERS, SETTINGS_ENABLE_CONNECT_PROTOCOL,
    SETTINGS_H3_DATAGRAM,
};
use masque::validation::{DEFAULT_IP_URI_TEMPLATE, DEFAULT_UDP_URI_TEMPLATE};
use masque::wire::{
    decode_capsule, decode_h3_datagram, encode_capsule, encode_capsule_vec, encode_h3_datagram,
    expand_connect_ip_path, expand_connect_udp_path, parse_connect_ip_path, parse_connect_udp_path,
    quarter_stream_id, varint, AssignedAddress, Capsule, IpRoute, RequestedAddress, VarIntError,
    DEFAULT_CONTEXT_ID, MAX_VARINT,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use zero_core::Address;

#[test]
fn varint_rfc9000_vectors_and_boundaries() {
    let cases = [
        (0u64, vec![0x00]),
        (37u64, vec![0x25]),
        (63u64, vec![0x3f]),
        (64u64, vec![0x40, 0x40]),
        (15293u64, vec![0x7b, 0xbd]),
        (16383u64, vec![0x7f, 0xff]),
        (16384u64, vec![0x80, 0x00, 0x40, 0x00]),
        (494878333u64, vec![0x9d, 0x7f, 0x3e, 0x7d]),
        (
            151288809941952652u64,
            vec![0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
        ),
        (
            MAX_VARINT,
            vec![0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ),
    ];
    for (val, expected) in cases {
        let mut out = Vec::new();
        let written = varint::encode(val, &mut out).unwrap();
        assert_eq!(written, expected.len());
        assert_eq!(out, expected);
        let (decoded, consumed) = varint::decode(&out).unwrap();
        assert_eq!(decoded, val);
        assert_eq!(consumed, expected.len());
    }
    assert_eq!(
        varint::encode(MAX_VARINT + 1, &mut Vec::new()),
        Err(VarIntError::Overflow)
    );
    assert_eq!(varint::decode(&[]), Err(VarIntError::Truncated));
    assert_eq!(varint::decode(&[0x40]), Err(VarIntError::Truncated));
}

#[test]
fn huffman_rfc7541_vectors_and_all_bytes_roundtrip() {
    // RFC 7541 Appendix C.4 test vectors
    let vectors: [(&[u8], &[u8]); 4] = [
        (
            b"www.example.com",
            &[
                0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
            ],
        ),
        (b"no-cache", &[0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf]),
        (
            b"custom-key",
            &[0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f],
        ),
        (
            b"custom-value",
            &[0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf],
        ),
    ];
    for (plain, encoded) in vectors {
        assert_eq!(huffman::encode(plain), encoded);
        assert_eq!(huffman::decode(encoded, 1024).unwrap(), plain);
    }

    // Round-trip every single byte 0..=255
    let all_bytes: Vec<u8> = (0u8..=255).collect();
    let enc = huffman::encode(&all_bytes);
    assert_eq!(huffman::decode(&enc, 1024).unwrap(), all_bytes);

    // Invalid padding (non-1 bit in padding) must fail
    assert!(huffman::decode(&[0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbe], 1024).is_err());
    // EOS symbol (30 ones + 2 padding ones = 0xff, 0xff, 0xff, 0xff) must fail
    assert!(huffman::decode(&[0xff, 0xff, 0xff, 0xff], 1024).is_err());
}

#[test]
fn qpack_static_roundtrip_and_huffman_peer_decode() {
    let headers = vec![
        (":method", "CONNECT"),
        (":protocol", "connect-udp"),
        (":scheme", "https"),
        (":authority", "proxy.example.com:443"),
        (":path", "/.well-known/masque/udp/192.0.2.6/443/"),
        ("capsule-protocol", "?1"),
        ("authorization", "Bearer tok_12345"),
    ];
    let encoded = encode_field_section(&headers);
    let decoded = decode_field_section(&encoded).unwrap();
    let expected: Vec<(String, String)> = headers
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    assert_eq!(decoded, expected);

    // Hand-craft a QPACK field section with Huffman-encoded name and value (as sent by Chrome/quiche)
    let mut peer_qpack = vec![0x00, 0x00]; // RIC=0, DeltaBase=0
    peer_qpack.push(0xc0 | 15); // Indexed static 15: :method = CONNECT
    peer_qpack.push(0xc0 | 23); // Indexed static 23: :scheme = https
                                // Literal with name ref static 0 (:authority), Huffman value "www.example.com"
    let huff_host = huffman::encode(b"www.example.com");
    peer_qpack.push(0x50); // 0101_0000 -> N=0, T=1, idx=0
    peer_qpack.push(0x80 | (huff_host.len() as u8)); // H=1
    peer_qpack.extend_from_slice(&huff_host);
    // Literal with literal name (Huffman ":protocol"), Huffman value "connect-ip"
    let huff_name = huffman::encode(b":protocol");
    let huff_val = huffman::encode(b"connect-ip");
    // 001 N H xxx -> N=0, H=1 -> 0x28, 3-bit prefix
    peer_qpack.push(0x28 | 0x07);
    peer_qpack.push((huff_name.len() - 7) as u8);
    peer_qpack.extend_from_slice(&huff_name);
    peer_qpack.push(0x80 | (huff_val.len() as u8));
    peer_qpack.extend_from_slice(&huff_val);

    let decoded_peer = decode_field_section(&peer_qpack).unwrap();
    assert_eq!(
        decoded_peer,
        vec![
            (":method".into(), "CONNECT".into()),
            (":scheme".into(), "https".into()),
            (":authority".into(), "www.example.com".into()),
            (":protocol".into(), "connect-ip".into()),
        ]
    );

    // Non-zero Required Insert Count must be rejected when capacity=0
    assert_eq!(
        decode_field_section(&[0x01, 0x00]),
        Err(QpackError::DynamicTableNotSupported)
    );
}

#[test]
fn h3_frames_settings_and_grease_handling() {
    let settings = H3Settings::masque_default();
    let frame_bytes = encode_settings_frame(&settings).unwrap();
    let (decoded, consumed) = decode_frame(&frame_bytes).unwrap().unwrap();
    assert_eq!(consumed, frame_bytes.len());
    assert_eq!(decoded, H3Frame::Settings(settings.clone()));

    let ctrl_init = encode_control_stream_init(&settings).unwrap();
    let (uni_type, n1) = varint::decode(&ctrl_init).unwrap();
    assert_eq!(uni_type, 0x00);
    let (frame, n2) = decode_frame(&ctrl_init[n1..]).unwrap().unwrap();
    assert_eq!(n1 + n2, ctrl_init.len());
    assert_eq!(frame, H3Frame::Settings(settings));

    // Settings with GREASE identifier (0x21 + 0x1f*3 = 0x7e) must decode cleanly
    let mut grease_settings = Vec::new();
    varint::encode(SETTINGS_ENABLE_CONNECT_PROTOCOL, &mut grease_settings).unwrap();
    varint::encode(1, &mut grease_settings).unwrap();
    varint::encode(SETTINGS_H3_DATAGRAM, &mut grease_settings).unwrap();
    varint::encode(1, &mut grease_settings).unwrap();
    let grease_id = 0x21 + 0x1f * 3;
    assert!(is_grease_id(grease_id));
    assert!(is_ignorable_frame_type(grease_id));
    varint::encode(grease_id, &mut grease_settings).unwrap();
    varint::encode(42, &mut grease_settings).unwrap();
    let parsed = decode_settings_payload(&grease_settings).unwrap();
    assert!(parsed.enable_connect_protocol);
    assert!(parsed.h3_datagram);

    // Duplicate setting ID rejected
    let mut dup = Vec::new();
    varint::encode(SETTINGS_H3_DATAGRAM, &mut dup).unwrap();
    varint::encode(1, &mut dup).unwrap();
    varint::encode(SETTINGS_H3_DATAGRAM, &mut dup).unwrap();
    varint::encode(1, &mut dup).unwrap();
    assert_eq!(
        decode_settings_payload(&dup),
        Err(H3Error::DuplicateSetting(SETTINGS_H3_DATAGRAM))
    );

    // Forbidden HTTP/2 setting ID rejected
    let mut forbidden = Vec::new();
    varint::encode(0x02, &mut forbidden).unwrap();
    varint::encode(0, &mut forbidden).unwrap();
    assert_eq!(
        decode_settings_payload(&forbidden),
        Err(H3Error::ReservedSetting(0x02))
    );

    // HEADERS and DATA frame roundtrips
    let hdr_bytes =
        encode_headers_frame(&[(":status", "200"), ("capsule-protocol", "?1")]).unwrap();
    let (hdr_frame, _) = decode_frame(&hdr_bytes).unwrap().unwrap();
    assert!(matches!(hdr_frame, H3Frame::Headers(_)));
    let data_bytes = encode_data_frame(b"capsule-bytes").unwrap();
    let (data_frame, _) = decode_frame(&data_bytes).unwrap().unwrap();
    assert_eq!(data_frame, H3Frame::Data(b"capsule-bytes".to_vec()));

    // Unknown/GREASE frame decoded as Unknown
    let mut unknown_buf = Vec::new();
    encode_frame(grease_id, b"ignored", &mut unknown_buf).unwrap();
    let (u_frame, _) = decode_frame(&unknown_buf).unwrap().unwrap();
    assert_eq!(
        u_frame,
        H3Frame::Unknown {
            frame_type: grease_id,
            payload: b"ignored".to_vec(),
        }
    );
    assert!(!is_ignorable_frame_type(FRAME_DATA));
    assert!(!is_ignorable_frame_type(FRAME_HEADERS));
}

#[test]
fn capsules_rfc9297_and_rfc9484_roundtrip_and_streaming() {
    let capsules = vec![
        Capsule::Datagram {
            context_id: 0,
            payload: b"hello-udp".to_vec(),
        },
        Capsule::AddressRequest(vec![
            RequestedAddress {
                request_id: 1,
                ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                prefix_len: 0,
            },
            RequestedAddress {
                request_id: 2,
                ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                prefix_len: 0,
            },
        ]),
        Capsule::AddressAssign(vec![
            AssignedAddress {
                request_id: 1,
                ip: IpAddr::V4(Ipv4Addr::new(10, 199, 0, 2)),
                prefix_len: 32,
            },
            AssignedAddress {
                request_id: 2,
                ip: IpAddr::V6("fd00:199::2".parse().unwrap()),
                prefix_len: 128,
            },
        ]),
        Capsule::RouteAdvertisement(vec![IpRoute::default_v4(), IpRoute::default_v6()]),
        Capsule::Unknown {
            capsule_type: 0x1234,
            payload: b"future-ext".to_vec(),
        },
    ];

    let mut stream_bytes = Vec::new();
    for cap in &capsules {
        encode_capsule(cap, &mut stream_bytes).unwrap();
    }

    // Verify incremental decoding 1 byte at a time
    let mut acc = Vec::new();
    let mut decoded = Vec::new();
    for &b in &stream_bytes {
        acc.push(b);
        while let Some((cap, consumed)) = decode_capsule(&acc).unwrap() {
            acc.drain(..consumed);
            decoded.push(cap);
        }
    }
    assert!(acc.is_empty());
    assert_eq!(decoded, capsules);

    // Single helper
    let single = encode_capsule_vec(&capsules[0]).unwrap();
    assert_eq!(decode_capsule(&single).unwrap().unwrap().0, capsules[0]);
}

#[test]
fn uri_templates_rfc9298_and_rfc9484() {
    // IPv4
    let p4 = expand_connect_udp_path(DEFAULT_UDP_URI_TEMPLATE, "192.0.2.6", 443).unwrap();
    assert_eq!(p4, "/.well-known/masque/udp/192.0.2.6/443/");
    let d4 = parse_connect_udp_path(DEFAULT_UDP_URI_TEMPLATE, &p4).unwrap();
    assert_eq!(d4.address, Address::Ipv4([192, 0, 2, 6]));
    assert_eq!(d4.port, 443);

    // IPv6 percent-encoded colons per RFC 9298 §3
    let p6 = expand_connect_udp_path(DEFAULT_UDP_URI_TEMPLATE, "2001:db8::1", 53).unwrap();
    assert_eq!(p6, "/.well-known/masque/udp/2001%3Adb8%3A%3A1/53/");
    let d6 = parse_connect_udp_path(DEFAULT_UDP_URI_TEMPLATE, &p6).unwrap();
    assert_eq!(
        d6.address,
        Address::Ipv6("2001:db8::1".parse::<Ipv6Addr>().unwrap().octets())
    );
    assert_eq!(d6.port, 53);

    // Domain
    let pd = expand_connect_udp_path(DEFAULT_UDP_URI_TEMPLATE, "dns.google", 53).unwrap();
    assert_eq!(pd, "/.well-known/masque/udp/dns.google/53/");
    let dd = parse_connect_udp_path(DEFAULT_UDP_URI_TEMPLATE, &pd).unwrap();
    assert_eq!(dd.address, Address::Domain("dns.google".into()));
    assert_eq!(dd.port, 53);

    // Query template
    let q_tmpl = "/masque/udp{?target_host,target_port}";
    let pq = expand_connect_udp_path(q_tmpl, "2001:db8::9", 8080).unwrap();
    assert_eq!(
        pq,
        "/masque/udp?target_host=2001%3Adb8%3A%3A9&target_port=8080"
    );
    let dq = parse_connect_udp_path(q_tmpl, &pq).unwrap();
    assert_eq!(
        dq.address,
        Address::Ipv6("2001:db8::9".parse::<Ipv6Addr>().unwrap().octets())
    );
    assert_eq!(dq.port, 8080);

    // CONNECT-IP wildcard template
    let pip = expand_connect_ip_path(DEFAULT_IP_URI_TEMPLATE, "*", "*").unwrap();
    assert_eq!(pip, "/.well-known/masque/ip/*/*/");
    let (target, proto) = parse_connect_ip_path(DEFAULT_IP_URI_TEMPLATE, &pip).unwrap();
    assert_eq!(target, "*");
    assert_eq!(proto, "*");
}

#[test]
fn h3_datagram_framing_quarter_stream_id_and_context_id() {
    assert_eq!(quarter_stream_id(0), 0);
    assert_eq!(quarter_stream_id(4), 1);
    assert_eq!(quarter_stream_id(28), 7);

    let encoded = encode_h3_datagram(7, DEFAULT_CONTEXT_ID, b"payload-123").unwrap();
    let decoded = decode_h3_datagram(&encoded).unwrap();
    assert_eq!(decoded.quarter_stream_id, 7);
    assert_eq!(decoded.context_id, 0);
    assert_eq!(decoded.payload, b"payload-123");

    let nonzero = encode_h3_datagram(7, 9, b"ext").unwrap();
    let decoded_nz = decode_h3_datagram(&nonzero).unwrap();
    assert_eq!(decoded_nz.context_id, 9);
    assert_eq!(decoded_nz.payload, b"ext");
}
