#[cfg(feature = "runtime")]
#[path = "anytls_contracts/e2e_tls.rs"]
mod e2e_tls;

#[cfg(feature = "validation")]
mod validation_tests {
    use anytls::metadata::{protocol_type, AnytlsProtocol};
    use anytls::validation::{
        normalize_padding_scheme, validate_idle_session_check_interval,
        validate_idle_session_timeout, validate_min_idle_session, validate_padding_scheme,
        validate_padding_scheme_raw, validate_password, DEFAULT_PADDING_SCHEME, PROTOCOL_NAME,
    };
    use zero_traits::{ProtocolCapabilityLevel, ProtocolCapabilityState, ProtocolMetadata};

    #[test]
    fn metadata_and_default_scheme_constants() {
        assert_eq!(PROTOCOL_NAME, "anytls");
        assert_eq!(protocol_type().as_str(), "anytls");
        let desc = AnytlsProtocol.descriptor();
        let supported = ProtocolCapabilityState::supported();
        assert_eq!(desc.protocol, "anytls");
        assert_eq!(desc.feature, "anytls");
        assert_eq!(desc.status, ProtocolCapabilityLevel::Supported);
        assert_eq!(desc.compatibility_baseline, "anytls_go_v0.0.13");
        assert_eq!(desc.inbound.tcp, supported);
        assert_eq!(desc.inbound.udp, supported);
        assert_eq!(desc.outbound.tcp, supported);
        assert_eq!(desc.outbound.udp, supported);
        assert_eq!(desc.transports, &["tls"]);
        assert_eq!(desc.mux, supported);

        assert_eq!(DEFAULT_PADDING_SCHEME.len(), 137);
        assert!(!DEFAULT_PADDING_SCHEME.ends_with('\n'));
        assert!(!DEFAULT_PADDING_SCHEME.contains('\r'));
        assert!(validate_padding_scheme_raw(DEFAULT_PADDING_SCHEME).is_ok());
    }

    #[test]
    fn validation_rejects_invalid_inputs() {
        assert!(validate_password("").is_err());
        assert!(validate_password("secret").is_ok());

        assert!(validate_idle_session_check_interval(0).is_err());
        assert!(validate_idle_session_check_interval(30).is_ok());
        assert!(validate_idle_session_timeout(0).is_err());
        assert!(validate_idle_session_timeout(30).is_ok());
        assert!(validate_min_idle_session(0).is_ok());
        assert!(validate_min_idle_session(5).is_ok());
        assert!(validate_min_idle_session(5000).is_err());

        // Missing stop
        assert!(validate_padding_scheme_raw("0=30-30").is_err());
        // CR rejected
        assert!(validate_padding_scheme_raw("stop=1\r\n0=30-30").is_err());
        // Packet 0 starting with 'c' rejected
        assert!(validate_padding_scheme_raw("stop=2\n0=c,30-30").is_err());
        // Zero / negative bounds rejected
        assert!(validate_padding_scheme_raw("stop=2\n0=0-30").is_err());
        assert!(validate_padding_scheme_raw("stop=2\n0=-5-30").is_err());
        // Valid stop=0 disables padding
        assert!(validate_padding_scheme_raw("stop=0").is_ok());

        // normalize_padding_scheme strips CR and joins with LF without trailing LF
        let lines = vec!["stop=2\r".to_owned(), "0=10-20\r".to_owned()];
        assert_eq!(normalize_padding_scheme(&lines), "stop=2\n0=10-20");

        let clean_lines = vec![
            "stop=2".to_owned(),
            "0=10-20".to_owned(),
            "1=50-100,c".to_owned(),
        ];
        assert!(validate_padding_scheme(&clean_lines).is_ok());
        assert!(validate_padding_scheme(&[]).is_err());
    }
}

#[cfg(feature = "runtime")]
mod wire_and_padding_tests {
    use anytls::auth::{encode_auth_packet, hash_password, UserCredential, UserStore};
    use anytls::padding::{
        shape_bytes_with_sizes, PaddedShaper, PaddingFactory, SharedPadding, CHECK_MARK,
    };
    use anytls::pool::{IdlePool, PoolTimingPolicy};
    use anytls::uot::{
        decode_uot_addr, detect_uot_version, encode_uot_addr, encode_uot_datagram,
        uot_v2_destination, UotDatagramDecoder, UotRequest, UotVersion, UOT_ATYP_DOMAIN,
        UOT_ATYP_IPV4, UOT_ATYP_IPV6,
    };
    use anytls::wire::{
        decode_socks_addr, decode_string_map, encode_frame, encode_socks_addr, encode_string_map,
        Command, FrameHeader, FRAME_HEADER_LEN,
    };
    use std::time::{Duration, Instant};
    use zero_core::address::Address;
    use zero_core::request::Destination;

    #[test]
    fn default_padding_scheme_md5_matches_upstream_vector() {
        let factory = PaddingFactory::default();
        assert_eq!(factory.stop(), 8);
        assert_eq!(factory.raw_scheme().len(), 137);
        assert_eq!(factory.md5_hex(), "75cff2ad89aadf5e257059ee571ebe11");
        assert_eq!(factory.generate_record_payload_sizes(0), vec![30]);
    }

    #[test]
    fn write_conn_shaping_edge_cases() {
        // 1. remain > l splits raw bytes across records; leftover flushed after loop
        let data = vec![0xAAu8; 25];
        let records = shape_bytes_with_sizes(&data, &[10, 10]);
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].len(), 10);
        assert_eq!(records[1].len(), 10);
        assert_eq!(records[2].len(), 5);

        // 2. 0 < remain <= l with padding_len = l - remain - 7 > 0 appends exact cmdWaste
        let data = vec![0xBBu8; 20];
        let records = shape_bytes_with_sizes(&data, &[50]);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].len(), 50);
        let hdr = FrameHeader::decode(records[0][20..27].try_into().unwrap());
        assert_eq!(hdr.cmd, Command::Waste);
        assert_eq!(hdr.sid, 0);
        assert_eq!(hdr.len, 23); // 20 + 7 + 23 == 50

        // 3. Edge case: l - 7 <= remain <= l -> padding_len <= 0 -> NO cmdWaste appended
        for remain in [43usize, 44, 49, 50] {
            let data = vec![0xCCu8; remain];
            let records = shape_bytes_with_sizes(&data, &[50]);
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].len(), remain);
        }

        // 4. remain == 0 emits pure cmdWaste of 7 + l bytes
        let records = shape_bytes_with_sizes(&[], &[100]);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].len(), FRAME_HEADER_LEN + 100);
        let hdr = FrameHeader::decode(records[0][0..7].try_into().unwrap());
        assert_eq!(hdr.cmd, Command::Waste);
        assert_eq!(hdr.len, 100);

        // 5. CheckMark breaks ONLY when remain == 0, continues when remain > 0
        let small = vec![0xDDu8; 10];
        let records = shape_bytes_with_sizes(&small, &[20, CHECK_MARK, 100]);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].len(), 20);

        let large = vec![0xEEu8; 30];
        let records = shape_bytes_with_sizes(&large, &[10, CHECK_MARK, 15, CHECK_MARK, 100]);
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].len(), 10);
        assert_eq!(records[1].len(), 15);
        // Second CheckMark did NOT break because remain == 5 > 0, so l=100 padded 5 + 7 + 88 == 100
        assert_eq!(records[2].len(), 100);
        let tail_hdr = FrameHeader::decode(records[2][5..12].try_into().unwrap());
        assert_eq!(tail_hdr.cmd, Command::Waste);
        assert_eq!(tail_hdr.len, 88);
    }

    #[test]
    fn packet_1_coalescing_and_stop_threshold() {
        let raw = b"stop=2\n0=30-30\n1=100-100";
        let shared = SharedPadding::new(PaddingFactory::parse(raw).unwrap());
        let mut shaper = PaddedShaper::new(true, shared);

        // Buffer cmdSettings + cmdSYN(1), then disable buffering and flush with cmdPSH(1, addr)
        shaper.set_buffering(true);
        let settings = encode_frame(Command::Settings, 0, b"v=2").unwrap();
        let syn = encode_frame(Command::Syn, 1, &[]).unwrap();
        assert!(shaper.shape_write(&settings).is_empty());
        assert!(shaper.shape_write(&syn).is_empty());
        assert_eq!(shaper.pkt_counter(), 0);

        shaper.set_buffering(false);
        let psh = encode_frame(Command::Psh, 1, b"addr").unwrap();
        let pkt1 = shaper.shape_write(&psh);
        assert_eq!(shaper.pkt_counter(), 1);
        assert_eq!(pkt1.len(), 1);
        assert_eq!(pkt1[0].len(), 100);
        assert!(pkt1[0].starts_with(&settings));

        // pkt == 2 >= stop(2) disables padding and passes bytes unmodified
        let raw_payload = vec![0x55u8; 12];
        let pkt2 = shaper.shape_write(&raw_payload);
        assert_eq!(pkt2, vec![raw_payload]);
    }

    #[test]
    fn wire_frames_string_map_socks5_and_uot_v2_roundtrip() {
        for code in 0u8..=12u8 {
            let cmd = Command::from_byte(code);
            assert_eq!(cmd.as_byte(), code);
            let hdr = FrameHeader::new(cmd, 0x0102_0304, 0x0506);
            assert_eq!(FrameHeader::decode(hdr.encode()), hdr);
        }

        let sm = encode_string_map(&[("v", "2"), ("client", "anytls/0.0.13")]);
        assert_eq!(sm, b"v=2\nclient=anytls/0.0.13");
        let parsed = decode_string_map(&sm);
        assert_eq!(parsed.get("v").map(String::as_str), Some("2"));
        assert_eq!(
            parsed.get("client").map(String::as_str),
            Some("anytls/0.0.13")
        );

        let dests = [
            Destination::new(Address::Ipv4([1, 2, 3, 4]), 443),
            Destination::new(Address::Domain("example.com".into()), 8080),
            Destination::new(
                Address::Ipv6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                53,
            ),
        ];
        for dest in &dests {
            let s5 = encode_socks_addr(dest).unwrap();
            let (dec, consumed) = decode_socks_addr(&s5).unwrap();
            assert_eq!(consumed, s5.len());
            assert_eq!(&dec, dest);

            let mut uot = Vec::new();
            encode_uot_addr(dest, &mut uot).unwrap();
            match &dest.address {
                Address::Ipv4(_) => assert_eq!(uot[0], UOT_ATYP_IPV4),
                Address::Ipv6(_) => assert_eq!(uot[0], UOT_ATYP_IPV6),
                Address::Domain(_) => assert_eq!(uot[0], UOT_ATYP_DOMAIN),
            }
            let (dec_uot, consumed_uot) = decode_uot_addr(&uot).unwrap();
            assert_eq!(consumed_uot, uot.len());
            assert_eq!(&dec_uot, dest);
        }

        assert_eq!(
            detect_uot_version(&uot_v2_destination()),
            Some(UotVersion::V2)
        );
        assert_eq!(
            detect_uot_version(&Destination::new(
                Address::Domain("sp.udp-over-tcp.arpa".into()),
                0
            )),
            Some(UotVersion::V1)
        );
        assert_eq!(detect_uot_version(&dests[1]), None);

        // Streaming UoT v2 decoder handles byte-by-byte fragmentation
        let mut decoder = UotDatagramDecoder::new(false, dests[0].clone());
        let pkt_a = encode_uot_datagram(false, &dests[0], b"hello-udp").unwrap();
        let pkt_b = encode_uot_datagram(false, &dests[1], b"world-udp").unwrap();
        let mut combined = Vec::new();
        combined.extend_from_slice(&pkt_a);
        combined.extend_from_slice(&pkt_b);

        let mut decoded = Vec::new();
        for b in &combined {
            decoder.push(&[*b]);
            while let Some(pkt) = decoder.next_datagram().unwrap() {
                decoded.push(pkt);
            }
        }
        assert!(decoder.is_empty());
        assert_eq!(
            decoded,
            vec![
                (dests[0].clone(), b"hello-udp".to_vec()),
                (dests[1].clone(), b"world-udp".to_vec()),
            ]
        );

        let req = UotRequest::new(true, dests[0].clone());
        assert_eq!(req.encode().unwrap()[0], 1);
    }

    #[test]
    fn auth_packet_and_constant_time_store() {
        let store = UserStore::new(vec![
            UserCredential::from_password(Some("alice".into()), "pw-alice"),
            UserCredential::from_password(Some("bob".into()), "pw-bob"),
        ]);
        let alice_hash = hash_password("pw-alice");
        let bob_hash = hash_password("pw-bob");
        let bad_hash = hash_password("wrong");
        assert_eq!(
            store.verify(&alice_hash).unwrap().name.as_deref(),
            Some("alice")
        );
        assert_eq!(
            store.verify(&bob_hash).unwrap().name.as_deref(),
            Some("bob")
        );
        assert!(store.verify(&bad_hash).is_none());

        let pkt0 = encode_auth_packet(&alice_hash, &PaddingFactory::default());
        assert_eq!(pkt0.len(), 34 + 30);
        assert_eq!(&pkt0[..32], &alice_hash);
        assert_eq!(&pkt0[32..34], &30u16.to_be_bytes());
        assert!(pkt0[34..].iter().all(|&b| b == 0));
    }

    #[test]
    fn idle_pool_lifo_clamping_and_min_idle_eviction() {
        let clamped =
            PoolTimingPolicy::clamped(Duration::from_secs(3), Duration::from_secs(5), 2, false);
        assert_eq!(clamped.idle_session_check_interval, Duration::from_secs(30));
        assert_eq!(clamped.idle_session_timeout, Duration::from_secs(30));

        let timing = PoolTimingPolicy::unclamped(
            Duration::from_millis(50),
            Duration::from_millis(100),
            1,
            false,
        );
        let pool = IdlePool::new(timing);
        let s1 = pool.next_seq();
        let s2 = pool.next_seq();
        let s3 = pool.next_seq();
        assert_eq!((s1, s2, s3), (1, 2, 3));

        assert!(pool.return_idle(s1, s1).is_none());
        assert!(pool.return_idle(s2, s2).is_none());
        assert!(pool.return_idle(s3, s3).is_none());

        // LIFO pops newest seq first (3)
        let (popped, _) = pool.pop_newest(|_| true);
        assert_eq!(popped, Some(3));

        // Eviction after expiry retains newest min_idle_session (seq 2) and evicts oldest (seq 1)
        let future = Instant::now() + Duration::from_secs(1);
        let evicted = pool.reap_expired_at(future);
        assert_eq!(evicted, vec![1]);
        assert_eq!(pool.idle_len(), 1);
        let (last, _) = pool.pop_newest(|_| true);
        assert_eq!(last, Some(2));
    }
}
