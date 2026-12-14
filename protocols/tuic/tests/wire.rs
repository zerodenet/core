use tuic::wire::{
    decode_command_prefix, decode_datagram, encode_authenticate, encode_command, encode_connect,
    encode_dissociate, encode_heartbeat, encode_packet_header, Command, DatagramCommand,
    PacketHeader, WireAddress, WireError, AUTHENTICATE_LEN, DISSOCIATE_LEN, HEARTBEAT_LEN, VERSION,
};

#[test]
fn authenticate_connect_dissociate_heartbeat_round_trips() {
    let uuid = [0x11u8; 16];
    let token = [0x22u8; 32];
    let auth_bytes = encode_authenticate(uuid, token);
    assert_eq!(auth_bytes.len(), AUTHENTICATE_LEN);
    assert_eq!(auth_bytes[0], VERSION);
    assert_eq!(auth_bytes[1], 0x00);
    let (decoded, used) = decode_command_prefix(&auth_bytes).unwrap();
    assert_eq!(used, AUTHENTICATE_LEN);
    assert_eq!(decoded, Command::Authenticate { uuid, token });

    let dissoc_bytes = encode_dissociate(0x1234);
    assert_eq!(dissoc_bytes, [0x05, 0x03, 0x12, 0x34]);
    let (decoded, used) = decode_command_prefix(&dissoc_bytes).unwrap();
    assert_eq!(used, DISSOCIATE_LEN);
    assert_eq!(decoded, Command::Dissociate { assoc_id: 0x1234 });

    let hb_bytes = encode_heartbeat();
    assert_eq!(hb_bytes, [0x05, 0x04]);
    let (decoded, used) = decode_command_prefix(&hb_bytes).unwrap();
    assert_eq!(used, HEARTBEAT_LEN);
    assert_eq!(decoded, Command::Heartbeat);
    assert_eq!(
        decode_datagram(&hb_bytes).unwrap(),
        DatagramCommand::Heartbeat
    );
}

#[test]
fn all_four_address_variants_and_packet_header_round_trip() {
    let cases = [
        (WireAddress::None, 1usize),
        (WireAddress::Domain("example.com".into(), 443), 4 + 11),
        (WireAddress::Ipv4([192, 0, 2, 1], 8080), 7),
        (
            WireAddress::Ipv6(
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                53,
            ),
            19,
        ),
    ];

    for (addr, expected_addr_len) in cases {
        assert_eq!(addr.wire_len(), expected_addr_len);

        let header = PacketHeader {
            assoc_id: 0x0042,
            pkt_id: 0xbeef,
            frag_total: 2,
            frag_id: u8::from(addr.is_none()),
            size: 5,
            addr: addr.clone(),
        };
        let mut wire = Vec::new();
        encode_packet_header(&header, &mut wire).unwrap();
        assert_eq!(wire.len(), 10 + expected_addr_len);
        wire.extend_from_slice(b"hello");

        let (cmd, consumed) = decode_command_prefix(&wire).unwrap();
        assert_eq!(consumed, 10 + expected_addr_len);
        assert_eq!(cmd, Command::Packet(header.clone()));

        let dg = decode_datagram(&wire).unwrap();
        assert_eq!(
            dg,
            DatagramCommand::Packet {
                header,
                payload: b"hello"
            }
        );

        if addr.is_none() {
            assert!(encode_connect(&addr).is_err());
        } else {
            let connect = encode_connect(&addr).unwrap();
            assert_eq!(connect.len(), 2 + expected_addr_len);
            let (cmd, consumed) = decode_command_prefix(&connect).unwrap();
            assert_eq!(consumed, connect.len());
            assert_eq!(cmd, Command::Connect { addr });
        }
    }
}

#[test]
fn rejects_invalid_version_command_address_truncation_and_bad_carrier() {
    assert_eq!(
        decode_command_prefix(&[0x04, 0x04]),
        Err(WireError::InvalidVersion(0x04))
    );
    assert_eq!(
        decode_command_prefix(&[0x05, 0x09]),
        Err(WireError::InvalidCommand(0x09))
    );
    assert_eq!(
        decode_command_prefix(&[0x05, 0x01, 0x77]),
        Err(WireError::InvalidAddressType(0x77))
    );
    assert_eq!(
        decode_command_prefix(&[0x05, 0x01, 0x00, 0x02, 0xff, 0xfe, 0x00, 0x50]),
        Err(WireError::InvalidUtf8Domain)
    );

    let too_long = WireAddress::Domain("a".repeat(256), 443);
    let mut buf = Vec::new();
    assert_eq!(
        encode_command(&Command::Connect { addr: too_long }, &mut buf),
        Err(WireError::DomainTooLong(256))
    );

    // Truncated datagram payload (`size = 10` but only 3 payload bytes follow).
    let header = PacketHeader {
        assoc_id: 1,
        pkt_id: 1,
        frag_total: 1,
        frag_id: 0,
        size: 10,
        addr: WireAddress::Ipv4([127, 0, 0, 1], 53),
    };
    let mut dg = Vec::new();
    encode_packet_header(&header, &mut dg).unwrap();
    dg.extend_from_slice(b"abc");
    assert_eq!(decode_datagram(&dg), Err(WireError::Truncated));

    // Client-only non-datagram commands rejected on datagram carrier.
    assert!(matches!(
        decode_datagram(&encode_dissociate(1)),
        Err(WireError::BadCommandForCarrier(_))
    ));
    assert!(matches!(
        decode_datagram(&encode_authenticate([0; 16], [0; 32])),
        Err(WireError::BadCommandForCarrier(_))
    ));
}

#[cfg(feature = "runtime")]
#[tokio::test]
async fn async_read_command_preserves_trailing_tcp_payload() {
    use tokio::io::AsyncReadExt;

    let mut wire = encode_connect(&WireAddress::Domain("zero.test".into(), 443)).unwrap();
    wire.extend_from_slice(b"raw-tcp-payload");

    let mut cursor = std::io::Cursor::new(wire);
    let cmd = tuic::wire::read_command(&mut cursor).await.unwrap();
    assert_eq!(
        cmd,
        Command::Connect {
            addr: WireAddress::Domain("zero.test".into(), 443)
        }
    );
    let mut rest = Vec::new();
    cursor.read_to_end(&mut rest).await.unwrap();
    assert_eq!(rest, b"raw-tcp-payload");
}
