use std::time::{Duration, Instant};
use tuic::fragment::{fragment_packet, FragmentError, ReassemblyTable};
use tuic::wire::{decode_datagram, DatagramCommand, PacketHeader, WireAddress};

#[test]
fn empty_payload_emits_single_fragment_and_reassembles() {
    let addr = WireAddress::Ipv4([127, 0, 0, 1], 5353);
    let frames = fragment_packet(7, 42, addr.clone(), b"", 1200).unwrap();
    assert_eq!(frames.len(), 1);

    let DatagramCommand::Packet { header, payload } = decode_datagram(&frames[0]).unwrap() else {
        panic!("expected Packet");
    };
    assert_eq!(header.assoc_id, 7);
    assert_eq!(header.pkt_id, 42);
    assert_eq!(header.frag_total, 1);
    assert_eq!(header.frag_id, 0);
    assert_eq!(header.size, 0);
    assert_eq!(header.addr, addr);
    assert!(payload.is_empty());

    let mut table = ReassemblyTable::new(Duration::from_secs(15), 64, 65536);
    let assembled = table
        .push(header, payload.to_vec(), Instant::now())
        .unwrap()
        .expect("single fragment completes immediately");
    assert_eq!(assembled.assoc_id, 7);
    assert_eq!(assembled.addr, addr);
    assert!(assembled.payload.is_empty());
    assert_eq!(table.pending_packets(), 0);
}

#[test]
fn exact_multiple_payload_and_out_of_order_reassembly() {
    let addr = WireAddress::Ipv4([10, 0, 0, 1], 9000);
    // Header len for IPv4 is 17; for None is 11.
    // With max_pkt_size = 57: first_frag_cap = 40, next_frag_cap = 46.
    // Payload len = 40 + 2 * 46 = 132 => exact 3 fragments (no empty 4th fragment).
    let payload: Vec<u8> = (0u8..132).collect();
    let frames = fragment_packet(9, 100, addr.clone(), &payload, 57).unwrap();
    assert_eq!(frames.len(), 3);

    let mut parsed = Vec::new();
    for (idx, frame) in frames.iter().enumerate() {
        assert!(frame.len() <= 57);
        let DatagramCommand::Packet { header, payload } = decode_datagram(frame).unwrap() else {
            panic!("expected Packet");
        };
        assert_eq!(header.frag_total, 3);
        assert_eq!(header.frag_id, idx as u8);
        if idx == 0 {
            assert_eq!(header.addr, addr);
        } else {
            assert_eq!(header.addr, WireAddress::None);
        }
        parsed.push((header, payload.to_vec()));
    }

    // Deliver out of order: frag 2, frag 0, frag 1.
    let now = Instant::now();
    let mut table = ReassemblyTable::new(Duration::from_secs(15), 64, 65536);
    assert!(table
        .push(parsed[2].0.clone(), parsed[2].1.clone(), now)
        .unwrap()
        .is_none());
    assert!(table
        .push(parsed[0].0.clone(), parsed[0].1.clone(), now)
        .unwrap()
        .is_none());
    assert_eq!(table.pending_packets(), 1);
    let assembled = table
        .push(parsed[1].0.clone(), parsed[1].1.clone(), now)
        .unwrap()
        .expect("all fragments received");
    assert_eq!(assembled.assoc_id, 9);
    assert_eq!(assembled.addr, addr);
    assert_eq!(assembled.payload, payload);
    assert_eq!(table.pending_packets(), 0);
    assert_eq!(table.pending_bytes(), 0);
}

#[test]
fn rejects_malformed_fragments_and_enforces_gc_and_dissociate() {
    let now = Instant::now();
    let mut table = ReassemblyTable::new(Duration::from_secs(15), 4, 1024);

    // frag_id == 0 with Address::None rejected.
    let bad_first = PacketHeader {
        assoc_id: 1,
        pkt_id: 1,
        frag_total: 2,
        frag_id: 0,
        size: 3,
        addr: WireAddress::None,
    };
    assert!(matches!(
        table.push(bad_first, b"abc".to_vec(), now),
        Err(FragmentError::InvalidAddress(_))
    ));

    // frag_id > 0 with non-None address rejected.
    let bad_second = PacketHeader {
        assoc_id: 1,
        pkt_id: 1,
        frag_total: 2,
        frag_id: 1,
        size: 3,
        addr: WireAddress::Ipv4([1, 1, 1, 1], 53),
    };
    assert!(matches!(
        table.push(bad_second, b"def".to_vec(), now),
        Err(FragmentError::InvalidAddress(_))
    ));

    // frag_total == 0 rejected.
    let bad_total = PacketHeader {
        assoc_id: 1,
        pkt_id: 2,
        frag_total: 0,
        frag_id: 0,
        size: 0,
        addr: WireAddress::Ipv4([1, 1, 1, 1], 53),
    };
    assert!(matches!(
        table.push(bad_total, vec![], now),
        Err(FragmentError::InvalidFragmentIndex { .. })
    ));

    // Mismatched frag_total for existing (assoc_id, pkt_id) rejected.
    let f0 = PacketHeader {
        assoc_id: 5,
        pkt_id: 10,
        frag_total: 3,
        frag_id: 0,
        size: 4,
        addr: WireAddress::Ipv4([8, 8, 8, 8], 53),
    };
    assert!(table
        .push(f0.clone(), b"part".to_vec(), now)
        .unwrap()
        .is_none());

    // Duplicate fragment rejected.
    assert_eq!(
        table.push(f0, b"part".to_vec(), now),
        Err(FragmentError::DuplicateFragment(0))
    );

    // Mismatched frag_total rejected.
    let mismatch = PacketHeader {
        assoc_id: 5,
        pkt_id: 10,
        frag_total: 2,
        frag_id: 1,
        size: 4,
        addr: WireAddress::None,
    };
    assert_eq!(
        table.push(mismatch, b"two!".to_vec(), now),
        Err(FragmentError::MismatchedFragmentTotal {
            expected: 3,
            actual: 2
        })
    );

    // Payload length mismatch rejected.
    let bad_len = PacketHeader {
        assoc_id: 5,
        pkt_id: 10,
        frag_total: 3,
        frag_id: 1,
        size: 10,
        addr: WireAddress::None,
    };
    assert_eq!(
        table.push(bad_len, b"short".to_vec(), now),
        Err(FragmentError::PayloadLengthMismatch {
            expected: 10,
            actual: 5
        })
    );

    // Add another assoc to verify remove_assoc vs GC.
    let other = PacketHeader {
        assoc_id: 6,
        pkt_id: 20,
        frag_total: 2,
        frag_id: 0,
        size: 5,
        addr: WireAddress::Ipv4([1, 1, 1, 1], 53),
    };
    assert!(table.push(other, b"hello".to_vec(), now).unwrap().is_none());
    assert_eq!(table.pending_packets(), 2);
    assert_eq!(table.pending_bytes(), 9);

    table.remove_assoc(5);
    assert_eq!(table.pending_packets(), 1);
    assert_eq!(table.pending_bytes(), 5);

    // Not expired yet at +10s.
    assert_eq!(table.gc(now + Duration::from_secs(10)), 0);
    assert_eq!(table.pending_packets(), 1);

    // Expired at +15s.
    assert_eq!(table.gc(now + Duration::from_secs(15)), 1);
    assert_eq!(table.pending_packets(), 0);
    assert_eq!(table.pending_bytes(), 0);
}
