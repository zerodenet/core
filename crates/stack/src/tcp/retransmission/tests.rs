use super::*;
use crate::{packet::TcpPacketSpec, packet_output::PacketSender};

#[test]
fn timeout_bases_slow_start_threshold_on_all_unacknowledged_segments() {
    let mss = 1000;
    let snd_una = u32::MAX - 2 * mss;
    let send = TcpSendControl::new(snd_una, u16::MAX, mss as u16);
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(8);
    let output = PacketSender::from(tx);
    let payload = vec![1; mss as usize];
    for offset in 0..5 {
        let start = snd_una.wrapping_add(offset * mss);
        let spec = TcpPacketSpec {
            source: "10.0.0.1".parse().unwrap(),
            destination: "10.0.0.2".parse().unwrap(),
            source_port: 40000,
            destination_port: 443,
            sequence: start,
            acknowledgment: 1,
            flags: crate::packet::tcp_flags::ACK,
            window: u16::MAX,
            mss: None,
            window_scale: None,
            sack_permitted: false,
            timestamps: None,
            sack_blocks: &[],
            payload: &payload,
        };
        send.track_segment(
            start,
            start.wrapping_add(mss),
            CachedPacket::build(spec, &output).unwrap(),
        );
    }
    let now = Instant::now() + INITIAL_RETRANSMISSION_TIMEOUT;
    // The same RTO is due while the local TX queue is full. Its storage and
    // send failure paths must not cut the congestion window.
    let before = send.congestion_window.load(Ordering::Acquire);
    for _ in 0..8 {
        output.try_send_buffer(Vec::new().into()).unwrap();
    }
    assert!(matches!(
        send.retransmit_due(&output, now),
        RetransmissionResult::Continue
    ));
    assert_eq!(send.congestion_window.load(Ordering::Acquire), before);
    assert_eq!(send.slow_start_threshold.load(Ordering::Acquire), u32::MAX);
    for _ in 0..8 {
        assert!(rx.try_recv().unwrap().is_empty());
    }
    assert!(matches!(
        send.retransmit_due(&output, now + OUTBOUND_QUEUE_RETRY_DELAY),
        RetransmissionResult::Continue
    ));
    let retransmitted = rx.try_recv().unwrap();
    assert_eq!(
        crate::packet::parse_tcp(&retransmitted).unwrap().seq,
        snd_una
    );
    assert_eq!(send.congestion_window.load(Ordering::Acquire), mss);
    assert_eq!(send.slow_start_threshold.load(Ordering::Acquire), 3500);
}
