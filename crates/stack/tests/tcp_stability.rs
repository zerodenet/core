//! Regression tests for L3 TCP stability hardening:
//! - Bounded out-of-order segment & deferred FIN reassembly (library + native ring)
//! - RFC 1122 §4.2.3.6 zero-window persist probe (`seq = snd_nxt - 1`)
//! - RFC 5681 duplicate-ACK filtering & non-collapsing Fast Retransmit
//! - `ClientTcpStack` `CloseWait` retirement on final ACK
//! - RFC 5961 out-of-window RST challenge ACK
//! - Fresh SYN recovery on a reused 4-tuple
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
};
use zero_stack::{packet, ClientTcpStack, UserNetworkStack};
use zero_traits::TcpStack;

const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
const SERVER: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
const CLIENT_PORT: u16 = 54_321;
const SERVER_PORT: u16 = 443;

fn client_seg(flags: u8, seq: u32, ack: u32, window: u16, payload: &[u8]) -> Vec<u8> {
    packet::build_tcp_with_window(
        CLIENT,
        SERVER,
        CLIENT_PORT,
        SERVER_PORT,
        seq,
        ack,
        flags,
        window,
        payload,
    )
}

async fn establish_server(
    tcp: &zero_stack::UserTcpStack,
    rx: &mut mpsc::Receiver<Vec<u8>>,
    client_isn: u32,
    window: u16,
) -> (zero_stack::UserTcpStream, u32) {
    tcp.feed(&client_seg(
        packet::tcp_flags::SYN,
        client_isn,
        0,
        window,
        &[],
    ))
    .await;
    let syn_ack = rx.recv().await.expect("SYN-ACK");
    let syn_ack = packet::parse_tcp(&syn_ack).expect("parse SYN-ACK");
    let server_nxt = syn_ack.seq.wrapping_add(1);
    tcp.feed(&client_seg(
        packet::tcp_flags::ACK,
        client_isn.wrapping_add(1),
        server_nxt,
        window,
        &[],
    ))
    .await;
    let (stream, _, _) = tcp.accept().await.expect("accepted connection");
    (stream, server_nxt)
}

#[tokio::test]
async fn out_of_order_segments_and_deferred_fin_reassemble_without_retransmission() {
    let (tx, mut rx) = mpsc::channel(64);
    let (tcp, _) = UserNetworkStack::new(tx, 1440).into_parts();
    // Exercise u32 sequence wraparound while reassembling out of order.
    let isn = u32::MAX - 5;
    let (mut stream, server_nxt) = establish_server(&tcp, &mut rx, isn, 65_535).await;
    let base = isn.wrapping_add(1); // u32::MAX - 4

    // Arrive in reverse order: seg3+FIN, seg2, seg1 (no retransmission of seg2/seg3!).
    tcp.feed(&client_seg(
        packet::tcp_flags::FIN | packet::tcp_flags::ACK,
        base.wrapping_add(8),
        server_nxt,
        65_535,
        b"ijkl",
    ))
    .await;
    let raw = rx.recv().await.unwrap();
    let dup1 = packet::parse_tcp(&raw).unwrap();
    assert_eq!(dup1.ack, base, "OOO segment must ACK current rcv_nxt");

    tcp.feed(&client_seg(
        packet::tcp_flags::ACK,
        base.wrapping_add(4),
        server_nxt,
        65_535,
        b"efgh",
    ))
    .await;
    let raw = rx.recv().await.unwrap();
    let dup2 = packet::parse_tcp(&raw).unwrap();
    assert_eq!(dup2.ack, base);

    // Bridge the gap with seg1: seg1 + seg2 + seg3 + deferred FIN must all complete at once.
    tcp.feed(&client_seg(
        packet::tcp_flags::ACK,
        base,
        server_nxt,
        65_535,
        b"abcd",
    ))
    .await;
    let raw = rx.recv().await.unwrap();
    let cumulative = packet::parse_tcp(&raw).unwrap();
    assert_eq!(
        cumulative.ack,
        base.wrapping_add(12 + 1),
        "cumulative ACK must cover all reassembled bytes plus deferred FIN"
    );

    let mut received = Vec::new();
    stream
        .read_to_end(&mut received)
        .await
        .expect("read to EOF");
    assert_eq!(received, b"abcdefghijkl");
}

#[cfg(feature = "packet-memory")]
#[tokio::test]
async fn prepaid_native_ring_buffer_reassembles_out_of_order_segments_across_wrap() {
    use zero_packet_memory::{PacketMemoryLimit, PacketReturnTotals};
    use zero_stack::packet_output::{memory::PacketWireMemory, PacketSender};

    let root = Arc::new(PacketReturnTotals::new_with_transmit(
        PacketMemoryLimit {
            frames: 8,
            bytes: 256 * 1024,
        },
        PacketMemoryLimit {
            frames: 8,
            bytes: 256 * 1024,
        },
        PacketMemoryLimit {
            frames: 64,
            bytes: 128 * 1024,
        },
    ));
    let grant = root.native_grant(65_535).unwrap();
    let (tx, mut rx) = mpsc::channel::<zero_traits::PacketBuffer>(64);
    let output = PacketSender::from(tx)
        .with_packet_memory_view(grant.memory_view().unwrap(), PacketWireMemory::Native)
        .unwrap();
    let client = Arc::new(
        ClientTcpStack::new_output_with_task_owner(
            vec![CLIENT],
            output,
            1440,
            Arc::new(NoopTaskOwner),
        )
        .unwrap(),
    );

    let connecting = {
        let client = client.clone();
        tokio::spawn(async move {
            client
                .connect(CLIENT, SocketAddr::new(SERVER, SERVER_PORT))
                .await
        })
    };
    let syn = rx.recv().await.unwrap();
    let syn = packet::parse_tcp(&syn).unwrap();
    let local_port = syn.src.port;
    let client_nxt = syn.seq.wrapping_add(1);

    let from_server = |flags, seq, payload: &[u8]| {
        packet::build_tcp(
            SERVER,
            CLIENT,
            SERVER_PORT,
            local_port,
            seq,
            client_nxt,
            flags,
            payload,
        )
    };
    client
        .feed(&from_server(
            packet::tcp_flags::SYN | packet::tcp_flags::ACK,
            10_000,
            &[],
        ))
        .await;
    let mut stream = connecting.await.unwrap().unwrap();
    drop(rx.recv().await.unwrap()); // handshake ACK

    // Advance ring write_at near the end of the 65535-byte native buffer so OOO wraps around.
    let mut seq = 10_001u32;
    for _ in 0..64 {
        client
            .feed(&from_server(packet::tcp_flags::ACK, seq, &[0x55; 1024]))
            .await;
        seq = seq.wrapping_add(1024);
        drop(rx.recv().await.unwrap());
        let mut drain = [0u8; 1024];
        stream.read_exact(&mut drain).await.unwrap();
        // Drain any window update ACKs.
        while rx.try_recv().is_ok() {}
    }

    // Now feed 3 segments out of order spanning the ring wrap boundary!
    let s1 = b"FIRST-WRAP-PART-";
    let s2 = b"SECOND-WRAP-PART";
    let s3 = b"THIRD-WRAP-FINAL";
    client
        .feed(&from_server(
            packet::tcp_flags::ACK,
            seq.wrapping_add((s1.len() + s2.len()) as u32),
            s3,
        ))
        .await;
    drop(rx.recv().await.unwrap());
    client
        .feed(&from_server(
            packet::tcp_flags::ACK,
            seq.wrapping_add(s1.len() as u32),
            s2,
        ))
        .await;
    drop(rx.recv().await.unwrap());
    client
        .feed(&from_server(packet::tcp_flags::ACK, seq, s1))
        .await;
    let ack = rx.recv().await.unwrap();
    assert_eq!(
        packet::parse_tcp(&ack).unwrap().ack,
        seq.wrapping_add((s1.len() + s2.len() + s3.len()) as u32)
    );

    let mut actual = vec![0u8; s1.len() + s2.len() + s3.len()];
    stream.read_exact(&mut actual).await.unwrap();
    let mut expected = Vec::new();
    expected.extend_from_slice(s1);
    expected.extend_from_slice(s2);
    expected.extend_from_slice(s3);
    assert_eq!(actual, expected);

    drop(stream);
    client.shutdown().await;
    while rx.try_recv().is_ok() {}
    drop(client);
    drop(grant);
}

#[cfg(feature = "packet-memory")]
struct NoopTaskOwner;

#[cfg(feature = "packet-memory")]
impl zero_stack::TcpTaskOwner for NoopTaskOwner {
    fn spawn(
        &self,
        future: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>,
    ) -> bool {
        tokio::spawn(future);
        true
    }
}

#[tokio::test]
async fn zero_window_persist_probe_uses_rfc1122_snd_nxt_minus_one() {
    let (tx, mut rx) = mpsc::channel(16);
    let (tcp, _) = UserNetworkStack::new(tx, 1440).into_parts();
    let (mut stream, server_nxt) = establish_server(&tcp, &mut rx, 20_000, 0).await;

    let probe = tokio::time::timeout(Duration::from_millis(1_300), rx.recv())
        .await
        .expect("zero-window probe timed out")
        .expect("outbound open");
    let probe = packet::parse_tcp(&probe).expect("parse probe");
    assert!(probe.ack_flag && probe.payload.is_empty());
    assert_eq!(
        probe.seq,
        server_nxt.wrapping_sub(1),
        "RFC 1122 zero-window probe must use snd_nxt - 1 so real OS stacks reply"
    );

    // Reopen window and confirm writer immediately makes progress.
    tcp.feed(&client_seg(
        packet::tcp_flags::ACK,
        20_001,
        server_nxt,
        1024,
        &[],
    ))
    .await;
    stream.write_all(b"ok").await.expect("write after reopen");
    let data = rx.recv().await.unwrap();
    assert_eq!(packet::parse_tcp(&data).unwrap().payload, b"ok");
}

#[tokio::test]
async fn fast_retransmit_fires_on_three_dup_acks_and_ignores_window_updates() {
    let (tx, mut rx) = mpsc::channel(64);
    let (tcp, _) = UserNetworkStack::new(tx, 1440).into_parts();
    let (mut stream, server_nxt) = establish_server(&tcp, &mut rx, 30_000, 32_768).await;

    // Send 4 segments into the network.
    for byte in [1u8, 2, 3, 4] {
        stream.write_all(&[byte; 100]).await.unwrap();
    }
    let raw = rx.recv().await.unwrap();
    let first = packet::parse_tcp(&raw).unwrap();
    assert_eq!(first.seq, server_nxt);
    for _ in 0..3 {
        let _ = rx.recv().await.unwrap();
    }

    // 3 window-update ACKs (changing window) must NOT trigger fast retransmit.
    for wnd in [32_700u16, 32_600, 32_500] {
        tcp.feed(&client_seg(
            packet::tcp_flags::ACK,
            30_001,
            server_nxt,
            wnd,
            &[],
        ))
        .await;
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(60), rx.recv())
            .await
            .is_err(),
        "window-update ACKs must not trigger false fast retransmit"
    );

    // 3 identical-window duplicate ACKs must trigger immediate fast retransmit (<100ms, before 250ms RTO).
    for _ in 0..3 {
        tcp.feed(&client_seg(
            packet::tcp_flags::ACK,
            30_001,
            server_nxt,
            32_500,
            &[],
        ))
        .await;
    }
    let fast_retx = tokio::time::timeout(Duration::from_millis(100), rx.recv())
        .await
        .expect("3 dupACKs did not trigger immediate fast retransmit")
        .expect("outbound open");
    let fast_retx = packet::parse_tcp(&fast_retx).unwrap();
    assert_eq!(fast_retx.seq, first.seq);
    assert_eq!(fast_retx.payload.len(), 100);
}

#[tokio::test]
async fn client_tcp_close_wait_retires_connection_on_final_ack() {
    let (tx, mut rx) = mpsc::channel(32);
    let client = Arc::new(ClientTcpStack::new(vec![CLIENT], tx, 1440).unwrap());

    let connecting = {
        let client = client.clone();
        tokio::spawn(async move {
            client
                .connect(CLIENT, SocketAddr::new(SERVER, SERVER_PORT))
                .await
        })
    };
    let raw = rx.recv().await.unwrap();
    let syn = packet::parse_tcp(&raw).unwrap();
    let local_port = syn.src.port;
    let client_nxt = syn.seq.wrapping_add(1);

    let from_server = |flags, seq, ack| {
        packet::build_tcp(
            SERVER,
            CLIENT,
            SERVER_PORT,
            local_port,
            seq,
            ack,
            flags,
            &[],
        )
    };
    client
        .feed(&from_server(
            packet::tcp_flags::SYN | packet::tcp_flags::ACK,
            5000,
            client_nxt,
        ))
        .await;
    let mut stream = connecting.await.unwrap().unwrap();
    let _ = rx.recv().await.unwrap(); // handshake ACK

    // Peer sends FIN first -> ClientTcpStack enters CloseWait.
    client
        .feed(&from_server(
            packet::tcp_flags::FIN | packet::tcp_flags::ACK,
            5001,
            client_nxt,
        ))
        .await;
    let _ = rx.recv().await.unwrap(); // ACK of peer FIN
    let mut eof = [0u8; 1];
    assert_eq!(stream.read(&mut eof).await.unwrap(), 0);

    // Local side now sends FIN -> fin_sent = true.
    stream.shutdown().await.unwrap();
    let raw = rx.recv().await.unwrap();
    let fin = packet::parse_tcp(&raw).unwrap();
    assert!(fin.fin);
    let final_ack_num = fin.seq.wrapping_add(1);

    // Peer sends final pure ACK (no FIN flag). Connection must immediately retire!
    let final_ack = from_server(packet::tcp_flags::ACK, 5002, final_ack_num);
    assert!(client.has_connection(&final_ack).await);
    client.feed(&final_ack).await;
    assert!(
        !client.has_connection(&final_ack).await,
        "ClientTcpStack leaked CloseWait connection after final ACK"
    );
}

#[tokio::test]
async fn out_of_window_rst_sends_challenge_ack_without_killing_established_connection() {
    let (tx, mut rx) = mpsc::channel(32);
    let (tcp, _) = UserNetworkStack::new(tx, 1440).into_parts();
    let (mut stream, server_nxt) = establish_server(&tcp, &mut rx, 40_000, 65_535).await;

    // Out-of-window RST (seq far behind rcv_nxt) must NOT kill the connection.
    tcp.feed(&client_seg(packet::tcp_flags::RST, 10_000, 0, 0, &[]))
        .await;
    let challenge = tokio::time::timeout(Duration::from_millis(100), rx.recv())
        .await
        .expect("out-of-window RST should trigger a challenge ACK")
        .expect("outbound open");
    let challenge = packet::parse_tcp(&challenge).unwrap();
    assert!(challenge.ack_flag && !challenge.rst);
    assert_eq!(challenge.ack, 40_001);

    // Live data still flows cleanly!
    tcp.feed(&client_seg(
        packet::tcp_flags::PSH | packet::tcp_flags::ACK,
        40_001,
        server_nxt,
        65_535,
        b"alive",
    ))
    .await;
    let mut buf = [0u8; 5];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"alive");

    // In-window RST now tears down the connection cleanly.
    let _ = rx.recv().await.unwrap(); // ACK of "alive"
    tcp.feed(&client_seg(packet::tcp_flags::RST, 40_006, 0, 0, &[]))
        .await;
    let err = stream.read(&mut buf).await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
}

#[tokio::test]
async fn fresh_syn_replaces_lingering_close_wait_on_reused_four_tuple() {
    let (tx, mut rx) = mpsc::channel(32);
    let (tcp, _) = UserNetworkStack::new(tx, 1440).into_parts();
    let (mut stream, server_nxt) = establish_server(&tcp, &mut rx, 50_000, 65_535).await;

    // Peer sends FIN, local shuts down (FIN sent), final ACK is lost.
    tcp.feed(&client_seg(
        packet::tcp_flags::FIN | packet::tcp_flags::ACK,
        50_001,
        server_nxt,
        65_535,
        &[],
    ))
    .await;
    let _ = rx.recv().await.unwrap(); // ACK
    stream.shutdown().await.unwrap();
    let _ = rx.recv().await.unwrap(); // FIN

    // Client immediately reuses the same 4-tuple with a new SYN.
    tcp.feed(&client_seg(packet::tcp_flags::SYN, 60_000, 0, 65_535, &[]))
        .await;
    let syn_ack = tokio::time::timeout(Duration::from_millis(100), rx.recv())
        .await
        .expect("fresh SYN on lingering CloseWait must receive SYN-ACK")
        .expect("outbound open");
    let syn_ack = packet::parse_tcp(&syn_ack).unwrap();
    assert!(syn_ack.syn && syn_ack.ack_flag);
    assert_eq!(syn_ack.ack, 60_001);
}

#[tokio::test]
async fn server_negotiates_window_scaling_and_buffers_beyond_64k() {
    let (tx, mut rx) = mpsc::channel(512);
    let (tcp, _) = UserNetworkStack::new(tx, 1440).into_parts();
    let client_isn = 70_000u32;

    // Client offers RFC 7323 Window Scale = 4.
    let syn = packet::build_tcp_with_options(
        CLIENT,
        SERVER,
        CLIENT_PORT,
        SERVER_PORT,
        client_isn,
        0,
        packet::tcp_flags::SYN,
        Some(1400),
        65_535,
        Some(4),
    );
    tcp.feed(&syn).await;
    let syn_ack_raw = rx.recv().await.expect("SYN-ACK");
    let syn_ack = packet::parse_tcp(&syn_ack_raw).expect("parse SYN-ACK");
    assert!(syn_ack.syn && syn_ack.ack_flag);
    assert_eq!(
        packet::tcp_window_scale(&syn_ack_raw),
        Some(3),
        "server should negotiate WS=3 for its 256 KiB receive buffer"
    );
    assert_eq!(
        packet::tcp_window(&syn_ack_raw),
        Some(u16::MAX),
        "RFC 7323 §2.2: SYN-ACK window field must remain unscaled"
    );
    let server_nxt = syn_ack.seq.wrapping_add(1);

    // Complete handshake advertising scaled client window 8192 << 4 = 131072 bytes.
    tcp.feed(&client_seg(
        packet::tcp_flags::ACK,
        client_isn.wrapping_add(1),
        server_nxt,
        8_192,
        &[],
    ))
    .await;
    let (mut stream, _, _) = tcp.accept().await.expect("accepted connection");

    // Feed 192 KiB (> 64 KiB!) without reading from the stream.
    let total = 192 * 1024usize;
    let mut seq = client_isn.wrapping_add(1);
    let mut expected = Vec::with_capacity(total);
    let mut last_ack_window = 0u16;
    for chunk_idx in 0..192usize {
        let byte = (chunk_idx & 0xff) as u8;
        let payload = [byte; 1024];
        expected.extend_from_slice(&payload);
        tcp.feed(&client_seg(
            packet::tcp_flags::ACK,
            seq,
            server_nxt,
            8_192,
            &payload,
        ))
        .await;
        seq = seq.wrapping_add(1024);
        let ack_raw = rx.recv().await.expect("ACK for scaled payload");
        assert_eq!(packet::parse_tcp(&ack_raw).unwrap().ack, seq);
        last_ack_window = packet::tcp_window(&ack_raw).unwrap();
    }
    // 256 KiB - 192 KiB = 64 KiB remaining -> shifted by WS=3 equals 8192.
    assert_eq!(last_ack_window, 8_192);

    // Fill the remaining 64 KiB to hit exact zero window (256 KiB buffered).
    for _ in 0..64 {
        let payload = [0xAAu8; 1024];
        expected.extend_from_slice(&payload);
        tcp.feed(&client_seg(
            packet::tcp_flags::ACK,
            seq,
            server_nxt,
            8_192,
            &payload,
        ))
        .await;
        seq = seq.wrapping_add(1024);
        let ack_raw = rx.recv().await.expect("ACK");
        last_ack_window = packet::tcp_window(&ack_raw).unwrap();
    }
    assert_eq!(last_ack_window, 0);

    // Reading 4 bytes (< 1<<3) must NOT emit a bogus window=0 update ACK.
    let mut tiny = [0u8; 4];
    stream.read_exact(&mut tiny).await.unwrap();
    assert!(
        rx.try_recv().is_err(),
        "sub-quantum read under WS=3 must not send a zero-window update"
    );

    // Reading 4 more bytes reaches 8 bytes (8 >> 3 == 1) and must reopen the window.
    let mut tiny2 = [0u8; 4];
    stream.read_exact(&mut tiny2).await.unwrap();
    let reopen_raw = rx.recv().await.expect("window reopen ACK");
    assert_eq!(packet::tcp_window(&reopen_raw), Some(1));

    // Drain remaining buffered bytes and confirm exact data integrity.
    let mut actual = Vec::with_capacity(expected.len());
    actual.extend_from_slice(&tiny);
    actual.extend_from_slice(&tiny2);
    let mut rest = vec![0u8; expected.len() - 8];
    stream.read_exact(&mut rest).await.unwrap();
    actual.extend_from_slice(&rest);
    assert_eq!(actual, expected);
}

#[tokio::test]
async fn client_tcp_negotiates_peer_window_scale_for_large_outbound_window() {
    let (tx, mut rx) = mpsc::channel(512);
    let client = Arc::new(ClientTcpStack::new(vec![CLIENT], tx, 1440).unwrap());

    let connecting = {
        let client = client.clone();
        tokio::spawn(async move {
            client
                .connect(CLIENT, SocketAddr::new(SERVER, SERVER_PORT))
                .await
        })
    };
    let syn_raw = rx.recv().await.unwrap();
    let syn = packet::parse_tcp(&syn_raw).unwrap();
    assert_eq!(
        packet::tcp_window_scale(&syn_raw),
        Some(0),
        "ClientTcpStack SYN must advertise WS=0 to enable peer window scaling"
    );
    let local_port = syn.src.port;
    let client_nxt = syn.seq.wrapping_add(1);

    // Remote server replies SYN-ACK with WS=7 (unscaled SYN-ACK window 65535).
    let syn_ack = packet::build_tcp_with_options(
        SERVER,
        CLIENT,
        SERVER_PORT,
        local_port,
        90_000,
        client_nxt,
        packet::tcp_flags::SYN | packet::tcp_flags::ACK,
        Some(1400),
        65_535,
        Some(7),
    );
    client.feed(&syn_ack).await;
    let mut stream = connecting.await.unwrap().unwrap();
    let _ = rx.recv().await.unwrap(); // handshake ACK

    // Grow congestion window past 80 KiB by ACKing initial segments while server
    // advertises scaled window = 1024 << 7 = 131_072 bytes (> u16::MAX).
    let chunk = [0x42u8; 1300];
    for _ in 0..64 {
        stream.write_all(&chunk).await.unwrap();
        let pkt = rx.recv().await.unwrap();
        let parsed = packet::parse_tcp(&pkt).unwrap();
        let acked_seq = parsed.seq.wrapping_add(parsed.payload.len() as u32);
        let ack = packet::build_tcp_with_window(
            SERVER,
            CLIENT,
            SERVER_PORT,
            local_port,
            90_001,
            acked_seq,
            packet::tcp_flags::ACK,
            1024, // 1024 << 7 = 131_072 bytes
            &[],
        );
        client.feed(&ack).await;
    }

    // Now write 80 KiB (> 65_535 bytes!) WITHOUT ACKing any of it.
    // Without RFC 7323 scaling, window=1024 would stall after 1024 bytes (or 65535 max).
    let burst = vec![0x77u8; 80 * 1024];
    tokio::time::timeout(Duration::from_millis(200), stream.write_all(&burst))
        .await
        .expect("ClientTcpStack stalled instead of using scaled peer window > 64 KiB")
        .expect("write_all burst");

    let mut in_flight = 0usize;
    while let Ok(pkt) = rx.try_recv() {
        in_flight += packet::parse_tcp(&pkt).unwrap().payload.len();
    }
    assert_eq!(in_flight, 80 * 1024);
}

fn client_modern_seg(
    flags: u8,
    seq: u32,
    ack: u32,
    window: u16,
    timestamps: Option<(u32, u32)>,
    sack_blocks: &[(u32, u32)],
    payload: &[u8],
) -> Vec<u8> {
    packet::build_tcp_spec(packet::TcpPacketSpec {
        source: CLIENT,
        destination: SERVER,
        source_port: CLIENT_PORT,
        destination_port: SERVER_PORT,
        sequence: seq,
        acknowledgment: ack,
        flags,
        window,
        mss: None,
        window_scale: None,
        sack_permitted: false,
        timestamps,
        sack_blocks,
        payload,
    })
}

#[tokio::test]
async fn receiver_advertises_sack_blocks_with_most_recent_block_first_and_timestamps() {
    let (tx, mut rx) = mpsc::channel(64);
    let (tcp, _) = UserNetworkStack::new(tx, 1440).into_parts();
    let client_isn = 100_000u32;

    let syn = packet::build_tcp_spec(packet::TcpPacketSpec {
        source: CLIENT,
        destination: SERVER,
        source_port: CLIENT_PORT,
        destination_port: SERVER_PORT,
        sequence: client_isn,
        acknowledgment: 0,
        flags: packet::tcp_flags::SYN,
        window: 65_535,
        mss: Some(1380),
        window_scale: Some(3),
        sack_permitted: true,
        timestamps: Some((5_000, 0)),
        sack_blocks: &[],
        payload: &[],
    });
    tcp.feed(&syn).await;
    let syn_ack_raw = rx.recv().await.expect("SYN-ACK");
    let syn_ack = packet::parse_tcp(&syn_ack_raw).unwrap();
    let syn_ack_opts = packet::tcp_options(&syn_ack_raw);
    assert!(
        syn_ack_opts.sack_permitted,
        "server must echo SACK-Permitted"
    );
    let (server_ts0, server_tsecr0) = syn_ack_opts
        .timestamps
        .expect("server must echo Timestamps");
    assert!(server_ts0 > 0);
    assert_eq!(server_tsecr0, 5_000);
    let server_nxt = syn_ack.seq.wrapping_add(1);
    let base = client_isn.wrapping_add(1);

    // Complete handshake.
    tcp.feed(&client_modern_seg(
        packet::tcp_flags::ACK,
        base,
        server_nxt,
        8_192,
        Some((5_010, server_ts0)),
        &[],
        &[],
    ))
    .await;
    let (mut stream, _, _) = tcp.accept().await.expect("accepted connection");

    // Feed OOO block A: [base+200 .. base+300]
    tcp.feed(&client_modern_seg(
        packet::tcp_flags::ACK,
        base + 200,
        server_nxt,
        8_192,
        Some((5_020, server_ts0)),
        &[],
        &[0xAA; 100],
    ))
    .await;
    let ack1_raw = rx.recv().await.unwrap();
    let ack1_opts = packet::tcp_options(&ack1_raw);
    assert_eq!(packet::parse_tcp(&ack1_raw).unwrap().ack, base);
    assert_eq!(ack1_opts.sack_blocks(), &[(base + 200, base + 300)]);
    // RFC 7323 §4.3: OOO segment must NOT advance TS.Recent past 5_010.
    assert_eq!(ack1_opts.timestamps.unwrap().1, 5_010);

    // Feed OOO block B: [base+500 .. base+600] -> RFC 2018 §4 requires block B FIRST!
    tcp.feed(&client_modern_seg(
        packet::tcp_flags::ACK,
        base + 500,
        server_nxt,
        8_192,
        Some((5_030, server_ts0)),
        &[],
        &[0xBB; 100],
    ))
    .await;
    let ack2_raw = rx.recv().await.unwrap();
    let ack2_opts = packet::tcp_options(&ack2_raw);
    assert_eq!(
        ack2_opts.sack_blocks(),
        &[(base + 500, base + 600), (base + 200, base + 300)]
    );

    // Fill the gaps [0..200] and [300..500] and verify cumulative ACK clears SACK blocks.
    tcp.feed(&client_modern_seg(
        packet::tcp_flags::ACK,
        base,
        server_nxt,
        8_192,
        Some((5_040, server_ts0)),
        &[],
        &[0x11; 200],
    ))
    .await;
    let ack3_raw = rx.recv().await.unwrap();
    assert_eq!(packet::parse_tcp(&ack3_raw).unwrap().ack, base + 300);
    assert_eq!(
        packet::tcp_options(&ack3_raw).sack_blocks(),
        &[(base + 500, base + 600)]
    );
    assert_eq!(packet::tcp_options(&ack3_raw).timestamps.unwrap().1, 5_040);

    tcp.feed(&client_modern_seg(
        packet::tcp_flags::ACK,
        base + 300,
        server_nxt,
        8_192,
        Some((5_050, server_ts0)),
        &[],
        &[0x22; 200],
    ))
    .await;
    let ack4_raw = rx.recv().await.unwrap();
    assert_eq!(packet::parse_tcp(&ack4_raw).unwrap().ack, base + 600);
    assert!(packet::tcp_options(&ack4_raw).sack_blocks().is_empty());

    let mut received = vec![0u8; 600];
    stream.read_exact(&mut received).await.unwrap();
    assert_eq!(&received[0..200], &[0x11; 200]);
    assert_eq!(&received[200..300], &[0xAA; 100]);
    assert_eq!(&received[300..500], &[0x22; 200]);
    assert_eq!(&received[500..600], &[0xBB; 100]);
}

#[tokio::test]
async fn sender_uses_sack_scoreboard_to_retransmit_multiple_holes_skipping_sacked_segments() {
    let (tx, mut rx) = mpsc::channel(64);
    let (tcp, _) = UserNetworkStack::new(tx, 1440).into_parts();
    let client_isn = 110_000u32;

    let syn = packet::build_tcp_spec(packet::TcpPacketSpec {
        source: CLIENT,
        destination: SERVER,
        source_port: CLIENT_PORT,
        destination_port: SERVER_PORT,
        sequence: client_isn,
        acknowledgment: 0,
        flags: packet::tcp_flags::SYN,
        window: 65_535,
        mss: Some(1380),
        window_scale: Some(2),
        sack_permitted: true,
        timestamps: Some((9_000, 0)),
        sack_blocks: &[],
        payload: &[],
    });
    tcp.feed(&syn).await;
    let syn_ack_raw = rx.recv().await.unwrap();
    let syn_ack = packet::parse_tcp(&syn_ack_raw).unwrap();
    let server_ts0 = packet::tcp_options(&syn_ack_raw).timestamps.unwrap().0;
    let server_nxt = syn_ack.seq.wrapping_add(1);
    let client_nxt = client_isn.wrapping_add(1);

    tcp.feed(&client_modern_seg(
        packet::tcp_flags::ACK,
        client_nxt,
        server_nxt,
        8_192,
        Some((9_010, server_ts0)),
        &[],
        &[],
    ))
    .await;
    let (mut stream, _, _) = tcp.accept().await.unwrap();

    // Server sends 6 segments S0..S5 (100 bytes each).
    let mut seqs = Vec::new();
    for idx in 0..6u8 {
        stream.write_all(&[idx; 100]).await.unwrap();
        let pkt = rx.recv().await.unwrap();
        let parsed = packet::parse_tcp(&pkt).unwrap();
        seqs.push(parsed.seq);
    }
    // Simulate S0 (seqs[0]) and S2 (seqs[2]) lost; client received S1, S3, S4, S5.
    let s1 = (seqs[1], seqs[1] + 100);
    let s3 = (seqs[3], seqs[3] + 100);
    let s4 = (seqs[4], seqs[4] + 100);
    let s5 = (seqs[5], seqs[5] + 100);

    // 3 dupACKs with SACK blocks for S1, S3, S4 -> S0 has 3 SACKed segments above it,
    // and once recovery starts S2 also has S3..S4 SACKed above it!
    for (ts, blocks) in [
        (9_020, vec![s1]),
        (9_021, vec![s3, s1]),
        (9_022, vec![(s3.0, s4.1), s1]),
        (9_023, vec![(s3.0, s5.1), s1]),
    ] {
        tcp.feed(&client_modern_seg(
            packet::tcp_flags::ACK,
            client_nxt,
            seqs[0],
            8_192,
            Some((ts, server_ts0)),
            &blocks,
            &[],
        ))
        .await;
    }

    // Both S0 and S2 must be selectively fast-retransmitted (<100ms, well before 250ms RTO),
    // and none of S1, S3, S4, S5 may be retransmitted!
    let mut retransmitted = Vec::new();
    for _ in 0..2 {
        let pkt = tokio::time::timeout(Duration::from_millis(120), rx.recv())
            .await
            .expect("SACK selective fast retransmit timed out")
            .expect("outbound open");
        let parsed = packet::parse_tcp(&pkt).unwrap();
        assert!(
            packet::tcp_timestamps(&pkt).is_some(),
            "retransmitted segment must preserve valid RFC 7323 Timestamps"
        );
        retransmitted.push(parsed.seq);
    }
    assert_eq!(retransmitted, vec![seqs[0], seqs[2]]);
    assert!(
        tokio::time::timeout(Duration::from_millis(60), rx.recv())
            .await
            .is_err(),
        "SACKed segments S1/S3/S4/S5 must not be spuriously retransmitted"
    );
}

#[tokio::test]
async fn paws_drops_stale_timestamp_segment_and_emits_challenge_ack() {
    let (tx, mut rx) = mpsc::channel(32);
    let (tcp, _) = UserNetworkStack::new(tx, 1440).into_parts();
    let client_isn = 120_000u32;

    let syn = packet::build_tcp_spec(packet::TcpPacketSpec {
        source: CLIENT,
        destination: SERVER,
        source_port: CLIENT_PORT,
        destination_port: SERVER_PORT,
        sequence: client_isn,
        acknowledgment: 0,
        flags: packet::tcp_flags::SYN,
        window: 65_535,
        mss: Some(1380),
        window_scale: None,
        sack_permitted: false,
        timestamps: Some((5_000, 0)),
        sack_blocks: &[],
        payload: &[],
    });
    tcp.feed(&syn).await;
    let syn_ack_raw = rx.recv().await.unwrap();
    let syn_ack = packet::parse_tcp(&syn_ack_raw).unwrap();
    let server_ts0 = packet::tcp_options(&syn_ack_raw).timestamps.unwrap().0;
    let server_nxt = syn_ack.seq.wrapping_add(1);
    let base = client_isn.wrapping_add(1);

    tcp.feed(&client_modern_seg(
        packet::tcp_flags::ACK,
        base,
        server_nxt,
        65_535,
        Some((5_010, server_ts0)),
        &[],
        &[],
    ))
    .await;
    let (mut stream, _, _) = tcp.accept().await.unwrap();

    // Valid segment advances TS.Recent to 5_020.
    tcp.feed(&client_modern_seg(
        packet::tcp_flags::PSH | packet::tcp_flags::ACK,
        base,
        server_nxt,
        65_535,
        Some((5_020, server_ts0)),
        &[],
        b"good",
    ))
    .await;
    let ack1 = rx.recv().await.unwrap();
    assert_eq!(packet::parse_tcp(&ack1).unwrap().ack, base + 4);
    assert_eq!(packet::tcp_timestamps(&ack1).unwrap().1, 5_020);

    // Stale segment with TSval 5_015 < 5_020 must be dropped by PAWS with challenge ACK.
    tcp.feed(&client_modern_seg(
        packet::tcp_flags::PSH | packet::tcp_flags::ACK,
        base + 4,
        server_nxt,
        65_535,
        Some((5_015, server_ts0)),
        &[],
        b"STAL",
    ))
    .await;
    let challenge = rx.recv().await.unwrap();
    assert_eq!(
        packet::parse_tcp(&challenge).unwrap().ack,
        base + 4,
        "PAWS must not advance rcv_nxt for stale TSval"
    );
    assert_eq!(packet::tcp_timestamps(&challenge).unwrap().1, 5_020);

    // Real segment at base+4 with fresh TSval 5_025 is delivered cleanly.
    tcp.feed(&client_modern_seg(
        packet::tcp_flags::PSH | packet::tcp_flags::ACK,
        base + 4,
        server_nxt,
        65_535,
        Some((5_025, server_ts0)),
        &[],
        b"next",
    ))
    .await;
    let ack2 = rx.recv().await.unwrap();
    assert_eq!(packet::parse_tcp(&ack2).unwrap().ack, base + 8);

    let mut received = [0u8; 8];
    stream.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"goodnext");
}

#[tokio::test]
async fn client_tcp_advertises_and_negotiates_sack_and_timestamps() {
    let (tx, mut rx) = mpsc::channel(64);
    let client = Arc::new(ClientTcpStack::new(vec![CLIENT], tx, 1440).unwrap());

    let connecting = {
        let client = client.clone();
        tokio::spawn(async move {
            client
                .connect(CLIENT, SocketAddr::new(SERVER, SERVER_PORT))
                .await
        })
    };
    let syn_raw = rx.recv().await.unwrap();
    let syn = packet::parse_tcp(&syn_raw).unwrap();
    let syn_opts = packet::tcp_options(&syn_raw);
    assert!(
        syn_opts.sack_permitted,
        "ClientTcpStack SYN must advertise SACK-Permitted"
    );
    assert_eq!(syn_opts.window_scale, Some(0));
    let (client_ts0, client_tsecr0) = syn_opts
        .timestamps
        .expect("ClientTcpStack SYN must advertise Timestamps");
    assert!(client_ts0 > 0);
    assert_eq!(client_tsecr0, 0);
    let local_port = syn.src.port;
    let client_nxt = syn.seq.wrapping_add(1);

    // Server echoes SACK-Permitted + Timestamps.
    let syn_ack = packet::build_tcp_spec(packet::TcpPacketSpec {
        source: SERVER,
        destination: CLIENT,
        source_port: SERVER_PORT,
        destination_port: local_port,
        sequence: 80_000,
        acknowledgment: client_nxt,
        flags: packet::tcp_flags::SYN | packet::tcp_flags::ACK,
        window: 65_535,
        mss: Some(1380),
        window_scale: Some(4),
        sack_permitted: true,
        timestamps: Some((77_000, client_ts0)),
        sack_blocks: &[],
        payload: &[],
    });
    client.feed(&syn_ack).await;
    let _stream = connecting.await.unwrap().unwrap();
    let hs_ack = rx.recv().await.unwrap();
    assert_eq!(packet::tcp_timestamps(&hs_ack).unwrap().1, 77_000);

    // Server sends an out-of-order segment -> ClientTcpStack dupACK must carry SACK block.
    let ooo = packet::build_tcp_spec(packet::TcpPacketSpec {
        source: SERVER,
        destination: CLIENT,
        source_port: SERVER_PORT,
        destination_port: local_port,
        sequence: 80_101,
        acknowledgment: client_nxt,
        flags: packet::tcp_flags::ACK,
        window: 4096,
        mss: None,
        window_scale: None,
        sack_permitted: false,
        timestamps: Some((77_010, client_ts0)),
        sack_blocks: &[],
        payload: b"outoforder",
    });
    client.feed(&ooo).await;
    let dup_ack = rx.recv().await.unwrap();
    assert_eq!(packet::parse_tcp(&dup_ack).unwrap().ack, 80_001);
    assert_eq!(
        packet::tcp_options(&dup_ack).sack_blocks(),
        &[(80_101, 80_111)]
    );
}

#[cfg(feature = "packet-memory")]
#[tokio::test]
async fn tun_rx_ack_and_fin_progress_across_60_saturated_transmit_rounds() {
    use zero_packet_memory::{PacketMemoryLimit, PacketMetadataLayout, PacketReturnTotals};
    use zero_stack::packet_output::{memory::PacketWireMemory, PacketSender};
    use zero_traits::{PacketBuffer, PacketDeriveError};

    // Tight shared transmit + metadata caps (no global cap relaxation):
    // 96 transmit frames / 128 KiB payload, 256 metadata allocs / 256 KiB.
    // A single 1440-byte MSS segment reserves ~33 frames (incl. PMTU fragment
    // envelope) so 2-3 inflight segments completely saturate the TX share.
    let root = Arc::new(
        PacketReturnTotals::new_with_metadata(
            PacketMemoryLimit {
                frames: 32,
                bytes: 64 * 1024,
            },
            PacketMemoryLimit {
                frames: 32,
                bytes: 512 * 1024,
            },
            PacketMemoryLimit {
                frames: 96,
                bytes: 128 * 1024,
            },
            PacketMetadataLayout::new(256, 256 * 1024),
        )
        .unwrap(),
    );
    let read_grant = root.native_grant(1500).unwrap();
    let view = read_grant.memory_view().unwrap();

    let (tx, mut rx) = mpsc::channel::<PacketBuffer>(32);
    let sender = PacketSender::from(tx)
        .with_packet_memory_view(view.clone(), PacketWireMemory::Native)
        .unwrap();
    let (tcp, _) = UserNetworkStack::new_with_packet_output(sender, 1440).into_parts();

    // Exact replica of tun/source/driver.rs + driver/admission.rs RX admission:
    // NativeReadGrant::try_buffer -> into_packet -> prepare_transmit(0, 0).
    let admit_tun_rx = |raw: &[u8]| -> Result<PacketBuffer, PacketDeriveError> {
        let mut buf = read_grant
            .try_buffer()
            .map_err(|_| PacketDeriveError::Busy)?;
        buf.as_mut_bytes()[..raw.len()].copy_from_slice(raw);
        let mut pkt = buf.into_packet(raw.len()).ok().unwrap();
        match pkt.prepare_transmit(0, 0) {
            Ok(()) => Ok(pkt),
            Err(PacketDeriveError::Busy) => Err(PacketDeriveError::Busy),
            Err(other) => Err(other),
        }
    };

    // 1. 3-way handshake through the TUN RX admission gate.
    let client_isn = 10_000_u32;
    let syn = admit_tun_rx(&client_seg(
        packet::tcp_flags::SYN,
        client_isn,
        0,
        65_535,
        &[],
    ))
    .expect("SYN must be admitted");
    tcp.feed(&syn).await;
    drop(syn);

    let syn_ack_buf = rx.recv().await.expect("SYN-ACK");
    let syn_ack = packet::parse_tcp(&syn_ack_buf).expect("parse SYN-ACK");
    let mut server_nxt = syn_ack.seq.wrapping_add(1);
    drop(syn_ack_buf);

    let hs_ack = admit_tun_rx(&client_seg(
        packet::tcp_flags::ACK,
        client_isn.wrapping_add(1),
        server_nxt,
        65_535,
        &[],
    ))
    .expect("handshake ACK must be admitted");
    tcp.feed(&hs_ack).await;
    drop(hs_ack);

    let (mut stream, _, _) = tcp.accept().await.expect("accepted TUN TCP stream");

    // 2. Drive continuous downstream TX across 60 rounds where TX
    // repeatedly saturates its full credit budget before the peer ACKs.
    let total_target_bytes = 60 * 16 * 1024;
    let writer = tokio::spawn(async move {
        let chunk = vec![0xAB_u8; 4096];
        let mut written = 0usize;
        while written < total_target_bytes {
            let remaining = total_target_bytes - written;
            let n = stream
                .write(&chunk[..remaining.min(chunk.len())])
                .await
                .expect("stream write");
            written += n;
        }
        stream
    });

    let mut total_received = 0usize;
    for second in 0..60_u64 {
        let round_target = ((second as usize) + 1) * 16 * 1024;
        while total_received < round_target {
            // Drain all currently queued TX packets from tun0 write side so
            // UserTcpStream's retransmission queue fills the shared credit pool.
            let mut got_data = false;
            for _ in 0..32 {
                tokio::task::yield_now().await;
                match rx.try_recv() {
                    Ok(pkt) => {
                        if let Some(seg) = packet::parse_tcp(&pkt) {
                            if !seg.payload.is_empty() && seg.seq == server_nxt {
                                server_nxt = server_nxt.wrapping_add(seg.payload.len() as u32);
                                total_received += seg.payload.len();
                                got_data = true;
                            }
                        }
                        drop(pkt);
                    }
                    Err(_) => {
                        if got_data {
                            break;
                        }
                    }
                }
            }
            if !got_data {
                let pkt = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                    .await
                    .unwrap_or_else(|_| {
                        panic!(
                            "TUN TX stalled waiting for next segment at round={second}, received={total_received}"
                        );
                    })
                    .expect("TX channel open");
                if let Some(seg) = packet::parse_tcp(&pkt) {
                    if !seg.payload.is_empty() && seg.seq == server_nxt {
                        server_nxt = server_nxt.wrapping_add(seg.payload.len() as u32);
                        total_received += seg.payload.len();
                    }
                }
                drop(pkt);
            }

            // Peer now sends ACK while TX has saturated its shared credit.
            // Without RX reserved credit, admit_tun_rx returns Busy -> deadlock!
            let ack_raw = client_seg(
                packet::tcp_flags::ACK,
                client_isn.wrapping_add(1),
                server_nxt,
                65_535,
                &[],
            );
            let ack_pkt = match admit_tun_rx(&ack_raw) {
                Ok(pkt) => pkt,
                Err(err) => {
                    panic!(
                        "RX ACK admission blocked ({err:?}) while TX filled shared credit: round={second}, received={total_received}, tx={:?}, meta={:?}",
                        root.transmit(),
                        root.driver_metadata()
                    );
                }
            };
            tcp.feed(&ack_pkt).await;
            drop(ack_pkt);
        }
    }

    let mut stream = tokio::time::timeout(Duration::from_secs(5), writer)
        .await
        .expect("writer finished without deadlock")
        .expect("writer task ok");
    assert_eq!(total_received, total_target_bytes);

    // 3. Peer sends FIN|ACK while shared pool is hot -> must be admitted and
    // answered with an ACK immediately (no FIN-WAIT-1 retrans:4!).
    let fin_raw = client_seg(
        packet::tcp_flags::FIN | packet::tcp_flags::ACK,
        client_isn.wrapping_add(1),
        server_nxt,
        65_535,
        &[],
    );
    let fin_pkt = admit_tun_rx(&fin_raw).expect("FIN|ACK must be admitted without stall");
    tcp.feed(&fin_pkt).await;
    drop(fin_pkt);

    let fin_ack_reply = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            let pkt = rx.recv().await.expect("TX open");
            if let Some(seg) = packet::parse_tcp(&pkt) {
                if seg.ack_flag && seg.ack == client_isn.wrapping_add(2) {
                    return seg.ack;
                }
            }
        }
    })
    .await
    .expect("UserTcpStack must ACK peer FIN promptly");
    assert_eq!(fin_ack_reply, client_isn.wrapping_add(2));

    let mut eof_buf = [0u8; 16];
    assert_eq!(stream.read(&mut eof_buf).await.unwrap(), 0);
    drop(stream);

    assert_eq!(
        root.transmit().limit.frames,
        96,
        "global transmit frame cap unchanged"
    );
    assert_eq!(
        root.transmit().limit.bytes,
        128 * 1024,
        "global transmit byte cap unchanged"
    );
}

#[cfg(feature = "packet-memory")]
#[tokio::test]
async fn tun_rx_ack_never_deadlocks_when_tx_saturates_metadata_allocations() {
    use zero_packet_memory::{PacketMemoryLimit, PacketMetadataLayout, PacketReturnTotals};
    use zero_traits::{PacketBuffer, PacketDeriveError};

    // Large transmit frame/byte cap, tight metadata allocation cap (128 allocs):
    // TX saturates metadata well before transmit frames/bytes, yet RX ACK
    // admission must still succeed via the bounded metadata RX reserve.
    let root = Arc::new(
        PacketReturnTotals::new_with_metadata(
            PacketMemoryLimit {
                frames: 32,
                bytes: 64 * 1024,
            },
            PacketMemoryLimit {
                frames: 32,
                bytes: 512 * 1024,
            },
            PacketMemoryLimit {
                frames: 512,
                bytes: 512 * 1024,
            },
            PacketMetadataLayout::new(128, 256 * 1024),
        )
        .unwrap(),
    );
    let read_grant = root.native_grant(1500).unwrap();
    let view = read_grant.memory_view().unwrap();

    // Fill TX metadata allocations until TX hits Busy.
    let mut tx_held = Vec::new();
    loop {
        match view.transmit_packet(128, 0, 0) {
            Ok(pkt) => tx_held.push(pkt),
            Err(zero_packet_memory::PacketMemoryError::Busy) => break,
            Err(other) => panic!("unexpected TX allocation error: {other:?}"),
        }
    }
    assert!(
        !tx_held.is_empty(),
        "TX should allocate up to its ordinary metadata share"
    );
    let meta_after_tx = root.driver_metadata();
    assert!(
        meta_after_tx.occupied.allocations() <= 128 - 4,
        "TX must leave control metadata headroom for RX: {meta_after_tx:?}"
    );

    // Native RX admission (prepare_transmit(0, 0)) must succeed immediately
    // even while TX is completely blocked on metadata Busy!
    let mut rx_buf = read_grant.try_buffer().expect("native read slot available");
    rx_buf.as_mut_bytes()[..40].fill(0x45);
    let mut rx_pkt: PacketBuffer = rx_buf.into_packet(40).ok().unwrap();
    assert_eq!(
        rx_pkt.prepare_transmit(0, 0),
        Ok(()),
        "RX admission must succeed while TX is metadata-saturated"
    );
    assert!(
        root.driver_metadata().occupied.allocations() <= 128,
        "total metadata must never exceed global cap"
    );
    drop(rx_pkt);
    drop(tx_held);
    assert_eq!(
        view.transmit_packet(128, 0, 0).map(|_| ()),
        Ok(()),
        "TX resumes cleanly after release"
    );
    let _ = PacketDeriveError::Busy;
}
