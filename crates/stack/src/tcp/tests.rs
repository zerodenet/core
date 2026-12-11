use std::net::{IpAddr, Ipv4Addr};

use tokio::sync::mpsc;
use zero_traits::TcpStack;

use super::*;
use crate::packet;

const CLIENT_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
const SERVER_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
const CLIENT_PORT: u16 = 54321;
const SERVER_PORT: u16 = 443;

/// Helper: create a stack and drain outbound packets.
fn new_stack() -> (UserTcpStack, mpsc::Receiver<Vec<u8>>) {
    let (out_tx, out_rx) = mpsc::channel(256);
    let stack = UserTcpStack::new(out_tx, 1500);
    (stack, out_rx)
}

/// Helper: drain all outbound packets and parse them as TCP.
fn drain_outbound(rx: &mut mpsc::Receiver<Vec<u8>>) -> Vec<ParsedTcp<'static>> {
    let mut results = Vec::new();
    while let Ok(pkt) = rx.try_recv() {
        if let Some(parsed) = packet::parse_tcp(&pkt) {
            // Safety: we only read the parsed fields, not the original buffer.
            // ParsedTcp borrows from the packet — extend its lifetime for tests.
            let owned = ParsedTcp {
                src: parsed.src,
                dst: parsed.dst,
                seq: parsed.seq,
                ack: parsed.ack,
                syn: parsed.syn,
                ack_flag: parsed.ack_flag,
                fin: parsed.fin,
                rst: parsed.rst,
                psh: parsed.psh,
                data_off: parsed.data_off,
                payload: Vec::leak(parsed.payload.to_vec()),
            };
            results.push(owned);
        }
    }
    results
}

/// Helper: build a client → server TCP packet.
fn client_packet(flags: u8, seq: u32, ack: u32, payload: &[u8]) -> Vec<u8> {
    if flags & tcp_flags::SYN != 0 && payload.is_empty() {
        return packet::build_tcp_with_mss(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            seq,
            ack,
            flags,
            1460,
        );
    }
    packet::build_tcp(
        CLIENT_IP,
        SERVER_IP,
        CLIENT_PORT,
        SERVER_PORT,
        seq,
        ack,
        flags,
        payload,
    )
}

#[tokio::test]
async fn half_open_count_matches_scan_across_mixed_operations() {
    use super::stack::WorkerConnections;

    let (stack, mut output) = new_stack();
    let mut random = 0x5142_9237_u32;
    for step in 0..1024 {
        random ^= random << 13;
        random ^= random >> 17;
        random ^= random << 5;
        let port = CLIENT_PORT + (random as u16 & 15);
        let key = (CLIENT_IP, port, SERVER_IP, SERVER_PORT);
        let state = stack.connections.lock().await.get(&key).map(|conn| {
            (
                conn.id,
                conn.rcv_nxt.load(Ordering::Relaxed),
                conn.snd_nxt.load(Ordering::Relaxed),
            )
        });
        let send = |flags, seq, ack| {
            packet::build_tcp(
                CLIENT_IP,
                SERVER_IP,
                port,
                SERVER_PORT,
                seq,
                ack,
                flags,
                &[],
            )
        };
        match (random >> 16) % 16 {
            0..=9 => stack.feed(&send(tcp_flags::SYN, random, 0)).await,
            10 if state.is_some() => {
                let (_, seq, ack) = state.unwrap();
                stack.feed(&send(tcp_flags::ACK, seq, ack)).await;
            }
            11 if state.is_some() => {
                let (_, seq, _) = state.unwrap();
                stack.feed(&send(tcp_flags::RST, seq, 0)).await;
            }
            12 if state.is_some() => {
                let (id, _, _) = state.unwrap();
                let mut table = stack.connections.lock().await;
                table.retire_if_current(&key, id.wrapping_add(1));
                assert!(table.contains_key(&key));
                table.retire_if_current(&key, id);
            }
            13 => stack.cleanup_idle(std::time::Duration::ZERO).await,
            _ => {}
        }
        while output.try_recv().is_ok() {}
        let table = stack.connections.lock().await;
        assert_eq!(
            table.half_open_count(),
            table
                .values()
                .filter(|conn| conn.state == TcpState::SynReceived)
                .count(),
            "step {step}",
        );
    }
}

#[tokio::test]
async fn handshake_syn_ack_established() {
    let (stack, mut rx) = new_stack();

    // 1. Client sends SYN.
    let syn = client_packet(tcp_flags::SYN, 1000, 0, &[]);
    stack.feed(&syn).await;

    // Expect SYN-ACK.
    let out = drain_outbound(&mut rx);
    assert_eq!(out.len(), 1);
    assert!(out[0].syn);
    assert!(out[0].ack_flag);
    assert!(!out[0].fin);
    assert_eq!(out[0].src.port, SERVER_PORT);
    assert_eq!(out[0].dst.port, CLIENT_PORT);

    // 2. Client sends ACK to complete handshake.
    let server_seq = out[0].seq;
    let client_ack = server_seq.wrapping_add(1);
    let ack = client_packet(tcp_flags::ACK, 1001, client_ack, &[]);
    stack.feed(&ack).await;

    // Connection should be available via accept.
    let conn = tokio::time::timeout(std::time::Duration::from_millis(100), stack.accept())
        .await
        .unwrap();
    assert!(conn.is_some());
    let (_stream, src, _dst) = conn.unwrap();
    assert_eq!(src.port, CLIENT_PORT);
}

#[tokio::test]
async fn data_transfer_bidirectional() {
    let (stack, mut rx) = new_stack();

    // Handshake.
    stack
        .feed(&client_packet(tcp_flags::SYN, 1000, 0, &[]))
        .await;
    let syn_ack = drain_outbound(&mut rx); // consume SYN-ACK
    let ack = client_packet(tcp_flags::ACK, 1001, syn_ack[0].seq + 1, &[]);
    stack.feed(&ack).await;

    // Accept the connection.
    let (stream, ..) = stack.accept().await.unwrap();

    // Client sends data.
    let data_pkt = client_packet(tcp_flags::PSH | tcp_flags::ACK, 1001, 0, b"hello");
    stack.feed(&data_pkt).await;

    // Read data from stream.
    use tokio::io::AsyncReadExt;
    let mut s = stream;
    let mut buf = [0u8; 32];
    let n = s.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"hello");

    // Verify ACK was sent back.
    let out = drain_outbound(&mut rx);
    assert!(out.iter().any(|p| p.ack_flag && !p.syn && !p.fin));
}

#[tokio::test]
async fn fin_from_client_transitions_to_close_wait() {
    let (stack, mut rx) = new_stack();

    // Handshake.
    stack
        .feed(&client_packet(tcp_flags::SYN, 1000, 0, &[]))
        .await;
    let syn_ack = drain_outbound(&mut rx);
    stack
        .feed(&client_packet(
            tcp_flags::ACK,
            1001,
            syn_ack[0].seq + 1,
            &[],
        ))
        .await;
    let _stream = stack.accept().await;

    // Client sends FIN.
    let fin = client_packet(tcp_flags::FIN | tcp_flags::ACK, 1001, 0, &[]);
    stack.feed(&fin).await;

    // Expect ACK of the FIN.
    let out = drain_outbound(&mut rx);
    assert!(
        out.iter().any(|p| p.ack_flag && !p.syn && !p.fin),
        "should ACK the FIN"
    );

    // Connection should be in CloseWait, not removed.
    let conns = stack.connections.lock().await;
    let key = (CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT);
    let conn = conns
        .get(&key)
        .expect("connection should exist in CloseWait");
    assert_eq!(conn.state, TcpState::CloseWait);

    // Retransmitted FIN should get another ACK.
    drop(conns);
    stack.feed(&fin).await;
    let out2 = drain_outbound(&mut rx);
    assert!(
        out2.iter().any(|p| p.ack_flag && !p.syn && !p.fin),
        "should re-ACK retransmitted FIN"
    );
}

#[tokio::test]
async fn rst_tears_down_immediately() {
    let (stack, mut rx) = new_stack();

    // Handshake.
    stack
        .feed(&client_packet(tcp_flags::SYN, 1000, 0, &[]))
        .await;
    let syn_ack = drain_outbound(&mut rx);
    stack
        .feed(&client_packet(
            tcp_flags::ACK,
            1001,
            syn_ack[0].seq + 1,
            &[],
        ))
        .await;
    let _stream = stack.accept().await;

    // Client sends RST.
    let rst = client_packet(tcp_flags::RST, 1001, 0, &[]);
    stack.feed(&rst).await;

    // No response should be sent for RST.
    let out = drain_outbound(&mut rx);
    assert!(out.is_empty(), "RST should not generate a response");

    // Connection should be gone.
    let conns = stack.connections.lock().await;
    let key = (CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT);
    assert!(conns.get(&key).is_none());
}

#[tokio::test]
async fn non_syn_ignored_when_no_connection() {
    let (stack, mut rx) = new_stack();

    // Send ACK without prior SYN — should be silently dropped.
    let ack = client_packet(tcp_flags::ACK, 1000, 0, b"stray");
    stack.feed(&ack).await;

    let out = drain_outbound(&mut rx);
    assert!(out.is_empty());
}
