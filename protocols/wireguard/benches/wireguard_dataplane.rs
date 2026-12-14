use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use wireguard::runtime::{DynamicDevice, PeerConfig, TunnelAction};
use wireguard::validation::{IpNetwork, Key};

const ROUNDS: usize = 100_000;
const PAYLOAD_LEN: usize = 1400;

fn key_from_bytes(bytes: [u8; 32]) -> Key {
    Key::from_bytes(bytes)
}

fn make_ipv4_packet(total_len: usize) -> Vec<u8> {
    let mut pkt = vec![0_u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
    pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
    for (i, b) in pkt[20..].iter_mut().enumerate() {
        *b = ((i * 31 + 7) & 0xff) as u8;
    }
    pkt
}

fn main() {
    let priv_a = key_from_bytes([0x11; 32]);
    let priv_b = key_from_bytes([0x22; 32]);
    let mut dev_a = DynamicDevice::new(&priv_a, 1420).expect("dev_a");
    let mut dev_b = DynamicDevice::new(&priv_b, 1420).expect("dev_b");

    let pub_a = key_from_bytes(dev_a.public_key());
    let pub_b = key_from_bytes(dev_b.public_key());
    let any_v4 = IpNetwork::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).expect("0.0.0.0/0");

    dev_a
        .upsert_peer(
            PeerConfig {
                public_key: &pub_b,
                pre_shared_key: None,
                keepalive_secs: 0,
            },
            vec![any_v4],
        )
        .expect("upsert b");
    dev_b
        .upsert_peer(
            PeerConfig {
                public_key: &pub_a,
                pre_shared_key: None,
                keepalive_secs: 0,
            },
            vec![any_v4],
        )
        .expect("upsert a");

    // Complete real Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s handshake.
    let init = dev_a.initiate_handshake(pub_b.as_bytes()).expect("init");
    let TunnelAction::SendNetwork(init_pkt) = &init[0] else {
        panic!("expected SendNetwork handshake init");
    };
    let resp = dev_b.receive_datagram(None, init_pkt).expect("resp");
    let TunnelAction::SendNetwork(resp_pkt) = &resp.actions[0] else {
        panic!("expected SendNetwork handshake resp");
    };
    let confirm = dev_a.receive_datagram(None, resp_pkt).expect("confirm");
    if let Some(TunnelAction::SendNetwork(ka)) = confirm.actions.first() {
        let _ = dev_b.receive_datagram(None, ka).expect("confirm ka");
    }

    let inner = make_ipv4_packet(PAYLOAD_LEN);

    // 1. Encrypt-only benchmark (dev_a -> wire).
    let enc_time = measure(|| {
        let actions = dev_a
            .send_ip_packet(pub_b.as_bytes(), black_box(&inner))
            .expect("encrypt");
        black_box(actions.len());
    });
    print_throughput("wg_encrypt_1400B", enc_time, PAYLOAD_LEN);

    // 2. Full encrypt + decrypt roundtrip benchmark (dev_a -> wire -> dev_b).
    let rt_time = measure(|| {
        let actions = dev_a
            .send_ip_packet(pub_b.as_bytes(), black_box(&inner))
            .expect("encrypt");
        let TunnelAction::SendNetwork(wire) = &actions[0] else {
            panic!("expected wire data");
        };
        let rx = dev_b
            .receive_datagram(None, black_box(wire))
            .expect("decrypt");
        black_box(rx.actions.len());
    });
    print_throughput("wg_roundtrip_1400B", rt_time, PAYLOAD_LEN);
}

fn measure(mut op: impl FnMut()) -> Duration {
    for _ in 0..2_000 {
        op();
    }
    let start = Instant::now();
    for _ in 0..ROUNDS {
        op();
    }
    start.elapsed()
}

fn print_throughput(name: &str, elapsed: Duration, bytes_per_op: usize) {
    let ns_per_op = elapsed.as_nanos() as f64 / ROUNDS as f64;
    let total_bytes = (bytes_per_op as f64) * (ROUNDS as f64);
    let gib_per_sec = total_bytes / elapsed.as_secs_f64() / (1024.0 * 1024.0 * 1024.0);
    println!("{name:<22} {ns_per_op:>8.1} ns/op   {gib_per_sec:>6.2} GiB/s");
}
