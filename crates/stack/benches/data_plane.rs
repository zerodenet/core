use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use zero_stack::packet::{
    advance_ip_hop, checksum, parse_tcp, parse_udp, update_tcp_timestamps, TcpPacketSpec,
    UdpPacketSpec,
};

const ROUNDS: usize = 250_000;
const PAYLOAD_LEN: usize = 1400;

fn main() {
    let payload: Vec<u8> = (0..PAYLOAD_LEN).map(|i| (i * 31 + 7) as u8).collect();

    // 1. Raw RFC 1071 checksum over 1400-byte MTU-sized buffer.
    let csum_time = measure(|| {
        black_box(checksum(black_box(&payload)));
    });
    print_throughput("checksum_1400B", csum_time, PAYLOAD_LEN);

    // 2. Build IPv4 TCP packet (1400B payload + 20B IP + 20B TCP).
    let tcp4_spec = TcpPacketSpec {
        source: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        destination: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
        source_port: 44321,
        destination_port: 443,
        sequence: 0x1122_3344,
        acknowledgment: 0x5566_7788,
        flags: 0x18,
        window: 65535,
        mss: None,
        window_scale: None,
        sack_permitted: false,
        timestamps: None,
        sack_blocks: &[],
        payload: &payload,
    };
    let mut tcp4_buf = vec![0_u8; tcp4_spec.length().unwrap()];
    let tcp4_build_time = measure(|| {
        tcp4_spec.write_into(black_box(&mut tcp4_buf)).unwrap();
        black_box(tcp4_buf[0]);
    });
    print_throughput("build_tcp_v4_1400B", tcp4_build_time, tcp4_buf.len());

    // 3. Parse IPv4 TCP packet.
    let tcp4_parse_time = measure(|| {
        black_box(parse_tcp(black_box(&tcp4_buf)).unwrap().payload.len());
    });
    print_throughput("parse_tcp_v4_1400B", tcp4_parse_time, tcp4_buf.len());

    // 4. Build IPv6 UDP packet (1400B payload + 40B IP + 8B UDP).
    let udp6_spec = UdpPacketSpec {
        source: IpAddr::V6("2001:db8::2".parse::<Ipv6Addr>().unwrap()),
        destination: IpAddr::V6("2001:db8::10".parse::<Ipv6Addr>().unwrap()),
        source_port: 51820,
        destination_port: 443,
        payload: &payload,
    };
    let mut udp6_buf = vec![0_u8; udp6_spec.length().unwrap()];
    let udp6_build_time = measure(|| {
        udp6_spec.write_into(black_box(&mut udp6_buf)).unwrap();
        black_box(udp6_buf[0]);
    });
    print_throughput("build_udp_v6_1400B", udp6_build_time, udp6_buf.len());

    // 5. Parse IPv6 UDP packet.
    let udp6_parse_time = measure(|| {
        black_box(parse_udp(black_box(&udp6_buf)).unwrap().payload.len());
    });
    print_throughput("parse_udp_v6_1400B", udp6_parse_time, udp6_buf.len());

    // 6. IPv4 L3 forward hop decrement (checksum verify + TTL update).
    let hop_template = tcp4_buf.clone();
    let mut hop_buf = hop_template.clone();
    let hop_time = measure(|| {
        hop_buf[8] = hop_template[8];
        hop_buf[10] = hop_template[10];
        hop_buf[11] = hop_template[11];
        black_box(advance_ip_hop(black_box(&mut hop_buf)));
    });
    print_latency("advance_ip_hop_v4", hop_time);

    // 7. TCP timestamp option update on 1400B IPv4 segment (O(1) RFC 1624 update).
    let mut ts_spec = tcp4_spec;
    ts_spec.timestamps = Some((1000, 2000));
    let mut ts_buf = vec![0_u8; ts_spec.length().unwrap()];
    ts_spec.write_into(&mut ts_buf).unwrap();
    let mut ts_tick = 2000_u32;
    let ts_time = measure(|| {
        ts_tick = ts_tick.wrapping_add(1);
        black_box(update_tcp_timestamps(
            black_box(&mut ts_buf),
            ts_tick,
            ts_tick.wrapping_sub(50),
        ));
    });
    print_latency("update_tcp_ts_1400B", ts_time);
}

fn measure(mut op: impl FnMut()) -> Duration {
    for _ in 0..10_000 {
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

fn print_latency(name: &str, elapsed: Duration) {
    let ns_per_op = elapsed.as_nanos() as f64 / ROUNDS as f64;
    println!("{name:<22} {ns_per_op:>8.1} ns/op");
}
