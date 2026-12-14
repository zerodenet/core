use std::hint::black_box;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use vmess::inbound::{VmessInbound, VmessInboundProfile};
use vmess::outbound::PreparedVmessOutboundRequestBundle;
use vmess::VmessCipher;
use zero_core::{Address, Network, ProtocolType, Session};
use zero_traits::AsyncSocket;

const CHUNK_SIZE: usize = 16 * 1024;
const TOTAL_BYTES: usize = 64 * 1024 * 1024;

struct BenchSocket(DuplexStream);

impl AsyncSocket for BenchSocket {
    type Error = io::Error;

    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        AsyncReadExt::read(&mut self.0, buf).await
    }

    async fn write_all(&mut self, buf: &[u8]) -> Result<(), Self::Error> {
        AsyncWriteExt::write_all(&mut self.0, buf).await?;
        AsyncWriteExt::flush(&mut self.0).await
    }

    async fn shutdown(&mut self) -> Result<(), Self::Error> {
        AsyncWriteExt::shutdown(&mut self.0).await
    }
}

impl AsyncRead for BenchSocket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for BenchSocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

async fn bench_vmess_cipher(label: &str, cipher: VmessCipher) {
    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let target_session = Session::new(
        0,
        Address::Domain("bench.example".to_owned()),
        443,
        Network::Tcp,
        ProtocolType::new("vmess"),
    );

    let server_handle = tokio::spawn(async move {
        let profile = VmessInboundProfile::from_config_users([(
            "11111111-2222-3333-4444-555555555555".to_owned(),
            cipher.name().to_owned(),
            None::<String>,
            None::<u64>,
            None::<u64>,
            None::<u32>,
            None::<u64>,
            None::<u64>,
        )])
        .expect("server profile");
        let (_accepted, mut stream) = profile
            .accept_tcp_stream(VmessInbound, BenchSocket(server_io))
            .await
            .expect("server accept");
        let mut read_buf = vec![0_u8; CHUNK_SIZE];
        let mut received = 0usize;
        while received < TOTAL_BYTES {
            let n = stream.read(&mut read_buf).await.expect("server read");
            assert!(n > 0, "unexpected eof at {received}");
            received += n;
        }
    });

    let request = PreparedVmessOutboundRequestBundle::from_config(
        "11111111-2222-3333-4444-555555555555",
        cipher.name(),
        None,
    )
    .expect("vmess request");
    let (mut client, _) = request
        .establish_tcp_outbound_stream(BenchSocket(client_io), &target_session)
        .await
        .expect("client handshake");

    let payload = vec![0xA5_u8; CHUNK_SIZE];
    let chunks = TOTAL_BYTES / CHUNK_SIZE;
    let start = Instant::now();
    for _ in 0..chunks {
        client.write_all(black_box(&payload)).await.expect("write");
    }
    client.flush().await.expect("flush");
    server_handle.await.expect("server join");
    let elapsed = start.elapsed();
    print_result(label, TOTAL_BYTES, chunks, elapsed);
}

fn print_result(name: &str, bytes: usize, chunks: usize, elapsed: Duration) {
    let secs = elapsed.as_secs_f64();
    let gib_s = (bytes as f64) / (1024.0 * 1024.0 * 1024.0) / secs;
    let ns_per_chunk = elapsed.as_nanos() as f64 / chunks as f64;
    println!("{name:<36} | {gib_s:6.3} GiB/s | {ns_per_chunk:8.1} ns/chunk | total {secs:.3}s");
}

fn main() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio rt");

    rt.block_on(async {
        println!("VMess TCP AEAD stream roundtrip ({TOTAL_BYTES} bytes, {CHUNK_SIZE}B chunks):");
        bench_vmess_cipher("vmess-aes-128-gcm", VmessCipher::Aes128Gcm).await;
        bench_vmess_cipher("vmess-chacha20-poly1305", VmessCipher::Chacha20Poly1305).await;
    });
}
