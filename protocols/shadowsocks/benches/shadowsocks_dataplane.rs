use std::hint::black_box;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use shadowsocks::{
    derive_download_key, derive_session_key, CipherKind, ShadowsocksAeadStream,
    ShadowsocksOutboundSession,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};

const CHUNK_SIZE: usize = 16 * 1024;
const TOTAL_BYTES: usize = 64 * 1024 * 1024;

struct BenchStream(DuplexStream);

impl AsyncRead for BenchStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for BenchStream {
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

async fn bench_stream_cipher(label: &str, cipher: CipherKind, password: &[u8]) {
    let salt_len = cipher.salt_len();
    let req_salt = vec![0x42_u8; salt_len];
    let resp_salt = vec![0x24_u8; salt_len];
    let upload_key = derive_session_key(cipher, password, &req_salt).expect("upload_key");
    let download_key = derive_download_key(cipher, password, &resp_salt).expect("download_key");
    let is_2022 = cipher.is_blake3();

    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let session = ShadowsocksOutboundSession {
        cipher,
        session_key: upload_key.clone(),
        next_upload_nonce: 0,
        legacy: None,
        request_salt: req_salt.clone(),
    };
    let mut client =
        ShadowsocksAeadStream::outbound(BenchStream(client_io), session, password.to_vec());
    let mut server = ShadowsocksAeadStream::inbound(
        BenchStream(server_io),
        cipher,
        upload_key,
        0,
        download_key,
        resp_salt,
        Vec::new(),
        is_2022,
        req_salt,
    );

    let payload = vec![0x5A_u8; CHUNK_SIZE];
    let chunks = TOTAL_BYTES / CHUNK_SIZE;

    let start = Instant::now();
    let writer = tokio::spawn(async move {
        for _ in 0..chunks {
            client.write_all(black_box(&payload)).await.expect("write");
        }
        client.flush().await.expect("flush");
        client.shutdown().await.expect("shutdown");
    });

    let mut read_buf = vec![0_u8; CHUNK_SIZE];
    let mut received = 0usize;
    while received < TOTAL_BYTES {
        let n = server.read(&mut read_buf).await.expect("read");
        assert!(n > 0, "unexpected eof at {received}");
        received += n;
    }
    writer.await.expect("writer join");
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

    let key16 = base64_key(16);
    let key32 = base64_key(32);

    rt.block_on(async {
        println!(
            "Shadowsocks TCP AEAD stream roundtrip ({TOTAL_BYTES} bytes, {CHUNK_SIZE}B chunks):"
        );
        bench_stream_cipher(
            "ss-aes-128-gcm",
            CipherKind::Aes128Gcm,
            b"benchmark-password",
        )
        .await;
        bench_stream_cipher(
            "ss-aes-256-gcm",
            CipherKind::Aes256Gcm,
            b"benchmark-password",
        )
        .await;
        bench_stream_cipher(
            "ss-chacha20-ietf-poly1305",
            CipherKind::Chacha20Poly1305,
            b"benchmark-password",
        )
        .await;
        bench_stream_cipher(
            "ss-2022-blake3-aes-128-gcm",
            CipherKind::Blake3Aes128Gcm,
            key16.as_bytes(),
        )
        .await;
        bench_stream_cipher(
            "ss-2022-blake3-chacha20-poly1305",
            CipherKind::Blake3Chacha20Poly1305,
            key32.as_bytes(),
        )
        .await;
    });
}

fn base64_key(len: usize) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(vec![0x77_u8; len])
}
