use tailscale::http1::{http1_get, http1_post, http1_upgrade, Http1Error};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn http1_upgrade_preserves_corked_trailing_bytes() {
    let (client, mut server) = tokio::io::duplex(4096);

    let server_task = tokio::spawn(async move {
        let mut req_buf = vec![0u8; 512];
        let n = server
            .read(&mut req_buf)
            .await
            .expect("read upgrade request");
        let req_text = std::str::from_utf8(&req_buf[..n]).expect("utf8 request");
        assert!(req_text.starts_with("POST /ts2021 HTTP/1.1\r\n"));
        assert!(req_text.contains("Host: control.example\r\n"));
        assert!(req_text.contains("Upgrade: tailscale-control-protocol\r\n"));
        assert!(req_text.contains("Connection: upgrade\r\n"));
        assert!(req_text.contains("X-Tailscale-Handshake: dGVzdA==\r\n"));

        // Cork HTTP 101 response together with initial protocol payload in one write.
        let mut corked = Vec::new();
        corked.extend_from_slice(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: tailscale-control-protocol\r\nConnection: upgrade\r\nX-Test: ok\r\n\r\n",
        );
        corked.extend_from_slice(b"corked-frame-1");
        server.write_all(&corked).await.expect("write corked 101");
        server.write_all(b"|frame-2").await.expect("write trailing");
        server.flush().await.expect("flush server");

        let mut echo = [0u8; 4];
        server
            .read_exact(&mut echo)
            .await
            .expect("read client ping");
        assert_eq!(&echo, b"ping");
    });

    let (mut upgraded, headers) = http1_upgrade(
        client,
        "POST",
        "/ts2021",
        "control.example",
        "tailscale-control-protocol",
        &[("X-Tailscale-Handshake", "dGVzdA==")],
    )
    .await
    .expect("upgrade succeeds");

    assert!(headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("x-test") && v == "ok"));

    let mut payload = [0u8; 22];
    upgraded
        .read_exact(&mut payload)
        .await
        .expect("read corked+trailing");
    assert_eq!(&payload, b"corked-frame-1|frame-2");

    upgraded.write_all(b"ping").await.expect("write ping");
    upgraded.flush().await.expect("flush client");

    server_task.await.expect("server task");
}

#[tokio::test]
async fn http1_upgrade_rejects_status_mismatch() {
    let (client, mut server) = tokio::io::duplex(1024);
    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 256];
        let _ = server.read(&mut buf).await;
        server
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("write 400");
    });

    let err = http1_upgrade(
        client,
        "POST",
        "/ts2021",
        "control.example",
        "tailscale-control-protocol",
        &[],
    )
    .await
    .expect_err("400 must fail");

    assert!(matches!(err, Http1Error::UnexpectedStatus(400)));
    server_task.await.expect("server task");
}

#[tokio::test]
async fn http1_upgrade_rejects_upgrade_header_mismatch_and_missing_header() {
    for response in [
        &b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n"[..],
        &b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\n\r\n"[..],
    ] {
        let (client, mut server) = tokio::io::duplex(1024);
        let resp = response.to_vec();
        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            let _ = server.read(&mut buf).await;
            server.write_all(&resp).await.expect("write 101");
        });

        let err = http1_upgrade(
            client,
            "POST",
            "/ts2021",
            "control.example",
            "tailscale-control-protocol",
            &[],
        )
        .await
        .expect_err("mismatched upgrade header must fail");

        assert!(matches!(err, Http1Error::InvalidUpgrade));
        server_task.await.expect("server task");
    }
}

#[tokio::test]
async fn http1_get_content_length_chunked_and_eof() {
    // 1. Content-Length split across header read and body read.
    let (mut client, mut server) = tokio::io::duplex(2048);
    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 256];
        let n = server.read(&mut buf).await.expect("read GET");
        let text = std::str::from_utf8(&buf[..n]).expect("utf8");
        assert!(text.starts_with("GET /key?v=151 HTTP/1.1\r\n"));
        server
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello ")
            .await
            .expect("write part1");
        server.write_all(b"world").await.expect("write part2");
    });
    let (status, body) = http1_get(&mut client, "control.example", "/key?v=151", 1024)
        .await
        .expect("content-length GET");
    assert_eq!(status, 200);
    assert_eq!(body, b"hello world");
    server_task.await.expect("server task");

    // 2. Chunked transfer encoding with chunk extensions and trailer.
    let (mut client, mut server) = tokio::io::duplex(2048);
    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 256];
        let _ = server.read(&mut buf).await;
        server
            .write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nchunk\r\n6\r\n-bytes\r\n0\r\nX-Trailer: done\r\n\r\n",
            )
            .await
            .expect("write chunked");
    });
    let (status, body) = http1_get(&mut client, "control.example", "/key?v=151", 1024)
        .await
        .expect("chunked GET");
    assert_eq!(status, 200);
    assert_eq!(body, b"chunk-bytes");
    server_task.await.expect("server task");

    // 3. EOF-delimited body (no Content-Length or Transfer-Encoding).
    let (mut client, mut server) = tokio::io::duplex(2048);
    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 256];
        let _ = server.read(&mut buf).await;
        server
            .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\neof-")
            .await
            .expect("write eof head");
        server
            .write_all(b"delimited")
            .await
            .expect("write eof tail");
        server.shutdown().await.expect("shutdown eof");
    });
    let (status, body) = http1_get(&mut client, "control.example", "/key?v=151", 1024)
        .await
        .expect("eof GET");
    assert_eq!(status, 200);
    assert_eq!(body, b"eof-delimited");
    server_task.await.expect("server task");
}

#[tokio::test]
async fn http1_get_enforces_body_too_large() {
    let cases: [&[u8]; 3] = [
        b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\n0123456789abcdef",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\na\r\n0123456789\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n0123456789abcdef",
    ];

    for payload in cases {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let resp = payload.to_vec();
        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            let _ = server.read(&mut buf).await;
            let _ = server.write_all(&resp).await;
            let _ = server.shutdown().await;
        });

        let err = http1_get(&mut client, "control.example", "/key?v=151", 8)
            .await
            .expect_err("oversized body must fail");
        assert!(matches!(err, Http1Error::BodyTooLarge));
        server_task.await.expect("server task");
    }
}

#[tokio::test]
async fn http1_post_sends_headers_and_body_and_reads_response() {
    let (mut client, mut server) = tokio::io::duplex(2048);
    let req_body = b"\x12\x34\x01\x00query-bytes".to_vec();
    let expected_body = req_body.clone();

    let server_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 256];
        let head_end;
        loop {
            let n = server.read(&mut tmp).await.expect("read POST");
            assert!(n > 0);
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                head_end = pos + 4;
                break;
            }
        }
        let head = std::str::from_utf8(&buf[..head_end]).expect("utf8 head");
        assert!(head.starts_with("POST /dns-query HTTP/1.1\r\n"));
        assert!(head.contains("Host: doh.example:8053\r\n"));
        assert!(head.contains("Content-Type: application/dns-message\r\n"));
        assert!(head.contains("Accept: application/dns-message\r\n"));
        assert!(head.contains(&format!("Content-Length: {}\r\n", expected_body.len())));

        let mut received_body = buf[head_end..].to_vec();
        while received_body.len() < expected_body.len() {
            let n = server.read(&mut tmp).await.expect("read body");
            assert!(n > 0);
            received_body.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(received_body, expected_body);

        server
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 5\r\n\r\nreply")
            .await
            .expect("write 200");
        server.flush().await.expect("flush");
    });

    let (status, body) = http1_post(
        &mut client,
        "doh.example:8053",
        "/dns-query",
        "application/dns-message",
        &[("Accept", "application/dns-message")],
        &req_body,
        1024,
    )
    .await
    .expect("http1_post succeeds");
    assert_eq!(status, 200);
    assert_eq!(body, b"reply");
    server_task.await.expect("server task");
}
