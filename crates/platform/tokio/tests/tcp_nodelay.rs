use tokio::net::TcpListener;
use zero_platform_tokio::TokioSocket;

#[tokio::test]
async fn outbound_tcp_connections_enable_nodelay() {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind listener");
    let address = listener.local_addr().expect("listener address");
    let accept = tokio::spawn(async move { listener.accept().await.expect("accept connection") });

    let socket = TokioSocket::connect_addr(address)
        .await
        .expect("connect socket")
        .into_inner()
        .unwrap();

    assert!(socket.nodelay().expect("read TCP_NODELAY"));
    accept.await.expect("accept task");
}

#[tokio::test]
async fn hostname_tcp_connections_enable_nodelay() {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind listener");
    let address = listener.local_addr().expect("listener address");
    let accept = tokio::spawn(async move { listener.accept().await.expect("accept connection") });

    let socket = TokioSocket::connect(&address.to_string())
        .await
        .expect("connect socket")
        .into_inner()
        .unwrap();

    assert!(socket.nodelay().expect("read TCP_NODELAY"));
    accept.await.expect("accept task");
}

#[tokio::test]
async fn tokio_listener_survives_immediate_peer_reset_and_continues_accepting() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use zero_platform_tokio::TokioListener;

    let listener = TokioListener::bind("127.0.0.1:0")
        .await
        .expect("bind TokioListener");
    let address = listener.local_addr().expect("listener address");

    // Blast several connections that immediately abort with RST (SO_LINGER=0)
    // before the server calls accept + TCP_NODELAY.
    for _ in 0..8 {
        if let Ok(stream) = std::net::TcpStream::connect(address) {
            let sock = socket2::Socket::from(stream);
            let _ = sock.set_linger(Some(std::time::Duration::ZERO));
            drop(sock);
        }
    }

    // Spawn a healthy client after the RST burst and verify the listener
    // remains completely healthy and serves subsequent connections.
    let client = tokio::spawn(async move {
        let mut conn = tokio::net::TcpStream::connect(address)
            .await
            .expect("healthy connect");
        conn.write_all(b"ping").await.expect("write ping");
        let mut buf = [0_u8; 4];
        conn.read_exact(&mut buf).await.expect("read pong");
        assert_eq!(&buf, b"pong");
    });

    let mut served = false;
    for _ in 0..16 {
        let (mut accepted, _) = listener.accept().await.expect("listener must not fail");
        let mut buf = [0_u8; 4];
        match accepted.read_exact(&mut buf).await {
            Ok(_) if &buf == b"ping" => {
                accepted.write_all(b"pong").await.expect("write pong");
                served = true;
                break;
            }
            Ok(_) | Err(_) => continue,
        }
    }
    assert!(served, "listener must serve healthy client after RST burst");
    client.await.expect("client task");
}
