use super::*;
use tokio::io::DuplexStream;

async fn head(stream: &mut DuplexStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        bytes.push(stream.read_u8().await.unwrap());
    }
    bytes
}

const HEAD: &[u8] = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n";

fn request() -> OutboundProbeRequest {
    OutboundProbeRequest::parse("http://localhost/generate_204").unwrap()
}

#[test]
fn reusable_request_only_replaces_the_connection_header() {
    let request = request();
    assert_eq!(
        keep_alive(&request),
        "HEAD /generate_204 HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n"
    );
    assert!(request.request.ends_with("Connection: close\r\n\r\n"));
}

#[tokio::test]
async fn interim_heads_need_a_final_response_in_both_modes() {
    type Fixture = (&'static [&'static [u8]], Option<io::ErrorKind>);
    const FIXTURES: [Fixture; 4] = [
        (
            &[
                b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r",
                b"\nHTTP/1.1 2",
                b"04 No Content\r\nConnection: close\r\n\r\n",
            ],
            None,
        ),
        (
            &[b"HTTP/1.1 100 Continue\r\n\r\n"],
            Some(io::ErrorKind::UnexpectedEof),
        ),
        (
            &[b"HTTP/1.1 103 Early Hints\r\n\r\n"],
            Some(io::ErrorKind::UnexpectedEof),
        ),
        (
            &[b"HTTP/1.1 20X Invalid\r\n\r\n"],
            Some(io::ErrorKind::InvalidData),
        ),
    ];
    for mode in [LatencyTestMode::EndToEnd, LatencyTestMode::Unified] {
        for (replies, expected) in FIXTURES {
            let (mut client, mut peer) = tokio::io::duplex(23);
            let server = tokio::spawn(async move {
                head(&mut peer).await;
                for reply in replies {
                    peer.write_all(reply).await.unwrap();
                }
            });
            let result = exchange(
                &mut client,
                &request(),
                mode,
                Instant::now(),
                tokio::time::Instant::now() + Duration::from_secs(3),
            )
            .await;
            assert_eq!(result.as_ref().err().map(io::Error::kind), expected);
            server.await.unwrap();
        }
    }
}

#[tokio::test]
async fn interim_responses_share_the_original_count_and_head_budget() {
    let interim = b"HTTP/1.1 103 Early Hints\r\n\r\n";
    let mut flood = interim.repeat(MAX_INTERIM_RESPONSES + 1);
    flood.extend_from_slice(HEAD);
    let result = read_status(&mut flood.as_slice(), Instant::now()).await;
    assert_eq!(result.err().unwrap().kind(), io::ErrorKind::InvalidData);

    let mut head = b"HTTP/1.1 103 Early Hints\r\nLink: ".to_vec();
    head.resize(MAX_HEAD_BYTES - 64, b'a');
    head.extend_from_slice(b"\r\n\r\nHTTP/1.1 204 No Content\r\nX-Padding: ");
    head.extend_from_slice(&[b'a'; 64]);
    head.extend_from_slice(b"\r\n\r\n");
    let mut stream = head.as_slice();
    let final_status = read_status(&mut stream, Instant::now()).await.unwrap();
    assert!(!can_reuse(&mut stream, final_status).await.unwrap());
}

#[tokio::test]
async fn unified_head_reuses_same_tunnel_after_fragmented_headers() {
    let (mut client, mut peer) = tokio::io::duplex(1024);
    let server = tokio::spawn(async move {
        assert!(head(&mut peer)
            .await
            .ends_with(b"Connection: keep-alive\r\n\r\n"));
        let delay = Duration::from_millis(30);
        tokio::time::sleep(delay).await;
        peer.write_all(b"HTTP/1.1 204 No Content\r\nContent-Len")
            .await
            .unwrap();
        tokio::task::yield_now().await;
        peer.write_all(b"gth: 0\r\n\r\n").await.unwrap();
        assert!(head(&mut peer)
            .await
            .ends_with(b"Connection: close\r\n\r\n"));
        peer.write_all(HEAD).await.unwrap();
    });
    let (cold, warm) = exchange(
        &mut client,
        &request(),
        LatencyTestMode::Unified,
        Instant::now(),
        tokio::time::Instant::now() + Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert!(cold >= 30);
    assert!(warm.is_some());
    server.await.unwrap();
}

#[tokio::test]
async fn unified_head_keeps_cold_sample_for_nonpersistent_responses() {
    for response in [
        &b"HTTP/1.1 204 No Content\r\nConnection: Keep-Alive,  CLOSE\r\n\r\n"[..],
        b"HTTP/1.0 204 No Content\r\n\r\n",
        b"HTTP/1.1 204 No Content\r\n\r\nunexpected body",
    ] {
        let (mut client, mut peer) = tokio::io::duplex(1024);
        let server = tokio::spawn(async move {
            assert!(head(&mut peer)
                .await
                .ends_with(b"Connection: keep-alive\r\n\r\n"));
            peer.write_all(response).await.unwrap();
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0, "no second request");
        });
        assert_eq!(
            exchange(
                &mut client,
                &request(),
                LatencyTestMode::Unified,
                Instant::now(),
                tokio::time::Instant::now() + Duration::from_secs(3),
            )
            .await
            .unwrap()
            .1,
            None
        );
        drop(client);
        server.await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn optional_warm_exchange_timeout_keeps_successful_cold_sample() {
    let (mut client, mut peer) = tokio::io::duplex(1024);
    let (sent, received) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        head(&mut peer).await;
        peer.write_all(HEAD).await.unwrap();
        assert!(head(&mut peer)
            .await
            .ends_with(b"Connection: close\r\n\r\n"));
        sent.send(()).unwrap();
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    });
    let started = tokio::time::Instant::now();
    {
        let req = request();
        let probe = exchange(
            &mut client,
            &req,
            LatencyTestMode::Unified,
            Instant::now(),
            started + Duration::from_secs(5),
        );
        tokio::pin!(probe);
        tokio::select! {
            result = &mut probe => panic!("warm response is still pending: {result:?}"),
            result = received => result.unwrap(),
        }
        tokio::time::advance(WARM_BUDGET).await;
        assert_eq!(probe.await.unwrap().1, None);
    }
    drop(client);
    server.await.unwrap();
}
