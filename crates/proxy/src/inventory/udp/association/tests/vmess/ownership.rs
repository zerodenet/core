use super::*;
#[tokio::test]
async fn ordinary_vmess_datagram_retains_original_control_until_actual_peer_eof() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = proxy(
        listener.local_addr().unwrap().port(),
        serde_json::json!({"final":{"type":"route","outbound":"node"}}),
        "aes-128-gcm",
    )
    .await;
    let (eof_tx, eof_rx) = tokio::sync::oneshot::channel();
    let (pending, read_pending) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let profile = vmess::inbound::VmessInboundProfile::from_config_users([(
            ID.into(),
            "aes-128-gcm".into(),
            None::<String>,
            None,
            None,
            None,
            None,
            None,
        )])
        .unwrap();
        let (_, mut stream) = profile
            .accept_request_stream(
                vmess::inbound::VmessInbound,
                zero_platform_tokio::TokioSocket::new(stream),
            )
            .await
            .unwrap();
        let len = stream.read_u16().await.unwrap();
        let mut body = vec![0; len as usize];
        stream.read_exact(&mut body).await.unwrap();
        stream.write_u16(len).await.unwrap();
        stream.write_all(&body).await.unwrap();
        stream.flush().await.unwrap();
        let mut byte = [0];
        {
            let read = stream.read(&mut byte);
            tokio::pin!(read);
            std::future::poll_fn(|cx| {
                assert!(std::future::Future::poll(read.as_mut(), cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            pending.send(()).unwrap();
            assert_eq!(read.await.unwrap(), 0);
        }
        eof_tx.send(()).unwrap();
        release_rx.await.unwrap();
        stream.shutdown().await.unwrap();
    });
    let mut flow = super::grpc::flow::open(proxy.clone(), 1, b"probe").await;
    read_pending.await.unwrap();
    let originals = capture_native_originals(&proxy);
    assert_eq!(originals.len(), 1);
    let retired = proxy.tcp_runtime_services().execution().retired_datagrams();
    flow.retire().await;
    let incomplete = retired
        .wait_closed(Instant::now() + Duration::from_millis(30))
        .await
        .unwrap();
    assert!(
        !incomplete.is_complete(),
        "returned business views cannot close the original while its real Source/RX still retains it"
    );
    assert!(originals.iter().all(|original| original.closed().is_none()));
    let closed = tokio::spawn(flow.finish_all());
    // The first wait_closed started global shutdown. Only the global waiter
    // can now drive the retained controller while the Source returns its RX.
    let (report, ()) = tokio::join!(
        retired.wait_closed(Instant::now() + Duration::from_secs(3)),
        async {
            timeout(Duration::from_secs(3), eof_rx)
                .await
                .unwrap()
                .unwrap();
            release_tx.send(()).unwrap();
        }
    );
    let report = report.unwrap();
    assert!(report.is_complete(), "{report:?}");
    closed.await.unwrap();
    server.await.unwrap();
    confirm_native_retirement(&proxy, &originals).await;
}
