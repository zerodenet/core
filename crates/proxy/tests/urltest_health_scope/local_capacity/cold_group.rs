use super::*;

#[tokio::test]
async fn startup_measures_mieru_members_while_an_unrelated_member_is_still_pending() {
    use mieru::inbound::{MieruInboundAcceptedSession, MieruInboundProfile};
    use std::sync::Arc;
    use zero_core::InboundRouteMultiplexer;
    use zero_platform_tokio::TcpRelayStream;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let users = (0..10)
        .map(|index| (format!("node-{index}"), format!("loopback-pass-{index}")))
        .collect::<Vec<_>>();
    let mut outbounds = users
        .iter()
        .map(|(tag, password)| {
            serde_json::json!({
                "tag": tag,
                "protocol": {
                    "type": "mieru", "transport": "tcp", "server": "127.0.0.1",
                    "port": port, "username": tag, "password": password
                }
            })
        })
        .collect::<Vec<_>>();
    outbounds.push(serde_json::json!({"tag": "slow-direct", "protocol": {"type": "direct"}}));
    outbounds.push(serde_json::json!({"tag": "fast-direct", "protocol": {"type": "direct"}}));
    let (first_users, later_users) = users.split_at(6);
    let mut tags = first_users
        .iter()
        .map(|(tag, _)| tag.as_str())
        .collect::<Vec<_>>();
    tags.extend(["slow-direct", "fast-direct"]);
    tags.extend(later_users.iter().map(|(tag, _)| tag.as_str()));
    let slow_target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_address = slow_target.local_addr().unwrap();
    let first_recheck = Arc::new(tokio::sync::Notify::new());
    let direct_responded = Arc::new(tokio::sync::Notify::new());
    let direct_server = tokio::spawn({
        let first_recheck = first_recheck.clone();
        let direct_responded = direct_responded.clone();
        async move {
            let (mut socket, _) = slow_target.accept().await.unwrap();
            let mut head = [0; 5];
            socket.read_exact(&mut head).await.unwrap();
            assert_eq!(&head, b"HEAD ");
            respond(&mut socket).await;
            direct_responded.notify_one();
            let (mut socket, _) = slow_target.accept().await.unwrap();
            socket.read_exact(&mut head).await.unwrap();
            assert_eq!(&head, b"HEAD ");
            first_recheck.notified().await;
            respond(&mut socket).await;
        }
    });
    let settings = serde_json::from_value(serde_json::json!({
        "runtime": { "mieru_max_carriers": 4 },
        "outbounds": outbounds,
        "outbound_groups": [{
            "tag": "auto", "type": "url_test", "outbounds": tags,
            "url": format!("http://{slow_address}/generate_204"), "interval_seconds": 3600
        }],
        "route": { "final": { "type": "direct" } }
    }))
    .unwrap();
    let server = tokio::spawn(async move {
        let profile = Arc::new(MieruInboundProfile::from_config(users));
        let first_wave = Arc::new(tokio::sync::Barrier::new(4));
        let mut connections = tokio::task::JoinSet::new();
        for index in 0..10 {
            let (socket, _) = listener.accept().await.unwrap();
            let profile = profile.clone();
            let first_wave = first_wave.clone();
            let first_recheck = first_recheck.clone();
            let direct_responded = direct_responded.clone();
            connections.spawn(async move {
                let connection = profile
                    .accept_multiplexer(TcpRelayStream::new(socket))
                    .await
                    .unwrap();
                let principal = connection.auth().unwrap().principal_key.as_deref().unwrap();
                let user = principal
                    .strip_prefix("node-")
                    .unwrap()
                    .parse::<usize>()
                    .unwrap();
                assert_eq!(
                    index < 6,
                    user < 6,
                    "later probes must yield to existing rechecks"
                );
                let incoming = connection.accept_next().await.unwrap().unwrap();
                let MieruInboundAcceptedSession::Tcp { mut stream, .. } =
                    connection.accept_route(incoming).await.unwrap()
                else {
                    panic!("URLTest must establish a TCP stream");
                };
                let mut head = [0; 5];
                stream.read_exact(&mut head).await.unwrap();
                assert_eq!(&head, b"HEAD ");
                if index < 4 {
                    if index == 0 {
                        direct_responded.notified().await;
                    }
                    first_wave.wait().await;
                    tokio::time::sleep(Duration::from_millis(150)).await;
                } else if index == 4 {
                    first_recheck.notify_one();
                }
                stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
                stream.flush().await.unwrap();
                // Keep the real underlay until this carrier is retired by
                // capacity reclamation or owner shutdown.
                let _ = connection.accept_next().await;
            });
        }
        while let Some(joined) = connections.join_next().await {
            joined.unwrap();
        }
    });

    let proxy = Proxy::new(settings).unwrap();
    let engine = proxy.engine().clone();
    let events = engine
        .subscribe(EventFilter {
            event_types: vec![event_type::POLICY_PROBE_COMPLETED.to_owned()],
            ..EventFilter::default()
        })
        .unwrap();
    let running = proxy.spawn();
    let completed = next_completion(&events).await;
    assert_eq!(completed.payload["trigger"], "startup");
    assert_eq!(
        completed.payload["terminal_status"], "succeeded",
        "{}",
        completed.payload
    );
    let members = completed.payload["members"].as_array().unwrap();
    assert_eq!(members.len(), 12);
    assert!(members.iter().all(|member| member["healthy"] == true));
    running.shutdown().await.unwrap();
    direct_server.await.unwrap();
    timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
}
