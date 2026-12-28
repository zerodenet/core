//! Real SOCKS -> stateless HTTP CONNECT -> echo, through a Host reload.
use super::*;
use zero_api::{
    resource_usage::{ResourceKind, ResourceRow, ResourceUsage},
    QueryRequest, QueryService,
};

fn streams(handle: &ProxyHandle) -> Vec<ResourceRow> {
    let response = handle
        .query(QueryRequest::Diagnostics(Default::default()))
        .unwrap();
    let zero_api::QueryResponse::Diagnostics(body) = response else {
        unreachable!()
    };
    let usage: ResourceUsage = serde_json::from_value(body["resource_usage"].clone()).unwrap();
    assert!(!usage.truncated);
    usage
        .rows
        .into_iter()
        .filter(|row| row.kind == ResourceKind::Stream)
        .collect()
}

#[tokio::test]
async fn resource_usage_reload_replaces_the_stateless_generation_after_real_close() {
    timeout(Duration::from_secs(20), async {
        let remote = Proxy::new(RuntimeConfig::parse(r#"{
            "inbounds":[{"tag":"entry","listen":{"address":"127.0.0.1","port":0},"protocol":{"type":"http"}}],
            "route":{"final":{"type":"direct"}}
        }"#).unwrap()).unwrap();
        let serving = remote.clone().spawn();
        let upstream = ready(&remote).await;
        let address = *upstream.original_listener_address.get().unwrap();
        let mut config = RuntimeConfig::parse(&serde_json::json!({
            "runtime":{"native_stream_max_originals":1},
            "inbounds":[{"tag":"entry","listen":{"address":"127.0.0.1","port":0},"protocol":{"type":"socks5"}}],
            "outbounds":[{"tag":"upstream","protocol":{"type":"http","server":"127.0.0.1","port":address.port()}}],
            "route":{"final":{"type":"route","outbound":"upstream"}}
        }).to_string()).unwrap();
        let proxy = Proxy::new(config.clone()).unwrap();
        let running = proxy.clone().spawn();
        let handle = ProxyHandle::new(zero_engine::EngineHandle::new(proxy.engine().clone()), proxy.clone());
        let source = ready(&proxy).await;
        let address = *source.original_listener_address.get().unwrap();
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = echo.local_addr().unwrap();
        let (mut front, back) = tokio::join!(connect(address, target), echo.accept());
        let mut back = back.unwrap().0;
        live(&mut front, &mut back).await;
        let active = streams(&handle).into_iter().find(|row| row.current == 1).unwrap();
        assert_eq!((active.limit, active.peak, active.phases.unwrap().active_published), (1, 1, 1));
        front.shutdown().await.unwrap();
        back.shutdown().await.unwrap();
        assert_eq!(front.read(&mut [0]).await.unwrap(), 0);
        drop((front, back));
        loop {
            let row = streams(&handle).into_iter().find(|row| row.owner_id == active.owner_id).unwrap();
            if row.current == 0 && proxy.engine().active_sessions().is_empty() { break; }
            tokio::task::yield_now().await;
        }
        config.runtime.native_stream_max_originals = Some(2);
        handle.apply_runtime_config_and_wait(config, Duration::from_secs(5)).await.unwrap();
        let rows = streams(&handle);
        let old = rows.iter().find(|row| row.owner_id == active.owner_id).unwrap();
        assert_eq!((old.current, old.peak), (0, 1));
        let next = rows.iter().find(|row| !row.retired && row.limit == 2).unwrap();
        assert_ne!(next.instance.unwrap().generation, active.instance.unwrap().generation);
        assert_eq!((next.current, next.peak, next.rejected.capacity), (0, 0, 0));
        let (mut front, back) = tokio::join!(connect(address, target), echo.accept());
        let mut back = back.unwrap().0;
        live(&mut front, &mut back).await;
        assert!(streams(&handle).iter().any(|row| row.owner_id == next.owner_id && row.current == 1));
        drop((front, back));
        running.shutdown().await.unwrap();
        serving.shutdown().await.unwrap();
    }).await.unwrap();
}
