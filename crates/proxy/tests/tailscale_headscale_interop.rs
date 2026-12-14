#![cfg(all(feature = "socks5", feature = "tailscale"))]

mod support;

use serde_json::json;
use support::interop::init_logs;
use support::{spawn_engine, wait_for};
use tokio::time::{timeout, Duration};
use zero_api::{
    CommandRequest, CommandService, EndpointDiagnoseCommand, EndpointGetQuery, EndpointHealthState,
    EndpointRuntimeState, QueryRequest, QueryResponse, QueryService,
};
use zero_config::RuntimeConfig;
use zero_engine::EngineHandle;
use zero_proxy::{Proxy, ProxyHandle};

fn make_handle(proxy: &Proxy) -> ProxyHandle {
    ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone())
}

#[tokio::test]
#[ignore = "requires HEADSCALE_URL and HEADSCALE_AUTH_KEY pointing to a live Headscale control server"]
async fn zero_tailscale_node_registers_and_reaches_healthy_against_headscale() {
    init_logs("tailscale=debug,zero_proxy=debug");
    timeout(Duration::from_secs(45), async {
        let control_url = std::env::var("HEADSCALE_URL")
            .expect("HEADSCALE_URL must point to a reachable Headscale server");
        let auth_key = std::env::var("HEADSCALE_AUTH_KEY")
            .expect("HEADSCALE_AUTH_KEY must contain a valid Headscale pre-auth key");
        let hostname =
            std::env::var("HEADSCALE_HOSTNAME").unwrap_or_else(|_| "zero-interop-node".to_owned());

        let config = json!({
            "endpoints": [{
                "tag": "ts-hs",
                "enabled": true,
                "directions": { "inbound": true, "outbound": true },
                "protocol": {
                    "type": "tailscale",
                    "control_url": control_url,
                    "auth_key": auth_key,
                    "hostname": hostname,
                    "ephemeral": true,
                    "accept_dns": true,
                    "mtu": 1280,
                    "udp_port": 0
                }
            }],
            "route": { "rules": [], "final": { "type": "direct" } }
        });
        let raw_proxy = Proxy::new(RuntimeConfig::parse(&config.to_string()).unwrap()).unwrap();
        let handle = make_handle(&raw_proxy);
        let running = spawn_engine(raw_proxy);

        wait_for("tailscale endpoint healthy", || {
            let Ok(QueryResponse::Endpoint(ep)) =
                handle.query(QueryRequest::Endpoint(EndpointGetQuery {
                    endpoint_id: "endpoint:ts-hs".into(),
                }))
            else {
                return false;
            };
            ep.state == EndpointRuntimeState::Running && ep.health == EndpointHealthState::Healthy
        })
        .await;

        let diag = handle
            .execute_acknowledged(CommandRequest::EndpointDiagnose(EndpointDiagnoseCommand {
                endpoint_id: "endpoint:ts-hs".into(),
                action: "netcheck".into(),
                peer: None,
            }))
            .await
            .expect("endpoint diagnose succeeds");
        assert!(diag.accepted, "expected accepted diagnose response");

        running.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}
