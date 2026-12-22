use std::sync::{Arc, Mutex};
use std::time::Duration;

use zero_config::RuntimeConfig;
use zero_engine::EngineHandle;
use zero_traits::{DnsResolver, IpAddress};

use super::{ConfigApplyReconciler, ConfigReconcileResult, ProxyHandle};
use crate::runtime::Proxy;
mod control_budget;
#[cfg(feature = "wireguard")]
mod endpoint_persistence;
mod health_outcome;
mod impairment_persistence;
#[cfg(feature = "socks5")]
mod metadata_budget;
mod notifications;
mod owned;
mod persistence;
mod policy;

struct RejectChangedFakeIpPool {
    calls: Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl ConfigApplyReconciler for RejectChangedFakeIpPool {
    // This fixture owns only domain values/notifications, no native I/O or tasks.
    async fn retire_candidate(
        &self,
        _target: std::sync::Arc<zero_config::RuntimeConfig>,
    ) -> Result<(), String> {
        Ok(())
    }

    fn validate(&self, _current: &RuntimeConfig, _candidate: &RuntimeConfig) -> Result<(), String> {
        Ok(())
    }

    async fn reconcile(&self, target: Arc<RuntimeConfig>) -> Result<ConfigReconcileResult, String> {
        let cidr = target
            .runtime
            .dns
            .as_ref()
            .and_then(|dns| dns.fake_ip())
            .expect("Fake-IP config")
            .cidr
            .to_owned();
        self.calls.lock().expect("calls lock").push(cidr.clone());
        if cidr == "198.19.0.0/24" {
            return Err("injected application reconcile failure".to_owned());
        }
        Ok(ConfigReconcileResult::default())
    }
}

fn config(cidr: &str, port: u16) -> RuntimeConfig {
    RuntimeConfig::parse(&format!(
        r#"{{
            "runtime": {{
                "dns": {{
                    "servers": {{ "system": {{ "type": "system" }} }},
                    "default_server": "system",
                    "answer": {{
                        "type": "fake_ip",
                        "cidr": "{cidr}",
                        "ttl_seconds": 3600,
                        "max_entries": 16
                    }}
                }}
            }},
            "inbounds": [{{
                "tag": "reload-test",
                "listen": {{ "address": "127.0.0.1", "port": {port} }},
                "protocol": {{ "type": "direct" }}
            }}],
            "route": {{ "rules": [], "final": {{ "type": "direct" }} }}
        }}"#
    ))
    .expect("parse config")
}

#[tokio::test]
async fn application_reconcile_failure_keeps_committed_fake_ip_mapping() {
    let reserved = crate::socket_fixture::tcp_udp();
    let port = reserved.0.local_addr().unwrap().port();
    let original = config("198.18.0.0/24", port);
    let proxy = Proxy::new(original).expect("build proxy");
    let resolver = proxy.resolver.clone();
    assert_eq!(
        DnsResolver::resolve(resolver.as_ref(), "cached.example")
            .await
            .expect("allocate committed mapping"),
        vec![IpAddress::V4([198, 18, 0, 1])]
    );
    let reconciler = Arc::new(RejectChangedFakeIpPool {
        calls: Mutex::new(Vec::new()),
    });
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone())
        .with_config_apply_reconciler(reconciler.clone());
    drop(reserved);
    let running = proxy.spawn();

    let error = handle
        .apply_config_and_wait(config("198.19.0.0/24", port), Duration::from_secs(5))
        .await
        .expect_err("application failure must reject candidate");

    assert!(
        error.contains("restored last-known-good configuration"),
        "{error}"
    );
    assert_eq!(
        resolver
            .lookup_fake_ip(&IpAddress::V4([198, 18, 0, 1]))
            .await
            .as_deref(),
        Some("cached.example")
    );
    assert_eq!(
        DnsResolver::resolve(resolver.as_ref(), "cached.example")
            .await
            .expect("resolve through restored allocator"),
        vec![IpAddress::V4([198, 18, 0, 1])]
    );
    assert_eq!(
        *reconciler.calls.lock().expect("calls lock"),
        vec!["198.19.0.0/24".to_owned(), "198.18.0.0/24".to_owned()]
    );

    running.shutdown().await.expect("shutdown proxy");
}

#[tokio::test]
async fn successful_apply_commits_prepared_fake_ip_pool() {
    let reserved = crate::socket_fixture::tcp_udp();
    let port = reserved.0.local_addr().unwrap().port();
    let proxy = Proxy::new(config("198.18.0.0/24", port)).expect("build proxy");
    let resolver = proxy.resolver.clone();
    DnsResolver::resolve(resolver.as_ref(), "old.example")
        .await
        .expect("allocate old mapping");
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone());
    drop(reserved);
    let running = proxy.spawn();

    handle
        .apply_config_and_wait(config("198.19.0.0/24", port), Duration::from_secs(5))
        .await
        .expect("commit config");

    assert!(resolver
        .lookup_fake_ip(&IpAddress::V4([198, 18, 0, 1]))
        .await
        .is_none());
    assert_eq!(
        DnsResolver::resolve(resolver.as_ref(), "new.example")
            .await
            .expect("allocate committed replacement"),
        vec![IpAddress::V4([198, 19, 0, 1])]
    );

    running.shutdown().await.expect("shutdown proxy");
}

#[cfg(all(feature = "hysteria2", feature = "dns"))]
#[tokio::test]
async fn hy2_pending_handshake_allows_hosts_and_fake_ip_reload() {
    use tokio::time::timeout;
    for fake in [false, true] {
        // Receive the actual Initial, but withhold the server response until
        // StopOld revokes the pending authenticated pool.
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut config = serde_json::json!({
            "runtime":{"dns":{"servers":{"system":{"type":"system"}},"default_server":"system",
                "hosts":{"hy.zero.invalid":"127.0.0.1"}}},
            "outbounds":[{"tag":"hy","protocol":{"type":"hysteria2","server":"hy.zero.invalid",
                "port":server.local_addr().unwrap().port(),"password":"local-test","insecure":true}}],
            "route":{"final":{"type":"direct"}}
        });
        let proxy =
            Proxy::new(RuntimeConfig::parse(r#"{"route":{"final":{"type":"direct"}}}"#).unwrap())
                .unwrap();
        let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone());
        let running = proxy.spawn();
        let budget = Duration::from_secs(10);
        handle
            .apply_runtime_config_and_wait(
                RuntimeConfig::parse(&config.to_string()).unwrap(),
                budget,
            )
            .await
            .unwrap();
        let probe = proxy.probe_outbound_single("hy", "http://127.0.0.1:8080/");
        tokio::pin!(probe);
        let mut packet = [0u8; 2048];
        tokio::select! {
            result = &mut probe => panic!("probe finished before QUIC Initial: {result:?}"),
            received = timeout(budget,server.recv_from(&mut packet)) => assert!(received.unwrap().unwrap().0 >= 1200),
        }
        if fake {
            config["runtime"]["dns"]["answer"] =
                serde_json::json!({"type":"fake_ip","cidr":"198.18.0.0/24","ttl_seconds":60});
        } else {
            config["runtime"]["dns"]["hosts"]["lab.invalid"] = serde_json::json!("127.0.0.2");
        }
        let candidate = RuntimeConfig::parse(&config.to_string()).unwrap();
        let (applied, rejected) = tokio::join!(
            handle.apply_runtime_config_and_wait(candidate, budget),
            timeout(budget, &mut probe)
        );
        applied.expect("session cancellation must not reject DNS reload");
        assert!(rejected.unwrap().is_err());
        let addresses = DnsResolver::resolve(proxy.resolver.as_ref(), "lab.invalid")
            .await
            .unwrap();
        if fake {
            assert!(matches!(
                addresses.as_slice(),
                [IpAddress::V4([198, 18, 0, _])]
            ));
        } else {
            assert_eq!(addresses, vec![IpAddress::V4([127, 0, 0, 2])]);
        }
        assert!(!handle.has_raw_pending_cleanup());
        running.shutdown().await.unwrap();
    }
}
