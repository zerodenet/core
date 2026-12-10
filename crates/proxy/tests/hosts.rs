#![cfg(feature = "socks5")]

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zero_api::{CommandRequest, CommandService, DiagnosticsDnsLookupCommand, DnsLookupRecordType};
use zero_config::RuntimeConfig;
use zero_engine::EngineHandle;
use zero_proxy::{Proxy, ProxyHandle};

async fn start_echo_server() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (port, handle)
}

async fn socks5_domain_echo(proxy_port: u16, host: &str, target_port: u16, payload: &[u8]) {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .expect("connect to socks5 inbound");
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut auth = [0u8; 2];
    stream.read_exact(&mut auth).await.unwrap();
    assert_eq!(auth, [0x05, 0x00]);

    let host_bytes = host.as_bytes();
    let mut req = Vec::with_capacity(7 + host_bytes.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req).await.unwrap();

    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0x00, "socks5 connect to `{host}` must succeed");
    match head[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await.unwrap();
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await.unwrap();
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.unwrap();
            let mut rest = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut rest).await.unwrap();
        }
        other => panic!("unexpected socks5 atyp: {other}"),
    }

    stream.write_all(payload).await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, payload);
}

#[tokio::test]
async fn top_level_hosts_works_without_runtime_dns_and_hot_reloads() {
    let (echo_port, echo_task) = start_echo_server().await;
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let socks_port = probe.local_addr().unwrap().port();
    drop(probe);

    let initial_json = serde_json::json!({
        "hosts": {
            "echo.zero.invalid": "127.0.0.1",
            "*.svc.zero.invalid": ["127.0.0.1", "::1"]
        },
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": { "address": "127.0.0.1", "port": socks_port },
                "protocol": { "type": "socks5" }
            }
        ],
        "route": { "final": { "type": "direct" } }
    });
    let config = RuntimeConfig::parse(&initial_json.to_string()).unwrap();
    assert!(config.runtime.dns.is_none());

    let proxy = Proxy::new(config).unwrap();
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone());
    let running = proxy.spawn();

    // Wait for socks listener readiness.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if TcpStream::connect(("127.0.0.1", socks_port)).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    // 1. Direct TCP dial via SOCKS5 resolves top-level hosts without runtime.dns.
    socks5_domain_echo(socks_port, "echo.zero.invalid", echo_port, b"hello-hosts").await;
    socks5_domain_echo(
        socks_port,
        "api.svc.zero.invalid",
        echo_port,
        b"wildcard-hosts",
    )
    .await;

    // 2. diagnostics.dns_lookup reports `selection_source = "hosts"` without runtime.dns.
    let lookup_a = handle
        .execute_acknowledged(CommandRequest::DiagnosticsDnsLookup(
            DiagnosticsDnsLookupCommand {
                hostname: "api.svc.zero.invalid".to_owned(),
                record_type: Some(DnsLookupRecordType::A),
            },
        ))
        .await
        .unwrap();
    let body = lookup_a.result.expect("lookup result");
    assert_eq!(body["selection_source"], "hosts");
    assert_eq!(body["cache_hit"], false);
    assert_eq!(body["resolved_addresses"], serde_json::json!(["127.0.0.1"]));

    // 3. Hot-apply updated top-level hosts without restarting the socks5 inbound.
    let updated_json = serde_json::json!({
        "hosts": {
            "reloaded.zero.invalid": "127.0.0.1"
        },
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": { "address": "127.0.0.1", "port": socks_port },
                "protocol": { "type": "socks5" }
            }
        ],
        "route": { "final": { "type": "direct" } }
    });
    let updated = RuntimeConfig::parse(&updated_json.to_string()).unwrap();
    handle
        .apply_runtime_config_and_wait(updated, Duration::from_secs(5))
        .await
        .expect("hot apply top-level hosts must succeed");

    socks5_domain_echo(
        socks_port,
        "reloaded.zero.invalid",
        echo_port,
        b"after-reload",
    )
    .await;

    running.shutdown().await.unwrap();
    echo_task.abort();
}
