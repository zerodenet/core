//! Actual WG originals, actual same-Host native IPC, and actual independent TCP.
use super::support::Ipc;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{timeout, Instant},
};
use zero_api::CommandService;
use zero_engine::EngineHandle;
use zero_proxy::{Proxy, ProxyHandle, WgCleanupFence};

#[tokio::test]
async fn actual_wg_cleanup_timeout_preserves_same_host_ipc_and_independent_tcp_until_original_ack()
{
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    // Port zero binds the actual native sockets once, with no reservation/rebind gap.
    let config = WgCleanupFence::config(0, 0, target_port);
    let proxy = Proxy::new(config.clone()).unwrap();
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone());
    let budget = proxy.application_control_budget();
    let echo = tokio::spawn(async move {
        for _ in 0..3 {
            let (mut stream, _) = target.accept().await.unwrap();
            let mut bytes = [0; 8];
            stream.read_exact(&mut bytes).await.unwrap();
            stream.write_all(&bytes).await.unwrap();
        }
    });
    let running = proxy.clone().spawn();
    running
        .wait_ready(Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    let direct_port = WgCleanupFence::direct_address(&proxy).port();
    let mut ipc = Ipc::new(handle.clone(), budget.clone());
    let original = ipc.endpoint().await;
    assert_eq!(original["state"], "running");
    echo_round_trip(direct_port).await;
    let fence = WgCleanupFence::arm(&proxy);
    let restart_task = tokio::spawn({
        let handle = handle.clone();
        async move {
            handle
                .execute_acknowledged(zero_api::CommandRequest::EndpointRestart(
                    zero_api::EndpointOperationCommand {
                        endpoint_id: "endpoint:ipc-test".into(),
                        expected_core_instance_id: None,
                    },
                ))
                .await
        }
    });
    timeout(
        Duration::from_secs(10),
        fence.wait_original_return_pending(),
    )
    .await
    .unwrap();
    let fault = timeout(Duration::from_secs(20), fence.wait_isolated(&proxy))
        .await
        .unwrap();
    assert!(
        timeout(Duration::from_secs(15), restart_task)
            .await
            .unwrap()
            .unwrap()
            .is_err(),
        "stalled WG cleanup must fail the conflicting endpoint restart"
    );
    // This request crosses the real Unix socket / Windows pipe reader/writer, not an
    // in-process control call. The original command admission must remain open.
    assert_eq!(
        ipc.endpoint().await["core_instance_id"],
        original["core_instance_id"]
    );
    echo_round_trip(direct_port).await;
    // New client admission must work as well as the already-open connection.
    let mut second = Ipc::new(
        ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone()),
        budget,
    );
    assert_eq!(
        second.endpoint().await["core_instance_id"],
        original["core_instance_id"]
    );
    second.close().await;
    fence.assert_replacement_fenced(&proxy);
    fence.finish().await;
    proxy.egress_interface_control().invalidate_network();
    timeout(Duration::from_secs(20), fence.wait_replaced(&proxy))
        .await
        .expect("new actual WG graph must build after original ACK");
    echo_round_trip(direct_port).await;
    assert_eq!(
        ipc.endpoint().await["core_instance_id"],
        original["core_instance_id"]
    );
    ipc.close().await;
    echo.await.unwrap();
    // The acknowledged original is no longer outstanding cleanup debt.
    running
        .shutdown()
        .await
        .expect("clean shutdown after actual acknowledged WG recovery");
    // Retain the exact original fault Arc, not a fabricated historical string.
    // Completed original ACKs retire debt; recovery does not alter its cause.
    WgCleanupFence::assert_cleanup_timeout(&fault);
}

async fn echo_round_trip(port: u16) {
    timeout(Duration::from_secs(3), async {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        stream.write_all(b"samehost").await.unwrap();
        let mut response = [0; 8];
        stream.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"samehost");
    })
    .await
    .expect("independent actual TCP service must remain usable");
}
