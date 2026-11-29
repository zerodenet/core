//! A real linked peer cleanup failure must not kill an independent TCP Source.
use crate::{Proxy, WgCleanupFence};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{timeout, Instant},
};

#[tokio::test]
async fn actual_wg_original_cleanup_timeout_is_isolated_while_independent_tcp_remains_live() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    // Port zero binds the actual native sockets once, with no reservation/rebind gap.
    let config = WgCleanupFence::config(0, 0, target_port);
    let proxy = Proxy::new(config).unwrap();
    let echo = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut stream, _) = target.accept().await.unwrap();
            let byte = stream.read_u8().await.unwrap();
            stream.write_u8(byte).await.unwrap();
        }
    });
    let running = proxy.clone().spawn();
    running
        .wait_ready(Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    let direct_port = WgCleanupFence::direct_address(&proxy).port();
    round_trip(direct_port).await;
    let original = WgCleanupFence::arm(&proxy);
    proxy.egress_interface_control().invalidate_network();
    timeout(
        Duration::from_secs(10),
        original.wait_original_return_pending(),
    )
    .await
    .unwrap();
    let fault = timeout(Duration::from_secs(20), original.wait_isolated(&proxy))
        .await
        .unwrap();
    round_trip(direct_port).await;
    let _same_root_admission = proxy
        .application_control_budget()
        .reserve(zero_runtime::configuration::ControlCharge::Connection)
        .expect("WG component debt must not close the Host control root");
    original.assert_replacement_fenced(&proxy);
    original.finish().await;
    timeout(Duration::from_secs(20), original.wait_replaced(&proxy))
        .await
        .expect("new actual WG graph must build after original ACK");
    echo.await.unwrap();
    running
        .shutdown()
        .await
        .expect("clean shutdown after actual acknowledged WG recovery");
    // Retain the exact original fault Arc, not a fabricated historical string.
    // Completed original ACKs retire debt; recovery does not alter its cause.
    WgCleanupFence::assert_cleanup_timeout(&fault);
}

async fn round_trip(port: u16) {
    timeout(Duration::from_secs(3), async {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        stream.write_u8(73).await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), 73);
    })
    .await
    .expect("actual independent TCP Source stopped after WG cleanup fault");
}
