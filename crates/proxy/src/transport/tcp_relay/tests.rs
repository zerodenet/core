use std::time::Duration;

use tokio::io::sink;

use super::copy_one_way;
use crate::transport::SharedRateLimiter;

mod attribution;

#[tokio::test]
async fn separate_tcp_copies_observe_one_shared_upload_timeline() {
    let limiter = SharedRateLimiter::new(1);
    let first_payload = vec![0_u8; 16 * 1024];
    copy_one_way(
        first_payload.as_slice(),
        sink(),
        |_| {},
        Some(limiter.clone()),
    )
    .await
    .expect("first TCP copy");

    let second_payload = vec![0_u8; 16 * 1024];
    assert!(
        tokio::time::timeout(
            Duration::from_millis(5),
            copy_one_way(second_payload.as_slice(), sink(), |_| {}, Some(limiter)),
        )
        .await
        .is_err(),
        "second TCP copy did not observe debt from the first copy"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn extract_box_stream_splice_handle_peels_only_transparent_box_streams() {
    use tokio::net::{TcpListener, TcpStream};
    use zero_platform_tokio::{
        contract::{stream::BoxStream, CancellationToken},
        ControlledTcpStream, TokioSocket,
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accept = tokio::spawn(async move {
        let _first = listener.accept().await.unwrap();
        let _second = listener.accept().await.unwrap();
    });
    let client = TcpStream::connect(addr).await.unwrap();
    let (controlled, _control) =
        ControlledTcpStream::new(TokioSocket::new(client), CancellationToken::new())
            .ok()
            .expect("wrap native client socket in ControlledTcpStream");

    // Nested BoxStream around host-controlled TCP yields Some(handle).
    let inner: BoxStream = Box::pin(controlled);
    let nested: BoxStream = Box::pin(inner);
    assert!(
        super::extract_box_stream_splice_handle(&nested).is_some(),
        "transparent nested BoxStream must preserve Linux splice handle"
    );

    // ReplayStream must NEVER be penetrated.
    let replayed: BoxStream = Box::pin(crate::transport::ReplayStream::new(nested, vec![1, 2, 3]));
    assert!(
        super::extract_box_stream_splice_handle(&replayed).is_none(),
        "ReplayStream must not expose a raw splice handle"
    );

    // MeteredStream must NEVER be penetrated.
    let client2 = TcpStream::connect(addr).await.unwrap();
    let (controlled2, _control2) =
        ControlledTcpStream::new(TokioSocket::new(client2), CancellationToken::new())
            .ok()
            .expect("wrap second native client socket in ControlledTcpStream");
    let metered_inner: BoxStream = Box::pin(controlled2);
    let metered: BoxStream = Box::pin(zero_transport::MeteredStream::new(metered_inner));
    assert!(
        super::extract_box_stream_splice_handle(&metered).is_none(),
        "MeteredStream must not be bypassed by splice"
    );

    accept.await.unwrap();
}
