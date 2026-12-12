//! Exercise the actual Hyper dispatcher/delegates over retained native TCP.
//! This low-level test makes no host/provider close-receipt claim.
use super::*;
use http_body_util::BodyExt;
use std::sync::atomic::AtomicBool;
use std::task::{Context, Poll};
use std::{convert::Infallible, num::NonZeroUsize, pin::Pin};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use zero_platform_tokio::controlled_carrier::CarrierOriginalTotals;

#[path = "tcp_retirement.rs"]
mod retirement;

#[test]
fn nested_runtime_io_preserves_the_typed_retired_carrier_rejection() {
    use zero_platform_tokio::contract::DeliveryState;

    for delivery in [DeliveryState::NotSubmitted, DeliveryState::Unknown] {
        let mut rejected = ChannelError::new(Stage::Prepare, Reason::StalePlan, Impact::Component);
        rejected.delivery = delivery;
        let io = io::Error::other(crate::RuntimeError::Io(io::Error::other(rejected)));
        assert_eq!(
            unsent_on_retired_carrier(&io),
            delivery == DeliveryState::NotSubmitted
        );
    }
    assert!(!unsent_on_retired_carrier(&io::Error::other(
        "Prepare: StalePlan (Component, NotSubmitted)"
    )));
}

#[test]
fn deep_relay_error_wrappers_preserve_typed_delivery_without_classifying_retirement() {
    use zero_platform_tokio::contract::DeliveryState;

    for delivery in [DeliveryState::NotSubmitted, DeliveryState::Unknown] {
        let mut rejected = ChannelError::new(Stage::Prepare, Reason::StalePlan, Impact::Component);
        rejected.delivery = delivery;
        let mut nested = io::Error::other(rejected);
        for _ in 0..4 {
            let hop = ChannelError::new(Stage::Receive, Reason::Io, Impact::Component)
                .with_source(crate::RuntimeError::Io(nested));
            nested = io::Error::other(crate::RuntimeError::Io(io::Error::other(hop)));
        }
        assert_eq!(
            unsent_on_retired_carrier(&nested),
            delivery == DeliveryState::NotSubmitted
        );
    }
}

#[test]
fn nested_rejection_does_not_override_conflicting_typed_failures() {
    use zero_platform_tokio::contract::DeliveryState;

    for (stage, reason, delivery) in [
        (Stage::Prepare, Reason::StalePlan, DeliveryState::Unknown),
        (Stage::Close, Reason::Io, DeliveryState::Unknown),
        (Stage::Send, Reason::Io, DeliveryState::LocallyAccepted),
    ] {
        let mut donor = ChannelError::new(Stage::Prepare, Reason::StalePlan, Impact::Component);
        donor.delivery = DeliveryState::NotSubmitted;
        let mut outer = ChannelError::new(stage, reason, Impact::Component).with_source(donor);
        outer.delivery = delivery;
        assert!(!unsent_on_retired_carrier(&io::Error::other(outer)));
    }
}

struct ObservedTcp {
    socket: TcpStream,
    pending: tokio::sync::watch::Sender<bool>,
    shutdown: Option<tokio::sync::watch::Sender<bool>>,
    dropped: Arc<AtomicBool>,
}
impl Drop for ObservedTcp {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::Release);
    }
}
impl AsyncRead for ObservedTcp {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.socket).poll_read(cx, buffer);
        self.pending.send_replace(result.is_pending());
        result
    }
}
impl AsyncWrite for ObservedTcp {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.socket).poll_write(cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.socket).poll_shutdown(cx);
        if let (Some(shutdown), Poll::Ready(Ok(()))) = (&self.shutdown, &result) {
            shutdown.send_replace(true);
        }
        result
    }
}

#[tokio::test]
async fn completed_h2_dispatcher_releases_wire_delegate_before_original_join() {
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (peer, _) = listener.accept().await.unwrap();
        let (pending, mut observed) = tokio::sync::watch::channel(false);
        let memory = Arc::new(zero_tun::packet_memory::PacketReturnTotals::default());
        let originals = CarrierOriginalTotals::new(NonZeroUsize::new(1).unwrap());
        let prepared = PreparedXhttpTcp::new(
            originals.buffer_budget(),
            memory.driver_metadata_view(),
            TcpVersion::Http2 { keepalive: 0 },
        )
        .unwrap();
        let (credit, _lease) = prepared.state.tickets.lock().unwrap().take().unwrap();
        let (ready, receive) = oneshot::channel();
        let driver = run(
            TcpRelayStream::new(ObservedTcp {
                socket,
                pending,
                shutdown: None,
                dropped: Arc::new(AtomicBool::new(false)),
            }),
            prepared.state.clone(),
            prepared.version,
            ready,
            credit,
        );
        let exchange = async {
            let mut sender = receive.await.unwrap().unwrap();
            let request = http::Request::builder()
                .uri("http://localhost/return")
                .header("host", "localhost")
                .body(crate::split_http::body::Body::empty())
                .unwrap();
            let response = sender.send_request(request).await.unwrap();
            let crate::split_http::body::ReceivedBody::H2(body) = response.into_body() else {
                panic!("the actual H2 response must retain its H2 body");
            };
            body.collect().await.unwrap();
            observed.wait_for(|pending| *pending).await.unwrap();
            assert!(prepared.state.delegates.load(Ordering::Acquire) > 0);
            assert!(
                !prepared.state.runtime.has_logical_work(),
                "a real H2 wire delegate is not a logical session"
            );
            drop(sender);
            prepared.stop();
        };
        let server = async {
            hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                .serve_connection(
                    TokioIo::new(peer),
                    hyper::service::service_fn(|_| async {
                        Ok::<_, Infallible>(http::Response::new(http_body_util::Empty::<
                            bytes::Bytes,
                        >::new()))
                    }),
                )
                .await
                .unwrap();
        };
        let (result, (), ()) = tokio::join!(driver, exchange, server);
        result.unwrap();
        assert_eq!(prepared.state.delegates.load(Ordering::Acquire), 0);
        assert!(prepared.state.runtime.ledger.is_empty());
    })
    .await
    .unwrap();
}

#[test]
fn only_a_quiescent_local_h2_return_accepts_an_unsent_flush_or_shutdown() {
    use zero_platform_tokio::contract::DeliveryState;

    let memory = Arc::new(zero_tun::packet_memory::PacketReturnTotals::default());
    let originals = CarrierOriginalTotals::new(NonZeroUsize::MIN);
    let runtime =
        Runtime::prepare(originals.buffer_budget(), memory.driver_metadata_view(), 2).unwrap();
    let mut stale = ChannelError::new(Stage::Prepare, Reason::StalePlan, Impact::Component);
    stale.delivery = DeliveryState::NotSubmitted;
    let stale = io::Error::other(stale);
    assert!(!rejected_h2_return(&runtime, IoOperation::Flush, &stale));
    let pending = runtime.hold_preparation().unwrap();
    runtime.request_tcp_return();
    assert!(!rejected_h2_return(&runtime, IoOperation::Flush, &stale));
    drop(pending);
    for op in [IoOperation::Flush, IoOperation::Shutdown] {
        assert!(rejected_h2_return(&runtime, op, &stale));
        assert!(!rejected_h2_return(
            &runtime,
            op,
            &io::ErrorKind::ConnectionReset.into()
        ));
    }
    for op in [
        IoOperation::Read,
        IoOperation::Write,
        IoOperation::WriteVectored,
    ] {
        assert!(!rejected_h2_return(&runtime, op, &stale));
    }
}

struct ObservedTcp {
    socket: TcpStream,
    pending: tokio::sync::watch::Sender<bool>,
    shutdown: Option<tokio::sync::watch::Sender<bool>>,
    dropped: Arc<AtomicBool>,
}
impl Drop for ObservedTcp {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::Release);
    }
}
impl AsyncRead for ObservedTcp {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.socket).poll_read(cx, buffer);
        self.pending.send_replace(result.is_pending());
        result
    }
}
impl AsyncWrite for ObservedTcp {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.socket).poll_write(cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.socket).poll_shutdown(cx);
        if let (Some(shutdown), Poll::Ready(Ok(()))) = (&self.shutdown, &result) {
            shutdown.send_replace(true);
        }
        result
    }
}

#[tokio::test]
async fn completed_h1_dispatcher_retains_original_io_until_actual_pending_work_returns() {
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (peer, _) = listener.accept().await.unwrap();
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut reader = TcpStream::connect(target.local_addr().unwrap())
            .await
            .unwrap();
        let (mut release, _) = target.accept().await.unwrap();
        let waiting = Arc::new(AtomicBool::new(false));
        let pending_read = waiting.clone();
        let finished = Arc::new(AtomicBool::new(false));
        let completed = finished.clone();
        let memory = Arc::new(zero_tun::packet_memory::PacketReturnTotals::default());
        let originals = CarrierOriginalTotals::new(NonZeroUsize::new(1).unwrap());
        let prepared = PreparedXhttpTcp::new(
            originals.buffer_budget(),
            memory.driver_metadata_view(),
            TcpVersion::Http1,
        )
        .unwrap();
        let work = async move {
            use std::future::Future;
            use tokio::io::AsyncReadExt;
            let read = reader.read_u8();
            tokio::pin!(read);
            let byte = std::future::poll_fn(|cx| {
                let result = read.as_mut().poll(cx);
                pending_read.store(result.is_pending(), Ordering::Release);
                result
            })
            .await
            .unwrap();
            assert_eq!(byte, 0x5a);
            completed.store(true, Ordering::Release);
        };
        prepared
            .state
            .runtime
            .ledger
            .push(Work::Session(
                PaidFuture::prepare_returning(work, &prepared.state.runtime.memory, None).unwrap(),
            ))
            .unwrap();
        let (credit, _lease) = prepared.state.tickets.lock().unwrap().take().unwrap();
        let (ready, receive) = oneshot::channel();
        let (pending, _) = tokio::sync::watch::channel(false);
        let (shutdown, mut observed) = tokio::sync::watch::channel(false);
        let dropped = Arc::new(AtomicBool::new(false));
        let driver = run(
            TcpRelayStream::new(ObservedTcp {
                socket,
                pending,
                shutdown: Some(shutdown),
                dropped: dropped.clone(),
            }),
            prepared.state.clone(),
            prepared.version,
            ready,
            credit,
        );
        let exchange = async {
            use tokio::io::AsyncWriteExt;
            let mut sender = receive.await.unwrap().unwrap();
            let request = http::Request::builder()
                .uri("/")
                .header("host", "localhost")
                .body(crate::split_http::body::Body::empty())
                .unwrap();
            sender
                .send_request(request)
                .await
                .unwrap()
                .into_body()
                .collect()
                .await
                .unwrap();
            // Hyper has actually shut down its HTTP wire. Its original IO and
            // independent target read must still belong to this same driver.
            observed.wait_for(|shutdown| *shutdown).await.unwrap();
            let carrier::Sender::Http1(mut sender) = sender else {
                panic!("expected the original HTTP/1 request sender");
            };
            // A later request must observe closure while the original driver
            // is still awaiting the separate logical socket below.
            assert!(sender.ready().await.is_err());
            assert!(waiting.load(Ordering::Acquire));
            assert!(!dropped.load(Ordering::Acquire));
            assert!(!finished.load(Ordering::Acquire));
            release.write_all(&[0x5a]).await.unwrap();
        };
        let server = async {
            hyper::server::conn::http1::Builder::new()
                .keep_alive(false)
                .serve_connection(
                    TokioIo::new(peer),
                    hyper::service::service_fn(|_| async {
                        Ok::<_, Infallible>(http::Response::new(http_body_util::Empty::<
                            bytes::Bytes,
                        >::new()))
                    }),
                )
                .await
                .unwrap();
        };
        let (result, (), ()) = tokio::join!(driver, exchange, server);
        result.unwrap();
        assert!(finished.load(Ordering::Acquire));
        assert!(dropped.load(Ordering::Acquire));
    })
    .await
    .unwrap();
}
