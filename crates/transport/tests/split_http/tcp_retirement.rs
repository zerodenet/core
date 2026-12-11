//! Hold the actual h2 codec at its carrier flush before the donor rejects it.
use super::*;
use std::future::Future;
use tokio::sync::watch;
use zero_platform_tokio::contract::DeliveryState;

#[derive(Clone, Copy, PartialEq, Eq)]
enum FenceAt {
    GoAwayFlush,
    PartialGoAwayWrite,
    DataFlush,
    DataWrite,
}

#[test]
fn recorded_upload_checks_typed_rejection_and_preserves_cleanup_evidence() {
    use zero_error::channel::CleanupFailureReceipt;
    for cleanup in [false, true] {
        let memory = zero_tun::packet_memory::PacketReturnTotals::default();
        let causes = RequestCauses::prepare(&Arc::new(memory).driver_metadata_view()).unwrap();
        let mut donor = ChannelError::new(Stage::Prepare, Reason::StalePlan, Impact::Component)
            .with_source(io::Error::other(String::from("admission diagnostic")));
        donor.delivery = DeliveryState::NotSubmitted;
        if cleanup {
            donor = donor.with_cleanup_failure_receipt(CleanupFailureReceipt::new());
        }
        let lower = io::Error::other(Arc::new(donor));
        let source = causes.record(
            1,
            io::Error::other(crate::RuntimeError::Io(io::Error::other(Arc::new(lower)))),
        );
        assert_eq!(
            unsent_on_retired_carrier(&request::original_io(source)),
            !cleanup
        );
    }
}

#[test]
fn composite_directions_cannot_hide_a_second_cleanup_failure() {
    use zero_error::channel::CleanupFailureReceipt;
    let memory = Arc::new(zero_tun::packet_memory::PacketReturnTotals::default());
    let causes = RequestCauses::prepare(&memory.driver_metadata_view()).unwrap();
    let mut donor = ChannelError::new(Stage::Prepare, Reason::StalePlan, Impact::Component);
    donor.delivery = DeliveryState::NotSubmitted;
    causes.record(0, io::Error::other(donor));
    let receipt = CleanupFailureReceipt::new();
    let close = ChannelError::new(Stage::Close, Reason::Io, Impact::Component)
        .with_cleanup_failure_receipt(receipt.clone());
    causes.record(1, io::Error::other(close));
    assert!(!unsent_on_retired_carrier(&request::original_io(
        causes.into_error()
    )));
    assert!(!receipt.is_acknowledged());
}

struct Withheld {
    socket: TcpStream,
    happened: Option<oneshot::Sender<()>>,
    release: oneshot::Receiver<()>,
    dropped: Arc<AtomicBool>,
    delivery: DeliveryState,
    fence_at: FenceAt,
    hold_flush: bool,
    partial_written: bool,
}

impl Withheld {
    fn reject<T>(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<T>> {
        let release = Pin::new(&mut self.release).poll(cx);
        if let Some(happened) = self.happened.take() {
            assert!(release.is_pending(), "the original I/O must suspend first");
            happened.send(()).unwrap();
        }
        std::task::ready!(release).unwrap();
        let mut error = ChannelError::new(Stage::Prepare, Reason::StalePlan, Impact::Component);
        error.delivery = self.delivery;
        Poll::Ready(Err(io::Error::other(crate::RuntimeError::Io(
            io::Error::other(error),
        ))))
    }
}

impl Drop for Withheld {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::Release);
    }
}

impl AsyncRead for Withheld {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_read(cx, buf)
    }
}

impl AsyncWrite for Withheld {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // The fixture sends the request headers before releasing its body.
        // Both its DATA frame and h2's no-error GOAWAY have 8-byte payloads.
        let data = buf.starts_with(&[0, 0, 8, 0]);
        let goaway = buf.starts_with(&[0, 0, 8, 7]);
        if self.fence_at == FenceAt::PartialGoAwayWrite {
            if self.partial_written {
                return self.reject(cx);
            }
            if goaway {
                let n = std::task::ready!(Pin::new(&mut self.socket).poll_write(cx, &buf[..1]))?;
                assert_eq!(n, 1);
                self.partial_written = true;
                return Poll::Ready(Ok(n));
            }
        }
        if data && self.fence_at == FenceAt::DataWrite {
            return self.reject(cx);
        }
        let n = std::task::ready!(Pin::new(&mut self.socket).poll_write(cx, buf))?;
        self.hold_flush |= (goaway && self.fence_at == FenceAt::GoAwayFlush)
            || (data && self.fence_at == FenceAt::DataFlush);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.hold_flush {
            return self.reject(cx);
        }
        Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

async fn fenced_h2(
    fence_at: FenceAt,
    delivery: DeliveryState,
    local_return: bool,
    pending_work: bool,
) -> Result<(), ChannelError> {
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (peer, _) = listener.accept().await.unwrap();
        let dropped = Arc::new(AtomicBool::new(false));
        let (happened, suspended) = oneshot::channel();
        let (revoke, release) = oneshot::channel();
        let memory = Arc::new(zero_tun::packet_memory::PacketReturnTotals::default());
        let originals = CarrierOriginalTotals::new(NonZeroUsize::new(1).unwrap());
        let prepared = PreparedXhttpTcp::new(
            originals.buffer_budget(),
            memory.driver_metadata_view(),
            TcpVersion::Http2 { keepalive: -1 },
        )
        .unwrap();
        let (credit, _lease) = prepared.state.tickets.lock().unwrap().take().unwrap();
        let (ready, receive) = oneshot::channel();
        let driver = run(
            TcpRelayStream::new(Withheld {
                socket,
                happened: Some(happened),
                release,
                dropped: dropped.clone(),
                delivery,
                fence_at,
                hold_flush: false,
                partial_written: false,
            }),
            prepared.state.clone(),
            prepared.version,
            ready,
            credit,
        );
        let (headers, mut received_headers) = watch::channel(false);
        let exchange = async {
            let mut sender = receive.await.unwrap().unwrap();
            let request = http::Request::builder()
                .uri("http://localhost/return")
                .header("host", "localhost");
            if matches!(fence_at, FenceAt::GoAwayFlush | FenceAt::PartialGoAwayWrite) {
                // Complete a real request before going away. A clean previous
                // flush must not be inferred from an empty logical ledger.
                let response = sender
                    .send_request(request.body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                response.into_body().collect().await.unwrap();
                let logical_peer = if pending_work {
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let mut target = TcpStream::connect(listener.local_addr().unwrap())
                        .await
                        .unwrap();
                    let (peer, _) = listener.accept().await.unwrap();
                    let (waited, waiting) = oneshot::channel();
                    let work = async move {
                        use tokio::io::AsyncReadExt;
                        let read = target.read_u8();
                        tokio::pin!(read);
                        let mut waited = Some(waited);
                        std::future::poll_fn(|cx| {
                            let result = read.as_mut().poll(cx);
                            if let Some(waited) = waited.take() {
                                assert!(result.is_pending());
                                waited.send(()).unwrap();
                            }
                            result
                        })
                        .await
                        .unwrap();
                    };
                    let runtime = &prepared.state.runtime;
                    runtime
                        .ledger
                        .push(Work::Session(
                            PaidFuture::prepare_returning(work, &runtime.memory, None).unwrap(),
                        ))
                        .unwrap();
                    waiting.await.unwrap();
                    Some(peer)
                } else {
                    None
                };
                if local_return {
                    prepared.stop();
                }
                drop(sender);
                suspended.await.unwrap();
                assert!(!dropped.load(Ordering::Acquire));
                assert_eq!(prepared.state.runtime.has_logical_work(), pending_work);
                revoke.send(()).unwrap();
                // Keep the original logical socket waiting until its work is
                // cancelled by the failing driver, not by target EOF.
                logical_peer
            } else {
                let (send, receiver) = tokio::sync::mpsc::channel(1);
                let body = Body {
                    receiver: receiver.into(),
                    task: None,
                    life: None,
                    progress: None,
                };
                let request = sender.send_request(request.body(body).unwrap());
                tokio::pin!(request);
                tokio::select! {
                    _ = received_headers.wait_for(|headers| *headers) => {},
                    _ = &mut request => panic!("request completed before sending its body"),
                }
                send.send(Ok(bytes::Bytes::from_static(b"business")))
                    .await
                    .unwrap();
                drop(send);
                if local_return {
                    prepared.stop();
                }
                suspended.await.unwrap();
                assert!(!dropped.load(Ordering::Acquire));
                revoke.send(()).unwrap();
                // The exact driver error is asserted by the caller. Peer
                // response delivery need not precede this local flush failure.
                None
            }
        };
        let server = async {
            let mut peer = h2::server::handshake(peer).await.unwrap();
            let (request, mut respond) = peer.accept().await.unwrap().unwrap();
            headers.send_replace(true);
            if matches!(fence_at, FenceAt::GoAwayFlush | FenceAt::PartialGoAwayWrite) {
                assert!(request.into_body().is_end_stream());
                respond
                    .send_response(http::Response::new(()), true)
                    .unwrap();
            }
            while peer.accept().await.is_some_and(|incoming| incoming.is_ok()) {}
        };
        let (result, _logical_peer, ()) = tokio::join!(driver, exchange, server);
        assert!(dropped.load(Ordering::Acquire));
        assert_eq!(prepared.state.delegates.load(Ordering::Acquire), 0);
        result
    })
    .await
    .expect("original codec crossed the requested I/O suspension")
}

#[tokio::test]
async fn retiring_h2_tail_flush_does_not_fault_the_original_driver() {
    fenced_h2(
        FenceAt::GoAwayFlush,
        DeliveryState::NotSubmitted,
        true,
        false,
    )
    .await
    .expect("only the optional closing frame was accepted since the last flush");
}

#[tokio::test]
async fn h2_retirement_cannot_hide_business_and_unproven_failures() {
    for (fence_at, delivery, local_return, pending_work) in [
        (FenceAt::GoAwayFlush, DeliveryState::Unknown, true, false),
        (
            FenceAt::GoAwayFlush,
            DeliveryState::NotSubmitted,
            false,
            false,
        ),
        (
            FenceAt::GoAwayFlush,
            DeliveryState::NotSubmitted,
            true,
            true,
        ),
        (FenceAt::DataFlush, DeliveryState::NotSubmitted, true, false),
        (FenceAt::DataWrite, DeliveryState::NotSubmitted, true, false),
        (
            FenceAt::PartialGoAwayWrite,
            DeliveryState::NotSubmitted,
            true,
            false,
        ),
    ] {
        let error = fenced_h2(fence_at, delivery, local_return, pending_work)
            .await
            .unwrap_err();
        assert_eq!((error.stage, error.reason), (Stage::Receive, Reason::Io));
    }
}
