use super::*;
use alloc::{boxed::Box, vec, vec::Vec};
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use zero_core::{
    component::{InboundId, RoleId, SessionId},
    request::Destination,
    Address, ProtocolType,
};

fn facts(target: Destination) -> RequestFacts {
    RequestFacts {
        session: SessionId(34),
        inbound: RoleId::Inbound(InboundId(12)),
        original_source: None,
        effective_source: None,
        local_endpoint: None,
        original_target: None,
        target: Some(target),
        target_source: None,
        subject: None,
        peer: None,
        protocol: ProtocolType::new("http"),
        sni: None,
        process: None,
    }
}

#[tokio::test]
async fn real_connect_reply_keeps_wire_unread_payload_half_close_and_failure_codes() {
    for (outcome, wire) in [
        (
            ReplyOutcome::LocalChannelReady,
            b"HTTP/1.1 200 Connection Established\r\n\r\n".as_slice(),
        ),
        (
            ReplyOutcome::Blocked,
            b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".as_slice(),
        ),
        (
            ReplyOutcome::UpstreamFailed,
            b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                .as_slice(),
        ),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (io, _) = listener.accept().await.unwrap();
            let mut io = zero_platform_tokio::TokioSocket::new(io);
            let parsed = crate::HttpConnectInbound
                .accept_next_command(&mut io)
                .await
                .unwrap()
                .unwrap();
            let crate::HttpInboundCommand::Connect(target) = parsed else {
                panic!("actual CONNECT wire request");
            };
            assert_eq!(target, Destination::new(Address::Ipv4([127, 0, 0, 1]), 321));
            let expected = facts(target);
            let reply = ConnectReply::new(io, expected.clone()).unwrap();
            assert_eq!(reply.facts(), &expected);
            let accepted = zero_platform_tokio::contract::inbound::accept_stream(reply);
            let stream = accepted.respond(outcome).await.unwrap();
            if let Some(mut stream) = stream {
                let mut payload = Vec::new();
                stream.read_to_end(&mut payload).await.unwrap();
                assert_eq!(payload, b"pipelined payload");
                // The client's write EOF leaves the opposite direction usable.
                stream.write_all(b"response after EOF").await.unwrap();
                stream.shutdown().await.unwrap();
            } else {
                assert_ne!(outcome, ReplyOutcome::LocalChannelReady);
            }
        });
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        let mut request = b"CONNECT 127.0.0.1:321 HTTP/1.1\r\nHost: 127.0.0.1:321\r\n\r\n".to_vec();
        if outcome == ReplyOutcome::LocalChannelReady {
            request.extend_from_slice(b"pipelined payload");
        }
        client.write_all(&request).await.unwrap();
        client.shutdown().await.unwrap();
        let mut reply = vec![0; wire.len()];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, wire);
        let mut tail = Vec::new();
        client.read_to_end(&mut tail).await.unwrap();
        assert_eq!(
            tail,
            if outcome == ReplyOutcome::LocalChannelReady {
                b"response after EOF".as_slice()
            } else {
                &[]
            }
        );
        server.await.unwrap();
    }
}

struct PendingWrite {
    inner: tokio::io::DuplexStream,
    pending: Option<tokio::sync::oneshot::Sender<()>>,
}
impl AsyncRead for PendingWrite {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl AsyncWrite for PendingWrite {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, bytes);
        if result.is_pending() {
            if let Some(pending) = self.pending.take() {
                let _ = pending.send(());
            }
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn cancelled_actual_pending_reply_does_not_replay_or_hand_over_partial_response() {
    let (io, mut peer) = tokio::io::duplex(1);
    let (sender, mut pending) = tokio::sync::oneshot::channel();
    let reply = ConnectReply::new(
        PendingWrite {
            inner: io,
            pending: Some(sender),
        },
        facts(Destination::new(Address::Ipv4([127, 0, 0, 1]), 321)),
    )
    .unwrap();
    let mut response = Box::pin(reply.respond(ReplyOutcome::LocalChannelReady));
    std::future::poll_fn(|cx| {
        assert!(response.as_mut().poll(cx).is_pending());
        Pin::new(&mut pending).poll(cx).map(Result::unwrap)
    })
    .await;
    drop(response);
    let mut bytes = Vec::new();
    peer.read_to_end(&mut bytes).await.unwrap();
    assert_eq!(bytes, b"H");
}

#[derive(Debug)]
struct OriginalFailure(Arc<()>);
impl std::fmt::Display for OriginalFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("original reply carrier error")
    }
}
impl std::error::Error for OriginalFailure {}
struct BrokenCarrier(Option<io::Error>);
impl AsyncRead for BrokenCarrier {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}
impl AsyncWrite for BrokenCarrier {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(self.0.take().unwrap()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn response_failure_preserves_the_original_typed_carrier_source_and_identity() {
    let original = Arc::new(());
    let reply = ConnectReply::new(
        BrokenCarrier(Some(io::Error::new(
            io::ErrorKind::BrokenPipe,
            OriginalFailure(original.clone()),
        ))),
        facts(Destination::new(Address::Ipv4([127, 0, 0, 1]), 321)),
    )
    .unwrap();
    let error = match reply.respond(ReplyOutcome::LocalChannelReady).await {
        Err(error) => error,
        Ok(_) => panic!("broken carrier cannot hand over a stream"),
    };
    assert_eq!(error.session, Some(SessionId(34)));
    assert_eq!(error.delivery, DeliveryState::Unknown);
    use std::error::Error;
    let wire = error
        .source()
        .unwrap()
        .downcast_ref::<super::error::HandshakeError>()
        .unwrap();
    let source = wire.source().unwrap().downcast_ref::<io::Error>().unwrap();
    assert_eq!(source.kind(), io::ErrorKind::BrokenPipe);
    assert!(Arc::ptr_eq(
        &source
            .get_ref()
            .unwrap()
            .downcast_ref::<OriginalFailure>()
            .unwrap()
            .0,
        &original
    ));
}

/// One real TCP exchange: the client sends `request`, the server runs the
/// production inbound accept path with `token`, answers any typed accept error
/// on the wire, and returns whether the command was accepted plus every byte
/// the proxy wrote back.
async fn auth_exchange(request: &'static [u8], token: Option<&'static [u8]>) -> (bool, Vec<u8>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (io, _) = listener.accept().await.unwrap();
        let mut io = zero_platform_tokio::TokioSocket::new(io);
        let result = crate::HttpConnectInbound
            .accept_next_command_with_auth(&mut io, token)
            .await;
        let accepted = matches!(&result, Ok(Some(_)));
        if let Err(error) = result {
            let handled = crate::HttpConnectInbound
                .send_accept_error_response(&mut io, &error)
                .await
                .unwrap();
            assert!(handled, "typed accept errors must be answered on the wire");
        }
        accepted
    });
    let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
    client.write_all(request).await.unwrap();
    client.shutdown().await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    (server.await.unwrap(), response)
}

const BASIC_TOKEN: &str = "dXNlcjpwYXNzLXRva2Vu";

fn assert_auth_required(response: &[u8]) {
    let response = std::str::from_utf8(response).unwrap();
    assert!(
        response.starts_with("HTTP/1.1 407 Proxy Authentication Required\r\n"),
        "{response}"
    );
    assert!(
        response.contains("Proxy-Authenticate: Basic realm=\"Zero\"\r\n"),
        "{response}"
    );
    assert!(response.contains("Connection: close\r\n"), "{response}");
    assert!(
        !response.contains(BASIC_TOKEN),
        "407 must not echo the credential"
    );
}

#[tokio::test]
async fn basic_token_inbound_rejects_missing_wrong_length_and_forward_credentials() {
    for request in [
        concat!(
            "CONNECT 127.0.0.1:321 HTTP/1.1\r\n",
            "Host: 127.0.0.1:321\r\n\r\n"
        ),
        concat!(
            "CONNECT 127.0.0.1:321 HTTP/1.1\r\n",
            "Proxy-Authorization: Basic d3JvbmctdG9rZW4tYWJj\r\n\r\n"
        ),
        // Same fixed prefix but a longer token still fails the length gate.
        concat!(
            "CONNECT 127.0.0.1:321 HTTP/1.1\r\n",
            "Proxy-Authorization: Basic dXNlcjpwYXNzLXRva2VuWA==\r\n\r\n"
        ),
        // Forward (GET) requests go through the same credential check.
        concat!(
            "GET http://127.0.0.1:321/ HTTP/1.1\r\n",
            "Host: 127.0.0.1:321\r\n\r\n"
        ),
    ] {
        let (accepted, response) =
            auth_exchange(request.as_bytes(), Some(BASIC_TOKEN.as_bytes())).await;
        assert!(!accepted, "unauthenticated request accepted: {request}");
        assert_auth_required(&response);
    }
}

#[tokio::test]
async fn duplicate_proxy_authorization_headers_are_rejected_even_when_one_matches() {
    let request = concat!(
        "CONNECT 127.0.0.1:321 HTTP/1.1\r\n",
        "Proxy-Authorization: Basic dXNlcjpwYXNzLXRva2Vu\r\n",
        "Proxy-Authorization: Basic dXNlcjpwYXNzLXRva2Vu\r\n\r\n"
    );
    let (accepted, response) =
        auth_exchange(request.as_bytes(), Some(BASIC_TOKEN.as_bytes())).await;
    assert!(
        !accepted,
        "a request with two credentials must not pick one to trust"
    );
    assert_auth_required(&response);
}

#[tokio::test]
async fn matching_basic_token_accepts_the_command_without_writing_a_reply() {
    for request in [
        concat!(
            "CONNECT 127.0.0.1:321 HTTP/1.1\r\n",
            "Proxy-Authorization: Basic dXNlcjpwYXNzLXRva2Vu\r\n\r\n"
        ),
        // The auth scheme is case-insensitive per RFC 7235 and the exact token
        // bytes are compared.
        concat!(
            "CONNECT 127.0.0.1:321 HTTP/1.1\r\n",
            "proxy-authorization: bAsIc dXNlcjpwYXNzLXRva2Vu\r\n\r\n"
        ),
    ] {
        let (accepted, response) =
            auth_exchange(request.as_bytes(), Some(BASIC_TOKEN.as_bytes())).await;
        assert!(accepted, "valid credential rejected: {request}");
        assert!(
            response.is_empty(),
            "the CONNECT reply is written by the accepted stream, not the accept path"
        );
    }
}

#[tokio::test]
async fn plain_http_inbound_ignores_credentials() {
    let request = concat!(
        "CONNECT 127.0.0.1:321 HTTP/1.1\r\n",
        "Proxy-Authorization: Basic d3JvbmctdG9rZW4tYWJj\r\n\r\n"
    );
    let (accepted, response) = auth_exchange(request.as_bytes(), None).await;
    assert!(accepted);
    assert!(response.is_empty());
}

#[tokio::test]
async fn rotated_basic_token_source_rejects_the_previous_credential() {
    let old = concat!(
        "CONNECT 127.0.0.1:321 HTTP/1.1\r\n",
        "Proxy-Authorization: Basic dXNlcjpwYXNzLXRva2V1\r\n\r\n"
    );
    let (accepted, response) = auth_exchange(old.as_bytes(), Some(BASIC_TOKEN.as_bytes())).await;
    assert!(
        !accepted,
        "the retired credential must not survive a rebuild"
    );
    assert_auth_required(&response);

    let current = concat!(
        "CONNECT 127.0.0.1:321 HTTP/1.1\r\n",
        "Proxy-Authorization: Basic dXNlcjpwYXNzLXRva2Vu\r\n\r\n"
    );
    let (accepted, _) = auth_exchange(current.as_bytes(), Some(BASIC_TOKEN.as_bytes())).await;
    assert!(accepted);
}

#[test]
fn basic_token_changes_the_hashed_static_identity_without_exposing_the_secret() {
    use std::num::NonZeroUsize;
    use zero_platform_tokio::contract::component::{AcceptedTcpLimits, ComponentFactory};

    let listen = Destination::new(Address::Ipv4([127, 0, 0, 1]), 8080);
    let accepted = AcceptedTcpLimits {
        max_sockets: NonZeroUsize::new(16).unwrap(),
        max_tasks_per_socket: NonZeroUsize::new(1).unwrap(),
        max_resources_per_socket: 0,
    };
    let attempts = NonZeroUsize::new(1).unwrap();
    let plain = InboundOptions::new(listen.clone(), accepted, attempts).unwrap();
    let first = InboundOptions::with_basic_token(
        listen.clone(),
        accepted,
        attempts,
        Some("Zmlyc3QtdG9rZW4tMTZieXRlcw=="),
    )
    .unwrap();
    let second = InboundOptions::with_basic_token(
        listen,
        accepted,
        attempts,
        Some("c2Vjb25kLXRva2VuLTE2Ynl0ZXM="),
    )
    .unwrap();

    let describe = |options: &InboundOptions| crate::component::InboundFactory.describe(options);
    let plain = describe(&plain);
    let first = describe(&first);
    let second = describe(&second);
    assert_ne!(plain.static_identity, first.static_identity);
    assert_ne!(first.static_identity, second.static_identity);
    for (spec, token) in [
        (&first, "Zmlyc3QtdG9rZW4tMTZieXRlcw=="),
        (&second, "c2Vjb25kLXRva2VuLTE2Ynl0ZXM="),
    ] {
        assert!(!spec
            .static_identity
            .windows(token.len())
            .any(|window| window == token.as_bytes()));
    }
}

#[test]
fn invalid_basic_token_options_are_rejected_before_construction() {
    use std::num::NonZeroUsize;
    use zero_platform_tokio::contract::component::AcceptedTcpLimits;

    let listen = Destination::new(Address::Ipv4([127, 0, 0, 1]), 8080);
    let accepted = AcceptedTcpLimits {
        max_sockets: NonZeroUsize::new(16).unwrap(),
        max_tasks_per_socket: NonZeroUsize::new(1).unwrap(),
        max_resources_per_socket: 0,
    };
    let attempts = NonZeroUsize::new(1).unwrap();
    // Library callers cannot bypass the config validator: the same pure
    // validator runs before any listener options exist.
    for token in [
        "",
        "short",
        "dXNlcjpwYXNzLXRva2VuLTEyIQ!",
        "dXNlcjpwYXNzLXRva2VuLTEyLQ-_",
    ] {
        assert!(
            InboundOptions::with_basic_token(listen.clone(), accepted, attempts, Some(token))
                .is_err(),
            "token must be rejected: {token:?}"
        );
    }
}

#[path = "requests.rs"]
mod requests;
