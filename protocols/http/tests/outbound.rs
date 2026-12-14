use std::collections::VecDeque;

use http::{
    build_connect_request, encode_base64, format_connect_authority, parse_connect_response,
    ConnectProgress, HttpBasicAuth, HttpConnectError, HttpConnectOutbound, HttpOwnedBasicAuth,
};
use zero_core::Address;
use zero_traits::AsyncSocket;

#[derive(Debug, Default)]
struct MockSocket {
    reads: VecDeque<u8>,
    writes: Vec<u8>,
    fail_write: bool,
}

impl MockSocket {
    fn new(input: &[u8]) -> Self {
        Self {
            reads: input.iter().copied().collect(),
            writes: Vec::new(),
            fail_write: false,
        }
    }
}

impl AsyncSocket for MockSocket {
    type Error = ();

    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        let mut read = 0;
        while read < buf.len() {
            let Some(byte) = self.reads.pop_front() else {
                break;
            };
            buf[read] = byte;
            read += 1;
        }
        Ok(read)
    }

    async fn write_all(&mut self, buf: &[u8]) -> Result<(), Self::Error> {
        if self.fail_write {
            return Err(());
        }
        self.writes.extend_from_slice(buf);
        Ok(())
    }

    async fn shutdown(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

#[test]
fn formats_ipv4_ipv6_and_domain_authorities() {
    assert_eq!(
        format_connect_authority(&Address::Ipv4([192, 0, 2, 10]), 443).unwrap(),
        "192.0.2.10:443"
    );
    assert_eq!(
        format_connect_authority(
            &Address::Ipv6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            8443
        )
        .unwrap(),
        "[::1]:8443"
    );
    assert_eq!(
        format_connect_authority(
            &Address::Ipv6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            443
        )
        .unwrap(),
        "[2001:db8::1]:443"
    );
    assert_eq!(
        format_connect_authority(&Address::Domain("example.com".to_string()), 80).unwrap(),
        "example.com:80"
    );

    assert!(matches!(
        format_connect_authority(&Address::Domain("example.com".to_string()), 0),
        Err(HttpConnectError::InvalidConfig(_))
    ));
    assert!(matches!(
        format_connect_authority(&Address::Domain(String::new()), 443),
        Err(HttpConnectError::InvalidConfig(_))
    ));
    assert!(matches!(
        format_connect_authority(&Address::Domain("bad host".to_string()), 443),
        Err(HttpConnectError::InvalidConfig(_))
    ));
    assert!(matches!(
        format_connect_authority(&Address::Domain("bad\r\n.example".to_string()), 443),
        Err(HttpConnectError::InvalidConfig(_))
    ));
    assert!(matches!(
        format_connect_authority(&Address::Domain("bad:host".to_string()), 443),
        Err(HttpConnectError::InvalidConfig(_))
    ));
}

#[test]
fn encodes_rfc4648_base64_and_basic_auth_header() {
    assert_eq!(encode_base64(b""), "");
    assert_eq!(encode_base64(b"f"), "Zg==");
    assert_eq!(encode_base64(b"fo"), "Zm8=");
    assert_eq!(encode_base64(b"foo"), "Zm9v");
    assert_eq!(encode_base64(b"foob"), "Zm9vYg==");
    assert_eq!(encode_base64(b"fooba"), "Zm9vYmE=");
    assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
    assert_eq!(
        encode_base64(b"Aladdin:open sesame"),
        "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
    );

    let auth = HttpOwnedBasicAuth::new("alice", "s3cr3t").unwrap();
    let debug = format!("{auth:?}");
    assert!(!debug.contains("alice"));
    assert!(!debug.contains("s3cr3t"));

    let request = build_connect_request(
        &Address::Domain("target.example".to_string()),
        443,
        Some(auth.as_ref()),
        &[
            ("User-Agent".to_string(), "zero-client/1.0".to_string()),
            ("X-Trace".to_string(), "abc123".to_string()),
        ],
    )
    .unwrap();

    assert_eq!(
        String::from_utf8(request).unwrap(),
        concat!(
            "CONNECT target.example:443 HTTP/1.1\r\n",
            "Host: target.example:443\r\n",
            "Proxy-Authorization: Basic YWxpY2U6czNjcjN0\r\n",
            "User-Agent: zero-client/1.0\r\n",
            "X-Trace: abc123\r\n",
            "Proxy-Connection: Keep-Alive\r\n",
            "\r\n",
        )
    );
}

#[test]
fn custom_proxy_connection_header_is_not_duplicated() {
    let request = build_connect_request(
        &Address::Ipv4([10, 0, 0, 1]),
        8080,
        None,
        &[("Proxy-Connection".to_string(), "close".to_string())],
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(request).unwrap(),
        concat!(
            "CONNECT 10.0.0.1:8080 HTTP/1.1\r\n",
            "Host: 10.0.0.1:8080\r\n",
            "Proxy-Connection: close\r\n",
            "\r\n",
        )
    );
}

#[tokio::test]
async fn accepts_200_and_preserves_pipelined_payload_bytes() {
    let mut socket = MockSocket::new(
        b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: test\r\n\r\nSSH-2.0-OpenSSH\r\n",
    );
    let mut steps = Vec::new();
    let request = build_connect_request(
        &Address::Domain("ssh.example".to_string()),
        22,
        Some(HttpBasicAuth {
            username: "u",
            password: "p",
        }),
        &[],
    )
    .unwrap();

    let status = HttpConnectOutbound
        .connect_prepared(&mut socket, &request, |step| steps.push(step))
        .await
        .expect("200 succeeds");
    assert_eq!(status, 200);
    assert_eq!(
        steps,
        vec![
            ConnectProgress::Submitting,
            ConnectProgress::Submitted,
            ConnectProgress::Confirmed,
        ]
    );
    assert_eq!(socket.writes, request);

    let mut payload = [0_u8; 17];
    let read = socket.read(&mut payload).await.unwrap();
    assert_eq!(read, 17);
    assert_eq!(&payload, b"SSH-2.0-OpenSSH\r\n");
}

#[tokio::test]
async fn accepts_http10_and_2xx_without_reason_phrase() {
    let mut socket = MockSocket::new(b"HTTP/1.0 200\r\n\r\n");
    let status = HttpConnectOutbound
        .connect(&mut socket, &Address::Ipv4([1, 1, 1, 1]), 443, None, &[])
        .await
        .expect("HTTP/1.0 200 succeeds");
    assert_eq!(status, 200);

    assert_eq!(
        parse_connect_response(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap(),
        204
    );
}

#[tokio::test]
async fn reports_distinct_errors_for_407_403_and_502() {
    let mut steps = Vec::new();
    let mut socket = MockSocket::new(
        b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\n\r\n",
    );
    let request =
        build_connect_request(&Address::Ipv4([93, 184, 216, 34]), 443, None, &[]).unwrap();
    let err = HttpConnectOutbound
        .connect_prepared(&mut socket, &request, |step| steps.push(step))
        .await
        .expect_err("407 must fail");
    assert_eq!(
        err,
        HttpConnectError::AuthRequired {
            status: 407,
            reason: "Proxy Authentication Required".to_string(),
        }
    );
    assert!(err.is_upstream_rejection());
    assert_eq!(err.status_code(), Some(407));
    assert_eq!(
        steps,
        vec![
            ConnectProgress::Submitting,
            ConnectProgress::Submitted,
            ConnectProgress::Rejected,
        ]
    );

    let mut socket = MockSocket::new(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
    let err = HttpConnectOutbound
        .connect(
            &mut socket,
            &Address::Ipv4([93, 184, 216, 34]),
            443,
            None,
            &[],
        )
        .await
        .expect_err("403 must fail");
    assert_eq!(
        err,
        HttpConnectError::Rejected {
            status: 403,
            reason: "Forbidden".to_string(),
        }
    );
    assert!(err.to_string().contains("403"));

    let mut socket = MockSocket::new(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
    let err = HttpConnectOutbound
        .connect(
            &mut socket,
            &Address::Ipv4([93, 184, 216, 34]),
            443,
            None,
            &[],
        )
        .await
        .expect_err("502 must fail");
    assert_eq!(
        err,
        HttpConnectError::Rejected {
            status: 502,
            reason: "Bad Gateway".to_string(),
        }
    );
    assert!(err.to_string().contains("502"));
}

#[tokio::test]
async fn rejects_malformed_and_oversized_responses() {
    for raw in [
        b"HTTP/2 200 OK\r\n\r\n".as_slice(),
        b"HTTP/1.1 20 OK\r\n\r\n".as_slice(),
        b"HTTP/1.1 2000 OK\r\n\r\n".as_slice(),
        b"HTTP/1.1 abc OK\r\n\r\n".as_slice(),
        b"HTTP/1.1\r\n\r\n".as_slice(),
        b"HTTP/1.1  200 OK\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nBad Header: val\r\n\r\n".as_slice(),
    ] {
        let err = parse_connect_response(raw).expect_err("malformed response must fail");
        assert!(matches!(err, HttpConnectError::Protocol(_)), "got {err:?}");
        assert!(!err.is_upstream_rejection());
    }

    let mut eof_socket = MockSocket::new(b"");
    let err = HttpConnectOutbound
        .connect(
            &mut eof_socket,
            &Address::Ipv4([1, 1, 1, 1]),
            443,
            None,
            &[],
        )
        .await
        .expect_err("EOF must fail");
    assert!(matches!(err, HttpConnectError::Protocol(_)));

    let mut truncated = MockSocket::new(b"HTTP/1.1 200 OK\r\n");
    let err = HttpConnectOutbound
        .connect(&mut truncated, &Address::Ipv4([1, 1, 1, 1]), 443, None, &[])
        .await
        .expect_err("truncated response must fail");
    assert!(matches!(err, HttpConnectError::Protocol(_)));

    let mut oversized_bytes = b"HTTP/1.1 200 OK\r\nX-Pad: ".to_vec();
    oversized_bytes.resize(64 * 1024 + 16, b'a');
    oversized_bytes.extend_from_slice(b"\r\n\r\n");
    let mut oversized = MockSocket::new(&oversized_bytes);
    let err = HttpConnectOutbound
        .connect(&mut oversized, &Address::Ipv4([1, 1, 1, 1]), 443, None, &[])
        .await
        .expect_err("oversized head must fail");
    assert_eq!(
        err,
        HttpConnectError::Protocol("HTTP message head is too large")
    );
}
