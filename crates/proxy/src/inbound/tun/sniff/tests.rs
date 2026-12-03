use super::{
    parse_http_host, parse_tls_extensions, sniff_tcp_target, sniff_tcp_target_with_options,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zero_core::{Address, Network, ProtocolType, Session, TargetHostSource};

#[test]
fn detects_ech_and_does_not_treat_outer_sni_as_the_hidden_name() {
    let hostname = b"public.example";
    let mut extensions = Vec::new();
    extensions.extend_from_slice(&0_u16.to_be_bytes());
    extensions.extend_from_slice(&((hostname.len() + 5) as u16).to_be_bytes());
    extensions.extend_from_slice(&((hostname.len() + 3) as u16).to_be_bytes());
    extensions.push(0);
    extensions.extend_from_slice(&(hostname.len() as u16).to_be_bytes());
    extensions.extend_from_slice(hostname);
    extensions.extend_from_slice(&0xfe0d_u16.to_be_bytes());
    extensions.extend_from_slice(&0_u16.to_be_bytes());

    let parsed = parse_tls_extensions(&extensions);
    assert_eq!(parsed.sni.as_deref(), Some("public.example"));
    assert!(parsed.encrypted_client_hello);
}

#[test]
fn parses_host_header_and_absolute_form_without_accepting_userinfo() {
    assert_eq!(
        parse_http_host(b"GET / HTTP/1.1\r\nhOsT: Example.COM:8080\r\n\r\n"),
        Some("Example.COM".to_owned())
    );
    assert_eq!(
        parse_http_host(b"GET http://absolute.example/path HTTP/1.1\r\n\r\n"),
        Some("absolute.example".to_owned())
    );
    assert_eq!(
        parse_http_host(b"GET http://user@unsafe.example/ HTTP/1.1\r\n\r\n"),
        None
    );
}

fn minimal_tls_client_hello(sni: &str) -> Vec<u8> {
    let hostname = sni.as_bytes();
    let mut server_name = Vec::new();
    server_name.extend_from_slice(&((hostname.len() + 3) as u16).to_be_bytes());
    server_name.push(0);
    server_name.extend_from_slice(&(hostname.len() as u16).to_be_bytes());
    server_name.extend_from_slice(hostname);

    let mut extensions = Vec::new();
    extensions.extend_from_slice(&0_u16.to_be_bytes());
    extensions.extend_from_slice(&(server_name.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&server_name);

    let mut client_hello = Vec::new();
    client_hello.extend_from_slice(&[0x03, 0x03]);
    client_hello.extend_from_slice(&[0_u8; 32]);
    client_hello.push(0);
    client_hello.extend_from_slice(&2_u16.to_be_bytes());
    client_hello.extend_from_slice(&[0x13, 0x01]);
    client_hello.extend_from_slice(&[1, 0]);
    client_hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    client_hello.extend_from_slice(&extensions);

    let mut handshake = vec![0x01];
    let len = client_hello.len();
    handshake.extend_from_slice(&[
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
    ]);
    handshake.extend_from_slice(&client_hello);

    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

#[tokio::test]
async fn full_port_sniff_detects_tls_http_bittorrent_and_ssh_on_arbitrary_ports() {
    // 1. TLS on non-standard port 9443 with override_destination = true
    let tls_bytes = minimal_tls_client_hello("custom-port.example");
    let (mut writer, reader) = tokio::io::duplex(tls_bytes.len() * 2);
    writer.write_all(&tls_bytes).await.unwrap();
    writer.shutdown().await.unwrap();
    let session = Session::new(
        0,
        Address::Ipv4([1, 2, 3, 4]),
        9443,
        Network::Tcp,
        ProtocolType::UNKNOWN,
    );
    let (session, mut stream) = sniff_tcp_target(session, reader).await;
    assert_eq!(
        session.target,
        Address::Domain("custom-port.example".to_owned())
    );
    assert_eq!(session.sni.as_deref(), Some("custom-port.example"));
    assert_eq!(session.sniffed_protocol, Some("tls"));
    assert_eq!(session.target_host_source, Some(TargetHostSource::TlsSni));
    let mut replayed = Vec::new();
    stream.read_to_end(&mut replayed).await.unwrap();
    assert_eq!(replayed, tls_bytes);

    // 2. HTTP on non-standard port 9080 with override_destination = false (route-only)
    let http_bytes = b"POST /api HTTP/1.1\r\nHost: api.example:9080\r\n\r\nbody";
    let (mut writer, reader) = tokio::io::duplex(256);
    writer.write_all(http_bytes).await.unwrap();
    writer.shutdown().await.unwrap();
    let ip = Address::Ipv4([1, 2, 3, 5]);
    let session = Session::new(0, ip.clone(), 9080, Network::Tcp, ProtocolType::UNKNOWN);
    let (session, mut stream) = sniff_tcp_target_with_options(session, reader, false).await;
    assert_eq!(session.target, ip);
    assert_eq!(
        session.route_target,
        Some(Address::Domain("api.example".to_owned()))
    );
    assert_eq!(session.sniffed_protocol, Some("http"));
    assert_eq!(session.target_host_source, Some(TargetHostSource::HttpHost));
    let mut replayed = Vec::new();
    stream.read_to_end(&mut replayed).await.unwrap();
    assert_eq!(replayed, http_bytes);

    // 3. BitTorrent on port 6881
    let mut bt_bytes = b"\x13BitTorrent protocol".to_vec();
    bt_bytes.extend_from_slice(&[0_u8; 48]);
    let (mut writer, reader) = tokio::io::duplex(256);
    writer.write_all(&bt_bytes).await.unwrap();
    writer.shutdown().await.unwrap();
    let ip = Address::Ipv4([1, 2, 3, 6]);
    let session = Session::new(0, ip.clone(), 6881, Network::Tcp, ProtocolType::UNKNOWN);
    let (session, mut stream) = sniff_tcp_target(session, reader).await;
    assert_eq!(session.target, ip);
    assert_eq!(session.sniffed_protocol, Some("bittorrent"));
    let mut replayed = Vec::new();
    stream.read_to_end(&mut replayed).await.unwrap();
    assert_eq!(replayed, bt_bytes);

    // 4. SSH on port 2222
    let ssh_bytes = b"SSH-2.0-OpenSSH_9.7\r\n";
    let (mut writer, reader) = tokio::io::duplex(128);
    writer.write_all(ssh_bytes).await.unwrap();
    writer.shutdown().await.unwrap();
    let ip = Address::Ipv4([1, 2, 3, 7]);
    let session = Session::new(0, ip.clone(), 2222, Network::Tcp, ProtocolType::UNKNOWN);
    let (session, mut stream) = sniff_tcp_target(session, reader).await;
    assert_eq!(session.target, ip);
    assert_eq!(session.sniffed_protocol, Some("ssh"));
    let mut replayed = Vec::new();
    stream.read_to_end(&mut replayed).await.unwrap();
    assert_eq!(replayed, ssh_bytes);
}

#[tokio::test]
async fn server_speaks_first_on_arbitrary_port_falls_back_cleanly_after_short_timeout() {
    let (_writer, reader) = tokio::io::duplex(64);
    let ip = Address::Ipv4([198, 51, 100, 10]);
    let session = Session::new(0, ip.clone(), 3306, Network::Tcp, ProtocolType::UNKNOWN);
    let (session, _stream) = sniff_tcp_target(session, reader).await;
    assert_eq!(session.target, ip);
    assert!(session.sniffed_protocol.is_none());
    assert!(session.route_target.is_none());
}
