use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Instant;

use tailscale::key::{DiscoPrivate, NodePrivate};
use tailscale::magicsock::{MagicAction, Magicsock, NatTelemetry};
use tailscale::portmap::{
    build_nat_pmp_external_ip_request, build_nat_pmp_udp_map_request, build_pcp_udp_map_request,
    build_ssdp_msearch, build_upnp_add_port_mapping_request,
    build_upnp_delete_port_mapping_request, build_upnp_get_external_ip_request,
    extract_igd_control_url, parse_http_url, parse_nat_pmp_external_ip_response,
    parse_nat_pmp_udp_map_response, parse_pcp_udp_map_response, parse_ssdp_location,
    parse_upnp_external_ip_response, PortmapError, PortmapProtocol,
};
use tailscale::stun::{build_binding_response, parse_binding_request};
use tailscale::tailcfg::{ENDPOINT_TYPE_LOCAL, ENDPOINT_TYPE_PORTMAPPED, ENDPOINT_TYPE_STUN};
use tailscale::validation::DEFAULT_MTU;

#[test]
fn nat_pmp_external_ip_and_udp_map_roundtrip_and_errors() {
    assert_eq!(build_nat_pmp_external_ip_request(), [0, 0]);

    let mut ext_resp = [0u8; 12];
    ext_resp[0] = 0;
    ext_resp[1] = 128;
    ext_resp[8..12].copy_from_slice(&[203, 0, 113, 42]);
    assert_eq!(
        parse_nat_pmp_external_ip_response(&ext_resp).unwrap(),
        Ipv4Addr::new(203, 0, 113, 42)
    );

    // Gateway error code
    let mut err_resp = ext_resp;
    err_resp[2..4].copy_from_slice(&2u16.to_be_bytes());
    assert_eq!(
        parse_nat_pmp_external_ip_response(&err_resp),
        Err(PortmapError::GatewayError(2))
    );

    let map_req = build_nat_pmp_udp_map_request(41641, 41641, 7200);
    assert_eq!(map_req[0], 0);
    assert_eq!(map_req[1], 1);
    assert_eq!(u16::from_be_bytes([map_req[4], map_req[5]]), 41641);
    assert_eq!(u16::from_be_bytes([map_req[6], map_req[7]]), 41641);
    assert_eq!(
        u32::from_be_bytes([map_req[8], map_req[9], map_req[10], map_req[11]]),
        7200
    );

    let mut map_resp = [0u8; 16];
    map_resp[0] = 0;
    map_resp[1] = 129;
    map_resp[8..10].copy_from_slice(&41641u16.to_be_bytes());
    map_resp[10..12].copy_from_slice(&51820u16.to_be_bytes());
    map_resp[12..16].copy_from_slice(&3600u32.to_be_bytes());
    assert_eq!(
        parse_nat_pmp_udp_map_response(&map_resp).unwrap(),
        (41641, 51820, 3600)
    );
}

#[test]
fn pcp_udp_map_roundtrip_nonce_mismatch_and_ipv6() {
    let nonce = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
    ];
    let req = build_pcp_udp_map_request(nonce, Ipv4Addr::new(192, 168, 1, 10), 41641, 41641, 7200);
    assert_eq!(req[0], 2);
    assert_eq!(req[1], 1);
    assert_eq!(req[36], 17);
    assert_eq!(&req[24..36], &nonce);

    // Valid IPv4-mapped response
    let mut resp = [0u8; 60];
    resp[0] = 2;
    resp[1] = 0x81;
    resp[3] = 0;
    resp[4..8].copy_from_slice(&7200u32.to_be_bytes());
    resp[24..36].copy_from_slice(&nonce);
    resp[36] = 17;
    resp[40..42].copy_from_slice(&41641u16.to_be_bytes());
    resp[42..44].copy_from_slice(&55555u16.to_be_bytes());
    resp[44..60].copy_from_slice(&Ipv4Addr::new(198, 51, 100, 77).to_ipv6_mapped().octets());

    let (addr, lifetime) = parse_pcp_udp_map_response(&resp, &nonce).unwrap();
    assert_eq!(
        addr,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)), 55555)
    );
    assert_eq!(lifetime, 7200);

    // Nonce mismatch rejected
    let wrong_nonce = [0x00; 12];
    assert_eq!(
        parse_pcp_udp_map_response(&resp, &wrong_nonce),
        Err(PortmapError::NonceMismatch)
    );

    // Pure IPv6 external mapping
    let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x42);
    resp[44..60].copy_from_slice(&v6.octets());
    let (addr6, _) = parse_pcp_udp_map_response(&resp, &nonce).unwrap();
    assert_eq!(addr6, SocketAddr::new(IpAddr::V6(v6), 55555));
}

#[test]
fn upnp_ssdp_igd_xml_and_soap_roundtrip() {
    let msearch = build_ssdp_msearch("urn:schemas-upnp-org:device:InternetGatewayDevice:1");
    let msearch_str = std::str::from_utf8(&msearch).unwrap();
    assert!(msearch_str.starts_with("M-SEARCH * HTTP/1.1\r\n"));
    assert!(msearch_str.contains("HOST: 239.255.255.250:1900"));

    let ssdp_reply = b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nLOCATION: http://192.168.1.1:5000/rootDesc.xml\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
    let loc = parse_ssdp_location(ssdp_reply).unwrap();
    assert_eq!(loc, "http://192.168.1.1:5000/rootDesc.xml");
    assert_eq!(
        parse_http_url(&loc),
        Some(("192.168.1.1".to_string(), 5000, "/rootDesc.xml".to_string()))
    );

    let xml = r#"<root><device><serviceList>
        <service>
            <serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType>
            <controlURL>/ctl/IPConn</controlURL>
        </service>
    </serviceList></device></root>"#;
    let (svc, ctrl) = extract_igd_control_url(xml, &loc).unwrap();
    assert_eq!(svc, "urn:schemas-upnp-org:service:WANIPConnection:2");
    assert_eq!(ctrl, "http://192.168.1.1:5000/ctl/IPConn");

    let add_req = build_upnp_add_port_mapping_request(
        "192.168.1.1:5000",
        "/ctl/IPConn",
        &svc,
        Ipv4Addr::new(192, 168, 1, 20),
        41641,
        41641,
        7200,
    );
    let add_str = std::str::from_utf8(&add_req).unwrap();
    assert!(add_str
        .contains("SOAPACTION: \"urn:schemas-upnp-org:service:WANIPConnection:2#AddPortMapping\""));
    assert!(add_str.contains("<NewInternalClient>192.168.1.20</NewInternalClient>"));

    let del_req =
        build_upnp_delete_port_mapping_request("192.168.1.1:5000", "/ctl/IPConn", &svc, 41641);
    let del_str = std::str::from_utf8(&del_req).unwrap();
    assert!(del_str.contains(
        "SOAPACTION: \"urn:schemas-upnp-org:service:WANIPConnection:2#DeletePortMapping\""
    ));
    assert!(del_str.contains("<NewExternalPort>41641</NewExternalPort>"));
    assert!(del_str.contains("<NewProtocol>UDP</NewProtocol>"));

    let ip_req = build_upnp_get_external_ip_request("192.168.1.1:5000", "/ctl/IPConn", &svc);
    assert!(std::str::from_utf8(&ip_req)
        .unwrap()
        .contains("GetExternalIPAddress"));

    let soap_resp = "<s:Envelope><s:Body><u:GetExternalIPAddressResponse><NewExternalIPAddress>203.0.113.88</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>";
    assert_eq!(
        parse_upnp_external_ip_response(soap_resp),
        Some(Ipv4Addr::new(203, 0, 113, 88))
    );
    assert_eq!(PortmapProtocol::Pcp.as_str(), "pcp");
    assert_eq!(PortmapProtocol::NatPmp.as_str(), "nat-pmp");
    assert_eq!(PortmapProtocol::Upnp.as_str(), "upnp");
}

#[test]
fn magicsock_tracks_symmetric_nat_ipv6_and_portmapped_endpoint() {
    let node_priv = NodePrivate::generate();
    let disco_priv = DiscoPrivate::generate();
    let mut sock = Magicsock::new(&node_priv, disco_priv, DEFAULT_MTU).unwrap();
    let now = Instant::now();

    assert_eq!(sock.nat_telemetry(), NatTelemetry::default());

    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)), 41641);
    let _ = sock.set_local_endpoints(vec![local]);

    // First IPv4 STUN server responds: not enough servers yet for symmetry determination
    let (tx1, req1) = sock.create_stun_probe(now);
    assert_eq!(parse_binding_request(&req1).unwrap(), tx1);
    let stun_srv1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 3478);
    let mapped1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 40001);
    let resp1 = build_binding_response(tx1, mapped1);
    let _ = sock.receive_udp(now, stun_srv1, &resp1);
    assert_eq!(sock.nat_telemetry().mapping_varies_by_dest_ip, None);

    // Second IPv4 STUN server returns SAME reflexive port -> endpoint-independent NAT
    let (tx2, _) = sock.create_stun_probe(now);
    let stun_srv2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)), 3478);
    let resp2 = build_binding_response(tx2, mapped1);
    let _ = sock.receive_udp(now, stun_srv2, &resp2);
    assert_eq!(sock.nat_telemetry().mapping_varies_by_dest_ip, Some(false));

    // Third IPv4 STUN server returns DIFFERENT reflexive port -> symmetric NAT detected
    let (tx3, _) = sock.create_stun_probe(now);
    let stun_srv3 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3)), 3478);
    let mapped3 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 49999);
    let resp3 = build_binding_response(tx3, mapped3);
    let _ = sock.receive_udp(now, stun_srv3, &resp3);
    assert_eq!(sock.nat_telemetry().mapping_varies_by_dest_ip, Some(true));

    // IPv6 STUN server responds -> working_ipv6 = Some(true)
    let (tx6, _) = sock.create_stun_probe(now);
    let stun_srv6 = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        3478,
    );
    let mapped6 = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 9)),
        41641,
    );
    let resp6 = build_binding_response(tx6, mapped6);
    let _ = sock.receive_udp(now, stun_srv6, &resp6);
    assert_eq!(sock.nat_telemetry().working_ipv6, Some(true));

    // Portmapped endpoint is advertised first with ENDPOINT_TYPE_PORTMAPPED
    let pm_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 51820);
    let changed = sock.set_portmap_endpoint(Some(pm_addr));
    match changed {
        Some(MagicAction::EndpointsChanged {
            endpoints,
            endpoint_types,
        }) => {
            assert_eq!(endpoints[0], pm_addr.to_string());
            assert_eq!(endpoint_types[0], ENDPOINT_TYPE_PORTMAPPED);
            assert!(endpoint_types.contains(&ENDPOINT_TYPE_STUN));
            assert!(endpoint_types.contains(&ENDPOINT_TYPE_LOCAL));
        }
        other => panic!("expected EndpointsChanged, got {other:?}"),
    }

    // Network change clears stale NAT telemetry and portmap endpoint
    let _ = sock.handle_network_change(now);
    assert_eq!(sock.nat_telemetry(), NatTelemetry::default());
    assert!(!sock.advertised_endpoints().contains(&pm_addr.to_string()));
}
