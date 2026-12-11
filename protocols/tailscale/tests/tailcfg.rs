use std::collections::BTreeMap;

use tailscale::key::{ChallengePublic, DiscoPublic, MachinePublic, NlPublic, NodePublic};
use tailscale::tailcfg::{
    parse_legacy_derp_region, DerpNode, EarlyNoise, Hostinfo, KeyResponse, MapRequest, MapResponse,
    NetInfo, PeerChange, RegisterAuth, RegisterRequest, RegisterResponse, Service, DERP_MAGIC_IP,
    ENDPOINT_TYPE_LOCAL, ENDPOINT_TYPE_STUN, ZERO_TIME,
};

fn node_key(byte: u8) -> NodePublic {
    NodePublic::from_bytes([byte; 32])
}

#[test]
fn key_response_and_early_noise_json_roundtrip() {
    let mkey = MachinePublic::from_bytes([0x11; 32]);
    let json = format!(
        r#"{{"legacyPublicKey":"mkey:{}","publicKey":"{mkey}","extra":123}}"#,
        "00".repeat(32)
    );
    let parsed: KeyResponse = serde_json::from_str(&json).expect("parse KeyResponse");
    assert_eq!(parsed.public_key, Some(mkey));
    assert!(parsed.legacy_public_key.is_some());

    let empty: KeyResponse = serde_json::from_str(r#"{"publicKey":""}"#).expect("empty key");
    assert_eq!(empty.public_key, None);

    let chal = ChallengePublic::from_bytes([0x22; 32]);
    let early: EarlyNoise = serde_json::from_str(&format!(r#"{{"nodeKeyChallenge":"{chal}"}}"#))
        .expect("parse EarlyNoise");
    assert_eq!(early.node_key_challenge, Some(chal));
}

#[test]
fn register_request_and_response_wire_format() {
    let req = RegisterRequest {
        version: 151,
        node_key: node_key(0x01),
        old_node_key: None,
        nl_key: NlPublic::from_bytes([0x02; 32]),
        auth: Some(RegisterAuth {
            auth_key: "tskey-auth-123".to_string(),
        }),
        hostinfo: Some(Hostinfo {
            ipn_version: "1.106.4-zero".to_string(),
            backend_log_id: "aa".repeat(32),
            os: "linux".to_string(),
            hostname: "zero-box".to_string(),
            package: "tsnet".to_string(),
            userspace: true,
            services: vec![Service {
                proto: "peerapi4".to_string(),
                port: 12345,
                description: String::new(),
            }],
            ..Hostinfo::default()
        }),
        ephemeral: true,
        ..RegisterRequest::default()
    };

    let value = serde_json::to_value(&req).expect("serialize RegisterRequest");
    assert_eq!(value["Version"], 151);
    assert_eq!(value["Expiry"], ZERO_TIME);
    assert_eq!(value["Auth"]["AuthKey"], "tskey-auth-123");
    assert!(value.get("OldNodeKey").is_none());
    assert_eq!(value["Hostinfo"]["Package"], "tsnet");
    assert_eq!(value["Hostinfo"]["Userspace"], true);

    let resp: RegisterResponse = serde_json::from_str(
        r#"{
            "NodeKeyExpired": false,
            "MachineAuthorized": true,
            "AuthURL": null,
            "NodeKeySignature": null,
            "Error": null,
            "User": {"ID": 42, "DisplayName": "Alice"}
        }"#,
    )
    .expect("parse RegisterResponse");
    assert!(resp.machine_authorized);
    assert!(!resp.node_key_expired);
    assert_eq!(resp.auth_url, "");
    assert_eq!(resp.error, "");
}

#[test]
fn map_request_wire_format() {
    let mut derp_latency = BTreeMap::new();
    derp_latency.insert("1-v4".to_string(), 0.015);
    let req = MapRequest {
        version: 151,
        compress: "zstd".to_string(),
        keep_alive: true,
        node_key: node_key(0x03),
        disco_key: DiscoPublic::from_bytes([0x04; 32]),
        stream: true,
        omit_peers: false,
        hostinfo: Some(Hostinfo {
            net_info: Some(NetInfo {
                preferred_derp: 1,
                working_udp: Some(true),
                working_ipv6: Some(false),
                derp_latency,
                ..NetInfo::default()
            }),
            ..Hostinfo::default()
        }),
        endpoints: vec![
            "203.0.113.5:41641".to_string(),
            "192.168.1.10:41641".to_string(),
        ],
        endpoint_types: vec![ENDPOINT_TYPE_STUN, ENDPOINT_TYPE_LOCAL],
    };

    let value = serde_json::to_value(&req).expect("serialize MapRequest");
    assert_eq!(value["Compress"], "zstd");
    assert_eq!(value["Stream"], true);
    assert_eq!(value["Hostinfo"]["NetInfo"]["PreferredDERP"], 1);
    assert_eq!(value["EndpointTypes"], serde_json::json!([2, 1]));
}

#[test]
fn map_response_deserializes_go_nulls_and_complex_fields() {
    let nkey = node_key(0x09);
    let json = format!(
        r#"{{
            "KeepAlive": false,
            "Node": {{
                "ID": 10,
                "StableID": "n10",
                "Name": "self.tail1234.ts.net.",
                "Key": "{nkey}",
                "Machine": "",
                "DiscoKey": null,
                "Addresses": ["100.64.0.1/32"],
                "AllowedIPs": null,
                "Endpoints": null,
                "DERP": "127.3.3.40:5",
                "Tags": null,
                "CapMap": {{"tailscale.com/cap/test": null}}
            }},
            "DERPMap": {{
                "HomeParams": {{"RegionScore": {{"1": 0.9}}}},
                "Regions": {{
                    "1": {{
                        "RegionID": 1,
                        "RegionCode": "nyc",
                        "RegionName": "New York",
                        "Nodes": [{{
                            "Name": "1a",
                            "RegionID": 1,
                            "HostName": "derp1.tailscale.com",
                            "STUNPort": 0,
                            "DERPPort": 0
                        }}]
                    }},
                    "2": null
                }},
                "omitDefaultRegions": true
            }},
            "Peers": null,
            "PeersChanged": null,
            "PeersRemoved": null,
            "PeersChangedPatch": null,
            "PeerSeenChange": {{"100": true}},
            "OnlineChange": {{"100": false}},
            "DNSConfig": {{
                "Resolvers": [{{"Addr": "1.1.1.1", "BootstrapResolution": null}}],
                "Routes": {{"corp.internal": null}},
                "Proxied": true
            }},
            "PacketFilter": [{{
                "SrcIPs": ["*"],
                "DstPorts": [{{"IP": "100.64.0.1", "Ports": {{"First": 80, "Last": 443}}}}],
                "IPProto": [6, 17]
            }}],
            "PingRequest": {{"URL": "https://controlplane.tailscale.com/ping", "URLIsNoise": true}},
            "UnknownFutureField": {{"nested": [1, 2, 3]}}
        }}"#
    );

    let resp: MapResponse = serde_json::from_str(&json).expect("parse MapResponse");
    let node = resp.node.expect("self node");
    assert_eq!(node.id, 10);
    assert_eq!(node.machine, None);
    assert_eq!(node.disco_key, None);
    assert_eq!(node.allowed_ips, None);
    assert_eq!(
        node.cap_map.get("tailscale.com/cap/test"),
        Some(&Vec::new())
    );

    let derp = resp.derp_map.expect("derp map");
    assert!(derp.omit_default_regions);
    let regions = derp.regions.expect("regions");
    assert!(regions.get(&1).and_then(|r| r.as_ref()).is_some());
    assert!(regions.get(&2).is_some_and(Option::is_none));

    assert_eq!(resp.peer_seen_change.get(&100), Some(&true));
    assert_eq!(resp.online_change.get(&100), Some(&false));

    let dns = resp.dns_config.expect("dns");
    assert!(dns.proxied);
    assert_eq!(dns.routes.get("corp.internal"), Some(&Vec::new()));

    let pf = resp.packet_filter.expect("packet filter");
    assert_eq!(pf.len(), 1);
    assert_eq!(pf[0].dst_ports[0].ports.first, 80);
    assert_eq!(pf[0].dst_ports[0].ports.last, 443);

    assert_eq!(
        resp.ping_request.as_ref().map(|p| p.url_is_noise),
        Some(true)
    );
}

#[test]
fn peer_change_derp_ports_and_legacy_derp_helper() {
    let patch: PeerChange = serde_json::from_str(
        r#"{
            "NodeID": 77,
            "DERPRegion": 9,
            "Cap": 151,
            "Endpoints": ["1.2.3.4:5678"],
            "DiscoKey": "",
            "CapMap": {"cap/a": null}
        }"#,
    )
    .expect("parse PeerChange");
    assert_eq!(patch.node_id, 77);
    assert_eq!(patch.derp_region, 9);
    assert_eq!(patch.disco_key, None);
    assert_eq!(
        patch.cap_map.as_ref().and_then(|m| m.get("cap/a")),
        Some(&Vec::new())
    );

    let default_node = DerpNode::default();
    assert_eq!(default_node.effective_derp_port(), 443);
    assert_eq!(default_node.effective_stun_port(), Some(3478));

    let disabled_stun = DerpNode {
        stun_port: -1,
        derp_port: 8443,
        ..DerpNode::default()
    };
    assert_eq!(disabled_stun.effective_derp_port(), 8443);
    assert_eq!(disabled_stun.effective_stun_port(), None);

    assert_eq!(
        parse_legacy_derp_region(&format!("{DERP_MAGIC_IP}:12")),
        Some(12)
    );
    assert_eq!(parse_legacy_derp_region("127.3.3.40:0"), None);
    assert_eq!(parse_legacy_derp_region("127.0.0.1:12"), None);
    assert_eq!(parse_legacy_derp_region(""), None);
}
