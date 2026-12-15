use serde_json::{json, Value};
use zero_api::EndpointDirections;
use zero_config::{EndpointProtocolConfig, OutboundProtocolConfig, RuntimeConfig, TailscaleSecret};

fn endpoint_config(protocol: Value) -> Value {
    json!({
        "endpoints": [{
            "tag": "ts",
            "protocol": protocol
        }],
        "route": {"rules": [], "final": {"type": "direct"}}
    })
}

fn minimal_protocol() -> Value {
    json!({
        "type": "tailscale",
        "auth_key": "tskey-auth-k123456CNTRL-secretvalue"
    })
}

#[test]
fn parses_tailscale_endpoint_defaults_and_materializes_outbound_only() {
    let parsed = RuntimeConfig::parse(&endpoint_config(minimal_protocol()).to_string()).unwrap();

    assert_eq!(parsed.endpoints.len(), 1);
    assert!(parsed.inbounds.is_empty());
    assert_eq!(parsed.outbounds.len(), 1);

    let EndpointProtocolConfig::Tailscale {
        control_url,
        auth_key,
        hostname,
        state_path,
        ephemeral,
        exit_node,
        exit_node_allow_lan_access,
        accept_routes,
        advertise_routes,
        advertise_exit_node,
        accept_dns,
        enable_portmap,
        mtu,
        udp_port,
    } = &parsed.endpoints[0].protocol
    else {
        panic!("expected tailscale endpoint");
    };
    assert_eq!(control_url, "https://controlplane.tailscale.com");
    assert_eq!(
        auth_key.as_ref().map(TailscaleSecret::as_str),
        Some("tskey-auth-k123456CNTRL-secretvalue")
    );
    assert!(hostname.is_none());
    assert!(state_path.is_none());
    assert!(!ephemeral);
    assert!(exit_node.is_none());
    assert!(!exit_node_allow_lan_access);
    assert!(!accept_routes);
    assert!(advertise_routes.is_empty());
    assert!(!advertise_exit_node);
    assert!(*accept_dns);
    assert!(*enable_portmap);
    assert_eq!(*mtu, 1280);
    assert_eq!(*udp_port, 0);

    let outbound = &parsed.outbounds[0];
    assert_eq!(outbound.tag, "ts");
    assert_eq!(outbound.protocol.protocol_name(), "tailscale");
    assert!(outbound.protocol.endpoint().is_none());
    assert!(matches!(
        outbound.protocol,
        OutboundProtocolConfig::Tailscale {
            mtu: 1280,
            accept_dns: true,
            enable_portmap: true,
            ..
        }
    ));
}

#[test]
fn parses_tailscale_endpoint_with_all_fields_and_bidirectional_without_listen() {
    let raw = json!({
        "endpoints": [{
            "tag": "ts-full",
            "enabled": true,
            "directions": {"inbound": true, "outbound": true},
            "protocol": {
                "type": "tailscale",
                "control_url": "https://headscale.example.com:8443/control",
                "auth_key": "tskey-auth-full-secret",
                "hostname": "zero-node-1",
                "state_path": "/var/lib/zero/tailscale.state",
                "ephemeral": true,
                "exit_node": "100.64.0.10",
                "exit_node_allow_lan_access": true,
                "accept_routes": true,
                "advertise_routes": ["10.20.0.0/16", "fd00:20::/64"],
                "advertise_exit_node": false,
                "accept_dns": false,
                "enable_portmap": false,
                "mtu": 1400,
                "udp_port": 41641
            }
        }],
        "route": {"rules": [], "final": {"type": "direct"}}
    });

    let parsed = RuntimeConfig::parse(&raw.to_string()).unwrap();
    assert!(parsed.inbounds.is_empty());
    assert_eq!(parsed.outbounds.len(), 1);
    assert!(parsed.endpoints[0].inbound().is_none());

    let OutboundProtocolConfig::Tailscale {
        control_url,
        auth_key,
        hostname,
        state_path,
        ephemeral,
        exit_node,
        exit_node_allow_lan_access,
        accept_routes,
        advertise_routes,
        advertise_exit_node,
        accept_dns,
        enable_portmap,
        mtu,
        udp_port,
    } = &parsed.outbounds[0].protocol
    else {
        panic!("expected tailscale outbound");
    };
    assert_eq!(control_url, "https://headscale.example.com:8443/control");
    assert_eq!(
        auth_key.as_ref().map(TailscaleSecret::as_str),
        Some("tskey-auth-full-secret")
    );
    assert_eq!(hostname.as_deref(), Some("zero-node-1"));
    assert_eq!(state_path.as_deref(), Some("/var/lib/zero/tailscale.state"));
    assert!(*ephemeral);
    assert_eq!(exit_node.as_deref(), Some("100.64.0.10"));
    assert!(*exit_node_allow_lan_access);
    assert!(*accept_routes);
    assert_eq!(advertise_routes, &["10.20.0.0/16", "fd00:20::/64"]);
    assert!(!advertise_exit_node);
    assert!(!accept_dns);
    assert!(!enable_portmap);
    assert_eq!(*mtu, 1400);
    assert_eq!(*udp_port, 41641);

    let bindings = parsed.endpoint_bindings();
    assert_eq!(bindings.len(), 1);
    assert_eq!(bindings[0].protocol, "tailscale");
    assert!(bindings[0].inbound_tags.is_empty());
    assert_eq!(bindings[0].outbound_tags, ["ts-full"]);
    assert_eq!(
        bindings[0].directions,
        EndpointDirections {
            inbound: true,
            outbound: true,
        }
    );
    assert_eq!(
        bindings[0].supported_directions,
        EndpointDirections {
            inbound: true,
            outbound: true,
        }
    );
    assert!(bindings[0].canonical);
}

#[test]
fn tailscale_secret_redacts_debug_and_roundtrips_json() {
    let raw_key = "tskey-auth-super-secret-token";
    let secret = TailscaleSecret::from(raw_key.to_owned());
    assert_eq!(secret.as_str(), raw_key);
    assert_eq!(TailscaleSecret::new(raw_key), secret);
    assert_eq!(format!("{secret:?}"), "TailscaleSecret([REDACTED])");

    let mut protocol = minimal_protocol();
    protocol["auth_key"] = json!(raw_key);
    let parsed = RuntimeConfig::parse(&endpoint_config(protocol).to_string()).unwrap();

    let debug = format!("{parsed:?}");
    assert!(!debug.contains(raw_key));
    assert!(debug.contains("TailscaleSecret([REDACTED])"));

    let serialized = serde_json::to_value(&parsed.outbounds[0].protocol).unwrap();
    assert_eq!(serialized["auth_key"], raw_key);
}

#[test]
fn rejects_listen_on_tailscale_endpoint() {
    let mut cfg = endpoint_config(minimal_protocol());
    cfg["endpoints"][0]["listen"] = json!({"address": "127.0.0.1", "port": 41641});

    let err = RuntimeConfig::parse(&cfg.to_string())
        .unwrap_err()
        .to_string();
    assert!(
        err.contains(
            "tailscale endpoint `ts` does not use `listen`; configure `protocol.udp_port` instead"
        ),
        "unexpected error: {err}"
    );
}

#[test]
fn delegates_tailscale_validation_errors() {
    let mut bad_url = minimal_protocol();
    bad_url["control_url"] = json!("ftp://controlplane.tailscale.com");
    assert!(RuntimeConfig::parse(&endpoint_config(bad_url).to_string())
        .unwrap_err()
        .to_string()
        .contains("control_url"));

    let missing_auth_and_state = json!({"type": "tailscale"});
    assert!(
        RuntimeConfig::parse(&endpoint_config(missing_auth_and_state).to_string())
            .unwrap_err()
            .to_string()
            .contains("auth_key or state_path")
    );

    let mut tl_key = minimal_protocol();
    let wrapped = "tskey-auth-secret--TL12345";
    tl_key["auth_key"] = json!(wrapped);
    let tl_err = RuntimeConfig::parse(&endpoint_config(tl_key).to_string())
        .unwrap_err()
        .to_string();
    assert!(tl_err.contains("--TL"));
    assert!(!tl_err.contains(wrapped));

    let mut bad_host = minimal_protocol();
    bad_host["hostname"] = json!("-invalid-host-");
    assert!(RuntimeConfig::parse(&endpoint_config(bad_host).to_string())
        .unwrap_err()
        .to_string()
        .contains("hostname"));

    let mut bad_mtu = minimal_protocol();
    bad_mtu["mtu"] = json!(1000);
    assert!(RuntimeConfig::parse(&endpoint_config(bad_mtu).to_string())
        .unwrap_err()
        .to_string()
        .contains("mtu 1000"));

    let mut conflict_exit = minimal_protocol();
    conflict_exit["exit_node"] = json!("100.64.0.5");
    conflict_exit["advertise_exit_node"] = json!(true);
    assert!(
        RuntimeConfig::parse(&endpoint_config(conflict_exit).to_string())
            .unwrap_err()
            .to_string()
            .contains("advertise_exit_node")
    );

    let mut bad_route = minimal_protocol();
    bad_route["advertise_routes"] = json!(["not-a-cidr"]);
    assert!(
        RuntimeConfig::parse(&endpoint_config(bad_route).to_string())
            .unwrap_err()
            .to_string()
            .contains("CIDR")
    );
}

#[test]
fn endpoint_bindings_and_borrowed_roles_match_for_canonical_and_legacy_tailscale() {
    let raw = json!({
        "endpoints": [{
            "tag": "ts-canon",
            "directions": {"inbound": true, "outbound": true},
            "protocol": {
                "type": "tailscale",
                "state_path": "/tmp/ts-canon.state"
            }
        }],
        "outbounds": [{
            "tag": "ts-legacy",
            "protocol": {
                "type": "tailscale",
                "state_path": "/tmp/ts-legacy.state"
            }
        }],
        "route": {"rules": [], "final": {"type": "direct"}}
    });
    let parsed = RuntimeConfig::parse(&raw.to_string()).unwrap();
    let bindings = parsed.endpoint_bindings();
    assert_eq!(bindings.len(), 2);

    let canon = bindings
        .iter()
        .find(|binding| binding.endpoint_id == "endpoint:ts-canon")
        .unwrap();
    assert_eq!(canon.protocol, "tailscale");
    assert!(canon.canonical);
    assert!(canon.inbound_tags.is_empty());
    assert_eq!(canon.outbound_tags, ["ts-canon"]);

    let legacy = bindings
        .iter()
        .find(|binding| binding.endpoint_id == "legacy:outbound:ts-legacy")
        .unwrap();
    assert_eq!(legacy.protocol, "tailscale");
    assert!(!legacy.canonical);
    assert!(legacy.inbound_tags.is_empty());
    assert_eq!(legacy.outbound_tags, ["ts-legacy"]);
    assert_eq!(legacy.directions, EndpointDirections::outbound_only());
    assert_eq!(
        legacy.supported_directions,
        EndpointDirections {
            inbound: true,
            outbound: true,
        }
    );

    for id in ["endpoint:ts-canon", "legacy:outbound:ts-legacy", "absent"] {
        for tag in ["ts-canon", "endpoint/ts-canon", "ts-legacy", "absent"] {
            for inbound in [false, true] {
                let expected = bindings.iter().any(|binding| {
                    binding.endpoint_id == id
                        && if inbound {
                            binding.inbound_tags.iter().any(|s| s == tag)
                        } else {
                            binding.outbound_tags.iter().any(|s| s == tag)
                        }
                });
                let actual = parsed
                    .borrowed_endpoint_roles()
                    .any(|role| role.matches_endpoint(id) && role.matches_role(inbound, tag));
                assert_eq!(actual, expected, "parity mismatch for {id}/{inbound}/{tag}");
            }
        }
    }
}

#[test]
fn serialization_strips_materialized_tailscale_projection() {
    let parsed = RuntimeConfig::parse(&endpoint_config(minimal_protocol()).to_string()).unwrap();
    assert_eq!(parsed.outbounds.len(), 1);

    let exported = serde_json::to_value(&parsed).unwrap();
    assert_eq!(exported["endpoints"].as_array().unwrap().len(), 1);
    assert!(exported["outbounds"].as_array().unwrap().is_empty());
    assert!(exported["inbounds"].as_array().unwrap().is_empty());

    let reparsed = RuntimeConfig::parse(&exported.to_string()).unwrap();
    assert_eq!(reparsed, parsed);
}

#[test]
fn automatic_route_prefixes_cover_tailnet_and_optional_exit_node() {
    let mut cfg = endpoint_config(minimal_protocol());
    cfg["route"]["auto_outbounds"] = json!(["ts"]);
    let parsed = RuntimeConfig::parse(&cfg.to_string()).unwrap();
    let routes = parsed.automatic_route_prefixes().unwrap();
    let pairs: Vec<(String, String)> = routes
        .into_iter()
        .map(|(net, tag)| (net.to_string(), tag))
        .collect();
    assert_eq!(
        pairs,
        vec![
            ("fd7a:115c:a1e0::/48".to_owned(), "ts".to_owned()),
            ("100.64.0.0/10".to_owned(), "ts".to_owned()),
        ]
    );

    let mut exit_protocol = minimal_protocol();
    exit_protocol["exit_node"] = json!("exit-peer");
    let mut exit_cfg = endpoint_config(exit_protocol);
    exit_cfg["route"]["auto_outbounds"] = json!(["ts"]);
    let parsed_exit = RuntimeConfig::parse(&exit_cfg.to_string()).unwrap();
    let exit_pairs: Vec<(String, String)> = parsed_exit
        .automatic_route_prefixes()
        .unwrap()
        .into_iter()
        .map(|(net, tag)| (net.to_string(), tag))
        .collect();
    assert_eq!(
        exit_pairs,
        vec![
            ("fd7a:115c:a1e0::/48".to_owned(), "ts".to_owned()),
            ("100.64.0.0/10".to_owned(), "ts".to_owned()),
            ("0.0.0.0/0".to_owned(), "ts".to_owned()),
            ("::/0".to_owned(), "ts".to_owned()),
        ]
    );

    let mut lan_protocol = minimal_protocol();
    lan_protocol["exit_node"] = json!("exit-peer");
    lan_protocol["exit_node_allow_lan_access"] = json!(true);
    let mut lan_cfg = endpoint_config(lan_protocol);
    lan_cfg["route"]["auto_outbounds"] = json!(["ts"]);
    let parsed_lan = RuntimeConfig::parse(&lan_cfg.to_string()).unwrap();
    let lan_pairs: Vec<(String, String)> = parsed_lan
        .automatic_route_prefixes()
        .unwrap()
        .into_iter()
        .map(|(net, tag)| (net.to_string(), tag))
        .collect();
    assert_eq!(
        lan_pairs[0],
        ("fd7a:115c:a1e0::/48".to_owned(), "ts".to_owned())
    );
    assert!(lan_pairs.contains(&("192.168.0.0/16".to_owned(), "direct".to_owned())));
    assert!(lan_pairs.contains(&("10.0.0.0/8".to_owned(), "direct".to_owned())));
    assert!(lan_pairs.contains(&("fc00::/7".to_owned(), "direct".to_owned())));
    assert!(lan_pairs.contains(&("0.0.0.0/0".to_owned(), "ts".to_owned())));

    let conflict_cfg = json!({
        "endpoints": [
            {"tag": "ts-a", "protocol": minimal_protocol()},
            {"tag": "ts-b", "protocol": minimal_protocol()}
        ],
        "route": {
            "rules": [],
            "auto_outbounds": ["ts-a", "ts-b"],
            "final": {"type": "direct"}
        }
    });
    let err = RuntimeConfig::parse(&conflict_cfg.to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("automatic IP route `100.64.0.0/10`"));
}
