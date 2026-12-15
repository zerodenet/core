use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tailscale::validation::{
    parse_cidr, parse_control_url, validate_endpoint, EndpointInput, IpPrefix, ParsedControlUrl,
    ValidationError, DEFAULT_CONTROL_URL, DEFAULT_MTU, MAX_MTU, MIN_MTU,
};

fn base_input() -> EndpointInput<'static> {
    EndpointInput {
        auth_key: Some("tskey-auth-k123456-abcdef"),
        ..EndpointInput::default()
    }
}

#[test]
fn parse_control_url_accepts_valid_variants() {
    let default = parse_control_url(DEFAULT_CONTROL_URL).expect("default URL");
    assert_eq!(
        default,
        ParsedControlUrl {
            scheme_https: true,
            host: "controlplane.tailscale.com".to_string(),
            port: None,
            base_path: String::new(),
        }
    );
    assert_eq!(default.effective_port(), 443);
    assert_eq!(default.authority(), "controlplane.tailscale.com");
    assert_eq!(default.to_string(), DEFAULT_CONTROL_URL);

    let ipv6 = parse_control_url("HTTP://[::1]:8080/headscale/").expect("ipv6 URL");
    assert!(!ipv6.scheme_https);
    assert_eq!(ipv6.host, "::1");
    assert_eq!(ipv6.port, Some(8080));
    assert_eq!(ipv6.base_path, "/headscale");
    assert_eq!(ipv6.effective_port(), 8080);
    assert_eq!(ipv6.authority(), "[::1]:8080");
    assert_eq!(ipv6.to_string(), "http://[::1]:8080/headscale");

    let ipv6_no_port = parse_control_url("https://[2001:db8::1]/").expect("ipv6 no port");
    assert_eq!(ipv6_no_port.host, "2001:db8::1");
    assert_eq!(ipv6_no_port.port, None);
    assert_eq!(ipv6_no_port.base_path, "");
    assert_eq!(ipv6_no_port.authority(), "[2001:db8::1]");

    let ipv4 = parse_control_url("http://127.0.0.1:8080").expect("ipv4 URL");
    assert_eq!(ipv4.host, "127.0.0.1");
    assert_eq!(ipv4.port, Some(8080));
}

#[test]
fn parse_control_url_rejects_malformed_inputs() {
    let bad_urls = [
        "",
        "ftp://controlplane.tailscale.com",
        "controlplane.tailscale.com",
        "https://",
        "https:///path",
        "https://user:pass@controlplane.tailscale.com",
        "https://controlplane.tailscale.com?foo=bar",
        "https://controlplane.tailscale.com#frag",
        "https://controlplane.tailscale.com/a b",
        "https://controlplane.tailscale.com\n",
        "https://controlplane.tailscale.com:0",
        "https://controlplane.tailscale.com:70000",
        "https://controlplane.tailscale.com:abc",
        "https://[::1",
        "https://::1:8080",
        "https://[not-ipv6]:8080",
        "https://-bad.example.com",
        "https://bad..example.com",
    ];
    for url in bad_urls {
        assert_eq!(
            parse_control_url(url),
            Err(ValidationError::InvalidControlUrl),
            "expected invalid control URL: {url:?}"
        );
    }
}

#[test]
fn ip_prefix_parse_network_contains_and_display() {
    let v4 = parse_cidr("192.168.1.42/24").expect("v4 cidr");
    assert_eq!(v4.address, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)));
    assert_eq!(v4.prefix_len, 24);
    assert_eq!(v4.to_string(), "192.168.1.42/24");
    assert_eq!(
        v4.network_address(),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0))
    );
    assert!(v4.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 255))));
    assert!(!v4.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 2, 1))));
    assert!(!v4.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));

    let default_v4: IpPrefix = "0.0.0.0/0".parse().expect("default v4");
    assert!(default_v4.contains(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
    assert_eq!(
        default_v4.network_address(),
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    );

    let v6 = parse_cidr("fd7a:115c:a1e0::1234/48").expect("v6 cidr");
    assert_eq!(
        v6.network_address(),
        IpAddr::V6("fd7a:115c:a1e0::".parse().unwrap())
    );
    assert!(v6.contains(IpAddr::V6("fd7a:115c:a1e0:abcd::1".parse().unwrap())));
    assert!(!v6.contains(IpAddr::V6("fd7a:115c:a1e1::1".parse().unwrap())));

    let default_v6 = parse_cidr("::/0").expect("default v6");
    assert!(default_v6.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert!(!default_v6.contains(IpAddr::V4(Ipv4Addr::LOCALHOST)));
}

#[test]
fn parse_cidr_rejects_invalid_inputs() {
    for bad in [
        "",
        "10.0.0.1",
        "10.0.0.1/",
        "10.0.0.1/33",
        "10.0.0.1/+24",
        "10.0.0.1/24/8",
        " 10.0.0.1/24",
        "::1/129",
        "not-an-ip/24",
    ] {
        assert_eq!(
            parse_cidr(bad),
            Err(ValidationError::InvalidCidr),
            "expected invalid cidr: {bad:?}"
        );
    }
}

#[test]
fn validate_endpoint_accepts_valid_configurations() {
    let routes = ["10.0.0.0/16", "10.0.1.0/24", "fd00::/48"];
    let input = EndpointInput {
        control_url: "https://controlplane.tailscale.com/",
        auth_key: Some("tskey-auth-k123456-secret"),
        hostname: Some("zero-node-1"),
        state_path: Some("/var/lib/zero/ts.json"),
        ephemeral: true,
        exit_node: Some("100.64.0.2"),
        exit_node_allow_lan_access: true,
        accept_routes: true,
        advertise_routes: &routes,
        advertise_exit_node: false,
        accept_dns: true,
        enable_portmap: true,
        mtu: DEFAULT_MTU,
        udp_port: 41641,
    };
    let validated = validate_endpoint(&input).expect("valid endpoint");
    assert_eq!(validated.hostname.as_deref(), Some("zero-node-1"));
    assert_eq!(validated.advertise_routes.len(), 3);
    assert_eq!(validated.mtu, DEFAULT_MTU);
    let debug = format!("{validated:?}");
    assert!(!debug.contains("tskey-auth-k123456-secret"));
    assert!(debug.contains("[REDACTED]"));

    let state_only = EndpointInput {
        auth_key: None,
        state_path: Some("state.json"),
        ..EndpointInput::default()
    };
    assert!(validate_endpoint(&state_only).is_ok());
}

#[test]
fn validate_endpoint_rejects_auth_state_hostname_mtu_routes_and_exit_node_errors() {
    let missing_both = EndpointInput::default();
    assert_eq!(
        validate_endpoint(&missing_both),
        Err(ValidationError::MissingAuthOrState)
    );

    let tl_key = EndpointInput {
        auth_key: Some("tskey-auth-abc--TLdeadbeef"),
        ..base_input()
    };
    assert_eq!(
        validate_endpoint(&tl_key),
        Err(ValidationError::UnsupportedTailnetLockAuthKey)
    );

    let bad_key = EndpointInput {
        auth_key: Some("tskey with space"),
        ..base_input()
    };
    assert_eq!(
        validate_endpoint(&bad_key),
        Err(ValidationError::InvalidAuthKey)
    );

    let empty_key = EndpointInput {
        auth_key: Some(""),
        ..base_input()
    };
    assert_eq!(
        validate_endpoint(&empty_key),
        Err(ValidationError::InvalidAuthKey)
    );

    let nul_state = EndpointInput {
        state_path: Some("bad\0path"),
        ..base_input()
    };
    assert_eq!(
        validate_endpoint(&nul_state),
        Err(ValidationError::InvalidStatePath)
    );

    let long_label = "a".repeat(64);
    for bad_host in [
        "",
        "-leading",
        "trailing-",
        "has.dot",
        "has_underscore",
        &long_label,
    ] {
        let input = EndpointInput {
            hostname: Some(bad_host),
            ..base_input()
        };
        assert_eq!(
            validate_endpoint(&input),
            Err(ValidationError::InvalidHostname),
            "expected invalid hostname: {bad_host:?}"
        );
    }

    let ok_63 = "a".repeat(63);
    assert!(validate_endpoint(&EndpointInput {
        hostname: Some(&ok_63),
        ..base_input()
    })
    .is_ok());

    for bad_mtu in [0, MIN_MTU - 1, MAX_MTU + 1] {
        let input = EndpointInput {
            mtu: bad_mtu,
            ..base_input()
        };
        assert_eq!(
            validate_endpoint(&input),
            Err(ValidationError::InvalidMtu(bad_mtu))
        );
    }
    assert!(validate_endpoint(&EndpointInput {
        mtu: MAX_MTU,
        ..base_input()
    })
    .is_ok());

    let dup_routes = ["10.1.0.0/24", "10.1.0.5/24"];
    assert_eq!(
        validate_endpoint(&EndpointInput {
            advertise_routes: &dup_routes,
            ..base_input()
        }),
        Err(ValidationError::DuplicateAdvertiseRoute)
    );

    let conflict_exit = EndpointInput {
        exit_node: Some("exit-1"),
        advertise_exit_node: true,
        ..base_input()
    };
    assert_eq!(
        validate_endpoint(&conflict_exit),
        Err(ValidationError::ConflictingExitNode)
    );

    let bad_exit = EndpointInput {
        exit_node: Some("exit node"),
        ..base_input()
    };
    assert_eq!(
        validate_endpoint(&bad_exit),
        Err(ValidationError::InvalidExitNode)
    );
}
