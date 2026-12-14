//! Workspace-level dependency direction tests.
//!
//! These assertions lock ownership boundaries rather than file layouts.

use std::fs;
use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn rust_sources(root: &Path) -> Vec<PathBuf> {
    let mut sources = Vec::new();
    collect_rust_sources(root, &mut sources);
    sources
}

fn collect_rust_sources(root: &Path, sources: &mut Vec<PathBuf>) {
    for entry in
        fs::read_dir(root).unwrap_or_else(|error| panic!("read {}: {error}", root.display()))
    {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            collect_rust_sources(&path, sources);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            sources.push(path);
        }
    }
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

#[test]
fn mobile_ffi_uses_an_explicit_protocol_allowlist_not_cli_full_defaults() {
    let manifest = read(&workspace_root().join("crates/ffi/Cargo.toml"));
    let mobile = manifest
        .split("mobile = [")
        .nth(1)
        .unwrap()
        .split(']')
        .next()
        .unwrap();
    let mut actual: Vec<_> = mobile
        .lines()
        .filter_map(|line| {
            line.trim()
                .strip_prefix('"')
                .and_then(|line| line.strip_suffix("\","))
        })
        .collect();
    actual.sort_unstable();
    let mut expected = vec![
        "zero-proxy/socks5",
        "zero-proxy/http",
        "zero-proxy/mixed",
        "zero-proxy/vless",
        "zero-proxy/shadowsocks",
        "zero-proxy/trojan",
        "zero-proxy/vmess",
        "zero-proxy/hysteria2",
        "zero-proxy/wireguard",
        "zero-proxy/dns",
    ];
    expected.sort_unstable();
    assert_eq!(
        actual, expected,
        "mobile protocol additions require an explicit size review"
    );
    assert!(manifest.contains("zero-proxy = { path = \"../proxy\", default-features = false }"));
    let script = read(&workspace_root().join("bindings/android/scripts/build-android.sh"));
    assert!(script.contains("-p zero-ffi --no-default-features --features"));
}

#[test]
fn ffi_full_explicitly_exposes_new_protocols_without_expanding_mobile() {
    let manifest = read(&workspace_root().join("crates/ffi/Cargo.toml"));
    let full = manifest
        .split("full = [")
        .nth(1)
        .unwrap()
        .split(']')
        .next()
        .unwrap();
    for protocol in ["tailscale", "anytls", "tuic", "masque", "shadowtls"] {
        assert!(
            full.contains(&format!("\"zero-proxy/{protocol}\"")),
            "{protocol}"
        );
    }
}

// These ownership checks cover executable production sources. Config fixtures
// exercise real protocol options and may name those ADTs without dispatching them.
fn is_test_source(path: &Path) -> bool {
    path.components()
        .any(|component| component.as_os_str() == "tests")
        || path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name == "tests.rs" || name.ends_with("_tests.rs"))
}

fn adapter_feature_names() -> Vec<String> {
    let adapters = read(&workspace_root().join("crates/proxy/src/adapters/mod.rs"));
    let mut features = adapters
        .lines()
        .filter_map(|line| {
            line.trim()
                .strip_prefix("#[cfg(feature = \"")
                .and_then(|feature| feature.strip_suffix("\")]"))
                .map(str::to_owned)
        })
        .collect::<Vec<_>>();
    features.sort_unstable();
    features.dedup();
    features
}

fn non_http_protocol_feature_names() -> Vec<String> {
    adapter_feature_names()
        .into_iter()
        .filter(|feature| !matches!(feature.as_str(), "http" | "mixed"))
        .collect()
}

fn read_module(path: &Path) -> String {
    let mut sources = vec![path.to_path_buf()];
    let directory = path.with_extension("");
    if directory.is_dir() {
        sources.extend(rust_sources(&directory));
    }
    sources
        .into_iter()
        .filter(|path| !is_test_source(path))
        .map(|path| read(&path))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn transport_does_not_project_engine_outbound_leaves() {
    let transport = workspace_root().join("crates/transport/src");
    for path in rust_sources(&transport) {
        let source = read(&path);
        for forbidden in [
            "ResolvedLeafOutbound",
            "ProtocolTransportLeafResolver",
            "prepare_transport_bridge_leaf",
            "resolve_transport_leaf",
        ] {
            assert!(
                !source.contains(forbidden),
                "{} must remain independent of engine leaf projection `{forbidden}`",
                path.display()
            );
        }
    }
}

#[test]
fn dns_owned_udp_and_dot_sockets_follow_the_shared_egress_authority() {
    let dns = workspace_root().join("crates/dns/src");
    let dns_root = read(&dns.join("lib.rs"));
    let udp = read(&dns.join("udp.rs"));
    let backends = read(&dns.join("backends.rs"));
    let proxy_runtime = read(&workspace_root().join("crates/proxy/src/runtime.rs"));

    assert!(dns_root.contains("build_with_egress"));
    assert!(proxy_runtime.contains("DnsSystem::build_with_native_queries"));
    assert!(udp.contains("TokioDatagramSocket::bind_for_peer_on"));
    assert!(udp.contains("select_for_peer"));
    assert!(udp.contains("ensure_connectable"));
    assert!(!udp.contains("tokio::net::UdpSocket"));
    assert!(backends.contains("TokioSocket::connect_addr_on"));
    assert!(backends.contains("select_for_peer"));
    assert!(backends.contains("ensure_connectable"));
    assert!(!backends.contains("TcpStream::connect"));

    let direct = [
        read(&workspace_root().join("crates/proxy/src/transport/direct.rs")),
        read(&workspace_root().join("crates/proxy/src/transport/direct_dial.rs")),
    ]
    .join("\n");
    let datagram = read(&workspace_root().join("crates/transport/src/outbound_datagram.rs"));
    assert!(direct.contains("select_for_peer"));
    assert!(direct.contains("ensure_connectable"));
    assert!(datagram.contains("current_for_peer"));
}

#[test]
fn connector_webhooks_cross_the_application_egress_boundary() {
    let connector = read(&workspace_root().join("crates/connector/src/webhook.rs"));
    let services = read(&workspace_root().join("src/application/services.rs"));
    let network = read(&workspace_root().join("src/application/services/network.rs"));
    let proxy = read(&workspace_root().join("crates/proxy/src/runtime.rs"));

    assert!(connector.contains("dialer.connect(host, port)"));
    assert!(!connector.contains("reqwest"));
    assert!(!connector.contains("TcpStream::connect"));
    assert!(services.contains("start_with_proxy"));
    let installation = read(&workspace_root().join("src/application/services/installation.rs"));
    assert!(installation.contains("prepare_kernel_event_dispatcher_paused_with_network"));
    assert!(installation.contains("self.event_network.clone()"));
    assert!(
        installation.find("state.dispatcher = Some(").unwrap()
            < installation.find(".wait_ready()").unwrap()
    );
    assert!(installation.contains("self.stop_active_services(state).await?"));
    assert!(network.contains("select_for_peer"));
    assert!(network.contains("ensure_connectable"));
    let dial = read(&workspace_root().join("src/application/services/network/epoch/dial.rs"));
    assert!(
        dial.contains("NativeCarrierOpener::service(")
            && dial.contains("prepare_controlled_stream(")
    );
    assert!(dial.contains("selection.ensure_connectable()?"));
    assert!(dial.contains("self.originals"));
    assert!(dial.contains("control"));
    assert!(proxy.contains("pub fn egress_interface_control"));
}

#[test]
fn reverse_control_link_shares_control_request_and_crosses_the_dialer_boundary() {
    let root = workspace_root();
    let ipc_protocol = read(&root.join("src/ipc/protocol.rs"));
    assert!(
        ipc_protocol.contains("pub use zero_api::ControlRequest as IpcRequest;"),
        "local IPC and outbound control-link must share zero_api::ControlRequest"
    );

    let ws_transport = read(&root.join("crates/connector/src/control_link/ws.rs"));
    let grpc_transport = read(&root.join("crates/grpc/src/reverse.rs"));
    for (name, source) in [
        ("control-link WS transport", ws_transport),
        ("control-link gRPC transport", grpc_transport),
    ] {
        assert!(
            source.contains("dialer"),
            "{name} must dial through ControlLinkDialer"
        );
        assert!(
            !source.contains("TcpStream::connect") && !source.contains("reqwest"),
            "{name} must not bypass ControlLinkDialer with direct sockets or reqwest"
        );
    }

    let app_control_link = read(&root.join("src/application/services/control_link.rs"));
    assert!(
        app_control_link.contains("connect_outbound_tcp"),
        "Zero application must inject ProxyHandle's underlay-safe and detour-capable dialer"
    );
    let connector_manifest = read(&root.join("crates/connector/Cargo.toml"));
    assert!(
        !connector_manifest.contains("zero-proxy"),
        "zero-connector must remain decoupled from zero-proxy"
    );
}

#[test]
fn outbound_quic_node_resolution_stays_behind_the_runtime_dns_bridge() {
    let transport = read(&workspace_root().join("crates/transport/src/quic.rs"));
    let hysteria2 = read(&workspace_root().join("protocols/hysteria2/src/transport/connection.rs"));
    let doh = read(&workspace_root().join("crates/dns/src/backends/doh.rs"));
    let factory = read(&workspace_root().join("crates/transport/src/outbound_datagram.rs"));

    for (owner, source) in [
        ("generic QUIC", transport),
        ("Hysteria2 QUIC", hysteria2),
        ("DoH bootstrap", doh),
    ] {
        assert!(
            !source.contains("lookup_host"),
            "{owner} must not bypass the configured DNS subsystem"
        );
    }
    assert!(factory.contains("OutboundHostResolver"));
    assert!(factory.contains("resolve_server_addresses"));
}

#[test]
fn dns_detours_use_the_actual_host_query_and_node_providers() {
    let proxy = workspace_root().join("crates/proxy/src");
    let runtime = read(&proxy.join("runtime.rs"));
    let provider = read_module(&proxy.join("component/native_dns.rs"));
    for required in [
        "build_with_native_queries",
        "with_native_query_queries",
        "with_native_node_queries",
    ] {
        assert!(
            runtime.contains(required),
            "actual Proxy DNS provider: {required}"
        );
    }
    assert!(provider.contains("impl ComponentFactory for Factory"));
    assert!(provider.contains("StreamLoan") && provider.contains("DatagramLoan"));
    assert!(!runtime.contains("set_outbound_connector"));
    assert!(!provider.contains("Session::new(0"));
    let compatibility = read(&workspace_root().join("crates/dns/src/outbound.rs"));
    assert!(
        compatibility.contains("trait DnsOutboundConnector"),
        "standalone library API stays available"
    );
}

#[test]
fn udp_egress_generation_stays_in_platform_and_proxy_orchestration() {
    let platform = read(&workspace_root().join("crates/platform/tokio/src/egress.rs"));
    let transport = read(&workspace_root().join("crates/transport/src/outbound_datagram.rs"));
    let proxy = read(&workspace_root().join("crates/proxy/src/runtime/udp_socket.rs"));
    let proxy_lifecycle =
        read(&workspace_root().join("crates/proxy/src/runtime/udp_socket/ownership.rs"));
    let stack = read(&workspace_root().join("crates/stack/src/udp.rs"));

    assert!(platform.contains("pub fn generation"));
    assert!(transport.contains("egress_generation"));
    assert!(proxy.contains("mod ownership;"));
    assert!(proxy_lifecycle.contains("fn refresh_if_stale"));
    assert!(proxy_lifecycle.contains("egress_generation()"));
    assert!(proxy_lifecycle.contains("direct_policy_is_current"));
    assert!(!stack.contains("egress_generation"));
}

#[test]
fn peer_identity_and_process_attribution_stay_in_their_owning_layers() {
    let traits = read(&workspace_root().join("crates/traits/src/lib.rs"));
    assert!(traits.contains("Option<SocketAddress>"));
    assert!(!traits.contains("Option<IpAddress>) -> Result<(Self::Stream"));

    let platform = workspace_root().join("crates/platform/tokio/src");
    let platform_root = read(&platform.join("lib.rs"));
    let process = read_module(&platform.join("process.rs"));
    assert!(platform_root.contains("mod process;"));
    assert!(platform_root.contains("LocalProcessLookup"));
    assert!(platform_root.contains("LocalProcessTransport"));
    assert!(process.contains("spawn_blocking_tracked"));
    assert!(process.contains("collect_native_after_join"));
    for platform_contract in [
        "GetExtendedTcpTable",
        "GetExtendedUdpTable",
        "proc_pidinfo",
        "socket:[{inode}]",
    ] {
        assert!(
            process.contains(platform_contract),
            "platform process lookup must retain `{platform_contract}` in zero-platform-tokio"
        );
    }

    let proxy = workspace_root().join("crates/proxy/src");
    assert!(!proxy.join("process_lookup.rs").exists());
    for relative in [
        "runtime/tcp_ingress/runtime/session.rs",
        "runtime/udp_ingress/session.rs",
    ] {
        let source = read(&proxy.join(relative));
        assert!(source.contains("lookup_local_process"));
        for forbidden in ["GetExtendedTcpTable", "get_sockets_info", "/proc/net/"] {
            assert!(
                !source.contains(forbidden),
                "{relative} must not own platform process lookup detail `{forbidden}`"
            );
        }
    }
}

fn dependency_line_is_optional(manifest: &str, dependency: &str) -> bool {
    manifest.lines().any(|line| {
        line.contains(dependency)
            && line.contains('=')
            && line.contains('{')
            && line.contains("optional = true")
    })
}

fn manifest_line<'a>(manifest: &'a str, prefix: &str) -> &'a str {
    manifest
        .lines()
        .find(|line| line.trim_start().starts_with(prefix))
        .unwrap_or_else(|| panic!("missing manifest line `{prefix}`"))
}

#[test]
fn protocol_crates_keep_runtime_support_deps_optional_and_out_of_config_space() {
    let protocols = workspace_root().join("protocols");
    for entry in fs::read_dir(protocols).expect("read protocols") {
        let manifest = entry.expect("protocol crate").path().join("Cargo.toml");
        if !manifest.exists() {
            continue;
        }
        let source = read(&manifest);
        for forbidden in [
            "zero-api",
            "zero-config",
            "zero-dns",
            "zero-engine",
            "zero-proxy",
            "zero-runtime",
            "zero-router",
        ] {
            assert!(
                !source.contains(forbidden),
                "{} must not depend on non-protocol boundary crate `{forbidden}`",
                manifest.display()
            );
        }
        for runtime_support in ["zero-platform-tokio", "zero-transport"] {
            if source.contains(runtime_support) {
                assert!(
                    source.contains("runtime = ["),
                    "{} must isolate `{runtime_support}` behind a runtime feature",
                    manifest.display()
                );
                assert!(
                    dependency_line_is_optional(&source, runtime_support),
                    "{} must keep `{runtime_support}` optional",
                    manifest.display()
                );
            }
        }
    }
}

#[test]
fn foundational_crates_do_not_depend_on_runtime_or_integration_crates() {
    let boundaries = [
        (
            "crates/traits/Cargo.toml",
            ["zero-core", "zero-engine", "zero-proxy", "zero-transport"],
        ),
        (
            "crates/core/Cargo.toml",
            ["zero-config", "zero-engine", "zero-proxy", "zero-transport"],
        ),
        (
            "crates/router/Cargo.toml",
            ["zero-config", "zero-engine", "zero-proxy", "zero-transport"],
        ),
        (
            "crates/stack/Cargo.toml",
            ["zero-config", "zero-engine", "zero-proxy", "zero-transport"],
        ),
    ];
    for (relative, forbidden) in boundaries {
        let manifest = workspace_root().join(relative);
        let source = read(&manifest);
        for dependency in forbidden {
            assert!(
                !source.contains(dependency),
                "{} must not depend on `{dependency}`",
                manifest.display()
            );
        }
    }
}

#[test]
fn engine_leaf_projection_stops_at_the_inventory_registry_preparation_boundary() {
    let proxy = workspace_root().join("crates/proxy/src");
    for path in rust_sources(&proxy) {
        if is_test_source(&path) {
            continue;
        }
        let source = read(&path);
        if !source.contains("ResolvedLeafOutbound") {
            continue;
        }
        let relative = path.strip_prefix(&proxy).expect("proxy-relative path");
        let allowed = relative.starts_with("inventory")
            || relative.starts_with("protocol_registry/registry/outbound")
            || relative == Path::new("inventory/runtime.rs")
            || relative == Path::new("inventory/packet.rs")
            || relative == Path::new("inventory/device.rs")
            || relative == Path::new("inventory/tcp/leaf.rs")
            || relative == Path::new("inventory/udp/leaf.rs")
            || relative == Path::new("inventory/udp/relay.rs")
            || relative == Path::new("inventory/udp/association.rs")
            || relative == Path::new("inventory/udp/standard_relay.rs")
            || relative == Path::new("protocol_registry/registry/outbound.rs");
        assert!(
            allowed,
            "{} must not carry engine leaves past inventory/registry preparation",
            path.display()
        );
        if relative == Path::new("inventory/device.rs") {
            for forbidden in [".await", "tokio::spawn", "SharedRawIpDevice::start"] {
                assert!(
                    !source.contains(forbidden),
                    "device projection remains cold: {forbidden}"
                );
            }
        }
    }

    // Standard TCP nodes are selected inside inventory, without requiring a
    // compatibility claim. The new preparation boundary still performs no I/O
    // and must not interpret protocol-private configuration.
    let selection = read(&proxy.join("inventory/tcp/native.rs"));
    assert!(selection.contains("prepare_native_tcp_relay_chain"));
    assert!(selection.contains("PreparedTcpCandidateExecution::Native"));
    // This existing engine enum variant is an input fact, not the Proxy
    // orchestrator type. Preserve the blanket check for every other use.
    let selection = selection.replace(
        "ResolvedLeafOutbound::Proxy",
        "ResolvedLeafOutbound::<leaf>",
    );
    for forbidden in [
        "OutboundProtocolConfig::",
        "Proxy",
        ".await",
        "tokio::spawn",
    ] {
        assert!(
            !selection.contains(forbidden),
            "TCP inventory preparation must not contain `{forbidden}`"
        );
    }

    // UDP role selection remains synchronous preparation in these files.
    // Execution and all subsequent modules still receive only neutral facts.
    for relative in [
        "inventory/udp/leaf.rs",
        "inventory/udp/association.rs",
        "inventory/udp/standard_relay.rs",
    ] {
        let selection = read(&proxy.join(relative));
        for forbidden in [
            ".await",
            ".execute(",
            "tokio::spawn",
            "&Proxy",
            "crate::Proxy",
        ] {
            assert!(
                !selection.contains(forbidden),
                "UDP inventory preparation must not contain `{forbidden}` in {relative}"
            );
        }
    }

    for path in rust_sources(&proxy.join("adapters")) {
        if is_test_source(&path) {
            continue;
        }
        assert!(
            !read(&path).contains("ResolvedLeafOutbound"),
            "{} must consume registry claim inputs instead of projecting engine leaves",
            path.display()
        );
    }
}

#[test]
fn engine_outbound_leaves_are_protocol_neutral() {
    let engine = workspace_root().join("crates/engine/src");
    let protocols = non_http_protocol_feature_names();
    for path in rust_sources(&engine) {
        let source = read(&path).to_ascii_lowercase();
        for protocol in &protocols {
            assert!(
                !source.contains(&format!("resolvedleafoutbound::{protocol}")),
                "{} must not expose a concrete protocol leaf `{protocol}`",
                path.display()
            );
            assert!(
                !source.contains(&format!("outboundtarget::{protocol}")),
                "{} must not expose a concrete protocol target `{protocol}`",
                path.display()
            );
        }
    }
}

#[test]
fn proxy_adapters_materialize_protocol_config_once() {
    let adapters = workspace_root().join("crates/proxy/src/adapters");
    for path in rust_sources(&adapters) {
        if is_test_source(&path) {
            continue;
        }
        let source = read(&path);
        for retired in [
            "claim_outbound_leaf_impl",
            "OutboundLeafInput",
            "ResolvedLeafOutbound",
        ] {
            assert!(
                !source.contains(retired),
                "{} restores {retired}",
                path.display()
            );
        }
    }
    for (protocol, variant) in [("vless", "Vless"), ("vmess", "Vmess"), ("trojan", "Trojan")] {
        let source = read_module(&adapters.join(format!("{protocol}.rs")));
        assert!(source.contains("fn outbound_options<'a>"));
        assert!(source.contains(&format!("OutboundProtocolConfig::{variant}")));
        assert!(source.contains(&format!("{variant}OutboundBuildOptionsRef")));
    }
}

#[test]
fn generic_proxy_modules_do_not_repeat_the_complete_protocol_feature_set() {
    let proxy = workspace_root().join("crates/proxy/src");
    let protocols = adapter_feature_names();
    for relative in ["inventory", "runtime", "protocol_registry"] {
        for path in rust_sources(&proxy.join(relative)) {
            if path
                .components()
                .any(|component| component.as_os_str() == "tests")
            {
                continue;
            }
            let source = read(&path);
            for attribute in source.split("#[cfg(").skip(1) {
                let attribute = attribute.split(")]").next().unwrap_or(attribute);
                let enumerated = protocols
                    .iter()
                    .filter(|protocol| attribute.contains(&format!("feature = \"{protocol}\"")))
                    .count();
                assert_ne!(
                    enumerated,
                    protocols.len(),
                    "{} must use a capability/runtime feature instead of repeating the complete protocol list in one cfg",
                    path.display()
                );
            }
        }
    }
}

#[test]
fn protocol_registry_does_not_project_proxy_leaf_runtime_facts() {
    let registry =
        read(&workspace_root().join("crates/proxy/src/protocol_registry/registry/outbound.rs"));
    for forbidden in [
        "fn proxy_leaf_runtime",
        ".proxy_endpoint()",
        "leaf.tag()",
        ".endpoint()",
        "OutboundLeafInput",
        "claim_outbound_leaf",
    ] {
        assert!(
            !registry.contains(forbidden),
            "registry must not retain executable leaf projection {forbidden}"
        );
    }
    let projection = read(
        &workspace_root().join("crates/proxy/src/protocol_registry/registry/outbound/formatter.rs"),
    );
    assert!(projection.contains("Some(project) => project(outbound)"));
    assert!(!projection.contains(".endpoint()"));
    let inventory = read(&workspace_root().join("crates/proxy/src/inventory/runtime.rs"));
    assert!(inventory.contains("outbound.protocol.endpoint()"));
    assert!(inventory.contains("components?.configured(&outbound.tag)"));
}

#[test]
fn config_delegates_protocol_private_value_validation() {
    let validator = read(&workspace_root().join("crates/config/src/validate/protocol.rs"));
    for delegated in [
        "vless::parse_uuid",
        "vless::validation::validate_reality_key",
        "vless::validation::validate_reality_short_id",
        "vless::validation::validate_reality_cipher_suites",
        "vless::validation::validate_xhttp_mode",
    ] {
        assert!(
            validator.contains(delegated),
            "config must delegate protocol-private validation through `{delegated}`"
        );
    }
    assert!(
        validator.contains("vmess::parse_uuid"),
        "config must delegate VMess UUID validation through the protocol-owned validator"
    );
    assert!(
        validator.contains("vmess::VmessCipher::from_name"),
        "config must delegate VMess cipher validation through the protocol-owned validator"
    );
    assert!(
        validator.contains("socks5::validate_credential_part"),
        "config must delegate SOCKS5 credential validation through the protocol-owned validator"
    );
    assert!(
        validator.contains("shadowsocks::validation::validate_cipher"),
        "config must delegate Shadowsocks cipher validation through the protocol-owned validator"
    );
    assert!(
        validator.contains("shadowsocks::validation::validate_password"),
        "config must delegate Shadowsocks password validation through the protocol-owned validator"
    );
    for duplicate in [
        "fn validate_uuid_literal",
        "fn shadowsocks_2022_key_len",
        "fn decode_shadowsocks_2022_key_len",
    ] {
        assert!(
            !validator.contains(duplicate),
            "config must not recreate protocol validator `{duplicate}`"
        );
    }
}

#[test]
fn config_protocol_dependencies_use_validation_features() {
    let manifest = read(&workspace_root().join("crates/config/Cargo.toml"));
    for dependency in ["socks5", "shadowsocks", "vmess", "vless"] {
        let line = manifest_line(&manifest, dependency);
        assert!(
            line.contains("default-features = false"),
            "config dependency `{dependency}` must disable protocol default features"
        );
        assert!(
            line.contains("validation"),
            "config dependency `{dependency}` must depend on the protocol validation surface"
        );
    }

    let shadowsocks = manifest_line(&manifest, "shadowsocks");
    assert!(
        shadowsocks.contains("blake3"),
        "config Shadowsocks dependency must keep the `blake3` validation surface enabled"
    );
}

#[test]
fn engine_runtime_domains_do_not_regrow_in_the_facade() {
    let runtime = read(&workspace_root().join("crates/engine/src/runtime.rs"));
    for implementation in [
        "pub fn reload_config",
        "pub fn subscribe_reload",
        "pub fn set_selector_target",
        "pub fn update_urltest_state",
        "pub fn events_snapshot",
        "pub fn update_sink_status",
        "pub fn dns_lookup",
        "pub fn probe_target",
        "pub fn prepare_session",
        "pub fn finish_session",
    ] {
        assert!(
            !runtime.contains(implementation),
            "engine runtime facade must not re-own `{implementation}`"
        );
    }
    for domain in [
        "configuration",
        "diagnostics",
        "observability",
        "policy",
        "session",
    ] {
        assert!(
            runtime.contains(&format!("mod {domain};")),
            "engine runtime must delegate the `{domain}` domain"
        );
    }
}

#[test]
fn generic_transport_carriers_do_not_depend_on_protocol_crates() {
    let transport = workspace_root().join("crates/transport/src");
    let protocols = non_http_protocol_feature_names();
    for path in rust_sources(&transport) {
        let source = read(&path);
        for protocol in &protocols {
            assert!(
                !source.contains(&format!("use {protocol}::")),
                "generic carrier {} must not import protocol crate `{protocol}`",
                path.display()
            );
        }
    }
}

#[test]
fn engine_and_transport_sources_do_not_name_concrete_proxy_protocols() {
    let protocols = non_http_protocol_feature_names();
    for root in [
        workspace_root().join("crates/engine/src"),
        workspace_root().join("crates/transport/src"),
    ] {
        for path in rust_sources(&root) {
            if is_test_source(&path) {
                continue;
            }
            let source = read(&path).to_ascii_lowercase();
            for protocol in &protocols {
                // FinalMask's pre-existing Wireguard UDP header is a cover
                // format, not a dependency on the WireGuard proxy protocol.
                if protocol == "wireguard"
                    && path.starts_with(workspace_root().join("crates/transport/src/finalmask"))
                {
                    continue;
                }
                // The English word "masquerade" (used by Hysteria's cover HTTP
                // responder) shares the prefix "masque"; strip it so any actual
                // reference to the MASQUE protocol is still rejected everywhere.
                let checked = if protocol == "masque" {
                    source.replace("masquerade", "")
                } else {
                    source.clone()
                };
                assert!(
                    !checked.contains(protocol.as_str()),
                    "{} must not know concrete protocol `{protocol}`",
                    path.display()
                );
            }
        }
    }
}

#[test]
fn transport_does_not_hardcode_protocol_service_or_alpn_defaults() {
    let transport = workspace_root().join("crates/transport/src");
    for path in rust_sources(&transport) {
        let source = read(&path);
        for forbidden in [
            "/v2ray.core.proxy.vless.encap.GrpcService/Tun",
            "b\"hysteria2\".to_vec()",
        ] {
            assert!(
                !source.contains(forbidden),
                "{} must not own protocol default `{forbidden}`",
                path.display()
            );
        }
    }
}

#[test]
fn outbound_carrier_stack_does_not_require_tls_for_other_carrier_features() {
    let stack = read(&workspace_root().join("crates/transport/src/outbound_stack.rs"));
    assert!(stack.contains("#[cfg(feature = \"tls\")]"));
    assert!(stack.contains("use crate::tls;"));
    assert!(stack.matches("#[cfg(not(feature = \"tls\"))]").count() >= 2);
}

#[test]
fn generic_config_models_do_not_hardcode_protocol_transport_defaults() {
    let transport_model = read(&workspace_root().join("crates/config/src/model/transport.rs"));
    for forbidden in [
        "/v2ray.core.proxy.vless.encap.GrpcService/Tun",
        "default_grpc_service_names",
    ] {
        assert!(
            !transport_model.contains(forbidden),
            "generic config transport model must not own protocol default `{forbidden}`"
        );
    }
}

#[test]
fn transport_does_not_depend_on_config_protocol_adts() {
    let transport = workspace_root().join("crates/transport/src");
    for path in rust_sources(&transport) {
        let source = read(&path);
        if !source.contains("zero_config::") && !source.contains("use zero_config") {
            continue;
        }
        panic!(
            "{} must not import zero-config from transport",
            path.display()
        );
    }

    let manifest = read(&workspace_root().join("crates/transport/Cargo.toml"));
    assert!(
        !manifest.contains("zero-config"),
        "crates/transport/Cargo.toml must not depend on zero-config"
    );
    for protocol in non_http_protocol_feature_names() {
        assert!(
            !manifest.contains(&format!("name = \"{protocol}\""))
                && !manifest.contains(&format!("path = \"../../protocols/{protocol}\"")),
            "crates/transport/Cargo.toml must not depend on protocol crate `{protocol}`"
        );
    }
}

#[test]
fn transport_and_engine_manifests_lock_the_orchestration_dependency_direction() {
    let transport = read(&workspace_root().join("crates/transport/Cargo.toml"));
    for forbidden in [
        "zero-config",
        "zero-engine",
        "zero-proxy",
        "../../protocols/",
    ] {
        assert!(
            !transport.contains(forbidden),
            "zero-transport must not depend on orchestration boundary `{forbidden}`"
        );
    }

    let engine = read(&workspace_root().join("crates/engine/Cargo.toml"));
    for forbidden in ["zero-proxy", "zero-transport", "../../protocols/"] {
        assert!(
            !engine.contains(forbidden),
            "zero-engine must not depend on execution boundary `{forbidden}`"
        );
    }
}

#[test]
fn stack_keeps_packet_parsing_separate_from_connection_lifecycle() {
    let stack = workspace_root().join("crates/stack/src");
    let packet = read(&stack.join("packet.rs"));
    for forbidden in ["tokio::", "TcpState", "UserTcpStack", "mpsc::"] {
        assert!(
            !packet.contains(forbidden),
            "packet parser must not own `{forbidden}` lifecycle state"
        );
    }
    let tcp = read(&stack.join("tcp.rs"));
    assert!(
        tcp.contains("crate::packet"),
        "TCP lifecycle must consume the packet parser boundary"
    );
    assert!(
        !tcp.contains("fn parse_ip("),
        "TCP lifecycle must not recreate IP parsing"
    );

    let stack_manifest = read(&workspace_root().join("crates/stack/Cargo.toml"));
    for forbidden in [
        "zero-tun",
        "zero-platform-tokio",
        "zero-runtime",
        "zero-engine",
        "zero-config",
        "zero-proxy",
    ] {
        assert!(
            !stack_manifest.contains(forbidden),
            "zero-stack must stay decoupled from `{forbidden}`"
        );
    }

    let memory_manifest = read(&workspace_root().join("crates/packet-memory/Cargo.toml"));
    for forbidden in [
        "zero-tun",
        "zero-stack",
        "zero-platform-tokio",
        "zero-runtime",
        "zero-engine",
        "zero-config",
        "zero-proxy",
    ] {
        assert!(
            !memory_manifest.contains(forbidden),
            "zero-packet-memory must stay a neutral foundational crate without `{forbidden}`"
        );
    }
}

#[test]
fn root_process_entrypoint_delegates_command_execution() {
    let main = read(&workspace_root().join("src/main.rs"));
    assert!(main.contains("application::execute"));
    for request in [
        "method: \"mode.set\"",
        "method: \"tun.start\"",
        "method: \"tun.stop\"",
        "IpcRequest",
        "ProxyHandle",
        "EngineHandle",
        "spawn_ipc_server",
        "spawn_http_server",
        "spawn_event_dispatcher",
        "wait_for_shutdown_signal",
        "status_server_spec",
    ] {
        assert!(
            !main.contains(request),
            "process entrypoint must not own application runtime responsibility `{request}`"
        );
    }
    for implementation in [
        "async fn main",
        "async fn try_main",
        "fn init_tracing_from_config",
    ] {
        assert!(
            main.contains(implementation),
            "process entrypoint must retain `{implementation}`"
        );
    }
}

#[test]
fn runtime_host_has_no_production_dependency_on_proxy_or_protocol_implementations() {
    let manifest = read(&workspace_root().join("crates/runtime/Cargo.toml"));
    let production = manifest.split("[dev-dependencies]").next().unwrap();
    assert!(!production.contains("zero-proxy"));
    assert!(!production.contains("protocols/"));
    assert!(!production.contains("zero-engine"));
    let proxy = read(&workspace_root().join("crates/proxy/Cargo.toml"));
    assert!(proxy
        .split("[dev-dependencies]")
        .next()
        .unwrap()
        .contains("zero-runtime"));
    for path in rust_sources(&workspace_root().join("crates/runtime/src")) {
        if is_test_source(&path) {
            continue;
        }
        let source = read(&path);
        for forbidden in [
            "crate::adapters",
            "crate::register",
            "ResolvedLeafOutbound",
            "zero_proxy::",
        ] {
            // This one import is explicitly test-only reuse of the real Direct factory.
            if forbidden == "zero_proxy::" && path.ends_with("component/mod.rs") {
                assert!(
                    source.contains("#[cfg(test)]\npub use zero_proxy::component")
                        || source.contains("#[cfg(test)]\r\npub use zero_proxy::component")
                );
                continue;
            }
            assert!(
                !source.contains(forbidden),
                "{} contains {forbidden}",
                path.display()
            );
        }
    }
}

#[test]
fn vendor_directory_and_crates_io_patches_are_frozen_to_shrinking_allowlist() {
    // Architectural red line: `vendor/` is monotonically shrinking. Never add new
    // forked dependencies here (especially not to satisfy host close receipts or
    // new protocol integration), and never store first-party crates in `vendor/`.
    const ALLOWED_VENDOR_DIRS: &[&str] = &[
        "h2",
        "openssl-sys-0.9.117-openssl4",
        "quinn",
        "quinn-proto",
        "rustls",
    ];

    let root = workspace_root();
    let mut actual_dirs = fs::read_dir(root.join("vendor"))
        .expect("read vendor directory")
        .map(|entry| {
            let entry = entry.expect("vendor entry");
            assert!(
                entry.path().is_dir(),
                "unexpected non-directory in vendor/: {}",
                entry.path().display()
            );
            entry
                .file_name()
                .into_string()
                .expect("utf-8 vendor directory name")
        })
        .collect::<Vec<_>>();
    actual_dirs.sort_unstable();
    assert_eq!(
        actual_dirs, ALLOWED_VENDOR_DIRS,
        "vendor/ directories must match the exact shrinking allowlist (never add new vendored crates; shrink ALLOWED_VENDOR_DIRS when retiring one)"
    );

    let root_manifest = read(&root.join("Cargo.toml"));
    let mut in_patch_section = false;
    let mut patched_dirs = Vec::new();
    for raw_line in root_manifest.lines() {
        let line = raw_line.trim();
        if line == "[patch.crates-io]" {
            in_patch_section = true;
            continue;
        }
        if in_patch_section && line.starts_with('[') {
            break;
        }
        if !in_patch_section || line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (_, rhs) = line.split_once('=').expect("patch assignment");
        let start = rhs
            .find("\"vendor/")
            .unwrap_or_else(|| panic!("non-vendor [patch.crates-io] entry: {line}"))
            + "\"vendor/".len();
        let rest = &rhs[start..];
        let end = rest.find('"').expect("closing quote");
        patched_dirs.push(rest[..end].to_owned());
    }
    patched_dirs.sort_unstable();
    assert_eq!(
        patched_dirs, ALLOWED_VENDOR_DIRS,
        "[patch.crates-io] must match the exact shrinking vendor allowlist"
    );

    let vendor_ledger = read(&root.join("release/vendor-baseline.md"));
    for dir in ALLOWED_VENDOR_DIRS {
        let vendor_dir = root.join("vendor").join(dir);
        let has_patch_doc =
            vendor_dir.join("ZERO-PATCH.md").is_file() || vendor_dir.join("PATCHED.md").is_file();
        assert!(
            has_patch_doc,
            "vendor/{dir} must document its exact upstream delta in ZERO-PATCH.md or PATCHED.md"
        );
        assert!(
            !vendor_dir.join("ZERO_PATCHES.md").exists(),
            "vendor/{dir} must not keep duplicate ZERO_PATCHES.md alongside ZERO-PATCH.md"
        );
        assert!(
            vendor_ledger.contains(&format!("| `{dir}` |")),
            "release/vendor-baseline.md must track vendor/{dir} and its retirement condition"
        );
    }

    for group in ["crates", "protocols"] {
        for entry in collect_manifests(&root.join(group)) {
            let manifest = read(&entry);
            assert!(
                !manifest.contains("vendor/"),
                "{} must not depend on vendor/ via path; first-party crates belong in crates/ or protocols/",
                entry.display()
            );
        }
    }

    for group in ["crates", "protocols", "src"] {
        for path in rust_sources(&root.join(group)) {
            let source = read(&path);
            for forbidden in [
                "tokio_util::sync::CancellationToken",
                "tokio_util::sync::WaitForCancellationFuture",
                "tokio_util::sync::{CancellationToken",
            ] {
                assert!(
                    !source.contains(forbidden),
                    "{} must use zero_platform_tokio::contract::CancellationToken instead of upstream {forbidden}",
                    path.display()
                );
            }
        }
    }
}

fn collect_manifests(root: &Path) -> Vec<PathBuf> {
    let mut manifests = Vec::new();
    for entry in fs::read_dir(root).expect("read directory") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            manifests.extend(collect_manifests(&path));
        } else if path.file_name().is_some_and(|name| name == "Cargo.toml") {
            manifests.push(path);
        }
    }
    manifests
}
