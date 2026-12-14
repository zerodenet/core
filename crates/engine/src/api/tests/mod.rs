use super::*;
use zero_config::ConfigError;

#[test]
fn config_error_details_carry_field_path() {
    let api = config_error_to_api(ConfigError::EmptyTag { scope: "inbound" });
    assert_eq!(api.code, ApiErrorCode::InvalidArgument);
    assert_eq!(api.details.len(), 1);
    assert_eq!(api.details[0].field_path.as_deref(), Some("inbound"));
    assert!(api.details[0].message.contains("tag must not be empty"));

    let api = config_error_to_api(ConfigError::DuplicateInboundListen {
        address: "0.0.0.0".to_owned(),
        port: 1080,
    });
    assert_eq!(api.details[0].field_path.as_deref(), Some("inbounds"));

    let api = config_error_to_api(ConfigError::DuplicateTag {
        scope: "outbound",
        tag: "dup".to_owned(),
    });
    assert_eq!(api.details[0].field_path.as_deref(), Some("outbound"));
    assert!(api.details[0].message.contains("`dup`"));
}

#[test]
fn unsupported_schema_version_maps_to_structured_config_error() {
    let api = config_error_to_api(ConfigError::UnsupportedSchemaVersion {
        found: 2,
        supported: zero_config::CONFIG_SCHEMA_VERSION,
    });

    assert_eq!(api.code, zero_api::ApiErrorCode::InvalidArgument);
    assert_eq!(api.details.len(), 1);
    assert_eq!(api.details[0].field_path.as_deref(), Some("schema_version"));
    assert!(api.details[0].message.contains("`2`"));
    assert!(api.details[0].message.contains("`1`"));
}

#[test]
fn config_error_invalid_variant_extracts_field_token() {
    let api = config_error_to_api(ConfigError::InvalidInbound(
        "inbounds[0] `socks-in`: password must not be empty".to_owned(),
    ));
    assert_eq!(api.details[0].field_path.as_deref(), Some("inbounds[0]"));
    assert!(api.details[0]
        .message
        .contains("password must not be empty"));

    let api = config_error_to_api(ConfigError::InvalidRuntime(
        "`runtime.udp_upstream_idle_timeout_seconds` must be greater than 0".to_owned(),
    ));
    assert_eq!(
        api.details[0].field_path.as_deref(),
        Some("runtime.udp_upstream_idle_timeout_seconds")
    );
}

#[test]
fn invalid_config_field_path_extracts_leading_token() {
    assert_eq!(
        invalid_config_field_path("inbounds[0] `tag`: bad"),
        Some("inbounds[0]".to_owned())
    );
    assert_eq!(
        invalid_config_field_path("dns route 1: domain must not be empty"),
        Some("dns".to_owned())
    );
    assert_eq!(invalid_config_field_path("no separator here"), None);
}

#[test]
fn details_serialize_when_present() {
    let api = config_error_to_api(ConfigError::EmptyTag { scope: "inbound" });
    let json = serde_json::to_value(&api).expect("serialize");
    assert!(json.get("details").is_some());
    assert_eq!(json["details"][0]["field_path"], "inbound");

    let plain = ApiError::new(ApiErrorCode::Internal, "boom");
    let json = serde_json::to_value(&plain).expect("serialize");
    assert!(json.get("details").is_none());
}

#[test]
fn parse_config_apply_preserves_source_dir_from_config_path_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("zero.json");
    let mut initial =
        RuntimeConfig::parse(r#"{"route":{"rules":[],"final":{"type":"direct"}}}"#).unwrap();
    initial.source_dir = None;
    let engine = Engine::new_with_config_path(initial, &path).unwrap();
    let parsed = parse_config_apply(
        &engine,
        ConfigApplyCommand {
            config: serde_json::json!({
                "runtime": {
                    "dns": {
                        "servers": { "sys": { "type": "system" } },
                        "default_server": "sys",
                        "answer": { "type": "fake_ip" }
                    }
                },
                "route": { "rules": [], "final": { "type": "direct" } }
            }),
        },
    )
    .unwrap();
    assert_eq!(parsed.source_dir(), Some(dir.path()));
}

#[test]
fn error_diagnostics_preserve_subsystem_field_paths_and_avoid_false_flow_id() {
    let geoip = config_error_to_api(ConfigError::InvalidRuleSet(
        "failed to read geoip database at /missing.mmdb: not found".to_owned(),
    ));
    assert_eq!(geoip.code, ApiErrorCode::InvalidArgument);
    assert_eq!(
        geoip.details[0].field_path.as_deref(),
        Some("route.geoip_database")
    );

    let rule_set = config_error_to_api(ConfigError::InvalidRuleSet(
        "rule set `ads` cannot be compiled: bad syntax".to_owned(),
    ));
    assert_eq!(rule_set.details[0].field_path.as_deref(), Some("rule_sets"));

    let dns = config_error_to_api(ConfigError::InvalidDns(
        "invalid DNS upstream configuration".to_owned(),
    ));
    assert_eq!(dns.details[0].field_path.as_deref(), Some("runtime.dns"));

    let hosts = config_error_to_api(ConfigError::InvalidHosts(
        "`hosts` contains invalid domain `*`".to_owned(),
    ));
    assert_eq!(hosts.details[0].field_path.as_deref(), Some("hosts"));

    let plan = engine_error_to_api(EngineError::InvalidPlan {
        message: "endpoint `endpoint:a` reload conflict".to_owned(),
    });
    assert_eq!(plan.code, ApiErrorCode::InvalidArgument);
    assert_eq!(plan.field_path.as_deref(), Some("endpoints"));

    let not_found_io = engine_error_to_api(EngineError::Io(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "missing config file",
    )));
    assert_eq!(not_found_io.code, ApiErrorCode::NotFound);
    assert_eq!(not_found_io.field_path, None);
}
