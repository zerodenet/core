use zero_config::RuntimeConfig;

#[test]
fn runtime_config_forbids_api_maintenance_field() {
    let err = RuntimeConfig::parse(
        r#"{
            "api": {
                "maintenance": {
                    "enabled": true,
                    "handoff_dir": "/var/lib/zerodenet/maintenance/v1"
                }
            },
            "route": {"rules": [], "final": {"type": "direct"}}
        }"#,
    )
    .expect_err("normal runtime configuration must not configure maintenance");
    assert!(
        err.to_string().contains("unknown field `maintenance`"),
        "unexpected error: {err}"
    );
}

#[test]
fn runtime_config_forbids_empty_api_maintenance_object() {
    let err = RuntimeConfig::parse(
        r#"{
            "api": {
                "maintenance": {}
            },
            "route": {"rules": [], "final": {"type": "direct"}}
        }"#,
    )
    .expect_err("even disabled api.maintenance must be rejected in normal config");
    assert!(
        err.to_string().contains("unknown field `maintenance`"),
        "unexpected error: {err}"
    );
}
