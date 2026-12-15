use zero_api::MaintenanceKind;
use zero_config::RuntimeConfig;

#[test]
fn maintenance_is_disabled_by_default() {
    let config = RuntimeConfig::parse(r#"{"route":{"rules":[],"final":{"type":"direct"}}}"#)
        .expect("default config parses");
    assert!(!config.api.maintenance.enabled);
    assert!(config.api.maintenance.handoff_dir.is_none());
    assert!(config.api.maintenance.effective_allowed_kinds().is_empty());
}

#[test]
fn maintenance_fields_require_explicit_opt_in() {
    let err = RuntimeConfig::parse(
        r#"{
            "api": {
                "maintenance": {
                    "handoff_dir": "/var/lib/zero/maintenance"
                }
            },
            "route": {"rules": [], "final": {"type": "direct"}}
        }"#,
    )
    .expect_err("handoff_dir without enabled=true must fail");
    assert!(
        err.to_string().contains("enabled: true"),
        "unexpected error: {err}"
    );
}

#[test]
fn maintenance_enabled_requires_valid_handoff_dir_and_unique_kinds() {
    let err = RuntimeConfig::parse(
        r#"{
            "api": {
                "maintenance": {
                    "enabled": true
                }
            },
            "route": {"rules": [], "final": {"type": "direct"}}
        }"#,
    )
    .expect_err("enabled=true without handoff_dir must fail");
    assert!(
        err.to_string().contains("handoff_dir"),
        "unexpected error: {err}"
    );

    let err = RuntimeConfig::parse(
        r#"{
            "api": {
                "maintenance": {
                    "enabled": true,
                    "handoff_dir": "   "
                }
            },
            "route": {"rules": [], "final": {"type": "direct"}}
        }"#,
    )
    .expect_err("blank handoff_dir must fail");
    assert!(
        err.to_string().contains("handoff_dir"),
        "unexpected error: {err}"
    );

    let err = RuntimeConfig::parse(
        r#"{
            "api": {
                "maintenance": {
                    "enabled": true,
                    "handoff_dir": "/var/lib/zero/maintenance",
                    "allowed_kinds": ["kernel_update", "kernel_update"]
                }
            },
            "route": {"rules": [], "final": {"type": "direct"}}
        }"#,
    )
    .expect_err("duplicate allowed_kinds must fail");
    assert!(
        err.to_string().contains("duplicate kind"),
        "unexpected error: {err}"
    );

    let err = RuntimeConfig::parse(
        r#"{
            "api": {
                "maintenance": {
                    "enabled": true,
                    "handoff_dir": "/var/lib/zero/maintenance",
                    "command": "sh -c 'rm -rf /'"
                }
            },
            "route": {"rules": [], "final": {"type": "direct"}}
        }"#,
    )
    .expect_err("unknown command field must be rejected by deny_unknown_fields");
    assert!(
        err.to_string().contains("unknown field"),
        "unexpected error: {err}"
    );
}

#[test]
fn maintenance_enabled_defaults_to_kernel_update_only() {
    let config = RuntimeConfig::parse(
        r#"{
            "api": {
                "maintenance": {
                    "enabled": true,
                    "handoff_dir": "maintenance-handoff"
                }
            },
            "route": {"rules": [], "final": {"type": "direct"}}
        }"#,
    )
    .expect("valid host maintenance config parses");
    assert!(config.api.maintenance.enabled);
    assert_eq!(
        config.api.maintenance.handoff_dir.as_deref(),
        Some("maintenance-handoff")
    );
    assert_eq!(
        config.api.maintenance.effective_allowed_kinds(),
        vec![MaintenanceKind::KernelUpdate]
    );
}
