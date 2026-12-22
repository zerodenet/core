//! Unit tests for semantic Principal authorization-user diff (#20).

use serde_json::json;
use zero_config::{
    diff_principal_authorization_impact, PrincipalAuthorizationImpact,
    PrincipalAuthorizationProjection, RuntimeConfig,
};

fn parse(value: serde_json::Value) -> RuntimeConfig {
    RuntimeConfig::parse(&value.to_string()).expect("parse runtime config")
}

#[test]
fn identical_reordered_and_unrelated_changes_produce_empty_impact() {
    let base = parse(json!({
        "inbounds": [
            {
                "tag": "vless-in",
                "listen": { "address": "127.0.0.1", "port": 10001 },
                "protocol": {
                    "type": "vless",
                    "users": [
                        {
                            "id": "11111111-1111-1111-1111-111111111111",
                            "principal_key": "account:a",
                            "up_bps": 1000,
                            "policy_revision": 1
                        },
                        {
                            "id": "22222222-2222-2222-2222-222222222222",
                            "principal_key": "account:b",
                            "device_limit": 2
                        }
                    ]
                }
            },
            {
                "tag": "vmess-in",
                "listen": { "address": "127.0.0.1", "port": 10002 },
                "protocol": {
                    "type": "vmess",
                    "users": [
                        {
                            "id": "33333333-3333-3333-3333-333333333333",
                            "cipher": "auto",
                            "principal_key": "account:c"
                        }
                    ]
                }
            }
        ],
        "route": { "rules": [], "final": { "type": "direct" } }
    }));

    assert!(diff_principal_authorization_impact(&base, &base).is_empty());

    // Reordered inbounds, reordered users, equivalent UUID/cipher/decryption/testseed
    // representations, and unrelated log/route/outbound/inbound-sniff fields.
    let equivalent = parse(json!({
        "inbounds": [
            {
                "tag": "vmess-in",
                "listen": { "address": "127.0.0.1", "port": 10002 },
                "sniff": true,
                "protocol": {
                    "type": "vmess",
                    "users": [
                        {
                            "id": "33333333333333333333333333333333",
                            "cipher": "aes-128-gcm",
                            "principal_key": "account:c"
                        }
                    ]
                }
            },
            {
                "tag": "vless-in",
                "listen": { "address": "127.0.0.1", "port": 10001 },
                "idle_timeout_secs": 120,
                "protocol": {
                    "type": "vless",
                    "decryption": "none",
                    "users": [
                        {
                            "id": "22222222-2222-2222-2222-222222222222",
                            "principal_key": "account:b",
                            "device_limit": 2,
                            "testseed": [900, 500, 900, 256]
                        },
                        {
                            "id": "11111111111111111111111111111111",
                            "principal_key": "account:a",
                            "up_bps": 1000,
                            "policy_revision": 1
                        }
                    ]
                }
            }
        ],
        "outbounds": [{ "tag": "extra", "protocol": { "type": "direct" } }],
        "route": { "rules": [], "final": { "type": "route", "outbound": "extra" } }
    }));

    assert!(diff_principal_authorization_impact(&base, &equivalent).is_empty());
}

#[test]
fn adding_principal_and_modifying_unmanaged_users_do_not_invalidate_existing_principals() {
    let base = parse(json!({
        "inbounds": [{
            "tag": "vless-in",
            "listen": { "address": "127.0.0.1", "port": 10001 },
            "protocol": {
                "type": "vless",
                "users": [
                    {
                        "id": "11111111-1111-1111-1111-111111111111",
                        "principal_key": "account:a"
                    },
                    {
                        "id": "44444444-4444-4444-4444-444444444444"
                    }
                ]
            }
        }],
        "route": { "rules": [], "final": { "type": "direct" } }
    }));

    let candidate = parse(json!({
        "inbounds": [{
            "tag": "vless-in",
            "listen": { "address": "127.0.0.1", "port": 10001 },
            "protocol": {
                "type": "vless",
                "users": [
                    {
                        "id": "11111111-1111-1111-1111-111111111111",
                        "principal_key": "account:a"
                    },
                    {
                        "id": "22222222-2222-2222-2222-222222222222",
                        "principal_key": "account:new"
                    }
                ]
            }
        }],
        "route": { "rules": [], "final": { "type": "direct" } }
    }));

    assert!(diff_principal_authorization_impact(&base, &candidate).is_empty());
}

#[test]
fn removing_rotating_and_policy_changes_target_only_affected_principals() {
    let base = parse(json!({
        "inbounds": [{
            "tag": "vless-in",
            "listen": { "address": "127.0.0.1", "port": 10001 },
            "protocol": {
                "type": "vless",
                "users": [
                    {
                        "id": "11111111-1111-1111-1111-111111111111",
                        "principal_key": "account:keep"
                    },
                    {
                        "id": "22222222-2222-2222-2222-222222222222",
                        "principal_key": "account:remove"
                    },
                    {
                        "id": "33333333-3333-3333-3333-333333333333",
                        "principal_key": "account:rotate"
                    },
                    {
                        "id": "44444444-4444-4444-4444-444444444444",
                        "principal_key": "account:rate",
                        "up_bps": 1000
                    },
                    {
                        "id": "55555555-5555-5555-5555-555555555555",
                        "principal_key": "account:device",
                        "device_limit": 2
                    },
                    {
                        "id": "66666666-6666-6666-6666-666666666666",
                        "principal_key": "account:quota",
                        "quota_remaining_bytes": 1024,
                        "policy_revision": 1
                    },
                    {
                        "id": "77777777-7777-7777-7777-777777777777",
                        "principal_key": "account:flow"
                    }
                ]
            }
        }],
        "route": { "rules": [], "final": { "type": "direct" } }
    }));

    let candidate = parse(json!({
        "inbounds": [{
            "tag": "vless-in",
            "listen": { "address": "127.0.0.1", "port": 10001 },
            "protocol": {
                "type": "vless",
                "users": [
                    {
                        "id": "11111111-1111-1111-1111-111111111111",
                        "principal_key": "account:keep"
                    },
                    {
                        "id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                        "principal_key": "account:rotate"
                    },
                    {
                        "id": "44444444-4444-4444-4444-444444444444",
                        "principal_key": "account:rate",
                        "up_bps": 2000
                    },
                    {
                        "id": "55555555-5555-5555-5555-555555555555",
                        "principal_key": "account:device",
                        "device_limit": 5
                    },
                    {
                        "id": "66666666-6666-6666-6666-666666666666",
                        "principal_key": "account:quota",
                        "quota_remaining_bytes": 1024,
                        "policy_revision": 2
                    },
                    {
                        "id": "77777777-7777-7777-7777-777777777777",
                        "principal_key": "account:flow",
                        "flow": "zero-aead-v1"
                    }
                ]
            }
        }],
        "route": { "rules": [], "final": { "type": "direct" } }
    }));

    let impact = diff_principal_authorization_impact(&base, &candidate);
    assert_eq!(impact.disabled_principals, vec!["account:remove"]);
    assert_eq!(
        impact.changed_principals,
        vec![
            "account:device",
            "account:flow",
            "account:quota",
            "account:rate",
            "account:rotate",
        ]
    );
}

#[test]
fn multi_inbound_shared_principal_tracks_complete_binding_set() {
    let base = parse(json!({
        "inbounds": [
            {
                "tag": "trojan-in",
                "listen": { "address": "127.0.0.1", "port": 10001 },
                "protocol": {
                    "type": "trojan",
                    "up_bps": 5000,
                    "users": [
                        { "password": "secret-trojan-password", "principal_key": "account:shared" }
                    ]
                }
            },
            {
                "tag": "ss-in",
                "listen": { "address": "127.0.0.1", "port": 10002 },
                "protocol": {
                    "type": "shadowsocks",
                    "cipher": "aes-256-gcm",
                    "users": [
                        { "password": "secret-ss-password", "principal_key": "account:shared" }
                    ]
                }
            }
        ],
        "route": { "rules": [], "final": { "type": "direct" } }
    }));

    // Removing one of two bindings leaves the principal active on the other
    // inbound, so it is reported as changed (not disabled).
    let one_removed = parse(json!({
        "inbounds": [
            {
                "tag": "trojan-in",
                "listen": { "address": "127.0.0.1", "port": 10001 },
                "protocol": {
                    "type": "trojan",
                    "up_bps": 5000,
                    "users": [
                        { "password": "secret-trojan-password", "principal_key": "account:shared" }
                    ]
                }
            }
        ],
        "route": { "rules": [], "final": { "type": "direct" } }
    }));
    let impact = diff_principal_authorization_impact(&base, &one_removed);
    assert!(impact.disabled_principals.is_empty());
    assert_eq!(impact.changed_principals, vec!["account:shared"]);

    // Changing inbound-level default up_bps affects inheriting users on trojan.
    let inbound_rate_changed = parse(json!({
        "inbounds": [
            {
                "tag": "trojan-in",
                "listen": { "address": "127.0.0.1", "port": 10001 },
                "protocol": {
                    "type": "trojan",
                    "up_bps": 9000,
                    "users": [
                        { "password": "secret-trojan-password", "principal_key": "account:shared" }
                    ]
                }
            },
            {
                "tag": "ss-in",
                "listen": { "address": "127.0.0.1", "port": 10002 },
                "protocol": {
                    "type": "shadowsocks",
                    "cipher": "aes-256-gcm",
                    "users": [
                        { "password": "secret-ss-password", "principal_key": "account:shared" }
                    ]
                }
            }
        ],
        "route": { "rules": [], "final": { "type": "direct" } }
    }));
    let impact = diff_principal_authorization_impact(&base, &inbound_rate_changed);
    assert_eq!(impact.changed_principals, vec!["account:shared"]);

    // Removing all bindings disables the principal.
    let none_left = parse(json!({
        "inbounds": [],
        "route": { "rules": [], "final": { "type": "direct" } }
    }));
    let impact = diff_principal_authorization_impact(&base, &none_left);
    assert_eq!(impact.disabled_principals, vec!["account:shared"]);
    assert!(impact.changed_principals.is_empty());
}

#[test]
fn socks5_username_fallback_and_vmess_cipher_changes_normalize_accurately() {
    let base = parse(json!({
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": { "address": "127.0.0.1", "port": 10001 },
                "protocol": {
                    "type": "socks5",
                    "users": [
                        { "password": "shared-secret", "principal_key": "account:socks" }
                    ]
                }
            },
            {
                "tag": "vmess-in",
                "listen": { "address": "127.0.0.1", "port": 10002 },
                "protocol": {
                    "type": "vmess",
                    "users": [
                        {
                            "id": "11111111-1111-1111-1111-111111111111",
                            "cipher": "aes-128-gcm",
                            "principal_key": "account:vmess"
                        }
                    ]
                }
            }
        ],
        "route": { "rules": [], "final": { "type": "direct" } }
    }));

    let equivalent_socks_changed_vmess = parse(json!({
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": { "address": "127.0.0.1", "port": 10001 },
                "protocol": {
                    "type": "socks5",
                    "users": [
                        {
                            "username": "shared-secret",
                            "password": "shared-secret",
                            "principal_key": "account:socks"
                        }
                    ]
                }
            },
            {
                "tag": "vmess-in",
                "listen": { "address": "127.0.0.1", "port": 10002 },
                "protocol": {
                    "type": "vmess",
                    "users": [
                        {
                            "id": "11111111-1111-1111-1111-111111111111",
                            "cipher": "chacha20-poly1305",
                            "principal_key": "account:vmess"
                        }
                    ]
                }
            }
        ],
        "route": { "rules": [], "final": { "type": "direct" } }
    }));

    let impact = diff_principal_authorization_impact(&base, &equivalent_socks_changed_vmess);
    assert!(impact.disabled_principals.is_empty());
    assert_eq!(impact.changed_principals, vec!["account:vmess"]);
}

#[test]
fn projection_and_impact_never_expose_credential_material_in_debug() {
    let secret_uuid = "deadbeef-1234-5678-90ab-cdef12345678";
    let secret_password = "super-secret-password-value";
    let base = parse(json!({
        "inbounds": [
            {
                "tag": "vless-in",
                "listen": { "address": "127.0.0.1", "port": 10001 },
                "protocol": {
                    "type": "vless",
                    "users": [{ "id": secret_uuid, "principal_key": "account:1" }]
                }
            },
            {
                "tag": "trojan-in",
                "listen": { "address": "127.0.0.1", "port": 10002 },
                "protocol": {
                    "type": "trojan",
                    "users": [{ "password": secret_password, "principal_key": "account:2" }]
                }
            }
        ],
        "route": { "rules": [], "final": { "type": "direct" } }
    }));

    let projection = PrincipalAuthorizationProjection::from_config(&base);
    let debug_projection = format!("{projection:?}");
    assert!(!debug_projection.contains(secret_uuid));
    assert!(!debug_projection.contains(secret_password));

    let empty = parse(json!({
        "inbounds": [],
        "route": { "rules": [], "final": { "type": "direct" } }
    }));
    let impact = diff_principal_authorization_impact(&base, &empty);
    let debug_impact = format!("{impact:?}");
    assert!(!debug_impact.contains(secret_uuid));
    assert!(!debug_impact.contains(secret_password));
}

#[test]
fn merge_explicit_deduplicates_and_prefers_disabled_over_changed() {
    let mut impact = PrincipalAuthorizationImpact {
        disabled_principals: vec!["account:b".to_owned()],
        changed_principals: vec!["account:a".to_owned(), "account:c".to_owned()],
    };
    impact.merge_explicit(
        &["account:a".to_owned(), "account:b".to_owned()],
        &["account:a".to_owned(), "account:d".to_owned()],
    );
    assert_eq!(impact.disabled_principals, vec!["account:a", "account:b"]);
    assert_eq!(impact.changed_principals, vec!["account:c", "account:d"]);
}

#[test]
fn remaining_inbound_protocols_hysteria2_tuic_anytls_masque_shadowtls_mixed_mieru() {
    let base = parse(json!({
        "inbounds": [
            {
                "tag": "hy2-in",
                "listen": { "address": "127.0.0.1", "port": 10010 },
                "protocol": {
                    "type": "hysteria2",
                    "cert_path": "server.crt",
                    "key_path": "server.key",
                    "up_bps": 10_000_000,
                    "down_bps": 20_000_000,
                    "users": [
                        { "password": "hy2-secret", "principal_key": "account:hy2", "up_bps": 1000 }
                    ]
                }
            },
            {
                "tag": "tuic-in",
                "listen": { "address": "127.0.0.1", "port": 10011 },
                "protocol": {
                    "type": "tuic",
                    "cert_path": "server.crt",
                    "key_path": "server.key",
                    "users": [
                        {
                            "uuid": "00000000-0000-0000-0000-000000000001",
                            "password": "tuic-password",
                            "principal_key": "account:tuic"
                        }
                    ]
                }
            },
            {
                "tag": "anytls-in",
                "listen": { "address": "127.0.0.1", "port": 10012 },
                "protocol": {
                    "type": "anytls",
                    "tls": { "cert_path": "server.crt", "key_path": "server.key" },
                    "users": [
                        { "password": "anytls-password", "principal_key": "account:anytls" }
                    ]
                }
            },
            {
                "tag": "masque-in",
                "listen": { "address": "127.0.0.1", "port": 10013 },
                "protocol": {
                    "type": "masque",
                    "cert_path": "server.crt",
                    "key_path": "server.key",
                    "users": [
                        { "token": "masque-tok-1", "principal_key": "account:masque" }
                    ]
                }
            },
            {
                "tag": "stls-in",
                "listen": { "address": "127.0.0.1", "port": 10014 },
                "protocol": {
                    "type": "shadowtls",
                    "version": 3,
                    "handshake": { "server": "example.com", "port": 443 },
                    "detour_server": "127.0.0.1",
                    "detour_port": 10015,
                    "users": [
                        { "password": "stls-password", "principal_key": "account:stls" }
                    ]
                }
            },
            {
                "tag": "mixed-in",
                "listen": { "address": "127.0.0.1", "port": 10016 },
                "protocol": {
                    "type": "mixed",
                    "socks5_users": [
                        { "password": "mixed-secret", "principal_key": "account:mixed" }
                    ]
                }
            },
            {
                "tag": "mieru-in",
                "listen": { "address": "127.0.0.1", "port": 10017 },
                "protocol": {
                    "type": "mieru",
                    "users": [
                        { "username": "alice", "password": "mieru-password", "principal_key": "account:mieru" },
                        { "username": "unmanaged", "password": "unmanaged-password" }
                    ]
                }
            }
        ],
        "route": { "rules": [], "final": { "type": "direct" } }
    }));

    // Equivalent normalization: HY2 top-level transport bandwidth change does
    // not invalidate session principals; TUIC compact UUID == hyphenated UUID;
    // Mixed explicit username == password; unmanaged Mieru user rotation does
    // not fabricate a Principal invalidation.
    let equivalent = parse(json!({
        "inbounds": [
            {
                "tag": "hy2-in",
                "listen": { "address": "127.0.0.1", "port": 10010 },
                "protocol": {
                    "type": "hysteria2",
                    "cert_path": "server.crt",
                    "key_path": "server.key",
                    "up_bps": 99_000_000,
                    "down_bps": 88_000_000,
                    "users": [
                        { "password": "hy2-secret", "principal_key": "account:hy2", "up_bps": 1000 }
                    ]
                }
            },
            {
                "tag": "tuic-in",
                "listen": { "address": "127.0.0.1", "port": 10011 },
                "protocol": {
                    "type": "tuic",
                    "cert_path": "server.crt",
                    "key_path": "server.key",
                    "users": [
                        {
                            "uuid": "00000000000000000000000000000001",
                            "password": "tuic-password",
                            "principal_key": "account:tuic"
                        }
                    ]
                }
            },
            {
                "tag": "anytls-in",
                "listen": { "address": "127.0.0.1", "port": 10012 },
                "protocol": {
                    "type": "anytls",
                    "tls": { "cert_path": "server.crt", "key_path": "server.key" },
                    "users": [
                        { "password": "anytls-password", "principal_key": "account:anytls" }
                    ]
                }
            },
            {
                "tag": "masque-in",
                "listen": { "address": "127.0.0.1", "port": 10013 },
                "protocol": {
                    "type": "masque",
                    "cert_path": "server.crt",
                    "key_path": "server.key",
                    "users": [
                        { "token": "masque-tok-1", "principal_key": "account:masque" }
                    ]
                }
            },
            {
                "tag": "stls-in",
                "listen": { "address": "127.0.0.1", "port": 10014 },
                "protocol": {
                    "type": "shadowtls",
                    "version": 3,
                    "handshake": { "server": "example.com", "port": 443 },
                    "detour_server": "127.0.0.1",
                    "detour_port": 10015,
                    "users": [
                        { "password": "stls-password", "principal_key": "account:stls" }
                    ]
                }
            },
            {
                "tag": "mixed-in",
                "listen": { "address": "127.0.0.1", "port": 10016 },
                "protocol": {
                    "type": "mixed",
                    "socks5_users": [
                        {
                            "username": "mixed-secret",
                            "password": "mixed-secret",
                            "principal_key": "account:mixed"
                        }
                    ]
                }
            },
            {
                "tag": "mieru-in",
                "listen": { "address": "127.0.0.1", "port": 10017 },
                "protocol": {
                    "type": "mieru",
                    "users": [
                        { "username": "alice", "password": "mieru-password", "principal_key": "account:mieru" },
                        { "username": "unmanaged", "password": "rotated-unmanaged-password" }
                    ]
                }
            }
        ],
        "route": { "rules": [], "final": { "type": "direct" } }
    }));
    assert!(diff_principal_authorization_impact(&base, &equivalent).is_empty());

    // Rotating credentials across TUIC, AnyTLS, MASQUE, ShadowTLS, and Mieru
    // invalidates only those rotated Principals.
    let rotated = parse(json!({
        "inbounds": [
            {
                "tag": "hy2-in",
                "listen": { "address": "127.0.0.1", "port": 10010 },
                "protocol": {
                    "type": "hysteria2",
                    "cert_path": "server.crt",
                    "key_path": "server.key",
                    "users": [
                        { "password": "hy2-secret", "principal_key": "account:hy2", "up_bps": 1000 }
                    ]
                }
            },
            {
                "tag": "tuic-in",
                "listen": { "address": "127.0.0.1", "port": 10011 },
                "protocol": {
                    "type": "tuic",
                    "cert_path": "server.crt",
                    "key_path": "server.key",
                    "users": [
                        {
                            "uuid": "00000000-0000-0000-0000-000000000001",
                            "password": "tuic-password-2",
                            "principal_key": "account:tuic"
                        }
                    ]
                }
            },
            {
                "tag": "anytls-in",
                "listen": { "address": "127.0.0.1", "port": 10012 },
                "protocol": {
                    "type": "anytls",
                    "tls": { "cert_path": "server.crt", "key_path": "server.key" },
                    "users": [
                        { "password": "anytls-password-2", "principal_key": "account:anytls" }
                    ]
                }
            },
            {
                "tag": "masque-in",
                "listen": { "address": "127.0.0.1", "port": 10013 },
                "protocol": {
                    "type": "masque",
                    "cert_path": "server.crt",
                    "key_path": "server.key",
                    "users": [
                        { "token": "masque-tok-2", "principal_key": "account:masque" }
                    ]
                }
            },
            {
                "tag": "stls-in",
                "listen": { "address": "127.0.0.1", "port": 10014 },
                "protocol": {
                    "type": "shadowtls",
                    "version": 3,
                    "handshake": { "server": "example.com", "port": 443 },
                    "detour_server": "127.0.0.1",
                    "detour_port": 10015,
                    "users": [
                        { "password": "stls-password-2", "principal_key": "account:stls" }
                    ]
                }
            },
            {
                "tag": "mixed-in",
                "listen": { "address": "127.0.0.1", "port": 10016 },
                "protocol": {
                    "type": "mixed",
                    "socks5_users": [
                        { "password": "mixed-secret", "principal_key": "account:mixed" }
                    ]
                }
            },
            {
                "tag": "mieru-in",
                "listen": { "address": "127.0.0.1", "port": 10017 },
                "protocol": {
                    "type": "mieru",
                    "users": [
                        { "username": "alice", "password": "mieru-password-2", "principal_key": "account:mieru" }
                    ]
                }
            }
        ],
        "route": { "rules": [], "final": { "type": "direct" } }
    }));

    let impact = diff_principal_authorization_impact(&base, &rotated);
    assert!(impact.disabled_principals.is_empty());
    assert_eq!(
        impact.changed_principals,
        vec![
            "account:anytls",
            "account:masque",
            "account:mieru",
            "account:stls",
            "account:tuic",
        ]
    );
}
