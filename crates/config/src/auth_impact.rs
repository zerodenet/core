//! Semantic Principal authorization projection and diff for precise post-apply
//! connection invalidation.
//!
//! This module compares two effective [`RuntimeConfig`] snapshots in an
//! order-independent, protocol-normalized manner and reports which Principals
//! were removed (`disabled_principals`) or materially modified
//! (`changed_principals`).
//!
//! Raw credentials (passwords, UUIDs, PSKs, tokens) are immediately folded into
//! opaque SHA-256 digests and are never retained in projections, diffs, or
//! debug output.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use sha2::{Digest, Sha256};

use crate::model::{InboundConfig, InboundProtocolConfig, RuntimeConfig};

/// Neutral Principal invalidation impact derived from comparing two effective
/// [`RuntimeConfig`] snapshots.
///
/// Contains only `principal_key` identifiers — never passwords, UUIDs, tokens,
/// PSKs, or other credential material.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrincipalAuthorizationImpact {
    /// Principals whose authorization bindings were completely removed.
    pub disabled_principals: Vec<String>,
    /// Principals still present in the candidate configuration whose effective
    /// credentials, session properties, or policy limits changed.
    pub changed_principals: Vec<String>,
}

impl PrincipalAuthorizationImpact {
    pub fn is_empty(&self) -> bool {
        self.disabled_principals.is_empty() && self.changed_principals.is_empty()
    }

    /// Merge optional caller-supplied principal sets with the internally
    /// derived semantic impact.
    ///
    /// Both lists are sorted and deduplicated. Any principal present in
    /// `disabled_principals` is removed from `changed_principals` so a removed
    /// principal is invalidated once with `principal_disabled`.
    pub fn merge_explicit(&mut self, disabled: &[String], changed: &[String]) {
        let mut disabled_set: BTreeSet<String> = self
            .disabled_principals
            .drain(..)
            .chain(disabled.iter().cloned())
            .filter(|key| !key.trim().is_empty())
            .collect();
        let mut changed_set: BTreeSet<String> = self
            .changed_principals
            .drain(..)
            .chain(changed.iter().cloned())
            .filter(|key| !key.trim().is_empty())
            .collect();
        for key in &disabled_set {
            changed_set.remove(key);
        }
        self.disabled_principals = disabled_set.iter().cloned().collect();
        disabled_set.clear();
        self.changed_principals = changed_set.into_iter().collect();
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct PrincipalBindingDigest([u8; 32]);

/// Order-independent semantic projection of all Principal-scoped inbound
/// authorization bindings in a [`RuntimeConfig`].
///
/// Stores only opaque SHA-256 digests per `principal_key` so raw credential
/// material is never retained or logged.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PrincipalAuthorizationProjection {
    bindings: BTreeMap<String, BTreeSet<PrincipalBindingDigest>>,
}

impl fmt::Debug for PrincipalAuthorizationProjection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut map = f.debug_map();
        for (principal_key, bindings) in &self.bindings {
            map.entry(principal_key, &bindings.len());
        }
        map.finish()
    }
}

impl PrincipalAuthorizationProjection {
    /// Project all Principal-scoped inbound authorization bindings from `config`.
    ///
    /// Entries without an explicit non-empty `principal_key` are intentionally
    /// omitted because they are not panel-user-addressable managed Principals.
    pub fn from_config(config: &RuntimeConfig) -> Self {
        let mut projection = Self::default();
        for inbound in &config.inbounds {
            projection.collect_inbound(inbound);
        }
        projection
    }

    /// Compute the semantic invalidation impact of transitioning from `self`
    /// to `candidate`.
    pub fn diff(&self, candidate: &Self) -> PrincipalAuthorizationImpact {
        let mut disabled_principals = Vec::new();
        let mut changed_principals = Vec::new();

        for (principal_key, previous_bindings) in &self.bindings {
            match candidate.bindings.get(principal_key) {
                None => disabled_principals.push(principal_key.clone()),
                Some(candidate_bindings) if candidate_bindings != previous_bindings => {
                    changed_principals.push(principal_key.clone());
                }
                Some(_) => {}
            }
        }

        PrincipalAuthorizationImpact {
            disabled_principals,
            changed_principals,
        }
    }

    fn insert(&mut self, principal_key: &str, digest: PrincipalBindingDigest) {
        self.bindings
            .entry(principal_key.to_owned())
            .or_default()
            .insert(digest);
    }

    fn collect_inbound(&mut self, inbound: &InboundConfig) {
        let tag = inbound.tag.as_str();
        let protocol_name = inbound.protocol.protocol_name();

        match &inbound.protocol {
            InboundProtocolConfig::Socks5 { users }
            | InboundProtocolConfig::Mixed {
                socks5_users: users,
            } => {
                for user in users {
                    let Some(principal_key) = non_empty_principal(user.principal_key.as_deref())
                    else {
                        continue;
                    };
                    let Some(username) = crate::auth::resolve_username_password(
                        Some(&user.username),
                        Some(&user.password),
                    ) else {
                        continue;
                    };
                    let mut h = DigestBuilder::new(tag, protocol_name, principal_key);
                    h.str("username", &username);
                    h.str("password", &user.password);
                    h.opt_u64("up_bps", user.up_bps);
                    h.opt_u64("down_bps", user.down_bps);
                    self.insert(principal_key, h.finish());
                }
            }
            InboundProtocolConfig::Mieru { users, .. } => {
                for user in users {
                    let Some(principal_key) = non_empty_principal(user.principal_key.as_deref())
                    else {
                        continue;
                    };
                    let username = crate::auth::resolve_username_password(
                        Some(&user.username),
                        Some(&user.password),
                    )
                    .unwrap_or_else(|| user.username.clone());
                    let mut h = DigestBuilder::new(tag, protocol_name, principal_key);
                    h.str("username", &username);
                    h.str("password", &user.password);
                    self.insert(principal_key, h.finish());
                }
            }
            InboundProtocolConfig::Vless {
                decryption, users, ..
            } => {
                let canonical_decryption = decryption
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty() && !value.eq_ignore_ascii_case("none"));
                for user in users {
                    let Some(principal_key) = non_empty_principal(user.principal_key.as_deref())
                    else {
                        continue;
                    };
                    let mut h = DigestBuilder::new(tag, protocol_name, principal_key);
                    h.opt_str("decryption", canonical_decryption);
                    match vless::parse_uuid(&user.id) {
                        Ok(bytes) => h.bytes("uuid", &bytes),
                        Err(_) => h.str("uuid_raw", &normalize_uuid_fallback(&user.id)),
                    }
                    h.opt_str(
                        "flow",
                        user.flow
                            .as_deref()
                            .map(str::trim)
                            .filter(|v| !v.is_empty()),
                    );
                    h.opt_str(
                        "reverse_tag",
                        user.reverse_tag
                            .as_deref()
                            .map(str::trim)
                            .filter(|v| !v.is_empty()),
                    );
                    match vless::validation::normalize_vision_testseed(&user.testseed) {
                        Ok(seed) => h.u32_slice("testseed", &seed),
                        Err(_) => h.u32_slice("testseed_raw", &user.testseed),
                    }
                    h.policy_fields(
                        user.up_bps,
                        user.down_bps,
                        user.device_limit,
                        user.quota_remaining_bytes,
                        user.policy_revision,
                    );
                    self.insert(principal_key, h.finish());
                }
            }
            InboundProtocolConfig::Vmess { users, .. } => {
                for user in users {
                    let Some(principal_key) = non_empty_principal(user.principal_key.as_deref())
                    else {
                        continue;
                    };
                    let mut h = DigestBuilder::new(tag, protocol_name, principal_key);
                    match vmess::parse_uuid(&user.id) {
                        Ok(bytes) => h.bytes("uuid", &bytes),
                        Err(_) => h.str("uuid_raw", &normalize_uuid_fallback(&user.id)),
                    }
                    let canonical_cipher = vmess::VmessCipher::from_name(&user.cipher)
                        .map(vmess::VmessCipher::name)
                        .unwrap_or(user.cipher.as_str());
                    h.str("cipher", canonical_cipher);
                    h.policy_fields(
                        user.up_bps,
                        user.down_bps,
                        user.device_limit,
                        user.quota_remaining_bytes,
                        user.policy_revision,
                    );
                    self.insert(principal_key, h.finish());
                }
            }
            InboundProtocolConfig::Trojan {
                users,
                up_bps: default_up,
                down_bps: default_down,
                ..
            } => {
                for user in users {
                    let Some(principal_key) = non_empty_principal(user.principal_key.as_deref())
                    else {
                        continue;
                    };
                    let mut h = DigestBuilder::new(tag, protocol_name, principal_key);
                    h.str("password", &user.password);
                    h.policy_fields(
                        user.up_bps.or(*default_up),
                        user.down_bps.or(*default_down),
                        user.device_limit,
                        user.quota_remaining_bytes,
                        user.policy_revision,
                    );
                    self.insert(principal_key, h.finish());
                }
            }
            InboundProtocolConfig::Shadowsocks {
                identity_password,
                users,
                cipher,
                up_bps: default_up,
                down_bps: default_down,
                ..
            } => {
                let canonical_cipher = shadowsocks::validation::validate_cipher(cipher)
                    .map(|kind| format!("{kind:?}"))
                    .unwrap_or_else(|_| cipher.to_ascii_lowercase());
                let canonical_identity_psk = identity_password.as_deref().filter(|v| !v.is_empty());
                for user in users {
                    let Some(principal_key) = non_empty_principal(user.principal_key.as_deref())
                    else {
                        continue;
                    };
                    let mut h = DigestBuilder::new(tag, protocol_name, principal_key);
                    h.str("cipher", &canonical_cipher);
                    h.opt_str("identity_password", canonical_identity_psk);
                    h.str("password", &user.password);
                    h.policy_fields(
                        user.up_bps.or(*default_up),
                        user.down_bps.or(*default_down),
                        user.device_limit,
                        user.quota_remaining_bytes,
                        user.policy_revision,
                    );
                    self.insert(principal_key, h.finish());
                }
            }
            InboundProtocolConfig::Hysteria2 { users, .. } => {
                // Hysteria2 top-level `up_bps`/`down_bps` describe transport
                // bandwidth rather than per-session defaults.
                for user in users {
                    let Some(principal_key) = non_empty_principal(user.principal_key.as_deref())
                    else {
                        continue;
                    };
                    let mut h = DigestBuilder::new(tag, protocol_name, principal_key);
                    h.str("password", &user.password);
                    h.policy_fields(
                        user.up_bps,
                        user.down_bps,
                        user.device_limit,
                        user.quota_remaining_bytes,
                        user.policy_revision,
                    );
                    self.insert(principal_key, h.finish());
                }
            }
            InboundProtocolConfig::Anytls {
                users,
                up_bps: default_up,
                down_bps: default_down,
                ..
            } => {
                for user in users {
                    let Some(principal_key) = non_empty_principal(user.principal_key.as_deref())
                    else {
                        continue;
                    };
                    let mut h = DigestBuilder::new(tag, protocol_name, principal_key);
                    h.str("password", &user.password);
                    h.policy_fields(
                        user.up_bps.or(*default_up),
                        user.down_bps.or(*default_down),
                        user.device_limit,
                        user.quota_remaining_bytes,
                        user.policy_revision,
                    );
                    self.insert(principal_key, h.finish());
                }
            }
            InboundProtocolConfig::Tuic {
                users,
                up_bps: default_up,
                down_bps: default_down,
                ..
            } => {
                for user in users {
                    let Some(principal_key) = non_empty_principal(user.principal_key.as_deref())
                    else {
                        continue;
                    };
                    let mut h = DigestBuilder::new(tag, protocol_name, principal_key);
                    match tuic::validation::parse_uuid(&user.uuid) {
                        Ok(bytes) => h.bytes("uuid", &bytes),
                        Err(_) => h.str("uuid_raw", &normalize_uuid_fallback(&user.uuid)),
                    }
                    h.str("password", &user.password);
                    h.policy_fields(
                        user.up_bps.or(*default_up),
                        user.down_bps.or(*default_down),
                        user.device_limit,
                        user.quota_remaining_bytes,
                        user.policy_revision,
                    );
                    self.insert(principal_key, h.finish());
                }
            }
            InboundProtocolConfig::Masque {
                users,
                up_bps: default_up,
                down_bps: default_down,
                ..
            } => {
                for user in users {
                    let Some(principal_key) = non_empty_principal(user.principal_key.as_deref())
                    else {
                        continue;
                    };
                    let mut h = DigestBuilder::new(tag, protocol_name, principal_key);
                    h.str("token", &user.token);
                    h.policy_fields(
                        user.up_bps.or(*default_up),
                        user.down_bps.or(*default_down),
                        user.device_limit,
                        user.quota_remaining_bytes,
                        user.policy_revision,
                    );
                    self.insert(principal_key, h.finish());
                }
            }
            InboundProtocolConfig::Shadowtls {
                users,
                up_bps: default_up,
                down_bps: default_down,
                ..
            } => {
                for user in users {
                    let Some(principal_key) = non_empty_principal(user.principal_key.as_deref())
                    else {
                        continue;
                    };
                    let mut h = DigestBuilder::new(tag, protocol_name, principal_key);
                    h.str("password", &user.password);
                    h.policy_fields(
                        user.up_bps.or(*default_up),
                        user.down_bps.or(*default_down),
                        user.device_limit,
                        user.quota_remaining_bytes,
                        user.policy_revision,
                    );
                    self.insert(principal_key, h.finish());
                }
            }
            InboundProtocolConfig::HttpConnect
            | InboundProtocolConfig::Direct { .. }
            | InboundProtocolConfig::Tproxy { .. }
            | InboundProtocolConfig::Redirect
            | InboundProtocolConfig::Wireguard { .. } => {}
        }
    }
}

/// Derive Principal connection-invalidation impact by comparing `previous` and
/// `candidate` configurations semantically.
pub fn diff_principal_authorization_impact(
    previous: &RuntimeConfig,
    candidate: &RuntimeConfig,
) -> PrincipalAuthorizationImpact {
    PrincipalAuthorizationProjection::from_config(previous)
        .diff(&PrincipalAuthorizationProjection::from_config(candidate))
}

fn non_empty_principal(value: Option<&str>) -> Option<&str> {
    value.filter(|key| !key.trim().is_empty())
}

fn normalize_uuid_fallback(value: &str) -> String {
    value
        .bytes()
        .filter(|byte| *byte != b'-')
        .map(|byte| char::from(byte.to_ascii_lowercase()))
        .collect()
}

struct DigestBuilder(Sha256);

impl DigestBuilder {
    fn new(inbound_tag: &str, protocol_name: &str, principal_key: &str) -> Self {
        let mut builder = Self(Sha256::new());
        builder.0.update(b"zero.principal_auth_binding.v1\0");
        builder.str("inbound_tag", inbound_tag);
        builder.str("protocol", protocol_name);
        builder.str("principal_key", principal_key);
        builder
    }

    fn field(&mut self, label: &str) {
        self.0.update((label.len() as u64).to_le_bytes());
        self.0.update(label.as_bytes());
    }

    fn bytes(&mut self, label: &str, data: &[u8]) {
        self.field(label);
        self.0.update((data.len() as u64).to_le_bytes());
        self.0.update(data);
    }

    fn str(&mut self, label: &str, value: &str) {
        self.bytes(label, value.as_bytes());
    }

    fn opt_str(&mut self, label: &str, value: Option<&str>) {
        self.field(label);
        match value {
            Some(value) => {
                self.0.update([1u8]);
                self.0.update((value.len() as u64).to_le_bytes());
                self.0.update(value.as_bytes());
            }
            None => self.0.update([0u8]),
        }
    }

    fn opt_u64(&mut self, label: &str, value: Option<u64>) {
        self.field(label);
        match value {
            Some(value) => {
                self.0.update([1u8]);
                self.0.update(value.to_le_bytes());
            }
            None => self.0.update([0u8]),
        }
    }

    fn opt_u32(&mut self, label: &str, value: Option<u32>) {
        self.field(label);
        match value {
            Some(value) => {
                self.0.update([1u8]);
                self.0.update(value.to_le_bytes());
            }
            None => self.0.update([0u8]),
        }
    }

    fn u32_slice(&mut self, label: &str, values: &[u32]) {
        self.field(label);
        self.0.update((values.len() as u64).to_le_bytes());
        for value in values {
            self.0.update(value.to_le_bytes());
        }
    }

    fn policy_fields(
        &mut self,
        up_bps: Option<u64>,
        down_bps: Option<u64>,
        device_limit: Option<u32>,
        quota_remaining_bytes: Option<u64>,
        policy_revision: Option<u64>,
    ) {
        self.opt_u64("up_bps", up_bps);
        self.opt_u64("down_bps", down_bps);
        self.opt_u32("device_limit", device_limit);
        self.opt_u64("quota_remaining_bytes", quota_remaining_bytes);
        self.opt_u64("policy_revision", policy_revision);
    }

    fn finish(self) -> PrincipalBindingDigest {
        PrincipalBindingDigest(self.0.finalize().into())
    }
}
