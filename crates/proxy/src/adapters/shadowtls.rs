//! ShadowTLS v3 (`0.2.25`) protocol adapter.

use ::shadowtls::server::{ShadowTlsInboundProfileStore, ShadowTlsInboundUserRef};
use zero_config::InboundProtocolConfig;
use zero_traits::{ProtocolCapabilityDescriptor, ProtocolMetadata};

use crate::adapters::identity::NamedProtocolAdapter;

#[cfg(feature = "shadowtls")]
pub(crate) mod inbound;
#[cfg(feature = "shadowtls")]
pub(crate) mod outbound;

#[cfg(feature = "shadowtls")]
#[derive(Debug, Default)]
pub(crate) struct ShadowtlsAdapter {
    inbound_profiles: ShadowTlsInboundProfileStore,
}

#[cfg(feature = "shadowtls")]
pub(super) fn inbound_user_refs<'a>(
    password: &'a str,
    users: &'a [zero_config::ShadowtlsUserConfig],
    up_bps: Option<u64>,
    down_bps: Option<u64>,
) -> Vec<ShadowTlsInboundUserRef<'a>> {
    if users.is_empty() {
        return (!password.is_empty())
            .then_some(ShadowTlsInboundUserRef {
                name: None,
                password,
                up_bps,
                down_bps,
                device_limit: None,
                quota_remaining_bytes: None,
                policy_revision: None,
            })
            .into_iter()
            .collect();
    }
    users
        .iter()
        .map(|user| ShadowTlsInboundUserRef {
            name: user.principal_key.as_deref(),
            password: user.password.as_str(),
            up_bps: user.up_bps.or(up_bps),
            down_bps: user.down_bps.or(down_bps),
            device_limit: user.device_limit,
            quota_remaining_bytes: user.quota_remaining_bytes,
            policy_revision: user.policy_revision,
        })
        .collect()
}

#[cfg(feature = "shadowtls")]
impl NamedProtocolAdapter for ShadowtlsAdapter {
    const PROTOCOL_NAME: &'static str = "shadowtls";
    const FEATURE_NAME: &'static str = "shadowtls";

    fn on_config_reloaded(&self, config: &zero_config::RuntimeConfig) {
        for inbound in &config.inbounds {
            let InboundProtocolConfig::Shadowtls {
                password,
                users,
                up_bps,
                down_bps,
                ..
            } = &inbound.protocol
            else {
                continue;
            };
            let user_refs = inbound_user_refs(password, users, *up_bps, *down_bps);
            self.inbound_profiles.replace(&inbound.tag, &user_refs);
        }
    }
}

#[cfg(feature = "shadowtls")]
impl ProtocolMetadata for ShadowtlsAdapter {
    fn descriptor(&self) -> ProtocolCapabilityDescriptor {
        ::shadowtls::ShadowTlsProtocol.descriptor()
    }
}
