//! AnyTLS (`0.0.13`) protocol adapter.

use ::anytls::{
    component::AnytlsSessionPool,
    server::{AnytlsInboundProfileStore, AnytlsInboundUserRef},
};
use zero_config::InboundProtocolConfig;
use zero_traits::{ProtocolCapabilityDescriptor, ProtocolMetadata};

use crate::adapters::identity::NamedProtocolAdapter;

#[cfg(feature = "anytls")]
pub(crate) mod inbound;
#[cfg(feature = "anytls")]
pub(crate) mod outbound;

#[cfg(feature = "anytls")]
#[derive(Default)]
pub(crate) struct AnytlsAdapter {
    inbound_profiles: AnytlsInboundProfileStore,
    session_pool: AnytlsSessionPool,
}

#[cfg(feature = "anytls")]
impl std::fmt::Debug for AnytlsAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnytlsAdapter").finish_non_exhaustive()
    }
}

#[cfg(feature = "anytls")]
pub(super) fn inbound_user_refs<'a>(
    password: &'a str,
    users: &'a [zero_config::AnytlsUserConfig],
    up_bps: Option<u64>,
    down_bps: Option<u64>,
) -> Vec<AnytlsInboundUserRef<'a>> {
    if users.is_empty() {
        return (!password.is_empty())
            .then_some(AnytlsInboundUserRef {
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
        .map(|user| AnytlsInboundUserRef {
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

#[cfg(feature = "anytls")]
impl NamedProtocolAdapter for AnytlsAdapter {
    const PROTOCOL_NAME: &'static str = "anytls";
    const FEATURE_NAME: &'static str = "anytls";

    fn on_config_reloaded(&self, config: &zero_config::RuntimeConfig) {
        for inbound in &config.inbounds {
            let InboundProtocolConfig::Anytls {
                password,
                users,
                padding_scheme,
                up_bps,
                down_bps,
                ..
            } = &inbound.protocol
            else {
                continue;
            };
            let user_refs = inbound_user_refs(password, users, *up_bps, *down_bps);
            if let Ok(padding) =
                ::anytls::component::build_inbound_padding(padding_scheme.as_deref())
            {
                self.inbound_profiles
                    .replace(&inbound.tag, &user_refs, padding);
            }
        }
    }
}

#[cfg(feature = "anytls")]
impl ProtocolMetadata for AnytlsAdapter {
    fn descriptor(&self) -> ProtocolCapabilityDescriptor {
        ::anytls::AnytlsProtocol.descriptor()
    }
}
