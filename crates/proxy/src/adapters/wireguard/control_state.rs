//! Unified WireGuard inbound/outbound control-plane binding and listener update logic.
use std::sync::Arc;

use zero_config::{InboundConfig, InboundProtocolConfig};
use zero_engine::EngineError;

use super::{
    controlled_bind, inbound, inbound_protocol_identity, invalid, lifecycle, WireguardAdapter,
};

impl WireguardAdapter {
    pub(super) fn resolve_inbound_binding(
        &self,
        tag: &str,
        listen: &zero_config::ListenConfig,
    ) -> inbound::cold::Binding {
        match self.linked_endpoint(tag, listen) {
            Some(linked) => inbound::cold::Binding::Ready(linked),
            None => self
                .pending_linked_endpoint(tag, listen)
                .map(inbound::cold::Binding::Pending)
                .unwrap_or(inbound::cold::Binding::Standalone),
        }
    }

    pub(crate) fn inbound_options(
        &self,
        inbound: &InboundConfig,
        candidate: Option<&zero_config::RuntimeConfig>,
    ) -> Result<inbound::cold::Options, zero_platform_tokio::contract::ChannelError> {
        let prepare = || -> Result<_, EngineError> {
            controlled_bind::destination(inbound)?;
            let binding = self.resolve_inbound_binding(&inbound.tag, &inbound.listen);
            inbound::cold::Options::new_with_limits(
                inbound,
                self.passive_inbound_live(inbound)?,
                binding,
                self.pending_endpoints.clone(),
                raw_ip_source_limits(candidate)?,
            )
        };
        prepare().map_err(|source| {
            zero_platform_tokio::contract::ChannelError::new(
                zero_platform_tokio::contract::Stage::Prepare,
                zero_platform_tokio::contract::Reason::InvalidConfig,
                zero_platform_tokio::contract::Impact::Component,
            )
            .with_source(source)
        })
    }

    fn linked_endpoint(
        &self,
        tag: &str,
        listen: &zero_config::ListenConfig,
    ) -> Option<Arc<inbound::LinkedEndpoint>> {
        let pending = self
            .pending_endpoints
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(pending) = pending.as_ref() {
            return pending
                .get(tag)
                .filter(|link| link.listen() == listen)
                .and_then(|link| link.ready());
        }
        drop(pending);
        self.published_linked_endpoint(tag, listen)
    }

    fn pending_linked_endpoint(
        &self,
        tag: &str,
        listen: &zero_config::ListenConfig,
    ) -> Option<Arc<lifecycle::PendingLinkedEndpoint>> {
        self.pending_endpoints
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
            .and_then(|pending| pending.get(tag))
            .filter(|link| link.listen() == listen)
            .cloned()
    }

    fn published_linked_endpoint(
        &self,
        tag: &str,
        listen: &zero_config::ListenConfig,
    ) -> Option<Arc<inbound::LinkedEndpoint>> {
        self.active
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .linked_endpoints
            .get(tag)
            .filter(|link| &link.listen == listen)
            .cloned()
    }

    pub(super) fn prepare_wireguard_listener(
        &self,
        inbound: InboundConfig,
        linked: Option<Arc<inbound::LinkedEndpoint>>,
        limits: crate::runtime::inbound_operation::raw_ip::RawIpSourceLimits,
    ) -> Result<crate::protocol_registry::PreparedInboundBind, EngineError> {
        let binding = match linked {
            Some(linked) => inbound::cold::Binding::Ready(linked),
            None => self
                .pending_linked_endpoint(&inbound.tag, &inbound.listen)
                .map(inbound::cold::Binding::Pending)
                .unwrap_or(inbound::cold::Binding::Standalone),
        };
        let live = self.passive_inbound_live(&inbound)?;
        let linked_live = match &binding {
            inbound::cold::Binding::Ready(linked) => Some(linked.live.clone()),
            inbound::cold::Binding::Pending(pending) => Some(pending.live()),
            inbound::cold::Binding::Standalone => None,
        };
        if linked_live.is_some_and(|linked| !Arc::ptr_eq(&linked, &live)) {
            return Err(invalid(
                "WireGuard cold linked dependency has another private identity owner",
            ));
        }
        controlled_bind::cold_bind(inbound::cold::Options::new_with_limits(
            &inbound,
            live,
            binding,
            self.pending_endpoints.clone(),
            limits,
        )?)
    }

    pub(crate) fn inbound_listener_requires_restart(&self, inbound: &InboundConfig) -> bool {
        let pending = self
            .pending_endpoints
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let Some(pending) = pending.as_ref() else {
            return false;
        };
        let next = pending
            .get(&inbound.tag)
            .filter(|link| link.listen() == &inbound.listen);
        let current = self.published_linked_endpoint(&inbound.tag, &inbound.listen);
        match (next, current) {
            (None, None) => false,
            (Some(next), Some(current)) => next.ready().is_none_or(|next| {
                !Arc::ptr_eq(&next, &current) && !next.retains_active_source(&current, inbound)
            }),
            _ => true,
        }
    }

    pub(crate) fn update_inbound_listener(
        &self,
        inbound: InboundConfig,
        _source_dir: Option<&std::path::Path>,
    ) -> Result<bool, EngineError> {
        let live = self.active_inbound_live(&inbound.tag);
        let Some(live) = live else {
            return Ok(false);
        };
        let linked = self.linked_endpoint(&inbound.tag, &inbound.listen);
        let currently_linked = self
            .active
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .linked_endpoints
            .get(&inbound.tag)
            .cloned();
        match (linked.as_ref(), currently_linked.as_ref()) {
            (Some(next), Some(current))
                if (Arc::ptr_eq(next, current)
                    || next.retains_active_source(current, &inbound))
                    && Arc::ptr_eq(&live, &next.live) =>
            {
                // Prepared outbound state will replace the linked device on commit.
                return Ok(true);
            }
            (None, None) => {}
            _ => return Ok(false),
        }
        let device = inbound::prepare_device(&inbound)?;
        let identity = inbound_protocol_identity(&inbound.protocol)
            .ok_or_else(|| invalid("cannot identify WireGuard inbound"))?;
        live.replace(device, identity);
        self.cache_inbound_live(&inbound, &live)?;
        Ok(true)
    }

    pub(crate) fn prepare_inbound_bind(
        &self,
        inbound: InboundConfig,
        _source_dir: Option<&std::path::Path>,
        candidate: Option<&zero_config::RuntimeConfig>,
    ) -> Result<Option<crate::protocol_registry::PreparedInboundBind>, EngineError> {
        if !matches!(inbound.protocol, InboundProtocolConfig::Wireguard { .. }) {
            return Ok(None);
        }
        let linked = self.linked_endpoint(&inbound.tag, &inbound.listen);
        let limits = raw_ip_source_limits(candidate)?;
        self.prepare_wireguard_listener(inbound, linked, limits)
            .map(Some)
    }
}

fn raw_ip_source_limits(
    candidate: Option<&zero_config::RuntimeConfig>,
) -> Result<crate::runtime::inbound_operation::raw_ip::RawIpSourceLimits, EngineError> {
    Ok(candidate
        .map(|actual| {
            crate::runtime::inbound_operation::raw_ip::RawIpSourceLimits::from_runtime(
                &actual.runtime,
            )
        })
        .transpose()
        .map_err(std::io::Error::other)?
        .unwrap_or_default())
}
