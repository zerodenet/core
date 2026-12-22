//! Persistent actual listener drivers and carrier resources, outside run futures.
mod bind;
mod system_tcp;
#[cfg(all(test, feature = "datagram-route-runtime"))]
pub(crate) use bind::tests::test_standard_datagram_listener;
#[cfg(test)]
pub(crate) use bind::tests::test_standard_native_listener;
mod entry;
#[cfg(all(
    test,
    feature = "managed-stream-runtime",
    feature = "managed-datagram-runtime"
))]
pub(in crate::runtime) use entry::Acquisition;
pub(in crate::runtime) use entry::AcquisitionPause;
mod isolation;
mod observers;
#[cfg(feature = "raw-ip-runtime")]
mod packet_source;
mod source_dependencies;
#[cfg(any(feature = "raw-ip-runtime", feature = "managed-stream-runtime"))]
pub(crate) use source_dependencies::input_identity as source_input_identity;
#[cfg(feature = "raw-ip-runtime")]
pub(crate) mod system_tun;
pub(crate) use bind::LeasedInbound;
pub(crate) use bind::NativeListenerView;
pub(in crate::runtime) mod component;
pub(crate) use observers::ListenerObservers;
#[cfg(feature = "managed-datagram-runtime")]
mod peer_binding;
#[cfg(feature = "managed-datagram-runtime")]
mod peers;
mod preparing;
mod recovery;
mod state_recovery;
#[cfg(all(test, feature = "managed-datagram-runtime"))]
pub(crate) mod test_support;
#[cfg(feature = "raw-ip-runtime")]
pub(crate) use preparing::stopped_preparation;
pub(crate) use preparing::{preparation_stopped, PreparingInbounds};
mod released_fault;
use crate::inventory::ProtocolInventory;
pub(crate) use entry::{
    consume_reported_error, observed_failure_identity, observed_failure_released, preserve_io_kind,
    ClosedInboundReceipt, InboundOwner, InboundReady, InboundTaskAccess, InboundTerminal,
};
#[cfg(feature = "managed-datagram-runtime")]
pub(crate) use peer_binding::{HostPeerBinding, JoinedPeer};
#[cfg(all(test, feature = "managed-datagram-runtime"))]
pub(crate) use peers::MAX_DATAGRAM_PEERS;
#[cfg(feature = "managed-datagram-runtime")]
pub(crate) use peers::{
    children::{PeerBoundDatagramAuthority, PeerBoundDatagramRegistration, PeerResourceContext},
    InboundPeerTasks,
};
pub(crate) use released_fault::released_fault_identity;
use std::{
    collections::HashMap,
    num::NonZeroUsize,
    sync::{Arc, Mutex},
};
use tokio::{sync::watch, time::Instant};
use zero_core::component::ComponentInstanceId;
use zero_engine::EngineError;
use zero_platform_tokio::contract::{lifecycle::DynResourceLifecycle, CancellationToken};

#[cfg(all(any(test, feature = "test-support"), feature = "wireguard"))]
impl super::Proxy {
    pub(crate) fn test_original_listener_address(&self, tag: &str) -> std::net::SocketAddr {
        *self
            .inbound_owners
            .owner(tag)
            .unwrap()
            .original_listener_address
            .get()
            .unwrap()
    }
}

#[derive(Default)]
pub(crate) struct InboundOwnerRegistry {
    entries: Mutex<HashMap<String, Arc<InboundOwner>>>,
    system_tcp_inputs: Mutex<std::collections::BTreeMap<String, (String, std::net::SocketAddr)>>,
    system_tcp_next: std::sync::atomic::AtomicU64,
    observers: Arc<observers::ObserverParking>,
    terminals: Mutex<HashMap<String, Arc<InboundTerminal>>>,
    reservations: Mutex<bind::BindReservations>,
    retained_states: Mutex<std::collections::BTreeMap<String, state_recovery::RetainedState>>,
}
impl std::fmt::Debug for InboundOwnerRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboundOwnerRegistry")
            .field(
                "owners",
                &self
                    .entries
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .len(),
            )
            .finish()
    }
}
#[derive(Clone)]
pub(crate) struct InboundInstallContext {
    entry: Arc<InboundOwner>,
    protocols: ProtocolInventory,
    #[cfg(feature = "datagram-route-runtime")]
    native_datagram: Option<std::sync::Weak<bind::native::udp::NativeDatagramGrant>>,
}
impl InboundInstallContext {
    #[cfg(feature = "raw-ip-runtime")]
    pub(crate) fn raw_source_limits(
        &self,
    ) -> Result<crate::runtime::inbound_operation::raw_ip::RawIpSourceLimits, EngineError> {
        self.entry.raw_source_limits.get().copied().ok_or_else(|| {
            std::io::Error::other("actual packet Source omitted cold work bounds").into()
        })
    }

    #[cfg(feature = "managed-datagram-runtime")]
    #[cfg(test)]
    pub(crate) fn peer_tasks(&self) -> Arc<InboundPeerTasks> {
        self.entry.install_peer_tasks(self.protocols.clone())
    }
    #[cfg(feature = "raw-ip-runtime")]
    pub(crate) fn child_tasks(
        &self,
        limit: NonZeroUsize,
    ) -> Result<Arc<InboundPeerTasks>, EngineError> {
        self.entry
            .install_child_group(self.protocols.clone(), limit)
    }
    #[cfg(test)]
    pub(crate) fn register(
        &self,
        owner: Box<dyn DynResourceLifecycle>,
    ) -> Result<ComponentInstanceId, EngineError> {
        let identity = self.protocols.allocate_resource_identity()?;
        self.entry.install_resource(identity, owner)?;
        Ok(identity)
    }
    #[cfg(feature = "raw-ip-runtime")]
    pub(crate) fn register_after_scope(
        &self,
        owner: Box<dyn DynResourceLifecycle>,
    ) -> Result<ComponentInstanceId, EngineError> {
        let identity = self.protocols.allocate_resource_identity()?;
        self.entry.install_after_scope_resource(identity, owner)?;
        Ok(identity)
    }
    #[cfg(any(test, feature = "raw-ip-runtime"))]
    pub(crate) fn tasks(&self) -> InboundTaskAccess {
        self.entry.task_access()
    }
    #[cfg(feature = "raw-ip-runtime")]
    pub(crate) fn source_registrar(
        &self,
    ) -> zero_platform_tokio::contract::scope::WeakTaskRegistrar {
        self.entry.accepted_registrar().downgrade()
    }
}
impl InboundOwnerRegistry {
    pub(crate) fn identities(&self) -> std::collections::BTreeSet<ComponentInstanceId> {
        let active = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let reserved = self
            .reservations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        active
            .values()
            .chain(reserved.entries.values())
            .map(|owner| owner.identity())
            .collect()
    }
    #[cfg(test)]
    pub(crate) fn install(
        &self,
        tag: &str,
        protocols: &ProtocolInventory,
        nested_tasks: usize,
        shutdown: watch::Sender<bool>,
    ) -> Result<InboundInstallContext, EngineError> {
        self.install_inner(tag, protocols, nested_tasks, shutdown, false)
    }
    #[cfg(test)]
    pub(crate) fn install_listener(
        &self,
        tag: &str,
        protocols: &ProtocolInventory,
        nested_tasks: usize,
        shutdown: watch::Sender<bool>,
    ) -> Result<InboundInstallContext, EngineError> {
        self.install_inner(tag, protocols, nested_tasks, shutdown, true)
    }
    #[cfg(test)]
    fn install_inner(
        &self,
        tag: &str,
        protocols: &ProtocolInventory,
        nested_tasks: usize,
        shutdown: watch::Sender<bool>,
        listener: bool,
    ) -> Result<InboundInstallContext, EngineError> {
        let limit = nested_tasks
            .checked_add(1)
            .and_then(NonZeroUsize::new)
            .ok_or_else(|| std::io::Error::other("inbound declared task limit exhausted"))?;
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if entries.contains_key(tag) {
            return Err(std::io::Error::other(format!(
                "inbound `{tag}` still has an unconfirmed owner"
            ))
            .into());
        }
        self.mark_listener_generation();
        let entry = Arc::new(InboundOwner::new(
            protocols.allocate_resource_identity()?,
            limit,
            shutdown,
            protocols
                .runtime_host()
                .original_budgets()
                .component_tasks
                .clone(),
        )?);
        #[cfg(feature = "raw-ip-runtime")]
        entry
            .raw_source_limits
            .set(crate::runtime::inbound_operation::raw_ip::RawIpSourceLimits::default())
            .expect("one explicit primitive Source bound");
        if listener {
            entry.begin_listener_installation();
        }
        entries.insert(tag.to_owned(), entry.clone());
        Ok(InboundInstallContext {
            entry,
            protocols: protocols.clone(),
            #[cfg(feature = "datagram-route-runtime")]
            native_datagram: None,
        })
    }
    pub(crate) fn owner(&self, tag: &str) -> Option<Arc<InboundOwner>> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(tag)
            .cloned()
    }
    pub(crate) fn faulted_count(&self) -> usize {
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .filter(|owner| owner.is_faulted())
            .count();
        let reservations = self
            .reservations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .values()
            .filter(|owner| owner.is_faulted())
            .count();
        entries + reservations
    }
    pub(crate) fn cleanup_wait(&self) -> Option<zero_api::CleanupWait> {
        let reservation = self
            .reservations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .values()
            .find_map(|owner| owner.cleanup_wait());
        reservation.or_else(|| {
            self.entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .values()
                .find_map(|owner| owner.cleanup_wait())
        })
    }
    pub(crate) fn has_pending_cleanup(&self) -> bool {
        let reservations_pending = self
            .reservations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .values()
            .any(|owner| owner.is_closing_pending());
        if reservations_pending {
            return true;
        }
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .any(|owner| owner.is_closing_pending())
    }
    pub(crate) fn listener_health_count(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }
    pub(crate) fn fill_listener_health(
        &self,
        out: &mut Vec<zero_api::InboundListenerHealthSnapshot>,
    ) {
        let entries: Vec<(String, Arc<InboundOwner>)> = {
            let guard = self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .iter()
                .map(|(tag, owner)| (tag.clone(), owner.clone()))
                .collect()
        };
        for (tag, owner) in entries {
            out.push(owner.listener_health(&tag));
        }
        out.sort_by(|a, b| a.tag.cmp(&b.tag));
    }
    #[cfg(test)]
    pub(crate) async fn shutdown(&self, tag: &str, deadline: Instant) -> Result<(), EngineError> {
        let Some(receipt) = self.confirm_shutdown(tag, deadline).await? else {
            return Ok(());
        };
        if let Some(failure) = receipt.terminal().failure() {
            return Err(
                std::io::Error::other(crate::component::instance::retained(failure)).into(),
            );
        }
        self.release_closed(receipt, |_| Ok(()))
    }
}
impl InboundInstallContext {
    pub(crate) fn owner(&self) -> Arc<InboundOwner> {
        self.entry.clone()
    }
}
