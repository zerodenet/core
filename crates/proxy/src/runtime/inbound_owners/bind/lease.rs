use super::*;
#[cfg(test)]
mod tests;
#[cfg(test)]
use zero_platform_tokio::ControlledTcpListener;

#[cfg(test)]
#[derive(Clone)]
pub(crate) struct InboundBindContext {
    grant: Arc<native::NativeBindGrant>,
}
#[cfg(test)]
impl InboundBindContext {
    pub(crate) fn listen_tcp(&self) -> Result<ControlledTcpListener, EngineError> {
        self.grant.bind_tcp()
    }
}
pub(crate) struct InboundBindLease {
    registry: Weak<InboundOwnerRegistry>,
    tag: String,
    protocols: ProtocolInventory,
    prepared: Option<PreparedInboundBind>,
    owner: Arc<InboundOwner>,
    grant: Arc<native::NativeBindGrant>,
    shutdown: watch::Sender<bool>,
    listener: Option<NativeListenerView>,
    promoted: bool,
}
impl InboundBindLease {
    #[cfg(test)]
    pub(super) fn original_grant(&self) -> Arc<native::NativeBindGrant> {
        self.grant.clone()
    }

    pub(super) fn new(
        registry: Weak<InboundOwnerRegistry>,
        tag: String,
        protocols: ProtocolInventory,
        prepared: PreparedInboundBind,
        owner: Arc<InboundOwner>,
        grant: Arc<native::NativeBindGrant>,
        shutdown: watch::Sender<bool>,
    ) -> Self {
        Self {
            registry,
            tag,
            protocols,
            prepared: Some(prepared),
            owner,
            grant,
            shutdown,
            listener: None,
            promoted: false,
        }
    }
    #[cfg(test)]
    pub(crate) fn register_resource(
        &self,
        resource: Box<dyn zero_platform_tokio::contract::lifecycle::DynResourceLifecycle>,
    ) -> Result<ComponentInstanceId, EngineError> {
        let identity = self.protocols.allocate_resource_identity()?;
        self.owner.install_resource(identity, resource)?;
        Ok(identity)
    }
    pub(crate) fn owner(&self) -> Arc<InboundOwner> {
        self.owner.clone()
    }
    pub(crate) fn shutdown_sender(&self) -> watch::Sender<bool> {
        self.shutdown.clone()
    }
    #[cfg(test)]
    pub(crate) fn context(&self) -> InboundBindContext {
        InboundBindContext {
            grant: self.grant.clone(),
        }
    }
    #[cfg(test)]
    pub(crate) fn bind_tcp(&mut self) -> Result<(), EngineError> {
        if self.listener.is_some() {
            return Err(io("listener lease already received its accept view"));
        }
        self.listener = Some(NativeListenerView::Tcp(self.context().listen_tcp()?));
        Ok(())
    }
    pub(crate) fn bind_native(&mut self) -> Result<(), EngineError> {
        if self.listener.is_some() {
            return Err(io("listener lease already received its native view"));
        }
        if self.grant.needs_packet_reads() {
            // The same unpromoted lease exclusively owns this source. Factory
            // build/start and its task registrar have not escaped yet. Actual
            // DNS preparation joins/ACK debts are included in this Scope check.
            // It reserves nothing: main/wire later register their real futures.
            self.owner
                .preparation_tasks()?
                .check_capacity(NonZeroUsize::new(2).unwrap())
                .map_err(std::io::Error::other)?;
        }
        let listener = self.grant.bind()?;
        if let native::NativeListenerView::Tcp(view) = &listener {
            if let Ok(address) = view.local_addr() {
                let _ = self.owner.bound_tcp.set(address);
            }
        }
        #[cfg(any(test, feature = "test-support"))]
        if let Ok(address) = listener.local_addr() {
            let _ = self.owner.original_listener_address.set(address);
        }
        self.listener = Some(listener);
        Ok(())
    }
    pub(crate) async fn resolve_native(&mut self) -> Result<(), EngineError> {
        for grant in self.grant.tcp_resolutions() {
            let registrar = self.owner.preparation_tasks()?;
            let (_, witness) = grant.start_resolution(&registrar)?;
            self.owner.join_preparation(&witness).await?;
            grant.resolution_result()?;
        }
        #[cfg(feature = "datagram-route-runtime")]
        if let native::NativeBindGrant::Datagram(grant) = self.grant.as_ref() {
            if grant.needs_resolution() {
                let registrar = self.owner.preparation_tasks()?;
                let (_, witness) = grant.start_resolution(&registrar)?;
                self.owner.join_preparation(&witness).await?;
                grant.resolution_result()?;
            }
        }
        Ok(())
    }
    pub(crate) fn finish(self) -> Result<LeasedInbound, EngineError> {
        if self.listener.is_none() {
            return Err(self.reject(io("listener lease has no actual accept view")));
        }
        Ok(LeasedInbound { lease: self })
    }
    pub(crate) fn reject(&self, source: EngineError) -> EngineError {
        self.owner.task_access().request_stop();
        self.owner.retain_failed_driver_installation(source)
    }
}
impl Drop for InboundBindLease {
    fn drop(&mut self) {
        if !self.promoted {
            // This is only a stop request. Registry still owns the real native
            // holder and must obtain its explicit close and actual Scope joins.
            self.owner.task_access().request_stop();
        }
    }
}
pub(crate) struct LeasedInbound {
    lease: InboundBindLease,
}
impl LeasedInbound {
    pub(in crate::runtime) fn primary_tcp(
        &mut self,
    ) -> Option<&mut zero_platform_tokio::ControlledTcpListener> {
        match self.lease.listener.as_mut()? {
            NativeListenerView::Tcp(view) => Some(view),
            _ => None,
        }
    }
    #[cfg(test)]
    pub(in crate::runtime::inbound_owners) fn owner(&self) -> Arc<InboundOwner> {
        self.lease.owner()
    }
    #[cfg(test)]
    pub(in crate::runtime::inbound_owners) fn local_addr(
        &self,
    ) -> std::io::Result<std::net::SocketAddr> {
        self.lease
            .listener
            .as_ref()
            .expect("actual bound view")
            .local_addr()
    }
    pub(crate) fn shutdown_sender(&self) -> watch::Sender<bool> {
        self.lease.shutdown_sender()
    }
    #[cfg(test)]
    pub(crate) fn promote_native(
        self,
    ) -> Result<
        (
            crate::component::ComponentRecipe,
            NativeListenerView,
            InboundInstallContext,
        ),
        EngineError,
    > {
        let (recipe, view, installed) = self.promote_definition()?;
        Ok((recipe, view, installed))
    }
    pub(crate) fn promote_definition(
        mut self,
    ) -> Result<
        (
            crate::component::ComponentRecipe,
            NativeListenerView,
            InboundInstallContext,
        ),
        EngineError,
    > {
        let Some(registry) = self.lease.registry.upgrade() else {
            return Err(self
                .lease
                .reject(io("listener registry is no longer available")));
        };
        let mut active = registry
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut reserved = registry
            .reservations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if reserved.closing || self.lease.owner.task_access().cancellation().is_cancelled() {
            return Err(self.lease.reject(self.lease.owner.ready_stopped()));
        }
        if active.contains_key(&self.lease.tag) {
            return Err(self.lease.reject(io(
                "old active listener still requires confirmed retirement",
            )));
        }
        if !reserved
            .entries
            .get(&self.lease.tag)
            .is_some_and(|owner| Arc::ptr_eq(owner, &self.lease.owner))
        {
            return Err(self
                .lease
                .reject(io("listener reservation is stopped or no longer current")));
        }
        self.lease.owner.begin_listener_installation();
        reserved.entries.remove(&self.lease.tag);
        if reserved.entries.is_empty() {
            reserved.config = Weak::new();
        }
        active.insert(self.lease.tag.clone(), self.lease.owner.clone());
        self.lease.promoted = true;
        Ok((
            self.lease
                .prepared
                .take()
                .expect("one prepared operation")
                .into_recipe(),
            self.lease.listener.take().expect("one actual accept view"),
            InboundInstallContext {
                entry: self.lease.owner.clone(),
                protocols: self.lease.protocols.clone(),
                egress: registry.egress.clone(),
                #[cfg(feature = "datagram-route-runtime")]
                native_datagram: match self.lease.grant.as_ref() {
                    native::NativeBindGrant::Datagram(grant) => Some(Arc::downgrade(grant)),
                    _ => None,
                },
            },
        ))
    }
}
impl InboundOwner {
    /// Only Leased setup uses this: its actual native holder was installed
    /// before bind, even if task registration consumed the submitted view.
    pub(crate) fn retain_managed_listener_error(&self, source: EngineError) -> EngineError {
        self.task_access().request_stop();
        let error = self.retain_failed_driver_installation(source);
        self.seal_listener_installation();
        error
    }
}
