//! The actual native owner is retained even when a handshake is interrupted.
use alloc::boxed::Box;
use std::sync::Arc;
use tokio::time::Instant;
use zero_platform_tokio::{
    contract::{
        admission::SessionOwner,
        component::ResourceAccess,
        lifecycle::{BuildError, CloseReport, DynResourceLifecycle, ResourceLifecycle},
        scope::TaskRegistrar,
        CloseReason,
    },
    controlled_carrier::CarrierOwner,
};
use zero_transport::runner::LifecycleChain;

struct CarrierLifecycle {
    owner: CarrierOwner,
    resources: Arc<dyn ResourceAccess>,
    tasks: TaskRegistrar,
}

impl ResourceLifecycle for CarrierLifecycle {
    async fn start(&mut self, deadline: Instant) -> Result<(), BuildError> {
        self.resources
            .register_controlled_carrier(0, self.owner.registration(), &self.tasks)?;
        self.owner.start(deadline).await
    }

    fn revoke(&self, _reason: CloseReason) {
        self.owner.revoke();
    }

    async fn shutdown(&mut self, deadline: Instant) -> Result<CloseReport, BuildError> {
        self.owner.shutdown(deadline).await
    }
}

struct AssociationsLifecycle(Arc<super::datagram::association::Associations>);

impl ResourceLifecycle for AssociationsLifecycle {
    async fn start(&mut self, _deadline: Instant) -> Result<(), BuildError> {
        Ok(())
    }

    fn revoke(&self, _reason: CloseReason) {
        self.0.revoke();
    }

    async fn shutdown(&mut self, deadline: Instant) -> Result<CloseReport, BuildError> {
        self.0.close(deadline).await
    }
}

pub(super) fn build(
    session: SessionOwner,
    carrier: Option<CarrierOwner>,
    resources: Arc<dyn ResourceAccess>,
    tasks: TaskRegistrar,
    associations: Arc<super::datagram::association::Associations>,
) -> Box<dyn DynResourceLifecycle> {
    let carrier = carrier.map(|owner| CarrierLifecycle {
        owner,
        resources,
        tasks,
    });
    LifecycleChain::new()
        .push_typed_opt(carrier)
        .push_typed(AssociationsLifecycle(associations))
        .push_typed(session)
        .into_boxed()
}
