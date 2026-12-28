//! Transferred role users are distinct from native I/O and task close evidence.
//! Counters belong to actual resource generations, including historical roles.
use super::*;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::Notify;
mod census;
mod datagram;
mod packet;
mod stream;
#[cfg(target_os = "linux")]
pub use stream::inspect_transferred_stream_for_splice;

pub(in crate::component) struct Users {
    component: ComponentId,
    enabled: OnceLock<bool>,
    active: AtomicUsize,
    admission_paused: std::sync::Mutex<census::Admission>,
    cancel: CancellationToken,
    business_cancel: CancellationToken,
    changed: Notify,
}
/// A reversible admission barrier; it is never evidence of original closure.
pub(in crate::component) struct PausedUsers {
    pub(in crate::component) actual_instance: Option<ComponentInstanceId>,
    owner: Arc<Users>,
    _receivers: Vec<zero_platform_tokio::controlled_carrier::CarrierAdoption>,
    packet_receivers: Vec<zero_platform_tokio::contract::component::PacketDriverStreamRetained>,
}
pub(in crate::component) enum RetainedReceiver {
    Carrier(zero_platform_tokio::controlled_carrier::CarrierAdoption),
    PacketDriver(zero_platform_tokio::contract::component::PacketDriverStreamRetained),
    StoppingPacketSource,
}
impl PausedUsers {
    pub(in crate::component) fn packet_receivers(
        &self,
    ) -> &[zero_platform_tokio::contract::component::PacketDriverStreamRetained] {
        &self.packet_receivers
    }

    pub(in crate::component) fn receivers(
        &self,
    ) -> &[zero_platform_tokio::controlled_carrier::CarrierAdoption] {
        &self._receivers
    }
}
impl Drop for PausedUsers {
    fn drop(&mut self) {
        let mut paused = self
            .owner
            .admission_paused
            .lock()
            .expect("user admission poisoned");
        paused.paused = paused
            .paused
            .checked_sub(1)
            .expect("one actual pause credit per guard");
    }
}
pub(in crate::component) struct Lease {
    owners: Vec<Arc<Users>>,
    component: ComponentId,
    session: Option<zero_core::component::SessionId>,
    receiver: OnceLock<zero_platform_tokio::controlled_carrier::loan::CarrierLoanReceiver>,
}
impl Drop for Lease {
    fn drop(&mut self) {
        for owner in &self.owners {
            if owner.active.fetch_sub(1, Ordering::AcqRel) == 1 {
                owner.changed.notify_waiters();
            }
        }
    }
}
impl Users {
    pub(in crate::component) fn new(component: ComponentId) -> Self {
        Self {
            component,
            enabled: OnceLock::new(),
            active: AtomicUsize::new(0),
            admission_paused: Default::default(),
            cancel: CancellationToken::new(),
            business_cancel: CancellationToken::new(),
            changed: Notify::new(),
        }
    }
    pub(in crate::component) fn bind(&self, required: bool) {
        if let Err(required) = self.enabled.set(required) {
            assert_eq!(
                self.enabled.get(),
                Some(&required),
                "one user policy per generation"
            );
        }
    }
    pub(in crate::component) fn revoke(&self) {
        if self.enabled.get().copied().unwrap_or(false) {
            self.cancel.cancel();
        }
    }
    pub(in crate::component) fn fence_business(&self) {
        if self.enabled.get().copied().unwrap_or(false) {
            self.business_cancel.cancel();
        }
    }
    fn acquire(&self) -> Result<(), ChannelError> {
        let paused = self
            .admission_paused
            .lock()
            .expect("user admission poisoned");
        if paused.paused != 0 {
            return Err(invalid(
                Reason::StalePlan,
                "component users paused for replacement",
            ));
        }
        let mut count = self.active.load(Ordering::Acquire);
        loop {
            let next = count
                .checked_add(1)
                .ok_or_else(|| invalid(Reason::Capacity, "component user count exhausted"))?;
            match self.active.compare_exchange_weak(
                count,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(current) => count = current,
            }
        }
    }
    #[cfg(test)]
    pub(in crate::component) fn try_pause(self: &Arc<Self>) -> Result<PausedUsers, ChannelError> {
        self.try_pause_receivers(|_| None)
    }
    #[cfg(test)]
    fn enter(
        self: &Arc<Self>,
        session: Option<zero_core::component::SessionId>,
    ) -> Result<Option<Arc<Lease>>, ChannelError> {
        Lease::enter(self.component, std::slice::from_ref(self), session)
    }
    pub(in crate::component) async fn wait_idle(&self, deadline: Instant) -> CloseReport {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.active.load(Ordering::Acquire) == 0 {
                return CloseReport::default();
            }
            if tokio::time::timeout_at(deadline, changed).await.is_err() {
                return CloseReport {
                    unfinished: vec![
                        zero_platform_tokio::contract::lifecycle::Unfinished::Resource(format!(
                            "component {} has {} transferred users",
                            self.component.0,
                            self.active.load(Ordering::Acquire)
                        )),
                    ],
                    ..Default::default()
                };
            }
        }
    }
}
impl Lease {
    pub(in crate::component) fn enter(
        component: ComponentId,
        roots: &[Arc<Users>],
        session: Option<zero_core::component::SessionId>,
    ) -> Result<Option<Arc<Self>>, ChannelError> {
        if roots.is_empty() {
            return Ok(None);
        }
        let mut lease = Self {
            owners: Vec::with_capacity(roots.len()),
            component,
            session,
            receiver: OnceLock::new(),
        };
        for root in roots {
            root.acquire()?;
            // Retain every acquired count before the revocation check. Any
            // subsequent error drops this exact partial lease, not a guessed count.
            lease.owners.push(root.clone());
            if root.cancel.is_cancelled() || root.business_cancel.is_cancelled() {
                let mut error = lease.failure(Stage::Dial);
                error.delivery = DeliveryState::NotSubmitted;
                return Err(error);
            }
        }
        let lease = Arc::new(lease);
        for root in &lease.owners {
            let mut admission = root
                .admission_paused
                .lock()
                .expect("user admission poisoned");
            admission
                .leases
                .retain(|previous| previous.strong_count() != 0);
            admission.leases.try_reserve(1).map_err(|source| {
                invalid(
                    Reason::Capacity,
                    "actual user lease census allocation failed",
                )
                .with_source(source)
            })?;
            admission.leases.push(Arc::downgrade(&lease));
        }
        Ok(Some(lease))
    }
    fn is_revoked(&self) -> bool {
        self.owners.iter().any(|owner| {
            owner.cancel.is_cancelled()
                || self.session.is_some() && owner.business_cancel.is_cancelled()
        })
    }
    #[cfg(target_os = "linux")]
    fn revocation_tokens(&self) -> Vec<CancellationToken> {
        // Return child observation tokens so callers can react to component or
        // business revocation without gaining authority to cancel sibling flows.
        self.owners
            .iter()
            .flat_map(|owner| {
                std::iter::once(owner.cancel.child_token()).chain(
                    self.session
                        .is_some()
                        .then(|| owner.business_cancel.child_token()),
                )
            })
            .collect()
    }
    pub(in crate::component) async fn revoked(&self) {
        // Pending opens have not handed a loan to its retained receiver yet.
        // Fence those before another preparation/IO poll, including Service.
        self.cancellation_for(true).await
    }
    fn cancellation(&self) -> zero_platform_tokio::contract::BoxFuture<'static, ()> {
        self.cancellation_for(false)
    }
    fn cancellation_for(
        &self,
        opening: bool,
    ) -> zero_platform_tokio::contract::BoxFuture<'static, ()> {
        let mut waits: Vec<_> = self
            .owners
            .iter()
            .flat_map(|owner| {
                std::iter::once(owner.cancel.clone()).chain(
                    (opening || self.session.is_some()).then(|| owner.business_cancel.clone()),
                )
            })
            .map(|cancel| Box::pin(cancel.cancelled_owned()))
            .collect();
        Box::pin(std::future::poll_fn(move |cx| {
            for wait in &mut waits {
                if wait.as_mut().poll(cx).is_ready() {
                    return std::task::Poll::Ready(());
                }
            }
            std::task::Poll::Pending
        }))
    }
    pub(in crate::component) fn failure(&self, stage: Stage) -> ChannelError {
        let mut error = invalid(Reason::Revoked, "component resource user was revoked");
        error.stage = stage;
        error.component = Some(self.component);
        error.session = self.session;
        error.delivery = DeliveryState::Unknown;
        error.impact = Impact::Session;
        error
    }
    pub(in crate::component) fn stream(
        self: Arc<Self>,
        io: zero_platform_tokio::contract::stream::BoxStream,
    ) -> zero_platform_tokio::contract::stream::BoxStream {
        Box::pin(stream::Transferred {
            revoked: self.cancellation(),
            io,
            _lease: self,
        })
    }
    pub(in crate::component) fn packet(
        self: Arc<Self>,
        session: zero_platform_tokio::contract::packet::BoxPacketSession,
    ) -> zero_platform_tokio::contract::packet::BoxPacketSession {
        packet::wrap(self, session)
    }
    pub(in crate::component) fn datagram(
        self: Arc<Self>,
        session: zero_platform_tokio::contract::datagram::BoxDatagramSession,
    ) -> zero_platform_tokio::contract::datagram::BoxDatagramSession {
        datagram::wrap(self, session)
    }
    pub(in crate::component) fn datagram_loan(
        self: Arc<Self>,
        loan: &mut zero_platform_tokio::controlled_carrier::loan::DatagramLoan,
    ) {
        datagram::wrap_loan(self, loan);
    }
}
#[cfg(test)]
#[path = "../tests/transferred_business.rs"]
mod business_tests;
#[cfg(test)]
#[path = "../tests/transferred_users.rs"]
mod tests;
