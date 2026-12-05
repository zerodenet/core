use super::*;
use crate::contract::{
    component::ResourceDeclaration,
    lifecycle::{ChannelControl, Unfinished},
};
impl ControlledTcpListenerOwner {
    /// Same actual Source receiver, before any native accept or handler.
    /// This binds paid pure fault custody, never task/IO/close authority.
    pub fn bind_task_failure_receiver(
        &mut self,
        receiver: &AcceptedTaskFailures,
    ) -> Result<(), ChannelError> {
        let Some(pool) = &self.control.shared.accepted else {
            return Ok(());
        };
        if !pool.state().entries.is_empty() || self.acquired_view() {
            return Err(failure(
                Stage::Prepare,
                Reason::Revoked,
                "accepted receiver installed after acquisition",
            ));
        }
        if !pool.matches_original_scope(&receiver.scope_identity()) {
            return Err(failure(
                Stage::Prepare,
                Reason::StalePlan,
                "accepted receiver differs from actual Scope",
            ));
        }
        if let Some(binding) = pool.originals.get() {
            if binding.instance != receiver.instance() {
                return Err(failure(
                    Stage::Prepare,
                    Reason::StalePlan,
                    "accepted receiver differs from actual instance",
                ));
            }
        }
        if let Some(actual) = pool.task_failures.get() {
            return if actual.same_receiver(receiver) {
                Ok(())
            } else {
                Err(failure(
                    Stage::Prepare,
                    Reason::StalePlan,
                    "accepted receiver changed",
                ))
            };
        }
        pool.task_failures.set(receiver.clone()).map_err(|_| {
            failure(
                Stage::Prepare,
                Reason::StalePlan,
                "accepted receiver already installed",
            )
        })
    }

    /// Same original listener/pool/Scope as literal binding. The host must
    /// freeze real DNS results before any native creation is authorized.
    pub fn new_resolving_with_accepted_graph(
        declaration: &ResourceDeclaration,
        attempts: NonZeroUsize,
        parent: CancellationToken,
        accepted_limit: NonZeroUsize,
        per_entry_tasks: NonZeroUsize,
        registrar: &crate::contract::scope::TaskRegistrar,
    ) -> Result<Self, ChannelError> {
        let mut owner = Self::resolving(declaration, attempts, parent)?;
        let shared = Arc::get_mut(&mut owner.control.shared).expect("cold unique listener owner");
        shared.accepted = Some(Arc::new(Pool::new(
            accepted_limit,
            shared.cancel.child_token(),
        )));
        let pool =
            Arc::get_mut(shared.accepted.as_mut().unwrap()).expect("cold unique accepted pool");
        let mut authority = graph::Authority::new(registrar, per_entry_tasks);
        if let ResourceDeclaration::TcpListener {
            accepted: Some(limits),
            ..
        }
        | ResourceDeclaration::TransparentTcpListener {
            accepted: Some(limits),
            ..
        } = declaration
        {
            authority.max_resources = limits.max_resources_per_socket;
        }
        pool.graph = Some(authority);
        Ok(owner)
    }
    /// Library opt-in only. No accepted default or canonical/config change.
    pub fn new_with_accepted_limit(
        declaration: &ResourceDeclaration,
        attempts: NonZeroUsize,
        parent: CancellationToken,
        accepted_limit: NonZeroUsize,
    ) -> Result<Self, ChannelError> {
        let mut owner = Self::new(declaration, attempts, parent)?;
        let shared = Arc::get_mut(&mut owner.control.shared).expect("cold unique listener owner");
        shared.accepted = Some(Arc::new(Pool::new(
            accepted_limit,
            shared.cancel.child_token(),
        )));
        Ok(owner)
    }
    /// Explicit graph authority; the actual host must reserve this scope's
    /// checked handler/driver ceiling before constructing or binding the owner.
    pub fn new_with_accepted_graph(
        declaration: &ResourceDeclaration,
        attempts: NonZeroUsize,
        parent: CancellationToken,
        accepted_limit: NonZeroUsize,
        per_entry_tasks: NonZeroUsize,
        registrar: &crate::contract::scope::TaskRegistrar,
    ) -> Result<Self, ChannelError> {
        let mut owner =
            Self::new_with_accepted_limit(declaration, attempts, parent, accepted_limit)?;
        let shared = Arc::get_mut(&mut owner.control.shared).expect("cold unique listener owner");
        let pool = Arc::get_mut(shared.accepted.as_mut().expect("accepted owner installed"))
            .expect("cold unique accepted pool");
        let mut authority = graph::Authority::new(registrar, per_entry_tasks);
        if let ResourceDeclaration::TcpListener {
            accepted: Some(limits),
            ..
        }
        | ResourceDeclaration::TransparentTcpListener {
            accepted: Some(limits),
            ..
        } = declaration
        {
            authority.max_resources = limits.max_resources_per_socket;
        }
        pool.graph = Some(authority);
        Ok(owner)
    }
    /// Same actual Host-issued registration authority; no Scope identity can
    /// manufacture this value or upgrade it into a new registrar.
    pub fn new_with_accepted_graph_weak(
        declaration: &ResourceDeclaration,
        attempts: NonZeroUsize,
        parent: CancellationToken,
        accepted_limit: NonZeroUsize,
        per_entry_tasks: NonZeroUsize,
        registrar: &crate::contract::scope::WeakTaskRegistrar,
    ) -> Result<Self, ChannelError> {
        if registrar.retirement_observation().is_none() {
            return Err(failure(
                Stage::Prepare,
                Reason::Revoked,
                "actual listener registrar disappeared",
            ));
        }
        let mut owner =
            Self::new_with_accepted_limit(declaration, attempts, parent, accepted_limit)?;
        let shared = Arc::get_mut(&mut owner.control.shared).expect("cold unique listener owner");
        let pool = Arc::get_mut(shared.accepted.as_mut().expect("accepted pool"))
            .expect("cold unique accepted pool");
        let mut authority = graph::Authority::from_weak(registrar, per_entry_tasks);
        if let ResourceDeclaration::TcpListener {
            accepted: Some(limits),
            ..
        }
        | ResourceDeclaration::TransparentTcpListener {
            accepted: Some(limits),
            ..
        } = declaration
        {
            authority.max_resources = limits.max_resources_per_socket;
        }
        pool.graph = Some(authority);
        Ok(owner)
    }
    /// A weak receiver for this original entry table, not another task map.
    pub fn accepted_task_receiver(&self) -> Option<AcceptedTcpTaskReceiver> {
        let pool = self.control.shared.accepted.as_ref()?;
        pool.graph.as_ref()?;
        Some(AcceptedTcpTaskReceiver::new(pool))
    }
    /// None means no accepted authority/provider was installed, not empty true.
    pub fn accepted_evidence(&self) -> Option<AcceptedTcpEvidence> {
        self.control
            .shared
            .accepted
            .as_ref()
            .map(|pool| pool.evidence())
    }
    pub async fn close_accepted(
        &mut self,
        claim: &AcceptedTcpClaim,
        deadline: Instant,
    ) -> Result<Option<AcceptedTcpNativeClosed>, ChannelError> {
        let pool = self.control.shared.accepted.as_ref().ok_or_else(|| {
            failure(
                Stage::Close,
                Reason::Unsupported,
                "accepted TCP authority was not installed",
            )
        })?;
        pool.close(claim, deadline).await
    }
    pub async fn close_accepted_graph(
        &mut self,
        claim: &AcceptedTcpClaim,
        deadline: Instant,
    ) -> Result<Option<AcceptedTcpClosed>, ChannelError> {
        let pool = self.control.shared.accepted.as_ref().ok_or_else(|| {
            failure(
                Stage::Close,
                Reason::Unsupported,
                "accepted graph authority was not installed",
            )
        })?;
        pool.close_graph(claim, deadline).await
    }
    /// Partial native receipts only, never a whole provider/user proof.
    pub fn take_accepted_report(&self) -> CloseReport {
        self.control
            .shared
            .accepted
            .as_ref()
            .map_or_else(CloseReport::default, |pool| pool.take_report())
    }
    /// Durable partial receipts when another child makes shutdown return Err.
    /// Completion of this extracted report alone never proves users/closure.
    pub fn take_native_report(&mut self) -> CloseReport {
        let mut report = std::mem::take(&mut self.pending_close);
        report.append(self.take_accepted_report());
        report
    }
    pub(in crate::controlled_listener) async fn wait_owned_children(
        &mut self,
        deadline: Instant,
    ) -> Result<CloseReport, ChannelError> {
        let listener = self.control.wait_closed(deadline).await;
        let mut current_unfinished = Vec::new();
        let listener_error = match listener {
            Ok(mut report) => {
                current_unfinished.append(&mut report.unfinished);
                self.pending_close.append(report);
                None
            }
            Err(error) => Some(error),
        };
        let pool = self
            .control
            .shared
            .accepted
            .clone()
            .expect("tracked library mode");
        let child_error = pool.shutdown(deadline).await;
        if let Some(error) = listener_error.or(child_error) {
            return Err(error);
        }
        let mut report = std::mem::take(&mut self.pending_close);
        report.append(pool.take_report());
        report.unfinished.append(&mut current_unfinished);
        let evidence = pool.evidence();
        if evidence.retained != 0 {
            report.unfinished.push(Unfinished::Io(
                "accepted TCP originals remain owned or Unknown".into(),
            ));
        }
        if matches!(
            evidence.users,
            AcceptedTcpUsers::Unaccounted | AcceptedTcpUsers::Pending
        ) {
            report.unfinished.push(Unfinished::Resource(
                "accepted TCP transferred users/tasks are Unaccounted".into(),
            ));
        }
        Ok(report)
    }
}

impl ControlledTcpListener {
    /// Weak identity of the already installed graph; independent of pending
    /// accept and with no new task, native handle or close owner.
    pub fn accepted_task_receiver(&self) -> Option<AcceptedTcpTaskReceiver> {
        let pool = self.shared.accepted.as_ref()?;
        pool.graph.as_ref()?;
        Some(AcceptedTcpTaskReceiver::new(pool))
    }
}
