//! An acquisition lease keeps one real descriptor alive during protection.
use super::*;
use crate::contract::CancellationToken;
use tokio::time::Instant;

/// The charged entry's creation guard fences close and observation while this
/// lease owns the raw handle. Neither the native lock nor an owner lock is held
/// while the protector borrows the descriptor.
pub(in crate::controlled_datagram) struct PreparedRawDatagram {
    entry: Arc<Entry>,
    socket: Option<std::net::UdpSocket>,
    source: SocketAddr,
    preferred_port: Option<u16>,
    v6_only: bool,
    routing_mark: Option<u32>,
    generation: u64,
    interface: Option<EgressInterface>,
    egress_control: Option<crate::EgressInterfaceControl>,
    bound_protector: Option<crate::socket_protector::SocketProtectorHandle>,
    acquiring: Option<AcquisitionGuard>,
}

impl PreparedRawDatagram {
    pub(in crate::controlled_datagram) async fn protect_and_configure(
        &mut self,
        deadline: Option<Instant>,
        cancel: Option<&CancellationToken>,
    ) -> Result<(), Arc<std_io::Error>> {
        self.configure_async(deadline, cancel)
            .await
            .map_err(|source| self.record_failure(source))
    }

    async fn configure_async(
        &self,
        deadline: Option<Instant>,
        cancel: Option<&CancellationToken>,
    ) -> std_io::Result<()> {
        let original = self.socket.as_ref().expect("prepared UDP original");
        let cancelled =
            || std_io::Error::new(std_io::ErrorKind::Interrupted, "UDP protection cancelled");
        let protector = self
            .bound_protector
            .as_ref()
            .map(|protector| protector.as_dyn());
        let result = tokio::select! { biased;
            _ = self.entry.retired.cancelled() => Err(cancelled()),
            _ = async {
                match cancel {
                    Some(token) => token.cancelled().await,
                    None => std::future::pending::<()>().await,
                }
            } => Err(cancelled()),
            result = crate::socket_protector::protect_socket_async(original, protector, deadline) => result,
        };
        result.map_err(|source| {
            std_io::Error::new(
                source.kind(),
                PhaseError {
                    stage: "protect_socket",
                    source,
                },
            )
        })?;
        if self.entry.retired.is_cancelled() || cancel.is_some_and(CancellationToken::is_cancelled)
        {
            return Err(cancelled());
        }
        if self
            .egress_control
            .as_ref()
            .is_some_and(|egress| egress.generation() != self.generation)
        {
            return Err(std_io::Error::new(
                std_io::ErrorKind::NotConnected,
                "UDP egress changed during protection",
            ));
        }
        configure(
            original,
            self.source,
            self.preferred_port,
            self.v6_only,
            self.interface.as_ref(),
            None, // Already protected; never invoke the synchronous hook as well.
            self.routing_mark,
            false,
        )
    }

    pub(in crate::controlled_datagram) fn record_failure(
        &self,
        source: std_io::Error,
    ) -> Arc<std_io::Error> {
        let source = Arc::new(source);
        // Publish the same original source even if a concurrent native owner
        // observation prevents the caller from immediately finishing cleanup.
        *self
            .entry
            .acquisition_failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(source.clone());
        source
    }

    pub(in crate::controlled_datagram) fn is_retired(&self) -> bool {
        self.entry.retired.is_cancelled()
    }

    fn restore(&mut self) -> bool {
        let Some(socket) = self.socket.take() else {
            return false;
        };
        *self.entry.lock() = NativeHandleState::Raw(socket);
        true
    }

    pub(in crate::controlled_datagram) fn finish(mut self) -> ControlledDatagramSocket {
        assert!(self.restore());
        self.entry
            .view_live
            .store(true, std::sync::atomic::Ordering::Release);
        ControlledDatagramSocket {
            entry: self.entry.clone(),
            interface: self.interface.take(),
            egress_control: self.egress_control.take(),
            protected_at_bind: self.bound_protector.is_some(),
            bound_protector: self.bound_protector.take(),
            acquiring: self.acquiring.take(),
        }
    }
}

impl Drop for PreparedRawDatagram {
    fn drop(&mut self) {
        // Cancellation/unwind first drops the BorrowedFd future. Only then can
        // we restore and close the original while its acquisition guard is live.
        if self.restore() {
            let _ = self.entry.close();
            self.entry.source_failed_return();
        }
    }
}

impl ControlledDatagramOwner {
    pub(in crate::controlled_datagram) fn prepare_raw_with_egress_async(
        &mut self,
        peer: SocketAddr,
        preferred_port: Option<u16>,
        policy: &DialPolicy,
        selection: &EgressSelection,
        egress_control: Option<&crate::EgressInterfaceControl>,
    ) -> Result<PreparedRawDatagram, DatagramAcquisitionError> {
        let (entry, acquiring) = self.reserve()?;
        let (source, interface, v6_only, routing_mark) =
            prepare_native(peer, preferred_port, policy, selection)
                .map_err(|source| self.no_native(&entry, phase("prepare", source)))?;
        *entry.lock() = NativeHandleState::Unknown(entry.uncertain.clone());
        let socket = create_native(source)
            .map_err(|source| self.no_native(&entry, phase("create_socket", source)))?;
        Ok(PreparedRawDatagram {
            entry,
            socket: Some(socket),
            source,
            preferred_port,
            v6_only,
            routing_mark,
            generation: selection.generation(),
            interface,
            egress_control: egress_control.cloned(),
            bound_protector: selection
                .socket_protector_handle()
                .filter(|_| crate::socket_protector::SOCKET_PROTECTOR_EFFECTIVE),
            acquiring: Some(acquiring),
        })
    }

    pub(in crate::controlled_datagram) fn finish_failed_raw_async(
        &mut self,
        mut prepared: PreparedRawDatagram,
        source: Arc<std_io::Error>,
    ) -> DatagramAcquisitionError {
        assert!(prepared.restore());
        self.failed_configuration(&prepared.entry, source)
    }

    pub(in crate::controlled_datagram) async fn acquire_raw_with_egress_async(
        &mut self,
        peer: SocketAddr,
        preferred_port: Option<u16>,
        policy: &DialPolicy,
        selection: &EgressSelection,
        egress_control: Option<&crate::EgressInterfaceControl>,
        deadline: Option<Instant>,
    ) -> Result<ControlledDatagramSocket, DatagramAcquisitionError> {
        let mut prepared = self.prepare_raw_with_egress_async(
            peer,
            preferred_port,
            policy,
            selection,
            egress_control,
        )?;
        match prepared.protect_and_configure(deadline, None).await {
            Ok(()) => Ok(prepared.finish()),
            Err(source) => Err(self.finish_failed_raw_async(prepared, source)),
        }
    }

    /// Acquire under persistent custody and await pre-bind FD protection.
    /// Dropping this future does not manufacture an original-close receipt.
    pub async fn acquire_with_egress_async(
        &mut self,
        peer: SocketAddr,
        preferred_port: Option<u16>,
        policy: &DialPolicy,
        selection: &EgressSelection,
        egress_control: Option<&crate::EgressInterfaceControl>,
        deadline: Option<Instant>,
    ) -> Result<ControlledDatagramSocket, DatagramAcquisitionError> {
        let socket = self
            .acquire_raw_with_egress_async(
                peer,
                preferred_port,
                policy,
                selection,
                egress_control,
                deadline,
            )
            .await?;
        self.register_native(socket)
    }
}
