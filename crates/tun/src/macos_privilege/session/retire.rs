//! Same actual helper duty retains late native close progress until completion.
use super::*;
impl MacosHelperOwner {
    /// Runs only inside the existing, actually registered initial helper duty.
    /// Healthy route work retains the same helper; a real helper exit can let
    /// this actor join independently of the long-lived route worker.
    pub fn wait_initial(&self) -> io::Result<()> {
        loop {
            let (ready, event) = {
                let mut epoch = self.0.epochs[0].try_lock().ok();
                match epoch.as_mut() {
                    Some(epoch) => {
                        let ready = match epoch.native.observe_exit() {
                            Ok(ready) => ready,
                            Err(source) => {
                                self.0.retain(0, Phase::HelperExit, source);
                                false
                            }
                        };
                        (ready, epoch.native.helper.event_fd())
                    }
                    None => (false, None),
                }
            };
            if ready
                || (self.0.stopped.load(Ordering::Acquire)
                    && !self.0.route_held.load(Ordering::Acquire))
            {
                if ready && !self.0.stopped.load(Ordering::Acquire) {
                    self.stop();
                    self.0.retain(
                        0,
                        Phase::Shutdown,
                        io::Error::other("actual helper exited before Source requested stop"),
                    );
                }
                break;
            }
            let wake = self
                .0
                .wake_io
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .fd();
            if let (Some(event), Some(wake)) = (event, wake) {
                let mut fds = [
                    libc::pollfd {
                        fd: event,
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: wake,
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                let count = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, -1) };
                if count < 0 {
                    let source = io::Error::last_os_error();
                    if source.kind() != io::ErrorKind::Interrupted {
                        self.0.retain(0, Phase::HelperExit, source);
                    }
                }
                self.0
                    .wake_io
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .drain();
            } else {
                self.0.wait_signal(true);
            }
        }
        let result = loop {
            let result = self.finish_initial();
            self.0.close_actor_wake();
            // The initial actor must be able to join before the SAME route
            // duty can restore routes through epoch one. Its live journal
            // locks are Source debt, never this actor's own completion gate.
            if self.0.epochs[0]
                .lock()
                .unwrap_or_else(|source| source.into_inner())
                .require_closed()
                .is_ok()
                && self
                    .0
                    .wake_io
                    .lock()
                    .unwrap_or_else(|source| source.into_inner())
                    .closed()
            {
                break result;
            }
            if let Err(source) = result {
                self.0.retain(0, Phase::Shutdown, source);
            }
            // The same registered body owns the late close continuation.
            // A failed observer cannot strand it in an exited task or invent
            // another cleanup task/worker just to obtain a later receipt.
            self.wait_original_progress(0, true);
        };
        match self.failure() {
            Some(source) => Err(failures::retained(source)),
            None => result,
        }
    }
    // The outer retry loops feed errors back into Shutdown. Deliver the
    // retained aggregate so an earlier RPC fault cannot mask an exit fault,
    // and the same failure is not recorded again as a shutdown failure.
    fn exit_failure(&self, index: usize, source: io::Error) -> io::Error {
        self.0.retain(index, Phase::HelperExit, source);
        failures::retained(self.0.failures.clone().into_error())
    }

    pub(super) fn wait_helper_exit(&self, index: usize, epoch: &mut Epoch) -> io::Result<()> {
        let started = std::time::Instant::now();
        let result = wait_helper_exit_bounded(epoch);
        tracing::debug!(
            stage = "macos_helper_exit",
            epoch = index,
            elapsed_ms = started.elapsed().as_millis() as u64,
            error_kind = ?result.as_ref().err().map(io::Error::kind),
            "Helper exit wait finished"
        );
        result.map_err(|source| self.exit_failure(index, source))
    }

    fn finish_initial(&self) -> io::Result<()> {
        self.finish_registered_epoch(0)
    }
    pub(super) fn finish_registered_epoch(&self, index: usize) -> io::Result<()> {
        let _notifications = self.0.memory.defer_notifications();
        let mut epoch = self.0.epochs[index]
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if epoch.native.child.is_some() && epoch.native.control.is_none() && !epoch.native.cancelled
        {
            // The failed observer did not destroy its authorization/accept
            // continuation. A late connection belongs to this same launch,
            // not another helper attempt. Unknown without a late peer stays
            // genuinely owned and keeps this actual blocking duty registered.
            loop {
                match epoch.connect(None) {
                    Ok(()) => break,
                    Err(source) => {
                        self.0.retain(index, Phase::Shutdown, source);
                        if epoch.native.cancelled {
                            break;
                        }
                        let Some(listener) = epoch
                            .native
                            .listener
                            .as_ref()
                            .filter(|original| original.usable())
                            .map(Original::fd)
                        else {
                            return Err(io::Error::other(
                                "failed launch has no observable original continuation",
                            ));
                        };
                        let mut fd = libc::pollfd {
                            fd: listener,
                            events: libc::POLLIN,
                            revents: 0,
                        };
                        loop {
                            let count = unsafe { libc::poll(&mut fd, 1, -1) };
                            if count >= 0 {
                                break;
                            }
                            let source = io::Error::last_os_error();
                            if source.kind() != io::ErrorKind::Interrupted {
                                return Err(source);
                            }
                        }
                    }
                }
            }
        }
        if epoch.native.child.is_some()
            && !epoch.native.cancelled
            && !epoch
                .native
                .observe_exit()
                .map_err(|source| self.exit_failure(index, source))?
        {
            if epoch.rpc.pending() {
                match epoch
                    .drive_rpc_bounded(std::time::Duration::from_secs(2))
                    .and_then(|()| epoch.rpc.discard_response())
                {
                    Ok(()) => {}
                    Err(source) => {
                        self.0.retain(index, Phase::ToolProgress, source);
                        // Stop reading a reply that cannot fit its actual
                        // revoked/full storage. Closing this exact control
                        // requests helper exit; the independent tool event,
                        // transfer and actual helper NOTE_EXIT still must seal.
                        if epoch.rpc.pending() {
                            if let Err(source) = epoch.native.close_control() {
                                self.0.retain(index, Phase::Control, source);
                            }
                            self.wait_helper_exit(index, &mut epoch)?;
                            return self.0.finish_epoch(index, &mut epoch);
                        }
                    }
                }
            }
            // Always close the control socket even if queueing/writing the
            // Shutdown RPC fails: EOF on the control socket instructs the
            // privileged helper to shut down rather than hanging indefinitely.
            let shutdown_send = (|| -> io::Result<()> {
                if !epoch.shutdown_started {
                    epoch.rpc.begin(&HelperRequest::Shutdown, None)?;
                    epoch.shutdown_started = true;
                }
                let write_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
                while !epoch.rpc.submitted() {
                    let fd = epoch.native.control_fd()?;
                    epoch.rpc.write_request(fd)?;
                    if !epoch.rpc.submitted() {
                        if std::time::Instant::now() >= write_deadline {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "shutdown RPC write timed out",
                            ));
                        }
                        epoch.wait_io_timeout(libc::POLLOUT, 100)?;
                    }
                }
                Ok(())
            })();
            if let Err(source) = shutdown_send {
                self.0.retain(index, Phase::Shutdown, source);
            }
            if let Err(source) = epoch.native.close_control() {
                self.0.retain(index, Phase::Control, source);
            }
            self.wait_helper_exit(index, &mut epoch)?;
        }
        self.0.finish_epoch(index, &mut epoch)?;
        match self.failure() {
            Some(source) => Err(failures::retained(source)),
            None => Ok(()),
        }
    }
}

fn wait_helper_exit_bounded(epoch: &mut Epoch) -> io::Result<()> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut escalated = false;
    while !epoch.native.observe_exit()? {
        if !escalated && std::time::Instant::now() >= deadline {
            // Control socket is already closed (EOF delivered); if the
            // authorization wrapper child is still hanging, terminate it
            // so real OS exit confirmation can settle without faking close.
            escalated = true;
            epoch.native.terminate_authorization_child();
        }
        epoch.wait_io_timeout(libc::POLLIN, 100)?;
        if escalated && std::time::Instant::now() >= deadline + std::time::Duration::from_secs(3) {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
    }
    Ok(())
}
