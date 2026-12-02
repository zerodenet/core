//! Task joins are separate from the carrier's original I/O close evidence.
use zero_engine::EngineError;

impl super::SharedRawIpDevice {
    pub(crate) async fn close_logical_carrier(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<(), EngineError> {
        self.carrier
            .as_ref()
            .ok_or_else(|| std::io::Error::other("logical device lost its actual wire"))?
            .close_logical(deadline)
            .await
    }

    /// Consume actual driver and client TCP handles; preserve their original
    /// failure in this device's persistent owner for subsequent cleanup retries.
    /// This does not certify closure of the carrier's native I/O.
    pub(crate) async fn wait_workers_stopped(&self) -> Result<(), EngineError> {
        let started = std::time::Instant::now();
        let before = self.diagnostics_snapshot();
        self.tcp.shutdown().await;
        let workers = self.task.join().await.map(|_| ());
        let carrier = match &self.carrier {
            None => Ok(()), // Endpoint stacks have no separate wire carrier.
            Some(carrier) => match carrier.stop_background() {
                Some(joined) => joined.await,
                None => Err(EngineError::Io(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "raw-IP carrier background task owner is not migrated",
                ))),
            },
        };
        let elapsed_ms = started.elapsed().as_millis() as u64;
        if workers.is_err() || carrier.is_err() || elapsed_ms >= 500 {
            let after = self.diagnostics_snapshot();
            tracing::warn!(
                incarnation = self.incarnation,
                elapsed_ms,
                carrier_kind = ?after.carrier_kind,
                before_blocker = ?before.quiescence_blocker,
                after_blocker = ?after.quiescence_blocker,
                forwarded_queue_used = after.forwarded_queue_used,
                forwarded_queue_capacity = after.forwarded_queue_capacity,
                return_frames_used = after.return_frames_used,
                return_bytes_used = after.return_bytes_used,
                tcp_active_connections = ?after.tcp_active_connections,
                tcp_control_packets_pending = after.tcp_control_packets_pending,
                workers_ok = workers.is_ok(),
                carrier_ok = carrier.is_ok(),
                "raw-IP device worker stop diagnostics"
            );
        }
        match (workers, carrier) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
            (Err(driver), Err(carrier)) => {
                Err(EngineError::Io(std::io::Error::other(WorkerFailures {
                    driver,
                    carrier,
                })))
            }
        }
    }

    /// The original device workers and its independent original I/O provider
    /// must both finish. A retained task failure is never converted to success.
    pub(crate) async fn wait_closed(&self) -> Result<(), EngineError> {
        self.close_now();
        let workers = self.wait_workers_stopped().await;
        let native = if let Some(carrier) = &self.carrier {
            carrier.close_native().await
        } else {
            Ok(())
        };
        workers.and(native)
    }
}

#[derive(Debug)]
struct WorkerFailures {
    driver: EngineError,
    carrier: EngineError,
}
impl std::fmt::Display for WorkerFailures {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "raw-IP original workers failed: {}; outer workers: {}",
            self.driver, self.carrier
        )
    }
}
impl std::error::Error for WorkerFailures {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.driver)
    }
}
