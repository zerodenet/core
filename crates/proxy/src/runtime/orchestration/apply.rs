//! Keep servicing an accepted transaction's reconcile/compensation acknowledgements.
use super::state::OrchestrationState;
use crate::runtime::Proxy;
use tokio::time::{Duration, Instant};
use zero_engine::EngineError;

impl OrchestrationState {
    pub(super) async fn drain_configuration(&mut self, proxy: &Proxy) -> Result<(), EngineError> {
        self.stop_urltest_schedules();
        // Stop new business first. Actual current/candidate Service operations
        // remain available while the accepted transaction compensates.
        proxy.protocols.stop_component_admission();
        proxy.host.stop_probes();
        proxy.packet_close_owner.begin_shutdown();
        proxy.host.apply().begin_shutdown();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            tokio::select! { biased;
                result = proxy.host.apply().wait_idle() => {
                    result.map_err(|message| EngineError::Io(std::io::Error::other(message)))?;
                    proxy.host.apply().shutdown(deadline).await
                        .map_err(|message| EngineError::Io(std::io::Error::other(message)))?;
                    // The accepted operation's actual Scope is joined above.
                    // Source originals have their own independent close gate;
                    // catalog or task success does not authorize a false ACK.
                    return proxy.engine.configuration_source()
                        .confirm_original_io_closed().map_err(EngineError::Io);
                }
                Ok(()) = self.reload_changes.changed() => self.reconcile_reload(proxy).await,
                _ = tokio::time::sleep_until(deadline) => return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "configuration transaction shutdown remains unconfirmed",
                ).into()),
            }
        }
    }
}
