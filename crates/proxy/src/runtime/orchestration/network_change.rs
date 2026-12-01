//! Network replacement shares the accepted configuration transaction gate.
use std::sync::Arc;
use tokio::{
    sync::{watch, Mutex, OwnedMutexGuard},
    time::Instant,
};

pub(super) async fn wait(
    serial: &Arc<Mutex<()>>,
    changes: &mut watch::Receiver<u64>,
    generation: u64,
    retry_at: Option<(u64, Instant)>,
) -> OwnedMutexGuard<()> {
    loop {
        // A cancelled wait can consume a watch wake without applying its generation.
        let observed = *changes.borrow_and_update();
        if let Some((_, deadline)) = retry_at.filter(|(retry, _)| *retry == observed) {
            tokio::select! {
                Ok(()) = changes.changed() => continue,
                _ = tokio::time::sleep_until(deadline) => break,
            }
        }
        if observed != generation {
            break;
        }
        if changes.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
    // Acquire within the main select future: reload/shutdown must still run
    // while the accepted apply holds this gate and awaits their real ACK.
    serial.clone().lock_owned().await
}

#[cfg(test)]
#[path = "tests/network_change.rs"]
mod tests;
