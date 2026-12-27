//! The existing subscription bridge retains each original worker until join.
use super::*;
struct QueuedFrame {
    bytes: Vec<u8>,
    _bytes: ControlBudgetPermit,
    _slot: zero_runtime::configuration::ControlConnectionPermit,
}
mod bridge;
use frames::STALL;
pub(super) struct EventJobs {
    bridge: Option<tokio::task::JoinHandle<()>>,
    writer: Option<tokio::task::JoinHandle<io::Result<()>>>,
    writer_result: Option<Result<(), Arc<io::Error>>>,
    bridge_result: Option<Result<(), Arc<io::Error>>>,
}
impl EventJobs {
    pub(super) fn new() -> Self {
        Self {
            bridge: None,
            writer: None,
            writer_result: None,
            bridge_result: None,
        }
    }
    pub(super) fn start<W>(
        &mut self,
        subscriber: <ProxyHandle as EventSource>::Stream,
        initial: Option<(
            super::super::owner::EncodedEvent,
            zero_runtime::configuration::ControlConnectionPermit,
        )>,
        writer: Arc<TokioMutex<BufWriter<W>>>,
        stop: CancellationToken,
        budget: Arc<ControlBudget>,
        source: (
            zero_runtime::configuration::ControlConnectionBudget,
            Arc<str>,
        ),
    ) where
        W: tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        // Tokio (async) channel so the writer task can
        // `recv().await` without blocking a worker thread, and so
        // aborting it cancels at the await point immediately.
        let (event_tx, mut event_rx) = tokio::sync::mpsc::channel(4096); // ceiling only; same Root local book admits live occupancy

        let (local, instance) = source;
        let connection_id = local.id();
        let producer = bridge::Producer {
            budget,
            local,
            instance: instance.clone(),
            tx: event_tx,
        };
        let cancel = stop.clone();
        self.bridge = Some(tokio::spawn(async move {
            tokio::select! {biased;
                _ = cancel.cancelled() => (),
                _ = producer.run(subscriber, initial) => (),
            }
        }));

        // Writer task: pushes events and 30s heartbeats to the
        // client. Runs concurrently with the main read loop so
        // query/command/ping frames keep working after subscribe.
        let event_writer = writer.clone();
        let event_stop = stop.clone();
        self.writer = Some(tokio::spawn(async move {
            let work = async {
                loop {
                    let frame = match tokio::time::timeout(Duration::from_secs(30), event_rx.recv())
                        .await
                    {
                        Ok(Some(frame)) => Some(frame),
                        Ok(None) => break,
                        Err(_) => None, // heartbeat
                    };
                    let bytes = frame.as_ref().map_or(&b":\n"[..], |f| f.bytes.as_slice());
                    let started = std::time::Instant::now();
                    let mut w = event_writer.lock().await;
                    let acquired = std::time::Instant::now();
                    let result = frames::send(&mut *w, bytes, &event_stop).await;
                    tracing::debug!(target:"zero_ipc",core_instance_id=%instance,connection_id,
                        event_frames=event_rx.len(), writer_lock_us=acquired.duration_since(started).as_micros() as u64,
                        write_us=acquired.elapsed().as_micros() as u64,wrote=result.is_ok(),"IPC event write");
                    result?;
                }
                io::Result::Ok(())
            };
            let result = tokio::select! {
                _ = event_stop.cancelled() => Ok(()),
                result = work => result,
            };
            event_stop.cancel();
            result
        }));
    }
    pub(super) async fn join(&mut self) -> [io::Result<()>; 2] {
        // Keep each actual handle until Ready, and each original result while
        // the sibling is still pending. Cancelling this waiter proves neither
        // child joined and cannot discard the first child's collected error.
        if self.writer_result.is_none() {
            let result = match self.writer.as_mut() {
                Some(task) => match task.await {
                    Ok(Err(error)) if is_transient_disconnect(&error) => {
                        tracing::debug!(%error,"IPC event writer observed peer disconnect");
                        Ok(())
                    }
                    Ok(result) => result,
                    Err(error) => Err(io::Error::other(error)),
                },
                None => Ok(()),
            };
            self.writer_result = Some(result.map_err(Arc::new));
            self.writer = None;
        }
        if self.bridge_result.is_none() {
            let result = match self.bridge.as_mut() {
                Some(task) => task.await.map_err(io::Error::other),
                None => Ok(()),
            };
            self.bridge_result = Some(result.map_err(Arc::new));
            self.bridge = None;
        }
        [
            self.writer_result.as_ref().unwrap(),
            self.bridge_result.as_ref().unwrap(),
        ]
        .map(|result| {
            result
                .clone()
                .map_err(|source| io::Error::new(source.kind(), source))
        })
    }
}

#[cfg(test)]
mod tests;
