//! In-driver [`zero_stack::TcpTaskOwner`] implementation that hosts all
//! `zero_stack` TCP control/retransmission worker futures inside a single
//! tracked driver task's `FuturesUnordered` — zero extra `TaskRegistrar`
//! slots and deterministic reaping on driver exit.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;
use zero_stack::TcpTaskOwner;

pub(crate) type StackWorkerFuture = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

const DEFAULT_MAX_WORKERS: usize = 2048;

pub(crate) struct InDriverTcpTaskOwner {
    tx: mpsc::UnboundedSender<StackWorkerFuture>,
    closed: AtomicBool,
    live: Arc<AtomicUsize>,
    limit: usize,
}

impl InDriverTcpTaskOwner {
    pub(crate) fn new() -> (Arc<Self>, mpsc::UnboundedReceiver<StackWorkerFuture>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let owner = Arc::new(Self {
            tx,
            closed: AtomicBool::new(false),
            live: Arc::new(AtomicUsize::new(0)),
            limit: DEFAULT_MAX_WORKERS,
        });
        (owner, rx)
    }

    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }
}

struct CountedWorker {
    inner: StackWorkerFuture,
    live: Arc<AtomicUsize>,
}

impl Drop for CountedWorker {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::AcqRel);
    }
}

impl TcpTaskOwner for InDriverTcpTaskOwner {
    fn spawn(&self, worker: StackWorkerFuture) -> bool {
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        let prev = self.live.fetch_add(1, Ordering::AcqRel);
        if prev >= self.limit {
            self.live.fetch_sub(1, Ordering::AcqRel);
            return false;
        }
        let live = self.live.clone();
        let wrapped = Box::pin(async move {
            let mut counted = CountedWorker {
                inner: worker,
                live,
            };
            counted.inner.as_mut().await;
        });
        if self.tx.send(wrapped).is_err() {
            // CountedWorker dropped inside send error already decremented `live`.
            return false;
        }
        true
    }
}
