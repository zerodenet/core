//! Runtime-neutral single-waiter receipt and multi-waiter policy generation.
use std::{
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Mutex,
    },
    task::{Poll, Waker},
};

#[derive(Debug, Default)]
pub(super) struct PolicyGeneration {
    generation: AtomicU64,
    waiters: Mutex<Vec<Waker>>,
}

impl PolicyGeneration {
    pub fn current(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn bump(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        let waiters = std::mem::take(&mut *self.waiters.lock().unwrap_or_else(|e| e.into_inner()));
        for waker in waiters {
            waker.wake();
        }
    }

    pub async fn wait_changed(&self, seen: &mut u64) {
        std::future::poll_fn(|cx| {
            let current = self.current();
            if current != *seen {
                *seen = current;
                return Poll::Ready(());
            }
            let mut waiters = self.waiters.lock().unwrap_or_else(|e| e.into_inner());
            let current = self.current();
            if current != *seen {
                *seen = current;
                return Poll::Ready(());
            }
            if !waiters
                .iter()
                .any(|existing| existing.will_wake(cx.waker()))
            {
                waiters.push(cx.waker().clone());
            }
            Poll::Pending
        })
        .await;
    }
}

#[derive(Debug)]
pub(super) struct Signal {
    value: AtomicBool,
    waiter: Mutex<Option<Waker>>,
}
impl Signal {
    pub fn new(value: bool) -> Self {
        Self {
            value: AtomicBool::new(value),
            waiter: Mutex::new(None),
        }
    }
    pub fn get(&self) -> bool {
        self.value.load(Ordering::Acquire)
    }
    pub fn claim(&self) -> bool {
        if self
            .value
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        let wake = self.waiter.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(wake) = wake {
            wake.wake();
        }
        true
    }
    pub fn set(&self, value: bool) {
        self.value.store(value, Ordering::Release);
        let wake = self.waiter.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(wake) = wake {
            wake.wake();
        }
    }
    pub async fn wait(&self) {
        std::future::poll_fn(|cx| {
            let mut waiter = self.waiter.lock().unwrap_or_else(|e| e.into_inner());
            if self.get() {
                Poll::Ready(())
            } else {
                *waiter = Some(cx.waker().clone());
                Poll::Pending
            }
        })
        .await;
    }
}
