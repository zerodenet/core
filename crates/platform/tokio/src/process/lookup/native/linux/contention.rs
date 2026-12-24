//! Force each receiver to wait on the other after the exact same worker join.
use super::*;
use crate::controlled_carrier::SourceCustody;
use std::{cell::Cell, sync::mpsc, time::Duration};

type Gate = (mpsc::Sender<()>, mpsc::Receiver<()>);
thread_local! {
    static HOLDER: Cell<Option<Gate>> = const { Cell::new(None) };
    static WAITER: Cell<Option<mpsc::Sender<()>>> = const { Cell::new(None) };
}

pub(super) fn acquired() {
    if let Some((locked, waiting)) = HOLDER.take() {
        locked.send(()).unwrap();
        waiting.recv_timeout(Duration::from_secs(3)).unwrap();
    }
}

pub(super) fn contended() {
    if let Some(waiting) = WAITER.take() {
        waiting.send(()).unwrap();
    }
}

impl LocalProcessLookup {
    pub(crate) fn contend_with_host(&self, host_first: bool, receive: impl Fn() + Sync) {
        let host = || {
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            self.poll_retirement(&mut cx);
        };
        let (first, second): (&(dyn Fn() + Sync), &(dyn Fn() + Sync)) = if host_first {
            (&host, &receive)
        } else {
            (&receive, &host)
        };
        let (locked, held) = mpsc::channel();
        let (waiting, busy) = mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                HOLDER.set(Some((locked, busy)));
                first();
            });
            held.recv_timeout(Duration::from_secs(3)).unwrap();
            assert!(!self.native.confirmed());
            assert!(!self.retired());
            WAITER.set(Some(waiting));
            second();
            assert!(
                WAITER.take().is_none(),
                "collector did not encounter contention"
            );
        });
        assert!(self.native.confirmed());
        assert!(self.native.failure().is_none());
        assert!(!self.retired(), "the same registration still needs ACK");
    }
}
