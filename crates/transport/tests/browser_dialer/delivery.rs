//! Real fixed delivery backing, cancellation and final closed-weak credit.
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
struct Original {
    owner: PacketMetadataWeak<Owner>,
    destroyed: Arc<AtomicBool>,
}
impl Drop for Original {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.upgrade() {
            let data = owner.data::<Self>();
            let _gate = data
                .state
                .try_lock()
                .expect("original destructor runs outside its delivery gate");
        }
        self.destroyed.store(true, Ordering::Release);
    }
}
#[tokio::test]
async fn original_delivery_cancel_destroys_unique_body_outside_gate_and_keeps_last_weak_header_paid(
) {
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let root = Arc::new(zero_tun::packet_memory::PacketReturnTotals::default());
        let memory = root.driver_metadata_view();
        let baseline = memory.snapshot().occupied;
        let (sender, mut receiver, weak) = prepare::<Original>(&memory).unwrap();
        let destroyed = Arc::new(AtomicBool::new(false));
        assert_additional_headers(memory.snapshot().occupied, baseline);
        assert!(sender
            .send(Original {
                owner: weak.clone(),
                destroyed: destroyed.clone()
            })
            .is_ok());
        weak.upgrade().unwrap().discard::<Original>();
        assert!(destroyed.load(Ordering::Acquire));
        assert_eq!(
            receiver.receive().await.err().unwrap().reason,
            Reason::Revoked
        );
        drop(receiver);
        assert!(weak.upgrade().is_none());
        assert_additional_headers(memory.snapshot().occupied, baseline);
        drop(weak);
        assert_eq!(memory.snapshot().occupied, baseline);
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn original_delivery_refused_receiver_returns_same_unique_body_without_replaying_it() {
    refused_delivery(false);
    refused_delivery(true);
}

fn refused_delivery(poll_first: bool) {
    let root = Arc::new(zero_tun::packet_memory::PacketReturnTotals::default());
    let memory = root.driver_metadata_view();
    let baseline = memory.snapshot().occupied;
    let (sender, mut receiver, weak) = prepare::<Original>(&memory).unwrap();
    // Cancel while the real delivery is waiting, not before its first poll.
    if poll_first {
        use std::future::Future;
        use std::task::{Context, Waker};
        let pending = crate::local_poll(async move { receiver.receive().await });
        let mut pending = std::pin::pin!(pending);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(pending.as_mut().poll(&mut cx).is_pending());
    } else {
        drop(receiver);
    }
    let destroyed = Arc::new(AtomicBool::new(false));
    let original = sender
        .send(Original {
            owner: weak.clone(),
            destroyed: destroyed.clone(),
        })
        .err()
        .unwrap();
    assert!(!destroyed.load(Ordering::Acquire));
    drop(original);
    assert!(destroyed.load(Ordering::Acquire));
    assert!(weak.upgrade().is_none());
    drop(weak);
    assert_eq!(memory.snapshot().occupied, baseline);
}

fn assert_additional_headers(actual: PacketMetadataLayout, baseline: PacketMetadataLayout) {
    assert!(
        actual.allocations() > baseline.allocations(),
        "actual allocation count remains charged"
    );
    assert!(
        actual.bytes() > baseline.bytes(),
        "actual allocated header bytes remain charged"
    );
}
