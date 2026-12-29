//! A real native notification may reenter metadata without a held std mutex.
use super::*;
use std::{
    num::NonZeroUsize,
    sync::{
        atomic::{AtomicBool, Ordering},
        Weak,
    },
    task::{Context, Wake, Waker},
};
use zero_platform_tokio::{
    contract::{scope::TaskScope, CancellationToken},
    controlled_carrier::CarrierOriginalTotals,
    journal::{JournalOwner, JournalSpec},
};
struct Reenter {
    lease: Weak<FakeIpStateLease>,
    observed: AtomicBool,
    gate: Mutex<Option<WriteGate>>,
}
struct WriteGate {
    entered: tokio::sync::oneshot::Sender<()>,
    resume: std::sync::mpsc::Receiver<()>,
}
impl Wake for Reenter {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        if let Some(lease) = self.lease.upgrade() {
            assert!(
                lease.journal.try_lock().is_ok(),
                "native callback cannot run under lease metadata lock"
            );
            if matches!(lease.begin(), Err(error) if error.kind() == io::ErrorKind::WouldBlock) {
                self.observed.store(true, Ordering::Release);
                let gate = self.gate.lock().unwrap().take();
                if let Some(gate) = gate {
                    gate.entered.send(()).unwrap();
                    gate.resume
                        .recv_timeout(std::time::Duration::from_secs(5))
                        .expect("sibling stalled behind the journal");
                }
            }
        }
    }
}
#[tokio::test]
async fn actual_file_write_wakes_original_root_with_unlocked_metadata_and_same_call_fenced() {
    exercise_write(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn slow_hosted_write_allows_other_queries_and_cancelled_waiters_do_not_commit() {
    exercise_write(true).await;
}

async fn exercise_write(stall: bool) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("state");
    let lease = FakeIpStateLease::hosted(path.clone());
    let allocator = FakeIpAllocator::new_with_state(config(2), Some(lease.clone())).unwrap();
    let root = CarrierOriginalTotals::new(NonZeroUsize::new(1).unwrap());
    let mut scope = TaskScope::suspended_hosted(tokio::runtime::Handle::current(), None);
    scope.enable_registration().unwrap();
    let owner = JournalOwner::new_hosted(
        JournalSpec {
            path,
            max_bytes: NonZeroUsize::new(4096).unwrap(),
            parent_private: true,
        },
        zero_core::component::ComponentInstanceId {
            component: zero_core::component::ComponentId(1308),
            generation: zero_core::component::ResourceGeneration(1),
        },
        scope.registrar().retirement_observation(),
        CancellationToken::new(),
        &root,
    )
    .unwrap();
    owner.start().unwrap();
    lease.bind(owner.grant()).unwrap();
    allocator.activate_persistence().unwrap();
    let (entered, started) = tokio::sync::oneshot::channel();
    let (release, resume) = std::sync::mpsc::channel();
    let reenter = Arc::new(Reenter {
        lease: Arc::downgrade(&lease),
        observed: AtomicBool::new(false),
        gate: Mutex::new(stall.then_some(WriteGate { entered, resume })),
    });
    let wake = Waker::from(reenter.clone());
    root.poll_cancelled_retirements(&mut Context::from_waker(&wake));
    let allocator = Arc::new(allocator);
    let writer = {
        let allocator = allocator.clone();
        tokio::spawn(async move {
            allocator
                .alloc_ipv4("actual-write.example")
                .await
                .unwrap()
                .unwrap()
        })
    };
    if stall {
        use std::time::Duration;
        use tokio::time::{timeout, Instant};
        timeout(Duration::from_secs(2), started)
            .await
            .unwrap()
            .unwrap();
        assert!(allocator.inner.try_lock().is_err());
        let before = Instant::now();
        // No detached writes. Timed-out callers drop their lock requests before
        // publication, even when the sole executor worker is in native I/O.
        for _ in 0..8 {
            assert!(
                timeout(Duration::ZERO, allocator.alloc_ipv4("cancelled.example"))
                    .await
                    .is_err()
            );
        }
        let independent = crate::coordinator::QueryCoordinator::<u16>::default();
        let key = crate::coordinator::QueryKey::new(
            "other.example",
            1,
            crate::coordinator::QueryScope::new(crate::DnsQueryRole::Direct, 1),
        );
        assert_eq!(
            timeout(
                Duration::from_secs(2),
                independent.resolve(key, async { Ok(7) })
            )
            .await
            .unwrap()
            .unwrap(),
            7
        );
        independent
            .shutdown(Instant::now() + Duration::from_secs(1))
            .await
            .unwrap();
        assert!(!writer.is_finished());
        release.send(()).unwrap();
        println!(
            "independent progress while write blocked: {:?}",
            before.elapsed()
        );
    }
    let ip = writer.await.unwrap();
    assert_eq!(
        allocator.lookup(&ip).await.as_deref(),
        Some("actual-write.example")
    );
    assert!(allocator.lookup_domain("cancelled.example").await.is_none());
    assert_eq!(allocator.stats().await.allocations, 1);
    assert!(reenter.observed.load(Ordering::Acquire));
    assert!(owner.matches_closed(&owner.try_close().unwrap().unwrap()));
    scope.begin_shutdown();
    assert!(scope.next_receipt().await.is_none());
    assert_eq!(root.snapshot().charged, 0);
}
