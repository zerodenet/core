use super::{loopback::*, *};
use zero_platform_tokio::controlled_carrier::measurement;

// Ordinary CI needs no large FD allowance. Hold the actual pre-I/O grant and
// unique view in every opening row. The release probe covers published TCP.
#[tokio::test]
async fn spare_and_full_admission_do_not_scan_either_owner_or_the_root() {
    for n in [256, 1024, 4096] {
        let f = Loopback::new(n + 1, 1).await;
        let mut live = Vec::with_capacity(n);
        for _ in 0..n {
            live.push(Opening(f.role.reserve_transfer(None).unwrap()));
        }
        assert_eq!(f.role.transfers.lock().counts(), [n, 0, 0, 0]);
        for _ in 0..4 {
            measurement::start();
            let extra = Opening(f.role.reserve_transfer(None).unwrap());
            assert_eq!(
                f.role.reserve_transfer(None).err().unwrap().reason,
                Reason::Capacity
            );
            drop(extra);
            let sample = measurement::take();
            assert_eq!(
                (sample.transfer_rows, sample.grant_rows, sample.root_rows),
                (0, 0, 0)
            );
            assert_eq!(sample.cleanup_ns, 0);
            assert_eq!(f.owner.retained(), n);
        }
        // Move the last actual grant into a vacated position, then replay
        // the old close and its stale observer after reuse of both indices.
        let old = live.swap_remove(0);
        let stale = old.0.clone();
        drop(old);
        let replacement = Opening(f.role.reserve_transfer(None).unwrap());
        stale.refresh();
        assert!(stale.adoption.try_retire().unwrap().is_complete());
        assert!(!replacement.0.adoption.is_retired());
        assert_eq!(f.role.transfers.lock().counts(), [n, 0, 0, 0]);
        assert_eq!(f.owner.retained(), n);
        drop(replacement);
        drop(live);
        assert_eq!(f.role.transfers.lock().len(), 0);
        assert_eq!(f.owner.retained(), 0);
        f.shutdown().await;
    }
}

struct Reject {
    all_open: Arc<tokio::sync::Barrier>,
    release: Arc<tokio::sync::Notify>,
}
impl StreamOutbound for Reject {
    type Stream = BoxStream;
    async fn connect(
        &self,
        _: ConnectRequest,
        _: OpenContext,
    ) -> Result<Connected<BoxStream>, ChannelError> {
        let released = self.release.notified();
        tokio::pin!(released);
        released.as_mut().enable();
        self.all_open.wait().await;
        released.await;
        Err(crate::component::instance::invalid(
            Reason::InvalidConfig,
            "rejected before native IO",
        ))
    }
}

#[tokio::test]
async fn concurrent_rejections_and_aborted_openings_return_only_unused_grants() {
    tokio::time::timeout(std::time::Duration::from_secs(8), async {
        let f = Loopback::new(8, 1).await;
        let mut role = f.role.clone();
        let all_open = Arc::new(tokio::sync::Barrier::new(9));
        let release = Arc::new(tokio::sync::Notify::new());
        role.inner = erase_stream(Reject {
            all_open: all_open.clone(),
            release: release.clone(),
        });
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let role = role.clone();
            let request = f.request();
            let context = f.service();
            tasks.push(tokio::spawn(async move {
                role.connect_carrier(request, context)
                    .await
                    .err()
                    .unwrap()
                    .reason
            }));
        }
        all_open.wait().await;
        assert_eq!(role.transfers.lock().counts(), [8, 0, 0, 0]);
        assert_eq!(f.stream_sample().phases, Some([8, 0, 0, 0]));
        let retained = role.transfers.lock().snapshot();
        assert_eq!(
            role.reserve_transfer(None).err().unwrap().reason,
            Reason::Capacity
        );
        for _ in 0..4 {
            let task = tasks.pop().unwrap();
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        }
        assert_eq!(role.transfers.lock().counts(), [4, 0, 0, 0]);
        assert_eq!(f.stream_sample().phases, Some([4, 0, 0, 0]));
        release.notify_waiters();
        for task in tasks {
            assert_eq!(task.await.unwrap(), Reason::InvalidConfig);
        }
        for t in retained {
            assert!(t.adoption.is_retired());
            assert!(!t.adoption.closed().unwrap().had_native_acquisition());
            assert!(t.adoption.users_closed().unwrap().matches(&t.adoption));
        }
        assert_eq!(role.transfers.lock().len(), 0);
        let idle = f.stream_sample();
        assert_eq!(
            (idle.current, idle.peak, idle.rejections),
            (0, 8, [1, 0, 0, 0])
        );
        assert_eq!(f.owner.retained(), 0);
        assert_eq!(f.totals.snapshot().charged, 0);
        let (loan, peer) = f.open().await;
        close(loan, peer).await;
        f.shutdown().await;
    })
    .await
    .unwrap()
}
