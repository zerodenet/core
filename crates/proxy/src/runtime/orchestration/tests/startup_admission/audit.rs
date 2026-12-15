use super::*;
use zero_platform_tokio::{AcceptedTcpEvidence, ControlledTcpListener};
type Gate = (oneshot::Sender<()>, oneshot::Receiver<Action>);
struct Original {
    counts: Counts,
    revoke: Box<dyn Fn() + Send + Sync>,
    snapshot: Box<dyn Fn() -> (bool, AcceptedTcpEvidence, usize) + Send + Sync>,
}
pub(super) struct Audit {
    pub(super) events: [AtomicUsize; 2],
    pub(super) barrier: Mutex<Option<Gate>>,
    originals: Mutex<Vec<Original>>,
}
tokio::task_local! { pub(super) static AUDIT: Arc<Audit>; }
impl Audit {
    pub(super) fn new(gate: Option<Gate>) -> Self {
        Self {
            events: Default::default(),
            barrier: Mutex::new(gate),
            originals: Default::default(),
        }
    }
    pub(super) fn attach(&self, view: &mut ControlledTcpListener, first: &Counts) {
        let mut originals = self.originals.lock().unwrap();
        let counts = if originals.is_empty() {
            first.clone()
        } else {
            Counts::default()
        };
        view.observe_routed_accept(counts.clone());
        let (revoke, snapshot) = view.routed_probe();
        originals.push(Original {
            counts,
            revoke: Box::new(revoke),
            snapshot: Box::new(snapshot),
        });
    }
    pub(super) fn check(&self, n: usize) {
        assert_eq!(
            self.events.each_ref().map(|v| v.load(Relaxed)),
            [n, n],
            "gate and ready publications"
        );
    }
    pub(super) fn revoke(&self) {
        (self.originals.lock().unwrap()[0].revoke)();
    }
    pub(super) fn queued(&self, pair: bool) {
        for o in self.originals.lock().unwrap().iter() {
            let (closed, pool, cells) = (o.snapshot)();
            assert!(!closed && !pool.admission_closed);
            // Paired UDP shares this failure book. Check actual TCP reserve
            // counts separately rather than attributing UDP cells to TCP.
            assert_eq!(pool.retained, 0);
            assert!(cells <= usize::from(pair));
            assert_eq!(o.counts[1].load(Relaxed), 0);
            assert_eq!(o.counts[4].load(Relaxed), 0);
            assert_eq!(o.counts[5].load(Relaxed), 0);
        }
    }
    pub(super) fn live(&self) {
        let originals = self.originals.lock().unwrap();
        let o = &originals[0];
        let (_, pool, cells) = (o.snapshot)();
        assert!(o.counts[4].load(Relaxed) > 0 && o.counts[5].load(Relaxed) > 0);
        eprintln!("live accepted={} cells={cells}", pool.retained);
        assert!((1..=3).contains(&pool.retained));
        assert!(cells > 0);
    }
    pub(super) fn retired(&self, retained_failures: usize) {
        for o in self.originals.lock().unwrap().iter() {
            let (closed, pool, cells) = (o.snapshot)();
            eprintln!(
                "retired accepted={} cells={cells} closed={closed}",
                pool.retained
            );
            assert!(closed && pool.provider_confirmed() && pool.unknown.is_empty());
            assert_eq!(
                pool.confirmed_native_closes,
                o.counts[2].load(Relaxed) as u64
            );
            assert_eq!(cells, retained_failures);
            assert_eq!(o.counts[3].load(Relaxed), 1);
            if self.events[0].load(Relaxed) == 0 {
                for i in [1, 2, 4, 5] {
                    assert_eq!(o.counts[i].load(Relaxed), 0);
                }
            }
        }
    }
}
pub(super) fn usage(roots: &zero_runtime::HostOriginalBudgets) -> (usize, usize) {
    let carrier = roots.carrier.snapshot();
    let tasks = roots.component_tasks.usage();
    eprintln!("native={} tasks={}", carrier.charged, tasks.charged);
    assert!(carrier.charged <= carrier.limit.get() && tasks.charged <= tasks.limit);
    (carrier.charged, tasks.charged)
}
