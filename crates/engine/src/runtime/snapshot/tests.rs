use super::*;
use crate::Engine;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::AtomicUsize;
use std::sync::Weak;
use std::task::{Context, Poll, Wake, Waker};
use zero_runtime::configuration::PreparedConfiguration;

#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }
}

fn poll<F: Future<Output = ()>>(wait: Pin<&mut F>, wakes: &Arc<Wakes>) -> Poll<()> {
    let waker = Waker::from(wakes.clone());
    wait.poll(&mut Context::from_waker(&waker))
}

#[test]
fn publication_wait_stays_pending_until_publish_then_wakes() {
    let publication = ConfigurationPublication::pending();
    let wakes = Arc::new(Wakes::default());
    let mut wait = std::pin::pin!(publication.wait_committed());
    assert!(!publication.is_committed());
    assert!(poll(wait.as_mut(), &wakes).is_pending());
    assert_eq!(wakes.0.load(Ordering::Acquire), 0);

    publication.publish();
    assert!(publication.is_committed());
    assert!(wakes.0.load(Ordering::Acquire) > 0);
    assert_eq!(poll(wait.as_mut(), &wakes), Poll::Ready(()));
}

#[test]
fn publication_wakes_all_waiters_across_credential_clones() {
    let publication = ConfigurationPublication::pending();
    let cloned = publication.clone();
    let mut waits = [
        Box::pin(publication.wait_committed()),
        Box::pin(cloned.wait_committed()),
        Box::pin(publication.wait_committed()),
    ];
    let wakes = std::array::from_fn::<_, 3, _>(|_| Arc::new(Wakes::default()));
    for (wait, wakes) in waits.iter_mut().zip(&wakes) {
        assert!(poll(wait.as_mut(), wakes).is_pending());
        assert_eq!(wakes.0.load(Ordering::Acquire), 0);
    }

    cloned.publish();
    for (wait, wakes) in waits.iter_mut().zip(&wakes) {
        assert!(wakes.0.load(Ordering::Acquire) > 0);
        assert_eq!(poll(wait.as_mut(), wakes), Poll::Ready(()));
    }
}

#[test]
fn publication_before_first_poll_and_initially_committed_return_immediately() {
    let publication = ConfigurationPublication::pending();
    let wakes = Arc::new(Wakes::default());
    let mut wait = std::pin::pin!(publication.wait_committed());
    publication.publish();
    assert_eq!(poll(wait.as_mut(), &wakes), Poll::Ready(()));

    let committed = ConfigurationPublication::committed();
    let mut wait = std::pin::pin!(committed.wait_committed());
    assert_eq!(poll(wait.as_mut(), &wakes), Poll::Ready(()));
    assert_eq!(wakes.0.load(Ordering::Acquire), 0);
}

#[test]
fn cancelled_publication_wait_releases_waker_and_can_be_replaced() {
    let publication = ConfigurationPublication::pending();
    let cancelled = Arc::new(Wakes::default());
    let mut wait = Box::pin(publication.wait_committed());
    let baseline = Arc::strong_count(&cancelled);
    assert!(poll(wait.as_mut(), &cancelled).is_pending());
    assert!(Arc::strong_count(&cancelled) > baseline);
    drop(wait);
    assert_eq!(Arc::strong_count(&cancelled), baseline);

    let live = Arc::new(Wakes::default());
    let mut wait = std::pin::pin!(publication.wait_committed());
    assert!(poll(wait.as_mut(), &live).is_pending());
    publication.publish();
    assert_eq!(cancelled.0.load(Ordering::Acquire), 0);
    assert!(live.0.load(Ordering::Acquire) > 0);
    assert_eq!(poll(wait.as_mut(), &live), Poll::Ready(()));
}

fn config() -> RuntimeConfig {
    RuntimeConfig::parse(r#"{"route":{"final":{"type":"direct"}}}"#).unwrap()
}

fn candidate(engine: &Engine) -> Arc<EngineRuntimeSnapshot> {
    let prepared =
        PreparedConfiguration::prepare_owned(config(), engine.configuration_source_owner())
            .unwrap();
    engine.prepare_configuration_snapshot(prepared).unwrap()
}

#[test]
fn pending_publication_wait_does_not_retain_candidate_snapshot() {
    let engine = Engine::new(config()).unwrap();
    let snapshot = candidate(&engine);
    let retired = Arc::downgrade(&snapshot);
    let publication = snapshot.configuration_publication();
    let wakes = Arc::new(Wakes::default());
    let mut wait = Box::pin(publication.wait_committed());
    assert!(poll(wait.as_mut(), &wakes).is_pending());

    drop(snapshot);
    assert!(retired.upgrade().is_none());
    assert!(!publication.is_committed());
    drop(wait);
}

struct ObserveInstalled {
    engine: Engine,
    expected: Weak<EngineRuntimeSnapshot>,
    wakes: AtomicUsize,
}

impl Wake for ObserveInstalled {
    fn wake(self: Arc<Self>) {
        let current = self.engine.runtime_snapshot();
        let expected = self
            .expected
            .upgrade()
            .expect("installed candidate is alive");
        assert!(Arc::ptr_eq(&current, &expected));
        assert!(current.configuration_publication().is_committed());
        self.wakes.fetch_add(1, Ordering::AcqRel);
    }
}

#[test]
fn real_snapshot_publication_wakes_only_after_install_and_allows_reentrant_read() {
    let engine = Engine::new(config()).unwrap();
    let snapshot = candidate(&engine);
    let publication = snapshot.configuration_publication();
    let observed = Arc::new(ObserveInstalled {
        engine: engine.clone(),
        expected: Arc::downgrade(&snapshot),
        wakes: AtomicUsize::new(0),
    });
    let waker = Waker::from(observed.clone());
    let mut context = Context::from_waker(&waker);
    let mut wait = std::pin::pin!(publication.wait_committed());
    assert!(wait.as_mut().poll(&mut context).is_pending());
    assert_eq!(observed.wakes.load(Ordering::Acquire), 0);

    engine.publish_prepared_snapshot(snapshot).unwrap();
    assert!(observed.wakes.load(Ordering::Acquire) > 0);
    assert_eq!(wait.as_mut().poll(&mut context), Poll::Ready(()));
}
