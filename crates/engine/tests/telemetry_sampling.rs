//! Reader-gated sampling: the watch source that gates periodic aggregation, the
//! on-demand rate pull, and the original registration budget returned on drop.
use std::time::Duration;

use zero_api::{event_type, EventFilter, EventSource};
use zero_core::{Address, Network, ProtocolType, Session};
use zero_engine::Engine;

fn engine() -> Engine {
    Engine::new(
        zero_config::RuntimeConfig::parse(r#"{"route":{"rules":[],"final":{"type":"direct"}}}"#)
            .unwrap(),
    )
    .unwrap()
}

fn stats_filter() -> EventFilter {
    EventFilter {
        event_types: vec![event_type::STATS_SAMPLED.into()],
        ..EventFilter::default()
    }
}

#[tokio::test]
async fn first_live_subscriber_wakes_the_sampler_and_the_last_drop_wakes_it_back() {
    let engine = engine();
    assert!(!engine.has_telemetry_readers());
    let mut activity = engine.telemetry_reader_activity();
    assert!(!activity.has_changed().unwrap());

    // Only the empty -> observing transition admits periodic aggregation. A
    // receiver registered first still observes it.
    let first = engine.subscribe(stats_filter()).unwrap();
    assert!(engine.has_telemetry_readers());
    activity.changed().await.unwrap();

    // A second reader changes no demand, so the sampler must not be woken
    // again for it; clearing a non-last reader is equally silent.
    let second = engine.subscribe(stats_filter()).unwrap();
    assert!(engine.has_telemetry_readers());
    assert!(!activity.has_changed().unwrap());

    drop(first);
    assert!(engine.has_telemetry_readers());
    assert!(!activity.has_changed().unwrap());

    // The last drop must park the sampler again instead of sampling forever.
    drop(second);
    assert!(!engine.has_telemetry_readers());
    activity.changed().await.unwrap();
    assert!(!engine.has_telemetry_readers());
}

#[tokio::test]
async fn repeated_subscriber_install_and_drop_returns_every_original_registration() {
    // Two registrations are the whole budget: a drop that leaked its original
    // book, queue or filter credit fails the third install.
    let engine = Engine::new(
        zero_config::RuntimeConfig::parse(
            r#"{
                "runtime": { "event_subscriber_max_registrations": 2 },
                "route": { "rules": [], "final": { "type": "direct" } }
            }"#,
        )
        .unwrap(),
    )
    .unwrap();
    for _ in 0..16 {
        let subscriber = engine.subscribe(stats_filter()).unwrap();
        assert!(engine.has_telemetry_readers());
        drop(subscriber);
        assert!(!engine.has_telemetry_readers());
    }
    let first = engine.subscribe(stats_filter()).unwrap();
    let second = engine.subscribe(stats_filter()).unwrap();
    assert!(engine.has_telemetry_readers());
    drop(first);
    drop(second);
    assert!(!engine.has_telemetry_readers());
}

#[tokio::test]
async fn an_idle_stats_pull_reports_zero_rate_instead_of_the_last_sample() {
    let engine = engine();
    let mut session = Session::new(
        0,
        Address::Ipv4([1, 1, 1, 1]),
        443,
        Network::Tcp,
        ProtocolType::UNKNOWN,
    );
    engine.prepare_session(&mut session, "tun").unwrap();

    // Anchor the rolling baseline before the traffic is attributed.
    engine.sample_telemetry_rates();
    engine.record_session_upload(session.id, 4096);
    tokio::time::sleep(Duration::from_millis(120)).await;
    engine.sample_telemetry_rates();

    let active = engine.stats_snapshot();
    assert!(
        active.upload_bps > 0,
        "an observed window must publish its rate"
    );
    assert_eq!(active.bytes_up, 4096);

    // A pull inside the one-second window keeps the just-sampled rate instead
    // of retiring the baseline on every request.
    assert_eq!(engine.stats_snapshot().upload_bps, active.upload_bps);

    // Once the window has elapsed without new bytes the same pull path must
    // publish zero rather than repeating the last non-zero rate.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let idle = engine.stats_snapshot();
    assert_eq!(idle.upload_bps, 0);
    assert_eq!(idle.download_bps, 0);
    assert_eq!(idle.bytes_up, 4096);
    assert_eq!(idle.bytes_down, 0);
}
