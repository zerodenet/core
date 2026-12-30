//! Exercise the real device scheduler without crypto or a host network socket.
use super::super::SharedRawIpDevice;
use crate::runtime::raw_ip::{RawIpAction, RawIpTunnel, RawIpWireCarrier};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::sync::{mpsc, Mutex};
use zero_engine::EngineError;

struct Carrier(Mutex<mpsc::Receiver<u8>>);
#[async_trait::async_trait]
impl RawIpWireCarrier for Carrier {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, Option<SocketAddr>)> {
        buf[0] = self
            .0
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
        Ok((1, None))
    }
    async fn send(&self, _: &[u8], _: SocketAddr) -> io::Result<()> {
        Ok(())
    }
}
struct Tunnel {
    enabled: Arc<AtomicBool>,
    ticks: Arc<AtomicUsize>,
    precise: Option<Duration>,
    next: Option<tokio::time::Instant>,
}
impl RawIpTunnel for Tunnel {
    fn initiate_handshake(&mut self) -> Result<Vec<RawIpAction>, EngineError> {
        Ok(Vec::new())
    }
    fn send_ip_packet(&mut self, _: &[u8]) -> Result<Vec<RawIpAction>, EngineError> {
        self.enabled.store(true, Ordering::Relaxed);
        self.next = self
            .precise
            .map(|delay| tokio::time::Instant::now() + delay);
        Ok(Vec::new())
    }
    fn receive_datagram(
        &mut self,
        _: Option<SocketAddr>,
        datagram: &[u8],
    ) -> Result<Vec<RawIpAction>, EngineError> {
        self.enabled.store(datagram[0] != 0, Ordering::Relaxed);
        self.next = self
            .precise
            .map(|delay| tokio::time::Instant::now() + delay);
        Ok(Vec::new())
    }
    fn tick(&mut self) -> Result<Vec<RawIpAction>, EngineError> {
        self.ticks.fetch_add(1, Ordering::Relaxed);
        self.next = self
            .precise
            .map(|delay| tokio::time::Instant::now() + delay);
        Ok(Vec::new())
    }
    fn timer_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }
    fn allows_source(&self, _: IpAddr) -> bool {
        true
    }
    fn timer_schedule(&self) -> crate::runtime::raw_ip::timer::TimerSchedule {
        use crate::runtime::raw_ip::timer::TimerSchedule;
        if !self.timer_enabled() {
            TimerSchedule::Parked
        } else if let Some(next) = self.next {
            TimerSchedule::After(next.saturating_duration_since(tokio::time::Instant::now()))
        } else {
            TimerSchedule::Polling
        }
    }
}
async fn settle() {
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
}
#[tokio::test(start_paused = true)]
async fn parked_protocol_timer_revives_on_receive_and_send_without_catch_up_bursts() {
    let enabled = Arc::new(AtomicBool::new(false));
    let ticks = Arc::new(AtomicUsize::new(0));
    let (wire, received) = mpsc::channel(2);
    let local: IpAddr = "10.0.0.1".parse().unwrap();
    let device = SharedRawIpDevice::start_with_carrier(
        vec![local],
        1420,
        "192.0.2.1:51820".parse().unwrap(),
        Arc::new(Carrier(Mutex::new(received))),
        Box::new(Tunnel {
            enabled: enabled.clone(),
            ticks: ticks.clone(),
            precise: None,
            next: None,
        }),
    )
    .unwrap();
    device.wait_ready().await.unwrap();
    tokio::time::advance(Duration::from_secs(60)).await;
    settle().await;
    assert_eq!(ticks.load(Ordering::Relaxed), 0);
    wire.send(1).await.unwrap();
    settle().await;
    assert_eq!(ticks.load(Ordering::Relaxed), 0);
    tokio::time::advance(Duration::from_millis(249)).await;
    settle().await;
    assert_eq!(ticks.load(Ordering::Relaxed), 0);
    tokio::time::advance(Duration::from_millis(1)).await;
    settle().await;
    assert_eq!(ticks.load(Ordering::Relaxed), 1);
    wire.send(0).await.unwrap();
    settle().await;
    let count = ticks.load(Ordering::Relaxed);
    tokio::time::advance(Duration::from_secs(60)).await;
    settle().await;
    assert_eq!(ticks.load(Ordering::Relaxed), count);
    let socket = device.bind_udp(local).unwrap();
    socket
        .send_to(
            b"revive",
            zero_stack::packet::Endpoint {
                ip: "10.0.0.2".parse().unwrap(),
                port: 53,
            },
        )
        .await
        .unwrap();
    settle().await;
    assert!(enabled.load(Ordering::Relaxed));
    assert_eq!(ticks.load(Ordering::Relaxed), count);
    tokio::time::advance(Duration::from_millis(250)).await;
    settle().await;
    assert_eq!(ticks.load(Ordering::Relaxed), count + 1);
    device.close_now();
}

#[tokio::test(start_paused = true)]
async fn standalone_device_uses_owner_deadline_without_rounding_to_polling_interval() {
    let enabled = Arc::new(AtomicBool::new(false));
    let ticks = Arc::new(AtomicUsize::new(0));
    let (wire, received) = mpsc::channel(2);
    let device = SharedRawIpDevice::start_with_carrier(
        vec!["10.0.0.1".parse().unwrap()],
        1420,
        "192.0.2.1:51820".parse().unwrap(),
        Arc::new(Carrier(Mutex::new(received))),
        Box::new(Tunnel {
            enabled,
            ticks: ticks.clone(),
            precise: Some(Duration::from_millis(37)),
            next: None,
        }),
    )
    .unwrap();
    device.wait_ready().await.unwrap();
    tokio::time::advance(Duration::from_secs(60)).await;
    settle().await;
    assert_eq!(ticks.load(Ordering::Relaxed), 0);
    wire.send(1).await.unwrap();
    settle().await;
    tokio::time::advance(Duration::from_millis(36)).await;
    settle().await;
    assert_eq!(ticks.load(Ordering::Relaxed), 0);
    tokio::time::advance(Duration::from_millis(1)).await;
    settle().await;
    assert_eq!(ticks.load(Ordering::Relaxed), 1);
    wire.send(0).await.unwrap();
    settle().await;
    tokio::time::advance(Duration::from_secs(60)).await;
    settle().await;
    assert_eq!(ticks.load(Ordering::Relaxed), 1);
    device.close_now();
    settle().await;
    assert!(device.is_closed());
}

#[tokio::test]
async fn standalone_same_phase_traffic_first_exhaustion_emits_degraded_and_recovers_once() {
    use crate::runtime::raw_ip::{timer::PeerTimerSnapshot, RawIpStackOptions, RawIpTraffic};
    use std::sync::Mutex as StdMutex;
    use zero_api::{EventFilter, EventSource, OutboundDeviceHealthState, OutboundDeviceTimerPhase};

    struct ScriptedTunnel {
        snapshot: Arc<StdMutex<PeerTimerSnapshot>>,
        handshake_age: Arc<StdMutex<Option<Duration>>>,
        keepalive_age: Arc<StdMutex<Option<Duration>>>,
    }
    impl RawIpTunnel for ScriptedTunnel {
        fn initiate_handshake(&mut self) -> Result<Vec<RawIpAction>, EngineError> {
            Ok(vec![RawIpAction::SendNetwork(vec![1; 148].into())])
        }
        fn send_ip_packet(&mut self, _: &[u8]) -> Result<Vec<RawIpAction>, EngineError> {
            Ok(vec![RawIpAction::SendNetwork(vec![1; 148].into())])
        }
        fn receive_datagram(
            &mut self,
            _: Option<SocketAddr>,
            _: &[u8],
        ) -> Result<Vec<RawIpAction>, EngineError> {
            Ok(Vec::new())
        }
        fn receive_datagram_with_authentication(
            &mut self,
            _: Option<SocketAddr>,
            datagram: &[u8],
        ) -> Result<(Vec<RawIpAction>, bool), EngineError> {
            Ok((Vec::new(), datagram[0] != 0))
        }
        fn tick(&mut self) -> Result<Vec<RawIpAction>, EngineError> {
            Ok(Vec::new())
        }
        fn timer_schedule(&self) -> crate::runtime::raw_ip::timer::TimerSchedule {
            crate::runtime::raw_ip::timer::TimerSchedule::Parked
        }
        fn allows_source(&self, _: IpAddr) -> bool {
            true
        }
        fn time_since_last_handshake(&self) -> Option<Duration> {
            *self.handshake_age.lock().unwrap()
        }
        fn time_since_last_authenticated_keepalive(&self) -> Option<Duration> {
            *self.keepalive_age.lock().unwrap()
        }
        fn timer_snapshot(&self) -> Option<PeerTimerSnapshot> {
            Some(*self.snapshot.lock().unwrap())
        }
    }

    for warm in [false, true] {
        let engine = zero_engine::Engine::new(
            zero_config::RuntimeConfig::parse(r#"{"route":{"final":{"type":"direct"}}}"#).unwrap(),
        )
        .unwrap();
        let handle = zero_engine::EngineHandle::new(engine.clone());
        let events = handle
            .subscribe(EventFilter {
                event_types: vec![zero_api::event_type::ENDPOINT_STATE_CHANGED.to_owned()],
                ..Default::default()
            })
            .unwrap();
        async fn next_event(events: &zero_engine::EventSubscriber) -> zero_api::RawApiEvent {
            loop {
                if let Some(ev) = events.try_recv() {
                    if ev.event_type == zero_api::event_type::ENDPOINT_STATE_CHANGED {
                        return ev;
                    }
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }

        let snapshot = Arc::new(StdMutex::new(PeerTimerSnapshot {
            phase: OutboundDeviceTimerPhase::Retrying,
            reason: if warm {
                "unanswered_outbound_data"
            } else {
                "outbound_demand"
            },
            consecutive_failed_rounds: 0,
            backoff_active: false,
            next_probe_in: None,
        }));
        let handshake_age = Arc::new(StdMutex::new(warm.then_some(Duration::from_secs(107))));
        let keepalive_age = Arc::new(StdMutex::new(warm.then_some(Duration::from_secs(106))));

        let (wire_tx, wire_rx) = mpsc::channel(8);
        let local: IpAddr = "10.0.0.1".parse().unwrap();
        let mut options = RawIpStackOptions::default();
        options.traffic = RawIpTraffic::default().with_transition(Some((
            "endpoint:wg".to_owned(),
            engine.endpoint_transition_reporter(),
        )));
        let device = SharedRawIpDevice::start_metered(
            vec![local],
            1420,
            "192.0.2.1:51820".parse().unwrap(),
            Arc::new(Carrier(Mutex::new(wire_rx))),
            Box::new(ScriptedTunnel {
                snapshot: snapshot.clone(),
                handshake_age: handshake_age.clone(),
                keepalive_age: keepalive_age.clone(),
            }),
            options,
        )
        .unwrap();
        device.wait_ready().await.unwrap();

        // First retry round (failures=0): never falsely degrades.
        let initial_state = device.health_snapshot("wg".to_owned(), 0).state;
        assert_eq!(
            initial_state,
            if warm {
                OutboundDeviceHealthState::Reachable
            } else {
                OutboundDeviceHealthState::AwaitingHandshake
            }
        );

        // Traffic-first exhaustion: same-phase Retrying -> Retrying with failures=1.
        *snapshot.lock().unwrap() = PeerTimerSnapshot {
            phase: OutboundDeviceTimerPhase::Retrying,
            reason: "outbound_demand_revived",
            consecutive_failed_rounds: 1,
            backoff_active: false,
            next_probe_in: None,
        };
        let udp = device.bind_udp(local).unwrap();
        udp.send_to(
            b"trigger-exhaust",
            zero_stack::packet::Endpoint {
                ip: "10.0.0.2".parse().unwrap(),
                port: 53,
            },
        )
        .await
        .unwrap();

        let degraded_event = tokio::time::timeout(Duration::from_secs(2), next_event(&events))
            .await
            .expect("peer_degraded event must fire on same-phase Retrying exhaustion");
        assert_eq!(degraded_event.payload["reason"], "peer_degraded");
        assert_eq!(degraded_event.payload["health"], "degraded");
        assert_eq!(
            degraded_event.payload["detail"]["consecutive_failed_rounds"],
            1
        );
        assert_eq!(
            device.health_snapshot("wg".to_owned(), 0).state,
            OutboundDeviceHealthState::Degraded
        );

        // Subsequent retry while already degraded: deduplicated (no second peer_degraded).
        *snapshot.lock().unwrap() = PeerTimerSnapshot {
            phase: OutboundDeviceTimerPhase::Retrying,
            reason: "rekey_timeout_retry",
            consecutive_failed_rounds: 1,
            backoff_active: false,
            next_probe_in: None,
        };
        udp.send_to(
            b"still-retrying",
            zero_stack::packet::Endpoint {
                ip: "10.0.0.2".parse().unwrap(),
                port: 53,
            },
        )
        .await
        .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(80), next_event(&events))
                .await
                .is_err(),
            "repeated Retrying while degraded must not emit duplicate peer_degraded"
        );
        assert_eq!(
            device.health_snapshot("wg".to_owned(), 0).state,
            OutboundDeviceHealthState::Degraded
        );

        // Authenticated handshake response restores Active and emits peer_recovered once.
        *handshake_age.lock().unwrap() = Some(Duration::from_millis(5));
        *keepalive_age.lock().unwrap() = Some(Duration::from_millis(5));
        *snapshot.lock().unwrap() = PeerTimerSnapshot {
            phase: OutboundDeviceTimerPhase::Active,
            reason: "authenticated_handshake_response",
            consecutive_failed_rounds: 0,
            backoff_active: false,
            next_probe_in: None,
        };
        wire_tx.send(1).await.unwrap();
        let recovered_event = tokio::time::timeout(Duration::from_secs(2), next_event(&events))
            .await
            .expect("peer_recovered event must fire after authenticated recovery");
        assert_eq!(recovered_event.payload["reason"], "peer_recovered");
        assert_eq!(recovered_event.payload["health"], "healthy");
        assert_eq!(
            recovered_event.payload["detail"]["consecutive_failed_rounds"],
            0
        );
        assert_eq!(
            device.health_snapshot("wg".to_owned(), 0).state,
            OutboundDeviceHealthState::Reachable
        );

        // Repeated authenticated packet must not emit a duplicate peer_recovered.
        wire_tx.send(1).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(80), next_event(&events))
                .await
                .is_err(),
            "repeated authenticated observation must not duplicate peer_recovered"
        );

        drop(udp);
        device.close_now();
    }
}
