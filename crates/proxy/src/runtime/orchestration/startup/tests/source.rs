//! The retained native TCP Source substitutes only the actual runtime TUN.
use super::*;
use std::{
    future::{poll_fn, Future},
    num::NonZeroUsize,
    sync::{atomic::AtomicBool, Weak},
};
use tokio::{
    net::TcpStream,
    sync::{oneshot, Mutex},
};

// The socket pair is retained by the test, not acquired from this lifecycle.
// This borrowed-I/O suspension probe owns no original native close authority;
// the Source's separately registered actual TCP listener supplies that receipt.
struct BorrowedPrepareRead {
    input: Weak<Mutex<TcpStream>>,
    entered: Option<oneshot::Sender<Duration>>,
    stopped: Arc<AtomicBool>,
    nested_host: bool,
}
impl ResourceLifecycle for BorrowedPrepareRead {
    async fn start(&mut self, deadline: Instant) -> Result<(), ChannelError> {
        let input = self
            .input
            .upgrade()
            .expect("the external probe owner remains retained");
        let mut input = input.lock().await;
        let remaining = deadline.saturating_duration_since(Instant::now());
        let read = input.read_u8();
        tokio::pin!(read);
        let pending = poll_fn(|cx| {
            let result = read.as_mut().poll(cx);
            if result.is_pending() {
                if let Some(entered) = self.entered.take() {
                    let _ = entered.send(remaining);
                }
            }
            result
        });
        match tokio::time::timeout_at(deadline, pending).await {
            Err(source) => {
                let failure = ChannelError::new(Stage::Prepare, Reason::Timeout, Impact::Component);
                Err(if self.nested_host {
                    failure.with_source(
                        ChannelError::new(Stage::Prepare, Reason::Io, Impact::Host)
                            .with_source(source),
                    )
                } else {
                    failure.with_source(source)
                })
            }
            Ok(result) => {
                result.unwrap();
                panic!("peer must not write during the actual pending preparation read")
            }
        }
    }
    fn revoke(&self, _: CloseReason) {}
    async fn shutdown(&mut self, _: Instant) -> Result<CloseReport, ChannelError> {
        self.stopped.store(true, Ordering::SeqCst);
        Ok(CloseReport::default())
    }
}

pub(super) async fn source_prepare_failure(
    proxy: &Proxy,
    config: Arc<RuntimeConfig>,
    nested_host: bool,
) -> EngineError {
    let endpoint = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (client, peer) = tokio::join!(
        TcpStream::connect(endpoint.local_addr().unwrap()),
        endpoint.accept()
    );
    let input = Arc::new(Mutex::new(client.unwrap()));
    let (_peer, _) = peer.unwrap();
    // This declares only the real TCP stand-in, never an ordinary inbound of
    // the cold candidate. The callback is replacing its actual runtime TUN.
    let source_config = Arc::new(
        RuntimeConfig::parse(
            r#"{
            "inbounds":[{"tag":"faulting-source","listen":{"address":"127.0.0.1","port":0},
              "udp":{"enabled":false},"protocol":{"type":"direct","target":"127.0.0.1","port":9}}],
            "outbounds":[{"tag":"independent","protocol":{"type":"direct"}}],
            "route":{"final":{"type":"direct"}}
        }"#,
        )
        .unwrap(),
    );
    let inbound = source_config.inbounds[0].clone();
    assert_eq!(inbound.tag, config.runtime.tun.as_ref().unwrap().tag);
    assert!(config.inbounds.is_empty());
    let prepared = proxy
        .protocols
        .prepare_inbound_bind(inbound, None)
        .unwrap()
        .unwrap();
    let (shutdown, _) = tokio::sync::watch::channel(false);
    let mut lease = proxy
        .inbound_owners
        .reserve_unconfigured_listener(
            "faulting-source",
            &config,
            &proxy.protocols,
            prepared,
            shutdown,
            NonZeroUsize::new(1).unwrap(),
        )
        .unwrap();
    lease.bind_tcp().unwrap();
    let stopped = Arc::new(AtomicBool::new(false));
    let (entered, pending) = oneshot::channel();
    lease
        .register_resource(erase_lifecycle(BorrowedPrepareRead {
            input: Arc::downgrade(&input),
            entered: Some(entered),
            stopped: stopped.clone(),
            nested_host,
        }))
        .unwrap();
    let owner = lease.owner();
    let (operation, native, _installed) = lease.finish().unwrap().promote_native().unwrap();
    drop(operation);
    tokio::time::pause();
    owner
        .spawn_driver(async move {
            let _view = native;
            panic!("failed Prepare must never enter Source work")
        })
        .unwrap();
    owner.seal_listener_installation();
    assert_eq!(pending.await.unwrap(), Duration::from_secs(5));
    tokio::time::advance(Duration::from_secs(5)).await;
    let failure = owner.observe_driver().await.unwrap_err();
    tokio::time::resume();
    assert!(stopped.load(Ordering::SeqCst));
    assert!(Arc::ptr_eq(
        &owner,
        &proxy.inbound_owners.owner("faulting-source").unwrap()
    ));
    // Dropping the external probe endpoints is not a Source native-close ACK.
    drop(input);
    owner.observer_error(failure)
}
