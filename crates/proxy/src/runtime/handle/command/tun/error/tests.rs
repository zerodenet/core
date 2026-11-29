use super::super::{map_tun_start_error, TUN_PRIVILEGE_MESSAGE};
use super::*;
use std::{fmt, num::NonZeroUsize};
use tokio::time::{Duration, Instant};
use zero_api::ApiErrorCode;
use zero_config::RuntimeConfig;
use zero_platform_tokio::contract::{
    lifecycle::{erase_lifecycle, CloseReport, ResourceLifecycle},
    CloseReason, Stage,
};

fn map(source: impl Error + Send + Sync + 'static) -> ApiErrorCode {
    map_tun_start_error(io::Error::other(source).into()).code
}
fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "original OS permission diagnostic",
    )
}
fn retained(source: impl Error + Send + Sync + 'static) -> RetainedError {
    Arc::new(ChannelError::new(Stage::Prepare, Reason::Io, Impact::Component).with_source(source))
        .into()
}

#[test]
fn original_io_survives_retained_arc_box_and_transparent_engine_wrappers() {
    assert_eq!(
        map(Box::new(Arc::new(retained(Arc::new(denied()))))),
        ApiErrorCode::InsufficientOsPrivilege
    );
    assert_eq!(
        map(Arc::new(Box::new(EngineError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "original invalid interface address",
        ))))),
        ApiErrorCode::InvalidArgument
    );
    assert_eq!(
        map(Box::new(
            ChannelError::new(Stage::Prepare, Reason::Io, Impact::Component)
                .with_source(Box::new(denied()))
        )),
        ApiErrorCode::InsufficientOsPrivilege
    );
}

#[test]
fn host_timeout_and_conflicting_io_kinds_cannot_be_permission_errors() {
    let host = ChannelError::new(Stage::Prepare, Reason::Io, Impact::Host).with_source(denied());
    assert_eq!(
        map(io::Error::new(
            io::ErrorKind::PermissionDenied,
            Box::new(Arc::new(host))
        )),
        ApiErrorCode::Internal
    );
    assert_eq!(
        map(retained(io::Error::new(
            io::ErrorKind::TimedOut,
            "real prepare deadline expired"
        ))),
        ApiErrorCode::Internal
    );
    assert_eq!(
        map(
            ChannelError::new(Stage::Prepare, Reason::Timeout, Impact::Component)
                .with_source(denied())
        ),
        ApiErrorCode::Internal
    );
    assert_eq!(
        map(io::Error::new(
            io::ErrorKind::PermissionDenied,
            io::Error::new(io::ErrorKind::InvalidInput, "conflicting original kind")
        )),
        ApiErrorCode::Internal
    );
}

#[test]
fn all_actual_controller_cause_branches_must_agree_within_one_shared_budget() {
    use zero_core::component::{ComponentId, ComponentInstanceId, ResourceGeneration};
    let graph = |branches| {
        zero_runtime::component::catalog::supervision::testing::retained_failure_graph(
            ComponentInstanceId {
                component: ComponentId(7),
                generation: ResourceGeneration(3),
            },
            branches,
        )
    };
    assert_eq!(
        map(graph(vec![retained(denied()), retained(denied())])),
        ApiErrorCode::InsufficientOsPrivilege
    );
    assert_eq!(
        map(graph(vec![
            retained(denied()),
            retained(io::Error::new(
                io::ErrorKind::InvalidInput,
                "second branch invalid input"
            ))
        ])),
        ApiErrorCode::Internal
    );
    assert_eq!(
        map(graph(vec![
            retained(denied()),
            retained(io::Error::new(
                io::ErrorKind::TimedOut,
                "second branch timed out"
            ))
        ])),
        ApiErrorCode::Internal
    );
    assert_eq!(
        map(graph(vec![
            retained(denied()),
            retained(ChannelError::new(Stage::Prepare, Reason::Io, Impact::Host))
        ])),
        ApiErrorCode::Internal
    );
    assert_eq!(
        map(graph(vec![
            retained(denied()),
            retained(io::Error::other(
                "second branch has no authoritative classification"
            ))
        ])),
        ApiErrorCode::Internal
    );
    assert_eq!(
        map(graph((0..80).map(|_| retained(denied())).collect())),
        ApiErrorCode::Internal
    );
}

#[derive(Debug)]
struct Cycle;
impl fmt::Display for Cycle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("cyclic source")
    }
}
impl Error for Cycle {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self)
    }
}
#[derive(Debug)]
struct Link(Box<dyn Error + Send + Sync>);
impl fmt::Display for Link {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("original cause link")
    }
}
impl Error for Link {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.0.as_ref())
    }
}

#[test]
fn cyclic_or_exhausted_cause_graphs_fail_closed_even_after_permission_kind() {
    assert_eq!(
        map(io::Error::new(io::ErrorKind::PermissionDenied, Cycle)),
        ApiErrorCode::Internal
    );
    let mut source: Box<dyn Error + Send + Sync> = Box::new(denied());
    for _ in 0..80 {
        source = Box::new(Link(source));
    }
    assert_eq!(
        map(io::Error::new(io::ErrorKind::PermissionDenied, source)),
        ApiErrorCode::Internal
    );
}

struct FailedStart {
    source: Arc<io::Error>,
}
impl ResourceLifecycle for FailedStart {
    async fn start(&mut self, _: Instant) -> Result<(), ChannelError> {
        Err(
            ChannelError::new(Stage::Prepare, Reason::Io, Impact::Component)
                .with_source(self.source.clone()),
        )
    }
    fn revoke(&self, _: CloseReason) {}
    async fn shutdown(&mut self, _: Instant) -> Result<CloseReport, ChannelError> {
        // This control-only failing resource never acquired native I/O.
        Ok(CloseReport::default())
    }
}

#[tokio::test]
async fn original_source_start_failure_keeps_os_kind_through_owner_observation_to_tun_api() {
    for (kind, expected) in [
        (
            io::ErrorKind::PermissionDenied,
            ApiErrorCode::InsufficientOsPrivilege,
        ),
        (io::ErrorKind::InvalidInput, ApiErrorCode::InvalidArgument),
        (io::ErrorKind::TimedOut, ApiErrorCode::Internal),
    ] {
        let proxy = crate::runtime::Proxy::new(
            RuntimeConfig::parse(
                r#"{
            "inbounds":[{"tag":"source","listen":{"address":"127.0.0.1","port":0},
                "udp":{"enabled":false},
                "protocol":{"type":"direct","target":"127.0.0.1","port":9}}],
            "route":{"final":{"type":"direct"}}
        }"#,
            )
            .unwrap(),
        )
        .unwrap();
        let config = proxy.engine().config();
        let prepared = proxy
            .protocols
            .prepare_inbound_bind(config.inbounds[0].clone(), None)
            .unwrap()
            .unwrap();
        let (stop, _) = tokio::sync::watch::channel(false);
        let mut lease = proxy
            .inbound_owners
            .reserve_listener(
                "source",
                &config,
                &proxy.protocols,
                prepared,
                stop,
                NonZeroUsize::new(1).unwrap(),
            )
            .unwrap();
        let original = Arc::new(io::Error::new(kind, "original resource start failure"));
        lease
            .register_resource(erase_lifecycle(FailedStart {
                source: original.clone(),
            }))
            .unwrap();
        lease.bind_native().unwrap();
        let (definition, native, installed) = lease.finish().unwrap().promote_definition().unwrap();
        drop(definition);
        let owner = installed.owner();
        owner
            .spawn_driver(async move {
                let _native = native;
                panic!("failed real resource start must not enter Source work");
            })
            .unwrap();
        owner.seal_listener_installation();
        let observed = owner.observe_driver().await.unwrap_err();
        // The same production observer kind probe must also terminate before
        // API classification gets a chance to reject a foreign cyclic source.
        let cyclic = owner.observer_error(io::Error::other(Cycle).into());
        assert_eq!(map_tun_start_error(cyclic).code, ApiErrorCode::Internal);
        let observed = owner.observer_error(observed);
        assert_eq!(
            crate::runtime::inbound_owners::observed_failure_identity(&observed),
            Some(owner.identity())
        );
        // Verify the actual retained original allocation before handing ownership
        // to the API mapper; no synthetic observed marker or substitute owner.
        let mut cursor: &(dyn Error + 'static) = &observed;
        let mut found = false;
        for _ in 0..64 {
            if let Some(source) = cursor.downcast_ref::<Arc<io::Error>>() {
                if Arc::ptr_eq(source, &original) {
                    found = true;
                    break;
                }
            }
            if let Some(node) = original_node(cursor) {
                cursor = node;
                continue;
            }
            let next = cursor
                .downcast_ref::<io::Error>()
                .and_then(io::Error::get_ref)
                .map(|node| node as &(dyn Error + 'static))
                .or_else(|| cursor.source());
            match next {
                Some(node) => cursor = node,
                None => break,
            }
        }
        assert!(
            found,
            "actual Source error still contains the original OS allocation"
        );
        let api = map_tun_start_error(observed);
        assert_eq!(api.code, expected);
        if kind == io::ErrorKind::PermissionDenied {
            assert_eq!(api.message, TUN_PRIVILEGE_MESSAGE);
            assert!(api.cause.is_some());
        }
        let receipt = proxy
            .inbound_owners
            .confirm_shutdown("source", Instant::now() + Duration::from_secs(2))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(receipt.terminal().joined_tasks(), 1);
        assert_eq!(receipt.terminal().closed_io_receipts(), 1);
        let _reported = proxy
            .inbound_owners
            .release_closed_reported(receipt, |_| Ok(()))
            .unwrap_err();
        assert!(proxy.inbound_owners.owner("source").is_none());
    }
}
