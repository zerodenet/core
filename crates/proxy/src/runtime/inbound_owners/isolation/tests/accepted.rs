//! Fault fencing while the original Direct accepted consumer is genuinely live.
use super::*;
use std::{future::Future, task::Poll};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use zero_platform_tokio::contract::scope::TaskClass;

fn retains_original_source(
    mut error: &(dyn std::error::Error + 'static),
    original: &Arc<zero_platform_tokio::contract::ChannelError>,
) -> bool {
    for _ in 0..64 {
        // Scope SharedFailure exposes &ChannelError from the same live Arc, not &Arc.
        if error
            .downcast_ref::<zero_platform_tokio::contract::ChannelError>()
            .is_some_and(|source| std::ptr::eq(source, original.as_ref()))
        {
            return true;
        }
        if let Some(source) =
            error.downcast_ref::<Arc<zero_platform_tokio::contract::ChannelError>>()
        {
            if Arc::ptr_eq(source, original) {
                return true;
            }
            error = source.as_ref();
            continue;
        }
        error = if let Some(zero_engine::EngineError::Io(io)) =
            error.downcast_ref::<zero_engine::EngineError>()
        {
            io
        } else if let Some(io) = error.downcast_ref::<std::io::Error>() {
            let Some(source) = io.get_ref() else {
                return false;
            };
            source
        } else {
            let Some(source) = error.source() else {
                return false;
            };
            source
        };
    }
    false
}

#[tokio::test]
async fn faulted_plain_source_requires_real_accepted_join_and_native_close_after_cancellation() {
    tokio::time::timeout(Duration::from_secs(8), async {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = zero_config::RuntimeConfig::parse(&format!(
            r#"{{
            "inbounds":[{{"tag":"first","listen":{{"address":"127.0.0.1","port":0}},
                "udp":{{"enabled":false}},"protocol":{{"type":"direct",
                "target":"127.0.0.1","port":{}}}}}],
            "route":{{"final":{{"type":"direct"}}}}
        }}"#,
            target.local_addr().unwrap().port()
        ))
        .unwrap();
        let proxy = crate::runtime::Proxy::new(config).unwrap();
        let config = proxy.engine().config();
        proxy
            .protocols
            .start_components(config.clone(), Instant::now() + Duration::from_secs(2))
            .await
            .unwrap();
        proxy
            .protocols
            .commit_components(&config, || Ok(()))
            .unwrap();
        let direct = proxy
            .tcp_runtime_services()
            .components
            .as_ref()
            .unwrap()
            .direct(None)
            .unwrap()
            .original_carrier_owner(0)
            .unwrap();
        let prepared = proxy
            .protocols
            .prepare_inbound_bind(config.inbounds[0].clone(), None)
            .unwrap()
            .unwrap();
        let (shutdown, _) = watch::channel(false);
        let mut lease = proxy
            .inbound_owners
            .reserve_listener(
                "first",
                &config,
                &proxy.protocols,
                prepared,
                shutdown.clone(),
                NonZeroUsize::new(1).unwrap(),
            )
            .unwrap();
        let native_context = lease.context();
        lease.bind_tcp().unwrap();
        let (recipe, listener, installed) =
            super::super::super::bind::tests::promote_tcp(lease.finish().unwrap());
        let owner = installed.owner();
        let scope = owner
            .accepted_registrar()
            .downgrade()
            .retirement_observation()
            .unwrap();
        let address = listener.local_addr().unwrap();
        let limit = match recipe.spec().resources[0] {
            zero_platform_tokio::contract::component::ResourceDeclaration::TcpListener {
                accepted: Some(limits),
                ..
            } => limits.max_sockets,
            _ => panic!("actual accepted declaration"),
        };
        let (source, _) = installed
            .build_inbound(recipe, NativeListenerView::Tcp(listener), None)
            .unwrap();
        let runtime = crate::runtime::route_runtime::InboundListenerRuntime::new(
            crate::runtime::route_runtime::SharedIngressRuntimeServices::new(
                proxy.tcp_runtime_services(),
            ),
            "first".into(),
            Some(owner.task_access()),
        )
        .with_inbound_instance(owner.identity());
        owner
            .spawn_driver(crate::runtime::inbound_operation::source::run(
                source,
                runtime,
                shutdown.subscribe(),
                limit,
                "direct",
            ))
            .unwrap();
        owner.seal_listener_installation();
        let first = fault();
        let exercise = async {
            let mut client = TcpStream::connect(address).await.unwrap();
            client.write_all(b"x").await.unwrap();
            let (mut peer, _) = target.accept().await.unwrap();
            let mut wire = [0];
            peer.read_exact(&mut wire).await.unwrap();
            assert_eq!(&wire, b"x");
            {
                let read = client.read(&mut wire);
                tokio::pin!(read);
                std::future::poll_fn(|cx| {
                    assert!(read.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                })
                .await;
            }
            // The original driver and accepted relay remain pending. The only
            // completed accepted child is the real local-process metadata job,
            // registered by LocalProcessLookup::register via
            // spawn_blocking_tracked(Auxiliary) in this same Source Scope.
            let metadata_join = owner.wait_accepted_join_for_test().await;
            assert_eq!(metadata_join.class(), TaskClass::Auxiliary);
            assert!(metadata_join.registration_released());
            assert!(metadata_join.result().is_ok());
            let active = direct.observe().unwrap();
            let outbound = active
                .slots()
                .iter()
                .find(|original| original.physical_view_live())
                .expect("original accepted Direct connection remains live")
                .original()
                .clone();
            assert!(outbound.closed().is_none());
            assert!(!scope.is_drained());
            assert!(proxy
                .inbound_owners
                .isolate_source_failure(owner.identity(), first.clone()));
            assert!(
                owner.task_access().cancellation().is_cancelled(),
                "a plain handler belongs to this Source Scope, not a cross-component accepted loan"
            );
            let denied = match native_context.listen_tcp() {
                Ok(_) => panic!("faulted native grant admitted another bind before accepted drain"),
                Err(error) => error,
            };
            assert!(super::super::super::preparing::preparation_stopped(&denied));
            assert!(owner.terminal().is_none());
            assert!(
                outbound.closed().is_none(),
                "admission fencing cannot invent native closure"
            );
            (client, peer, outbound, metadata_join)
        };
        let (observed, (mut client, peer, outbound, metadata_join)) = proxy
            .protocols
            .drive_component_supervision(async { tokio::join!(owner.observe_driver(), exercise) })
            .await;
        let observed = observed.unwrap_err();
        let receipt = proxy
            .protocols
            .drive_component_supervision(
                proxy
                    .inbound_owners
                    .confirm_shutdown("first", Instant::now() + Duration::from_secs(2)),
            )
            .await
            .unwrap()
            .unwrap();
        eprintln!(
            "original (driver, report exits)={:?}, joined={}, closed={}, metadata id={:?}, class={:?}, registration_released={}, accepted join={:?}",
            owner.original_task_exits_for_test(),
            receipt.terminal().joined_tasks(),
            receipt.terminal().closed_io_receipts(),
            metadata_join.id(),
            metadata_join.class(),
            metadata_join.registration_released(),
            owner.accepted_join_for_test().as_ref().map(|joined| (
                joined.id(),
                joined.class(),
                joined.registration_released()
            ))
        );
        assert_eq!(receipt.terminal().identity(), owner.identity());
        assert!(std::ptr::eq(
            receipt.terminal().failure().unwrap().as_ref(),
            first.as_ref()
        ));
        assert!(scope.is_drained());
        let accepted_join = owner
            .accepted_join_for_test()
            .expect("the original accepted Scope join receipt");
        assert_eq!(accepted_join.class(), TaskClass::Auxiliary);
        assert!(accepted_join.registration_released());
        let (driver, exited) = owner.original_task_exits_for_test();
        assert_eq!(exited, vec![driver]);
        assert_ne!(metadata_join.id(), driver);
        assert_ne!(accepted_join.id(), driver);
        assert_ne!(metadata_join.id(), accepted_join.id());
        assert!(scope.scope_identity().matches(owner.accepted_registrar()));
        // Exactly the original Source driver, accepted relay, and metadata
        // spawn_blocking_tracked child whose receipt was retained before fault.
        assert_eq!(
            receipt.terminal().joined_tasks(),
            3,
            "original driver={driver:?}, report exits={exited:?}, accepted id={:?}, class={:?}, registration_released={}, native receipt count={}",
            accepted_join.id(),
            accepted_join.class(),
            accepted_join.registration_released(),
            receipt.terminal().closed_io_receipts()
        );
        assert_eq!(receipt.terminal().closed_io_receipts(), 2);
        let closed = outbound
            .closed()
            .expect("the actual original accepted native close receipt");
        assert!(outbound.matches_closed(&closed) && closed.had_native_acquisition());
        assert!(retains_original_source(&observed, &first));
        proxy
            .inbound_owners
            .release_closed(receipt, |_| Ok(()))
            .unwrap();
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        drop((client, peer, target));
        proxy
            .protocols
            .shutdown_components(Instant::now() + Duration::from_secs(2))
            .await
            .unwrap();
    })
    .await
    .expect("real accepted pending-I/O / original close regression timed out");
}
