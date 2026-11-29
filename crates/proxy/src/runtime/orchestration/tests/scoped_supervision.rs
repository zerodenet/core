//! Real Source exits traverse the running select loop, not only its helpers.
use super::super::{lifecycle::run_loop, state::OrchestrationState, supervision};
use crate::runtime::Proxy;
use std::sync::Arc;
use tokio::{
    sync::oneshot,
    time::{timeout, Duration},
};
use zero_engine::EngineError;
use zero_platform_tokio::contract::{ChannelError, Impact, Reason, Stage};

fn proxy() -> Proxy {
    Proxy::new(zero_config::RuntimeConfig::parse(
        r#"{"outbounds":[{"tag":"independent","protocol":{"type":"direct"}}],"route":{"final":{"type":"direct"}}}"#
    ).unwrap()).unwrap()
}

#[tokio::test]
async fn unattributed_tun_and_nested_host_faults_remain_fatal() {
    use zero_core::component::{ComponentId, ComponentInstanceId, ResourceGeneration};
    let proxy = proxy();
    let instance = ComponentInstanceId {
        component: ComponentId(999_999),
        generation: ResourceGeneration(77),
    };
    let original = Arc::new(EngineError::Io(std::io::Error::other(ChannelError::new(
        Stage::Close,
        Reason::Io,
        Impact::Host,
    ))));
    let error = supervision::configured_tun_failure(
        &proxy,
        Ok(crate::inbound::tun::completion::ConfiguredTunFailure {
            instance,
            source: original,
        }),
    )
    .unwrap_err();
    assert!(format!("{error:?}").contains("Host"));
    assert!(supervision::listener_failure(&proxy, EngineError::NoInbounds).is_err());
}

#[cfg(feature = "managed-stream-runtime")]
#[tokio::test]
async fn original_source_fault_leaves_loop_and_independent_real_network_service_running() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    let proxy = proxy();
    let mut state = OrchestrationState::new(&proxy).await.unwrap();
    let installed = proxy
        .inbound_owners
        .install_listener(
            "faulting-source",
            &proxy.protocols,
            1,
            state.shutdown_tx.clone(),
        )
        .unwrap();
    let owner = installed.owner();
    let original = Arc::new(ChannelError::new(
        Stage::Receive,
        Reason::Io,
        Impact::Component,
    ));
    let (fail, failing) = oneshot::channel();
    owner
        .spawn_driver({
            let original = original.clone();
            async move {
                failing.await.unwrap();
                Err(std::io::Error::other(original).into())
            }
        })
        .unwrap();
    owner.seal_listener_installation();
    state.listeners.spawn({
        let owner = owner.clone();
        async move {
            owner
                .observe_listener()
                .await
                .map_err(|error| owner.observer_error(error))
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = async move {
        let (mut io, _) = listener.accept().await.unwrap();
        let mut request = [0; 1024];
        assert!(io.read(&mut request).await.unwrap() > 0);
        io.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    };
    let (stop, stopped) = oneshot::channel();
    let exercise = async {
        fail.send(()).unwrap();
        owner.task_access().cancellation().cancelled().await;
        // This still uses the original published component roles and actual TCP
        // I/O after the failed Source main, rather than a second runtime host.
        let url = format!("http://{address}/still-running");
        let (probe, ()) = tokio::join!(proxy.probe_outbound_single("independent", &url), server,);
        probe.unwrap();
        assert!(
            crate::runtime::inbound_owners::consume_reported_error(
                &owner.observer_error(std::io::Error::other(original.clone()).into())
            ),
            "the running production loop must have consumed this original Source notification"
        );
        let control = proxy.host.control_budget();
        let _request = control
            .reserve(zero_runtime::configuration::ControlCharge::RequestBytes(32))
            .expect("the original root control admission must remain open after Source isolation");
        let _command = control
            .reserve(zero_runtime::configuration::ControlCharge::PendingCommand)
            .expect("the same Host must still admit control commands");
        assert!(Arc::ptr_eq(
            &proxy.inbound_owners.owner("faulting-source").unwrap(),
            &owner
        ));
        stop.send(()).unwrap();
    };
    let work = async {
        let running = run_loop(&proxy, &mut state, async {
            stopped.await.unwrap();
        });
        tokio::pin!(running);
        tokio::select! {
            result = &mut running => panic!("component fault ended orchestration: {result:?}"),
            () = exercise => {}
        }
        running.await
    };
    let result = timeout(
        Duration::from_secs(5),
        proxy.protocols.drive_component_supervision(work),
    )
    .await
    .expect("isolated failure must not busy-loop or close independent service");
    assert!(
        result.is_ok(),
        "explicit stop should end the original loop: {result:?}"
    );
    // Faults remain charged to their original owner; explicit cleanup is not
    // falsely reported as success just because supervision handled a message.
    assert!(state.finish(&proxy, result).await.is_err());
}
