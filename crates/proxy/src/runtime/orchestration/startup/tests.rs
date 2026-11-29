//! Cold startup exercises the production candidate, Source driver and supervision.
use super::*;
mod source;
use source::source_prepare_failure;
use std::sync::{atomic::Ordering, Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::{Duration, Instant},
};
use zero_config::RuntimeConfig;
use zero_platform_tokio::contract::{
    lifecycle::{erase_lifecycle, CloseReport, ResourceLifecycle},
    ChannelError, CloseReason, Impact, Reason, Stage,
};

fn proxy(_source: bool) -> Proxy {
    #[cfg_attr(not(feature = "wireguard"), allow(unused_mut))]
    let mut config = RuntimeConfig::parse(
        r#"{
        "runtime":{"tun":{"tag":"faulting-source","addr":"10.66.0.1","auto_route":false,"dns_hijack":false}},
        "inbounds":[],
        "outbounds":[{"tag":"independent","protocol":{"type":"direct"}}],
        "route":{"final":{"type":"direct"}}
    }"#,
    )
    .unwrap();
    #[cfg(feature = "wireguard")]
    if _source {
        // Unlinked and without keepalive: build the real generation-bound WG
        // recipe, but do not request a peer handshake or create an OS TUN.
        config.outbounds.push(serde_json::from_value(serde_json::json!({
            "tag":"cold-wg", "protocol":{
                "type":"wireguard", "private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "addresses":["10.77.0.1/32"],
                "peers":[{"public_key":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                    "endpoint":"127.0.0.1:51820", "allowed_ips":["0.0.0.0/0"]}]
            }
        })).unwrap());
    }
    Proxy::new(config).unwrap()
}

// Read the original graph, including retained siblings, not opaque Debug output.
fn retains_nested_host(source: &(dyn std::error::Error + 'static), budget: &mut usize) -> bool {
    fn channel_node<'a>(source: &'a (dyn std::error::Error + 'static)) -> Option<&'a ChannelError> {
        macro_rules! original {
            ($($ty:ty),+ $(,)?) => {
                $(if let Some(original) = source.downcast_ref::<$ty>() {
                    return Some(original);
                })+
            };
        }
        original!(
            ChannelError,
            Arc<ChannelError>,
            Box<ChannelError>,
            Box<Arc<ChannelError>>,
            Arc<Box<ChannelError>>,
            Box<Box<ChannelError>>,
            Arc<Arc<ChannelError>>,
            zero_platform_tokio::contract::RetainedError,
            Box<zero_platform_tokio::contract::RetainedError>,
            Arc<zero_platform_tokio::contract::RetainedError>,
        );
        None
    }
    if *budget == 0 {
        return false;
    }
    *budget -= 1;
    let channel = channel_node(source);
    if channel.is_some_and(|source| {
        source.impact == Impact::Host
            && source.stage == Stage::Prepare
            && source.reason == Reason::Io
    }) {
        return true;
    }
    let source = channel.map_or(source, |source| {
        source as &(dyn std::error::Error + 'static)
    });
    if let Some(branches) =
        zero_runtime::component::catalog::supervision::original_failure_branches(source)
    {
        return branches
            .iter()
            .any(|branch| retains_nested_host(branch.as_ref(), budget));
    }
    source
        .downcast_ref::<std::io::Error>()
        .and_then(std::io::Error::get_ref)
        .map(|inner| inner as &(dyn std::error::Error + 'static))
        .or_else(|| source.source())
        .is_some_and(|source| retains_nested_host(source, budget))
}

async fn independent_probe_and_control(proxy: &Proxy) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let serve = async move {
        let (mut io, _) = listener.accept().await.unwrap();
        let mut request = [0; 1024];
        assert!(io.read(&mut request).await.unwrap() > 0);
        io.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    };
    let url = format!("http://{address}/after-cold-start");
    let (probe, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(proxy.probe_outbound_single("independent", &url), serve)
    })
    .await
    .expect("independent real TCP probe must remain serviceable");
    probe.unwrap();
    let control = proxy.host.control_budget();
    let _request = control
        .reserve(zero_runtime::configuration::ControlCharge::RequestBytes(32))
        .unwrap();
    let _command = control
        .reserve(zero_runtime::configuration::ControlCharge::PendingCommand)
        .unwrap();
}

#[cfg(feature = "managed-stream-runtime")]
#[tokio::test]
async fn cold_start_isolates_original_source_prepare_timeout_and_keeps_same_host_usable() {
    let proxy = proxy(true);
    let root = proxy.core_instance_id();
    let generation = proxy.egress_interface.generation();
    let mut state = OrchestrationState::assemble(&proxy).unwrap();
    state
        .start_with_tun(&proxy, |config| async {
            // Match managed TUN: install tunnel addresses before wait_ready, then
            // clear them after the original Source fails its real Prepare budget.
            let before = proxy.egress_interface.generation();
            proxy
                .egress_interface
                .replace_tunnel_addresses(["10.66.0.1".parse().unwrap()]);
            let installed = proxy.egress_interface.generation();
            assert_ne!(installed, before);
            let failure = source_prepare_failure(&proxy, config, false).await;
            proxy.egress_interface.clear();
            assert_ne!(proxy.egress_interface.generation(), installed);
            Err(failure)
        })
        .await
        .unwrap();
    assert_eq!(proxy.core_instance_id(), root);
    assert_ne!(proxy.egress_interface.generation(), generation);
    #[cfg(feature = "wireguard")]
    assert_eq!(
        proxy
            .protocols
            .test_outbound_devices(&proxy.engine().config())
            .len(),
        1,
        "the same cold candidate must build its actual WG device after both egress changes"
    );
    independent_probe_and_control(&proxy).await;
    let original = proxy
        .inbound_owners
        .owner("faulting-source")
        .expect("safe isolation must retain the original Source cleanup custody");
    assert!(original.task_access().cancellation().is_cancelled());
    let receipt = proxy
        .inbound_owners
        .confirm_shutdown("faulting-source", Instant::now() + Duration::from_secs(2))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(receipt.terminal().joined_tasks(), 1);
    assert_eq!(receipt.terminal().closed_io_receipts(), 1);
    let failure = receipt.terminal().failure().unwrap();
    assert_eq!(failure.stage, Stage::Prepare);
    assert_eq!(failure.reason, Reason::Timeout);
    assert!(proxy
        .inbound_owners
        .release_closed_reported(receipt, |_| Ok(()))
        .is_err());
    assert!(proxy.inbound_owners.owner("faulting-source").is_none());
    state.finish(&proxy, Ok(())).await.unwrap();
}

#[cfg(feature = "managed-stream-runtime")]
#[tokio::test]
async fn cold_start_rejects_nested_host_fault_even_with_the_actual_source_observer() {
    let proxy = proxy(true);
    let mut state = OrchestrationState::assemble(&proxy).unwrap();
    let error = state
        .start_with_tun(&proxy, |config| async {
            Err(source_prepare_failure(&proxy, config, true).await)
        })
        .await
        .unwrap_err();
    assert!(!zero_runtime::component::catalog::supervision::safe_component_source(&error));
    assert!(retains_nested_host(&error, &mut 64));
    assert!(state.finish(&proxy, Err(error)).await.is_err());
}

#[tokio::test]
async fn cold_start_rejects_unattributed_tun_fault() {
    let proxy = proxy(false);
    let mut state = OrchestrationState::assemble(&proxy).unwrap();
    let error = state
        .start_with_tun(&proxy, |_| async {
            Err(std::io::Error::other(ChannelError::new(
                Stage::Prepare,
                Reason::Timeout,
                Impact::Component,
            ))
            .into())
        })
        .await
        .unwrap_err();
    assert!(crate::runtime::inbound_owners::observed_failure_identity(&error).is_none());
    assert!(state.finish(&proxy, Err(error)).await.is_err());
}

#[cfg(feature = "managed-stream-runtime")]
#[tokio::test]
async fn successful_authorization_after_old_fifteen_second_deadline_starts_same_cold_candidate() {
    let proxy = proxy(false);
    let root = proxy.core_instance_id();
    let mut state = OrchestrationState::assemble(&proxy).unwrap();
    let calls = std::sync::atomic::AtomicUsize::new(0);
    state
        .start_with_tun(&proxy, |_| async {
            calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::pause();
            // The original candidate has already completed StopOld; only native
            // authorization is substituted. No actual TUN or OS routes are created.
            tokio::time::advance(Duration::from_secs(16)).await;
            tokio::time::resume();
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(proxy.core_instance_id(), root);
    independent_probe_and_control(&proxy).await;
    state.finish(&proxy, Ok(())).await.unwrap();
}
