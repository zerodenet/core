//! Cross-crate regression fixture; never compiled by a default production build.
use std::sync::Arc;
use zero_platform_tokio::contract::{scope::TaskJoinWitness, CancellationToken};

/// Delays the return of the same registered WG peer workers after their real
/// work/cancellation, not their protocol operation, result, join receipt or ACK.
#[doc(hidden)]
pub struct WgCleanupFence {
    owner: Arc<crate::runtime::raw_ip::EndpointStackOwner>,
    original: TaskJoinWitness,
    component: zero_core::component::ComponentId,
    instance: Option<zero_core::component::ComponentInstanceId>,
    entered: CancellationToken,
    release: CancellationToken,
}
impl WgCleanupFence {
    pub fn config(wg_port: u16, direct_port: u16, target_port: u16) -> zero_config::RuntimeConfig {
        zero_config::RuntimeConfig::parse(
            &serde_json::json!({
                "endpoints": [{
                    "tag": "ipc-test", "directions": {"inbound": true, "outbound": true},
                    "listen": {"address": "127.0.0.1", "port": wg_port},
                    "protocol": {"type": "wireguard",
                        "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                        "addresses": ["10.0.0.1/32"], "peers": [{
                            "public_key": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                            "endpoint": "127.0.0.1:9", "allowed_ips": ["10.0.0.0/24"]}]}
                }],
                "inbounds": [{"tag": "independent-direct",
                    "listen": {"address": "127.0.0.1", "port": direct_port},
                    "protocol": {"type": "direct", "target": "127.0.0.1", "port": target_port}}],
                "route": {"rules": [], "final": {"type": "direct"}}
            })
            .to_string(),
        )
        .unwrap()
    }
    pub fn arm(proxy: &crate::Proxy) -> Self {
        let mut fence = proxy.protocols.test_wg_cleanup_fence();
        let plan = proxy
            .protocols
            .current_components(&proxy.engine().config())
            .unwrap();
        let slot = plan.component(fence.component).unwrap();
        assert!(slot.matches_live_scope(&fence.original.scope_identity()));
        fence.instance = Some(slot.instance_id());
        fence
    }
    pub(crate) fn from_adapter(adapter: &super::super::WireguardAdapter) -> Self {
        let (owner, component) =
            Self::current(adapter).expect("one real published linked WG graph");
        let original = owner.driver_witness().expect("actual hosted peer driver");
        assert!(!original.is_joined());
        assert!(
            owner.device().is_some(),
            "real endpoint stack must already be built"
        );
        let (entered, release) = owner.hold_returns();
        Self {
            owner,
            original,
            component,
            instance: None,
            entered,
            release,
        }
    }
    pub(crate) fn current(
        adapter: &super::super::WireguardAdapter,
    ) -> Option<(
        Arc<crate::runtime::raw_ip::EndpointStackOwner>,
        zero_core::component::ComponentId,
    )> {
        let active = adapter.active.lock().unwrap();
        let mut stacks = active.linked_endpoints.values().filter_map(|link| {
            let resources = link.owned_resources.get()?;
            Some((resources.first_stack()?, resources.test_component()?))
        });
        let actual = stacks.next();
        assert!(
            stacks.next().is_none(),
            "fixture requires exactly one actual WG graph"
        );
        actual
    }
    pub fn direct_address(proxy: &crate::Proxy) -> std::net::SocketAddr {
        proxy.test_original_listener_address("independent-direct")
    }
    pub fn assert_replacement_fenced(&self, proxy: &crate::Proxy) {
        assert!(!self.original.is_joined(), "original return remains held");
        if let Some((owner, _)) = proxy.protocols.test_wg_cleanup_current() {
            assert!(
                Arc::ptr_eq(&owner, &self.owner),
                "replacement built before original ACK"
            );
        }
    }
    pub async fn wait_replaced(&self, proxy: &crate::Proxy) {
        assert!(self.original.try_joined().unwrap().registration_released());
        loop {
            if let Some((owner, component)) = proxy.protocols.test_wg_cleanup_current() {
                if !Arc::ptr_eq(&owner, &self.owner) && owner.device().is_some() {
                    let witness = owner.driver_witness().unwrap();
                    assert!(!witness.is_joined());
                    if let Some(plan) = proxy.protocols.current_components(&proxy.engine().config())
                    {
                        if let Some(slot) = plan.component(component) {
                            if slot.matches_live_scope(&witness.scope_identity()) {
                                assert_ne!(slot.instance_id(), self.instance.unwrap());
                                return;
                            }
                        }
                    }
                }
            }
            tokio::task::yield_now().await;
        }
    }
    pub async fn wait_original_return_pending(&self) {
        self.entered.cancelled().await;
        assert!(
            !self.original.is_joined(),
            "fenced original cannot already be joined"
        );
        assert!(!self.owner.is_drained());
    }
    pub fn assert_cleanup_timeout(source: &zero_platform_tokio::contract::ChannelError) {
        crate::runtime::raw_ip::EndpointStackOwner::assert_worker_join_timeout(source);
    }
    pub async fn wait_isolated(
        &self,
        proxy: &crate::Proxy,
    ) -> Arc<zero_platform_tokio::contract::ChannelError> {
        let host = proxy.protocols.runtime_host();
        let catalog = host.components();
        let instance = self.instance.unwrap();
        loop {
            if let Some(source) = catalog.get_isolation_failure(instance) {
                assert!(catalog.faulted_instances().contains(&instance));
                assert!(!self.original.is_joined());
                assert!(!self.owner.is_drained());
                Self::assert_cleanup_timeout(source.as_ref());
                self.assert_replacement_fenced(proxy);
                return source;
            }
            tokio::task::yield_now().await;
        }
    }
    pub fn release(&self) {
        self.release.cancel();
    }
    pub async fn finish(&self) {
        self.release();
        let report = self
            .owner
            .stop(tokio::time::Instant::now() + std::time::Duration::from_secs(5))
            .await
            .unwrap();
        assert!(report.is_complete());
        assert!(self.owner.is_drained());
        let joined = self
            .original
            .try_joined()
            .expect("same original was joined");
        assert!(joined.result().is_ok());
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !joined.registration_released() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("same host must ACK the original before replacement");
    }
}
impl Drop for WgCleanupFence {
    fn drop(&mut self) {
        // Panic cleanup only releases the test fence; this is NOT close proof.
        self.release.cancel();
    }
}
