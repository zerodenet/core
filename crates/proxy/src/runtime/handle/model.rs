use crate::runtime::Proxy;

// These aliases retain the original accepted operation's exact ACK channel
// and prepared snapshot; they introduce no additional ownership container.
type ReloadAcknowledgement = tokio::sync::oneshot::Receiver<Result<(), String>>;
type PreparedReloadAcknowledgement = (
    ReloadAcknowledgement,
    std::sync::Arc<zero_engine::EngineRuntimeSnapshot>,
);

/// Wraps [`EngineHandle`] with TUN command interception.
///
/// TUN start/stop commands are handled by the proxy runtime,
/// not the engine. This wrapper intercepts those commands
/// before they reach `EngineHandle`.
#[derive(Clone)]
pub struct ProxyHandle {
    pub(super) inner: zero_engine::EngineHandle,
    pub(super) proxy: Proxy,
    pub(super) config_reconciler: Option<std::sync::Arc<dyn super::ConfigApplyReconciler>>,
}

impl ProxyHandle {
    pub fn new(inner: zero_engine::EngineHandle, proxy: Proxy) -> Self {
        Self {
            inner,
            proxy,
            config_reconciler: None,
        }
    }

    /// Access the underlying EngineHandle.
    pub fn engine_handle(&self) -> &zero_engine::EngineHandle {
        &self.inner
    }

    /// Install, replace, or clear the platform outbound socket protector hook
    /// (for example Android `VpnService.protect(fd)`).
    pub fn set_socket_protector(
        &self,
        protector: Option<std::sync::Arc<dyn zero_platform_tokio::SocketProtector>>,
    ) -> Result<(), zero_engine::EngineError> {
        self.proxy.set_socket_protector(protector)
    }

    /// Notify the runtime that the underlying network changed (for example
    /// Android Wi-Fi <-> cellular switch), advancing network generation and
    /// invalidating stale connection pools and DNS caches.
    pub fn notify_network_changed(&self) -> u64 {
        self.proxy.notify_network_changed()
    }

    /// Current monotonic network topology generation.
    pub fn network_generation(&self) -> u64 {
        self.proxy.network_generation()
    }

    /// Access the shared egress interface and socket-protector control handle.
    pub fn egress_interface_control(&self) -> zero_platform_tokio::EgressInterfaceControl {
        self.proxy.egress_interface_control()
    }

    /// Attach an externally configured raw-IP TUN descriptor (for example
    /// Android `VpnService.Builder.establish().detachFd()`) to this proxy.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub async fn start_tun_with_fd(
        &self,
        fd: std::os::fd::OwnedFd,
        interface: crate::TunInterfaceOptions<'_>,
        mtu: u16,
        tag: &str,
        options: crate::TunRuntimeOptions,
    ) -> Result<(), zero_engine::EngineError> {
        self.proxy
            .start_tun_with_fd(fd, interface, mtu, tag, options)
            .await
    }

    /// Stop the running TUN inbound and wait for native descriptor closure.
    pub async fn stop_tun(&self) -> Result<(), zero_engine::EngineError> {
        self.proxy.stop_tun().await
    }

    /// Dial a TCP stream to `host:port` through the specified route target
    /// (`outbound`, `endpoint`, or `outbound_group`), or directly through Zero's
    /// TUN underlay-safe egress and DNS/hosts resolver when `target_tag` is `None`.
    pub async fn connect_outbound_tcp(
        &self,
        target_tag: Option<&str>,
        host: &str,
        port: u16,
    ) -> std::io::Result<std::pin::Pin<Box<dyn zero_platform_tokio::contract::stream::StreamIo>>>
    {
        let Some(tag) = target_tag else {
            return self.connect_direct_underlay_tcp(host, port).await;
        };

        let address = match zero_core::address::parse_ip_literal(host) {
            Some(std::net::IpAddr::V4(v4)) => zero_core::Address::Ipv4(v4.octets()),
            Some(std::net::IpAddr::V6(v6)) => zero_core::Address::Ipv6(v6.octets()),
            None => zero_core::Address::Domain(host.to_owned()),
        };
        let snapshot = self.proxy.engine().runtime_snapshot();
        let target_id = snapshot.plan().target_id(tag).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("control-link detour target `{tag}` was not found"),
            )
        })?;
        let (resolved, _plan) = self
            .proxy
            .engine()
            .resolve_target_id_in_snapshot(&snapshot, target_id)
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("failed to resolve control-link detour target `{tag}`"),
                )
            })?;
        let services = self
            .proxy
            .tcp_runtime_services_for_snapshot(snapshot)
            .with_service_invocation(crate::component::direct_bridge::ServiceInvocation {
                deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(15),
                caller: None,
                purpose: zero_core::request::ServicePurpose::BackgroundControl,
            });
        let session = zero_core::Session::new(
            0,
            address,
            port,
            zero_core::Network::Tcp,
            zero_core::ProtocolType::UNKNOWN,
        );
        let outbound = crate::runtime::tcp_dispatch::dispatch_tcp_outbound(
            services,
            &session,
            resolved,
            zero_engine::RouteMode::Auto,
            crate::runtime::tcp_dispatch::TcpDispatchIntent::DiagnosticProbe,
        )
        .await
        .map_err(|failure| std::io::Error::other(failure.error.to_string()))?;
        let extracted = crate::transport::extract_tcp_stream(outbound)
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        Ok(extracted.upstream)
    }

    async fn connect_direct_underlay_tcp(
        &self,
        host: &str,
        port: u16,
    ) -> std::io::Result<std::pin::Pin<Box<dyn zero_platform_tokio::contract::stream::StreamIo>>>
    {
        let candidates: Vec<std::net::SocketAddr> =
            if let Some(ip) = zero_core::address::parse_ip_literal(host) {
                vec![std::net::SocketAddr::new(ip, port)]
            } else {
                let resolved = self.proxy.resolver.resolve_node(host).await?;
                resolved
                    .into_iter()
                    .map(|ip| {
                        let std_ip = match ip {
                            zero_traits::IpAddress::V4(octets) => {
                                std::net::IpAddr::V4(std::net::Ipv4Addr::from(octets))
                            }
                            zero_traits::IpAddress::V6(octets) => {
                                std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets))
                            }
                        };
                        std::net::SocketAddr::new(std_ip, port)
                    })
                    .collect()
            };
        if candidates.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("no addresses resolved for control-link host `{host}`"),
            ));
        }

        let policy = zero_traits::DialPolicy::default();
        let mut last_error = None;
        for addr in candidates {
            let selection = match self
                .proxy
                .egress_interface
                .select_for_peer_with_policy(addr, &policy)
            {
                Ok(selection) => selection,
                Err(error) => {
                    last_error = Some(error);
                    continue;
                }
            };
            match zero_platform_tokio::TokioSocket::connect_addr_with_policy(
                addr, &policy, &selection,
            )
            .await
            {
                Ok(socket) => return Ok(Box::pin(socket)),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            std::io::Error::other(format!("failed to connect control-link `{host}:{port}`"))
        }))
    }

    /// Apply a complete configuration and wait until the proxy runtime has
    /// reconciled its listeners. This is stronger than the engine-level
    /// `config.apply` acknowledgement, which only confirms plan installation.
    pub async fn apply_config_and_wait(
        &self,
        config: zero_config::RuntimeConfig,
        timeout: std::time::Duration,
    ) -> Result<(), String> {
        self.apply_config_transaction_and_wait(config, timeout, true)
            .await
            .map(|_| ())
    }

    /// Apply a runtime-only configuration overlay and wait until listener
    /// reconciliation completes.
    ///
    /// Unlike [`Self::apply_config_and_wait`], this never writes the engine's
    /// source configuration file. It is intended for narrow, remotely
    /// projected state whose owner is outside the local deployment artifact.
    pub async fn apply_runtime_config_and_wait(
        &self,
        config: zero_config::RuntimeConfig,
        timeout: std::time::Duration,
    ) -> Result<(), String> {
        self.apply_config_transaction_and_wait(config, timeout, false)
            .await
            .map(|_| ())
    }

    pub(super) async fn apply_proxy_config_under_guard(
        &self,
        config: zero_config::RuntimeConfig,
        timeout: std::time::Duration,
        restore: Option<std::sync::Arc<zero_engine::EngineRuntimeSnapshot>>,
        compensating: bool,
        wire: Option<&super::configuration::wire_budget::WireCandidate>,
    ) -> Result<std::sync::Arc<zero_engine::EngineRuntimeSnapshot>, String> {
        let mut ready = self.proxy.orchestration_ready.subscribe();
        if !*ready.borrow() {
            tokio::time::timeout(timeout, async {
                while !*ready.borrow() {
                    ready
                        .changed()
                        .await
                        .map_err(|_| "proxy runtime stopped before becoming ready".to_owned())?;
                }
                Ok::<(), String>(())
            })
            .await
            .map_err(|_| "timed out waiting for proxy runtime startup".to_owned())??;
        }

        let (receiver, candidate) = self
            .begin_acknowledged_reload(config, restore, compensating, wire)
            .await?;
        // The accepted host operation owns this exact acknowledgement. A
        // waiting caller's deadline/cancellation cannot clear it, construct a
        // second recovery candidate, or certify original resource cleanup.
        receiver.await.map_err(|_| {
            "proxy reload acknowledgement was lost; resource cleanup remains unconfirmed; query current state".to_owned()
        })??;
        Ok(candidate)
    }

    /// Apply a runtime-only configuration overlay, then enforce its neutral
    /// principal effects only after listener reconciliation succeeds.
    ///
    /// The caller owns the use-case semantics that produced the complete
    /// configuration and the two principal sets. The proxy only guarantees
    /// transactional reconciliation and post-success session invalidation.
    pub async fn apply_runtime_config_with_principal_impact_and_wait(
        &self,
        config: zero_config::RuntimeConfig,
        disabled_principals: Vec<String>,
        changed_principals: Vec<String>,
        timeout: std::time::Duration,
    ) -> Result<(), String> {
        self.apply_config_transaction_with_impact(
            config,
            None,
            timeout,
            false,
            disabled_principals,
            changed_principals,
        )
        .await?;
        Ok(())
    }

    /// Apply a runtime-only configuration only if the effective configuration
    /// still equals the snapshot used to build it.
    ///
    /// The comparison runs while holding the same apply lock as local
    /// `config.apply`, so a caller-derived overlay cannot overwrite a newer
    /// effective configuration. `Ok(false)` asks the caller to read the latest
    /// configuration and construct a new candidate.
    pub async fn apply_runtime_config_if_current_with_principal_impact_and_wait(
        &self,
        expected_current: &zero_config::RuntimeConfig,
        config: zero_config::RuntimeConfig,
        disabled_principals: Vec<String>,
        changed_principals: Vec<String>,
        timeout: std::time::Duration,
    ) -> Result<bool, String> {
        let result = self
            .apply_config_transaction_with_impact(
                config,
                Some(expected_current.clone()),
                timeout,
                false,
                disabled_principals,
                changed_principals,
            )
            .await?;
        Ok(result.is_some())
    }

    pub(super) fn enforce_principal_impact(
        &self,
        disabled_principals: &[String],
        changed_principals: &[String],
    ) {
        for principal_key in disabled_principals {
            self.proxy
                .engine
                .close_principal_flows(principal_key, "principal_disabled");
            self.proxy
                .engine
                .forget_principal_policy_state(principal_key);
        }
        for principal_key in changed_principals {
            self.proxy
                .engine
                .close_principal_flows(principal_key, "principal_policy_changed");
        }
    }

    async fn begin_acknowledged_reload(
        &self,
        config: zero_config::RuntimeConfig,
        restore: Option<std::sync::Arc<zero_engine::EngineRuntimeSnapshot>>,
        compensating: bool,
        wire: Option<&super::configuration::wire_budget::WireCandidate>,
    ) -> Result<PreparedReloadAcknowledgement, String> {
        let candidate = match restore {
            Some(snapshot) => snapshot,
            None => {
                let engine = self.proxy.engine.clone();
                let source = engine.configuration_source_owner();
                tokio::task::spawn_blocking(move || {
                    let prepared =
                        zero_runtime::configuration::PreparedConfiguration::prepare_owned(
                            config, source,
                        )
                        .map_err(|error| error.to_string())?;
                    engine
                        .prepare_configuration_snapshot(prepared)
                        .map_err(|error| error.to_string())
                })
                .await
                .map_err(|error| format!("configuration preparation task failed: {error}"))??
            }
        };
        if let Some(wire) = wire {
            wire.bind_snapshot(&candidate)?;
        }
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let mut pending = self
            .proxy
            .host
            .reload_ack()
            .lock()
            .expect("reload ack lock poisoned");
        {
            if pending.is_some() {
                return Err("another acknowledged proxy reload is already pending".to_owned());
            }
            *pending = Some(super::super::PendingReloadAck {
                expected: candidate.clone(),
                previous: self.proxy.engine.runtime_snapshot(),
                compensating,
                wire: wire.cloned(),
                sender,
            });
        }
        drop(pending);
        self.proxy.engine.notify_configuration_reconcile();
        Ok((receiver, candidate))
    }
}
