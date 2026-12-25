use crate::runtime::Proxy;

// These aliases retain the original accepted operation's exact ACK channel
// and prepared snapshot; they introduce no additional ownership container.
type ReloadAcknowledgement =
    tokio::sync::oneshot::Receiver<Result<(), super::super::ProxyReloadFailure>>;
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

/// Established outbound TCP stream and its resolved route identity.
pub struct ConnectedOutboundTcp {
    pub stream: std::pin::Pin<Box<dyn zero_platform_tokio::contract::stream::StreamIo>>,
    pub outbound_tag: String,
    pub is_direct: bool,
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
        self.connect_outbound_tcp_with_deadline(
            target_tag,
            host,
            port,
            tokio::time::Instant::now() + std::time::Duration::from_secs(15),
        )
        .await
        .map(|connected| connected.stream)
    }

    /// Dial a TCP stream to `host:port` through `target_tag` (or underlay-safe
    /// direct egress when `None`) within `deadline`, returning both the stream
    /// and the resolved leaf outbound identity.
    pub async fn connect_outbound_tcp_with_deadline(
        &self,
        target_tag: Option<&str>,
        host: &str,
        port: u16,
        deadline: tokio::time::Instant,
    ) -> std::io::Result<ConnectedOutboundTcp> {
        let Some(tag) = target_tag else {
            let stream =
                tokio::time::timeout_at(deadline, self.connect_direct_underlay_tcp(host, port))
                    .await
                    .map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            format!("direct underlay connect to `{host}:{port}` timed out"),
                        )
                    })??;
            return Ok(ConnectedOutboundTcp {
                stream,
                outbound_tag: "direct".to_owned(),
                is_direct: true,
            });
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
                format!("detour target `{tag}` was not found"),
            )
        })?;
        let (resolved, _plan) = self
            .proxy
            .engine()
            .resolve_target_id_in_snapshot(&snapshot, target_id)
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("failed to resolve detour target `{tag}`"),
                )
            })?;
        let services = self
            .proxy
            .tcp_runtime_services_for_snapshot(snapshot)
            .with_service_invocation(crate::component::direct_bridge::ServiceInvocation {
                deadline,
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
        let outbound = tokio::time::timeout_at(
            deadline,
            crate::runtime::tcp_dispatch::dispatch_tcp_outbound(
                services,
                &session,
                resolved,
                zero_engine::RouteMode::Auto,
                crate::runtime::tcp_dispatch::TcpDispatchIntent::DiagnosticProbe,
            ),
        )
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("detour `{tag}` connect to `{host}:{port}` timed out"),
            )
        })?
        .map_err(|failure| std::io::Error::other(failure.error.to_string()))?;
        let extracted = crate::transport::extract_tcp_stream(outbound)
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        Ok(ConnectedOutboundTcp {
            stream: extracted.upstream,
            outbound_tag: extracted.outbound_tag,
            is_direct: extracted.is_direct,
        })
    }

    /// Return a side-effect-free fingerprint of the active route for
    /// `target_tag`, changing whenever config reloads or a selector/url_test
    /// group switches. Returns `None` for missing targets or load-balanced
    /// groups whose members rotate per connection.
    pub fn detour_route_key(&self, target_tag: &str) -> Option<String> {
        let engine = self.proxy.engine();
        let snapshot = engine.runtime_snapshot();
        let target_id = snapshot.plan().target_id(target_tag)?;
        let chains = engine.resolve_target_chains_in_snapshot(&snapshot, target_id);
        if chains.is_empty() {
            return None;
        }
        let config = snapshot.config();
        let mut rendered = Vec::with_capacity(chains.len());
        for chain in chains {
            let mut tags = Vec::with_capacity(chain.len());
            for id in chain {
                let tag = engine.target_tag_in_snapshot(&snapshot, id)?;
                if config.outbound_groups.iter().any(|group| {
                    group.tag == tag
                        && matches!(
                            group.group,
                            zero_config::OutboundGroupKind::LoadBalance { .. }
                        )
                }) {
                    return None;
                }
                tags.push(tag);
            }
            rendered.push(tags.join("->"));
        }
        Some(format!(
            "gen={}:{}",
            engine.config_generation(),
            rendered.join("|")
        ))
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

        let mut last_error = None;
        for addr in candidates {
            let selection = self.proxy.egress_interface.select_for_peer(addr);
            if let Err(error) = selection.ensure_connectable() {
                last_error = Some(error);
                continue;
            }
            match zero_platform_tokio::TokioSocket::connect_addr_on(addr, selection.interface())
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
    ) -> Result<std::sync::Arc<zero_engine::EngineRuntimeSnapshot>, super::super::ProxyReloadFailure>
    {
        let mut ready = self.proxy.orchestration_ready.subscribe();
        if !*ready.borrow() {
            tokio::time::timeout(timeout, async {
                while !*ready.borrow() {
                    ready.changed().await.map_err(|_| {
                        super::super::ProxyReloadFailure::prepare_not_needed(
                            "proxy runtime stopped before becoming ready",
                        )
                    })?;
                }
                Ok::<(), super::super::ProxyReloadFailure>(())
            })
            .await
            .map_err(|_| {
                super::super::ProxyReloadFailure::prepare_not_needed(
                    "timed out waiting for proxy runtime startup",
                )
            })??;
        }

        let (receiver, candidate) = self
            .begin_acknowledged_reload(config, restore, compensating, wire)
            .await
            .map_err(super::super::ProxyReloadFailure::prepare_not_needed)?;
        // The accepted host operation owns this exact acknowledgement. A
        // waiting caller's deadline/cancellation cannot clear it, construct a
        // second recovery candidate, or certify original resource cleanup.
        receiver.await.map_err(|_| {
            super::super::ProxyReloadFailure::rollback_unconfirmed(
                "proxy reload acknowledgement was lost; resource cleanup remains unconfirmed; query current state",
            )
        })??;
        Ok(candidate)
    }

    /// Apply a runtime-only configuration overlay, then enforce Principal
    /// connection invalidation only after listener reconciliation succeeds.
    ///
    /// Semantic Principal authorization impact is derived strictly internally
    /// under the configuration apply lock from the effective current and
    /// candidate configurations. `disabled_principals` and `changed_principals`
    /// are retained only for signature compatibility and are ignored.
    pub async fn apply_runtime_config_with_principal_impact_and_wait(
        &self,
        config: zero_config::RuntimeConfig,
        disabled_principals: Vec<String>,
        changed_principals: Vec<String>,
        timeout: std::time::Duration,
    ) -> Result<(), String> {
        let _ = (disabled_principals, changed_principals);
        self.apply_config_transaction_and_wait(config, timeout, false)
            .await
            .map(|_| ())
    }

    /// Apply a runtime-only configuration only if the effective configuration
    /// still equals the snapshot used to build it.
    ///
    /// The comparison runs while holding the same apply lock as local
    /// `config.apply`, so a caller-derived overlay cannot overwrite a newer
    /// effective configuration. `Ok(false)` asks the caller to read the latest
    /// configuration and construct a new candidate.
    ///
    /// Semantic Principal authorization impact is derived strictly internally
    /// under the configuration apply lock from the effective current and
    /// candidate configurations. `disabled_principals` and `changed_principals`
    /// are retained only for signature compatibility and are ignored.
    pub async fn apply_runtime_config_if_current_with_principal_impact_and_wait(
        &self,
        expected_current: &zero_config::RuntimeConfig,
        config: zero_config::RuntimeConfig,
        disabled_principals: Vec<String>,
        changed_principals: Vec<String>,
        timeout: std::time::Duration,
    ) -> Result<bool, String> {
        let _ = (disabled_principals, changed_principals);
        let result = self
            .apply_config_transaction_and_wait_if_current(
                config,
                Some(expected_current),
                timeout,
                false,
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
