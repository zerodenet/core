//! Ordinary TUN command/configuration assembly uses the same retained Source.
use super::*;
use std::num::NonZeroUsize;
use tokio::time::{timeout_at, Instant};
use zero_platform_tokio::contract::component::PacketDeviceBinding;
#[derive(Clone, Debug)]
pub(super) struct Start {
    pub name: Option<String>,
    pub raw_addr: String,
    pub addresses: Vec<config::TunInterfaceAddress>,
    pub route_addresses: Vec<(IpAddr, IpAddr)>,
    pub mtu: u16,
    pub tag: String,
    pub options: TunRuntimeOptions,
    pub managed_config: Option<zero_config::TunConfig>,
    pub dns_hijacked_queries: Arc<AtomicU64>,
    pub external_fd: Option<zero_platform_tokio::contract::component::ExternalPacketFd>,
    pub protector_pin: Option<Arc<zero_platform_tokio::SocketProtectorPin>>,
    pub binding_override: Option<PacketDeviceBinding>,
}
impl Proxy {
    pub(super) async fn prepare_live_tun_network(
        &self,
        desired: &zero_config::TunConfig,
    ) -> Result<PreparedTunNetwork, EngineError> {
        if !desired.auto_route {
            let (dns_hijack, route_exclusions) = config::prepare_dns_routes(
                self.engine().config().as_ref(),
                desired.dns_hijack,
                false,
                || unreachable!("automatic routes disabled: no system DNS discovery"),
            )?;
            return Ok(PreparedTunNetwork {
                dns_hijack,
                route_exclusions,
            });
        }
        let completion = self
            .tun_control
            .lock()
            .unwrap()
            .as_ref()
            .map(|control| control.completion.clone())
            .ok_or_else(|| io::Error::other("live TUN has no original Source completion"))?;
        completion
            .prepare_source_network(self.engine().config(), deadline())
            .await
            .ok_or_else(|| io::Error::other("live TUN has no original route worker"))?
    }
    pub(super) async fn start_managed_tun(
        &self,
        start: Start,
        config: Arc<zero_config::RuntimeConfig>,
        recovery: Option<Arc<budget::TunBudgetRecovery>>,
    ) -> Result<(), EngineError> {
        #[cfg(target_os = "macos")]
        let helper_request_capacity = macos_helper_request_capacity(&start, &config)?;
        let id = NEXT_TUN_ID
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| io::Error::other("System TUN identity space is exhausted"))?;
        let address_pairs = start
            .addresses
            .iter()
            .map(|address| (address.address, address.netmask))
            .collect::<Vec<_>>();
        let creates_native_device = start.external_fd.is_none() && start.binding_override.is_none();
        let actual_tasks =
            crate::runtime::inbound_operation::raw_ip::RawIpSourceLimits::from_runtime(
                &config.runtime,
            )
            .map_err(io::Error::other)?
            .task_limit(true)
            .map_err(io::Error::other)?
            .checked_add(1 + if start.options.auto_route { 2 } else { 0 })
            .and_then(|tasks| {
                tasks.checked_add({
                    #[cfg(target_os = "macos")]
                    {
                        usize::from(
                            creates_native_device
                                && zero_tun::macos_utun_create_needs_helper_worker(),
                        )
                    }
                    #[cfg(not(target_os = "macos"))]
                    {
                        let _ = creates_native_device;
                        0
                    }
                })
            })
            .ok_or_else(|| io::Error::other("System TUN actual task ceiling overflow"))?;
        let limit = NonZeroUsize::new(config.runtime.effective_system_tun_task_limit(actual_tasks))
            .ok_or_else(|| io::Error::other("System TUN task ceiling must be positive"))?;
        let native_io = statistics::TunTraffic::prepare(self.engine(), &start.tag);
        let binding = match start.external_fd.clone() {
            Some(fd) => PacketDeviceBinding::ExternalPacketFd {
                fd,
                interface: start
                    .name
                    .clone()
                    .unwrap_or_else(|| "tun0".to_owned())
                    .into(),
            },
            None => start
                .binding_override
                .clone()
                .unwrap_or_else(|| PacketDeviceBinding::Create {
                    name: start.name.clone().map(Into::into),
                    addresses: address_pairs.clone(),
                    mtu: start.mtu,
                }),
        };
        let source = source::SystemTunSourceOptions::new(
            "system.tun.original".into(),
            binding,
            address_pairs,
            start.mtu,
            start.tag.clone(),
            limit,
            native_io.clone(),
            &config,
        )
        .map_err(io::Error::other)?;
        let metadata = source.state();
        let recipe = crate::component::ComponentRecipe::from_validated(
            Arc::new(source::SystemTunSourceFactory),
            source.clone(),
        );
        // Known concrete owning layouts are admitted before registry/Scope
        // mutation and before cloning their new heap-backed route inputs.
        let mut route_credit = if start.options.auto_route {
            let memory = self
                .protocols
                .runtime_host()
                .original_budgets()
                .packet
                .driver_metadata_view();
            Some(
                memory
                    .reserve(routes::owned::OwnedRoutes::layout(&start).map_err(io::Error::other)?)
                    .map_err(io::Error::other)?,
            )
        } else {
            None
        };
        let registry = self.system_tun_source_registry();
        let (shutdown, shutdown_rx) = tokio::sync::watch::channel(false);
        let lease = registry.reserve_system_tun_in_config(
            &self.protocols,
            recipe,
            shutdown.clone(),
            &config,
        )?;
        let original = lease.owner();
        let routes = if start.options.auto_route {
            match routes::owned::OwnedRoutes::from_prepaid(
                self.clone(),
                routes::RouteRuntimeSpec {
                    id,
                    tun_name: String::new(),
                    recovery_key: routes::owned::copy_key(&start.tag),
                    primary_ipv6: start.addresses[0].address.is_ipv6(),
                    addresses: routes::owned::copy_addresses(&start.route_addresses),
                    include_cidrs: routes::owned::copy_prefixes(&start.options.include_cidrs),
                    exclude_cidrs: routes::owned::copy_prefixes(&start.options.exclude_cidrs),
                    dns_hijack: start.options.dns_hijack,
                    strict_route: start.options.strict_route,
                },
                metadata.clone(),
                original.task_access().cancellation().child_token(),
                route_credit.take().expect("same prepaid auto-route source"),
            )
            .map_err(io::Error::other)
            {
                Ok(routes) => Some(routes),
                Err(source) => {
                    drop(lease);
                    if let Ok(Some(receipt)) = registry
                        .confirm_shutdown(
                            crate::runtime::inbound_owners::system_tun::SYSTEM_TUN_OWNER,
                            deadline(),
                        )
                        .await
                    {
                        let _ = registry.release_closed(receipt, |_| Ok(()));
                    }
                    return Err(source.into());
                }
            }
        } else {
            None
        };
        if let Some(routes) = &routes {
            if let Err(source) = lease.register_after_scope(routes.resource()) {
                drop(lease);
                if let Ok(Some(receipt)) = registry
                    .confirm_shutdown(
                        crate::runtime::inbound_owners::system_tun::SYSTEM_TUN_OWNER,
                        deadline(),
                    )
                    .await
                {
                    let _ = registry.release_closed(receipt, |_| Ok(()));
                }
                return Err(source);
            }
        }
        let completion = completion::TunCompletion::for_source(
            registry.clone(),
            original.clone(),
            routes.clone(),
            metadata.clone(),
        );
        if creates_native_device {
            completion.install_restart(Arc::new(start.clone()));
        }
        // Same exact native/Scope owner and cleanup path are durable before
        // discovery, driver registration, device acquisition or any await.
        *self.tun_control.lock().unwrap() = Some(TunControl {
            id,
            shutdown: shutdown.clone(),
            completion: completion.clone(),
            budget_recovery: recovery,
            route_recovery: None,
            protector_pin: start.protector_pin.clone(),
        });
        let mut cancel_guard = StartCancelGuard {
            proxy: self.clone(),
            runtime: tokio::runtime::Handle::current(),
            id,
            shutdown: shutdown.clone(),
            completion: completion.clone(),
            armed: true,
        };
        let result=async {
            #[cfg(target_os="macos")]
            if creates_native_device {
                metadata.install_macos_helper(lease.prepare_macos_helper(config.runtime.effective_file_read_max_bytes(),helper_request_capacity)?)
                    .map_err(std::io::Error::other)?;
            }
            let (route_recovery,recovery)=tokio::sync::mpsc::channel(1);
            let prepared=if let Some(routes)=&routes{
                let tasks=lease.preparation_tasks()?;
                routes.prepare(&tasks,config.clone(),recovery).map_err(io::Error::other)?;
                routes.prepared(deadline()).await.map_err(io::Error::other)?
            }else{
                let (dns_hijack,route_exclusions)=config::prepare_dns_routes(config.as_ref(),start.options.dns_hijack,false,||{
                    unreachable!("automatic routes disabled: no system DNS discovery is needed")
                })?;
                PreparedTunNetwork{dns_hijack,route_exclusions}
            };
            let dns_hijacked_queries=start.dns_hijacked_queries.clone();
            let (sniff, sniff_override_destination) = start
                .managed_config
                .as_ref()
                .or(config.runtime.tun.as_ref())
                .map_or((true, true), |tun| (tun.sniff, tun.sniff_override_destination));
            let ingress=source.ingress_options(prepared.dns_hijack,dns_hijacked_queries.clone(),sniff,sniff_override_destination);
            let runtime=crate::runtime::route_runtime::InboundListenerRuntime::new(
                crate::runtime::route_runtime::SharedIngressRuntimeServices::new(self.tcp_runtime_services_for_owned_config(&config)?.for_inbound(start.tag.clone())),
                start.tag.clone(),None,
            );
            let owner=lease.start(runtime,shutdown_rx,ingress,Some(self.system_tun_exit_projection(start.managed_config.is_some())))?;
            if !Arc::ptr_eq(&owner,&original){return Err(io::Error::other("System TUN start changed its actual owner").into());}
            let ready_deadline = deadline();
            #[cfg(target_os="macos")]
            let ready_deadline = ready_deadline + metadata.macos_authorization_allowance();
            timeout_at(ready_deadline,owner.wait_ready()).await.map_err(|source|io::Error::new(io::ErrorKind::TimedOut,source))??;
            let route_state=match &routes{
                Some(routes)=>Some(routes.ready(deadline()).await.map_err(io::Error::other)?),None=>None,
            };
            let name=metadata.interface().ok_or_else(||io::Error::other("ready System TUN omitted its original interface"))?;
            let provider=metadata.original().ok_or_else(||io::Error::other("ready System TUN omitted its actual native original"))?;
            if provider.instance()!=owner.identity()||metadata.driver().is_none_or(|driver|!driver.same_registration(provider.driver())){
                return Err(io::Error::other("System TUN ready facts differ from the original native owner/driver").into());
            }
            if start.options.auto_route || start.external_fd.is_some() {
                let before=self.egress_interface.generation();
                self.egress_interface.replace_tunnel_addresses(start.addresses.iter().map(|address|address.address));
                log_tun_generation_change(&self.egress_interface,before,"tun_addresses_published",None);
            }
            let route_state=routes.as_ref().and_then(|routes|routes.latest_snapshot()).or(route_state);
            let v4=route_state.as_ref().and_then(|state|state.v4.clone());
            let v6=route_state.as_ref().and_then(|state|state.v6.clone());
            let egress=if start.addresses[0].address.is_ipv6(){v6.clone().or_else(||v4.clone())}else{v4.clone().or_else(||v6.clone())};
            // Serialize the compatibility publication with the exact main-exit
            // projection. A Ready notification is not permission to republish
            // a Source that already stopped before its command ACK.
            owner.wait_ready().await?;
            let mut controls=self.tun_control.lock().unwrap();
            let control=controls.as_mut().filter(|control|control.id==id && Arc::ptr_eq(&control.completion,&completion))
                .ok_or_else(||io::Error::other("System TUN original completion changed before publication"))?;
            if owner.task_access().cancellation().is_cancelled() {
                return Err(owner.ready_stopped());
            }
            *self.tun_info.lock().unwrap()=Some(TunInfo{
                id,name:name.to_string(),addr:start.raw_addr,addresses:start.addresses.iter().map(|address|address.cidr.clone()).collect(),
                mtu:start.mtu,tag:start.tag.clone(),auto_route:start.options.auto_route,include_cidrs:start.options.include_cidrs,
                exclude_cidrs:start.options.exclude_cidrs,dual_stack:start.options.dual_stack,strict_route:start.options.strict_route,
                dns_hijack:prepared.dns_hijack,dns_hijacked_queries,
                healthy:route_state.as_ref().is_none_or(|state|state.healthy),last_error:route_state.as_ref().and_then(|state|state.error.clone()),
                egress_interface:egress,egress_interface_v4:v4,egress_interface_v6:v6,
                route_exclusions:route_state.map_or(prepared.route_exclusions,|state|state.exclusions),managed_config:start.managed_config,
            });
            control.route_recovery=start.options.auto_route.then_some(route_recovery);
            self.tun_last_error.lock().unwrap().take();
            drop(controls);
            info!(inbound_tag=%start.tag,name=%name,mtu=start.mtu,"TUN device started on its original Source Scope");
            Ok(())
        }.await;
        match result {
            Ok(()) => {
                cancel_guard.disarm();
                Ok(())
            }
            Err(source) => {
                shutdown.send_replace(true);
                completion.request_source_stop();
                let closed = completion.wait_main(deadline()).await;
                if completion.resources_complete().await {
                    let retired = {
                        let mut control = self.tun_control.lock().unwrap();
                        if control.as_ref().is_some_and(|control| {
                            control.id == id && control.budget_recovery.is_none()
                        }) {
                            control.take()
                        } else {
                            None
                        }
                    };
                    let matched_control = retired.is_some();
                    drop(retired);
                    if matched_control {
                        clear_egress_after_route_cleanup(&self.egress_interface, true);
                        clear_matching_tun_info(self, id);
                    }
                }
                cancel_guard.disarm();
                let failure: EngineError = match closed {
                    Ok(()) => source,
                    Err(cleanup) => io::Error::other(StartFailure { source, cleanup }).into(),
                };
                *self.tun_last_error.lock().unwrap() = Some(failure.to_string());
                Err(completion.observe_start_failure(failure))
            }
        }
    }
}
struct StartCancelGuard {
    proxy: Proxy,
    runtime: tokio::runtime::Handle,
    id: u64,
    shutdown: tokio::sync::watch::Sender<bool>,
    completion: Arc<completion::TunCompletion>,
    armed: bool,
}
impl StartCancelGuard {
    fn disarm(&mut self) {
        self.armed = false;
    }
}
impl Drop for StartCancelGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        // Synchronously request stop on the exact original owner so a dropped
        // startup future never leaves a live TUN worker, FD, or protector pin.
        self.shutdown.send_replace(true);
        self.completion.request_source_stop();
        // Always spawn onto the captured Tokio runtime handle so dropping the
        // suspended startup future on a non-Tokio thread still drains cleanup.
        let proxy = self.proxy.clone();
        let id = self.id;
        let shutdown = self.shutdown.clone();
        let completion = self.completion.clone();
        let operation_lock = Arc::clone(&proxy.tun_operation_lock);
        self.runtime.spawn(async move {
            let _operation = operation_lock.lock().await;
            shutdown.send_replace(true);
            completion.request_source_stop();
            let _ = completion.wait_main(deadline()).await;
            let _ = completion.wait_routes(deadline()).await;
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "windows"
            ))]
            let _ = completion.wait_native(deadline()).await;
            if completion.resources_complete().await {
                let retired = {
                    let mut control = proxy.tun_control.lock().unwrap();
                    if control.as_ref().is_some_and(|control| {
                        control.id == id && control.budget_recovery.is_none()
                    }) {
                        control.take()
                    } else {
                        None
                    }
                };
                let matched_control = retired.is_some();
                drop(retired);
                if matched_control {
                    clear_egress_after_route_cleanup(&proxy.egress_interface, true);
                    clear_matching_tun_info(&proxy, id);
                }
            }
        });
    }
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(15)
}
#[derive(Debug)]
struct StartFailure {
    source: EngineError,
    cleanup: io::Error,
}
impl std::fmt::Display for StartFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}; original System TUN cleanup: {}",
            self.source, self.cleanup
        )
    }
}
impl std::error::Error for StartFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

#[cfg(target_os = "macos")]
fn macos_helper_request_capacity(
    start: &Start,
    config: &zero_config::RuntimeConfig,
) -> Result<usize, EngineError> {
    if !start.options.auto_route {
        return Ok(65_536);
    }
    let protected = start
        .route_addresses
        .iter()
        .try_fold(0usize, |count, (address, _)| {
            count.checked_add(
                zero_tun::capture_route_prefixes_with_exclusions(
                    *address,
                    &start.options.include_cidrs,
                    &start.options.exclude_cidrs,
                )
                .len(),
            )
        })
        .ok_or_else(|| io::Error::other("actual helper prefix layout overflow"))?;
    // Existing system-DNS snapshot truncates to 32. The other entries come
    // from this actual candidate's pure literal endpoint projection, no DNS IO.
    let excluded = config::configured_dns_endpoint_addresses_with(config, || Ok(Vec::new()))?
        .len()
        .checked_add(32)
        .ok_or_else(|| io::Error::other("actual helper exclusion layout overflow"))?;
    // Removing IPv6 loopback splits a /0 at most 128 ways. 80 bytes covers
    // each concrete numeric PF line and its JSON newline escaping; fixed
    // command/name/header overhead is separate. This is allocated layout,
    // never another per-Source policy or substitute for the Host total.
    protected
        .checked_mul(128)
        .and_then(|count| count.checked_add(excluded))
        .and_then(|count| count.checked_mul(80))
        .and_then(|bytes| bytes.checked_add(1024))
        .map(|bytes| bytes.max(65_536))
        .ok_or_else(|| io::Error::other("actual helper request layout overflow").into())
}
