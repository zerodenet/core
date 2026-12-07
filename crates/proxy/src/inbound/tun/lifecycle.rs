//! TUN reconciliation, teardown, and egress cleanup lifecycle.
use std::io;
#[cfg(not(feature = "raw-ip-runtime"))]
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tracing::{debug, info};
use zero_engine::EngineError;

use super::config::parse_interface_addresses;
use super::{
    completion, configured_tun_is_current, TunRuntimeOptions, TunStartPreparation, TunStartSpec,
};
#[cfg(not(feature = "raw-ip-runtime"))]
use super::{config, tun_route_exclusion_required, PreparedTunNetwork};
use crate::runtime::Proxy;

impl Proxy {
    pub(crate) async fn reconcile_configured_tun_for_config(
        &self,
        config: Arc<zero_config::RuntimeConfig>,
    ) -> Result<(), EngineError> {
        let _operation = self.tun_operation_lock.lock().await;
        self.reconcile_configured_tun_candidate_locked(
            config.runtime.tun.as_ref(),
            config.runtime.network.mtu,
            Some(config.clone()),
        )
        .await
    }

    async fn reconcile_configured_tun_candidate_locked(
        &self,
        desired: Option<&zero_config::TunConfig>,
        network_mtu: u16,
        candidate: Option<Arc<zero_config::RuntimeConfig>>,
    ) -> Result<(), EngineError> {
        #[cfg(not(feature = "raw-ip-runtime"))]
        let _ = &candidate;
        #[cfg(feature = "raw-ip-runtime")]
        if self.has_tun_packet_budget_recovery() {
            let config = candidate
                .clone()
                .unwrap_or_else(|| self.engine().runtime_snapshot().resource_config().clone());
            if config.runtime.tun.as_ref() != desired || config.runtime.network.mtu != network_mtu {
                return Err(io::Error::other(
                    "System TUN recovery requires the exact candidate snapshot",
                )
                .into());
            }
            return self.resume_tun_budget_locked(config).await;
        }
        let current = self.tun_info.lock().unwrap().clone();
        #[cfg(feature = "raw-ip-runtime")]
        let prepared_network = if let (Some(current), Some(desired)) = (&current, desired) {
            parse_interface_addresses(
                &desired.addr,
                &desired.mask,
                desired.secondary_addr.as_deref(),
                desired.dual_stack,
            )?;
            if current.managed_config.as_ref() == Some(desired)
                && current.mtu == desired.effective_mtu(network_mtu)
            {
                Some(self.prepare_live_tun_network(desired).await?)
            } else {
                None // New Source discovers only after confirmed old retirement.
            }
        } else {
            None
        };
        #[cfg(not(feature = "raw-ip-runtime"))]
        let prepared_network = if let Some(desired) = desired {
            let addresses = parse_interface_addresses(
                &desired.addr,
                &desired.mask,
                desired.secondary_addr.as_deref(),
                desired.dual_stack,
            )?
            .into_iter()
            .map(|value| (value.address, value.netmask))
            .collect::<Vec<_>>();
            Some(
                self.prepare_tun_network(
                    desired.auto_route,
                    desired.dns_hijack,
                    desired.strict_route,
                    &addresses,
                )
                .await?,
            )
        } else {
            None
        };
        if let (Some(current), Some(desired)) = (&current, desired) {
            if prepared_network.as_ref().is_some_and(|prepared| {
                configured_tun_is_current(current, desired, network_mtu, prepared)
            }) {
                return Ok(());
            }
        }

        // An exited body retains the original task/native control until this
        // next supervisor pass actually joins and closes it.
        if current.is_none() && self.tun_control.lock().unwrap().is_some() {
            self.stop_tun_locked(true, false).await?;
        }
        if desired.is_none() {
            if current
                .as_ref()
                .is_some_and(|current| current.managed_config.is_some())
            {
                self.stop_tun_locked(true, false).await?;
            }
            return Ok(());
        }

        if let Some(current) = current {
            if current.managed_config.is_none() {
                return Err(EngineError::Io(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "cannot enable configured TUN while a command-managed TUN is running",
                )));
            }
            self.stop_tun_locked(true, false).await?;
        }

        let desired = desired.expect("configured TUN desired state checked above");
        self.start_tun_prepared(
            TunStartSpec {
                name: desired.name.as_deref(),
                addr: &desired.addr,
                mask: &desired.mask,
                secondary_addr: desired.secondary_addr.as_deref(),
                mtu: desired.effective_mtu(network_mtu),
                tag: &desired.tag,
                options: TunRuntimeOptions {
                    auto_route: desired.auto_route,
                    include_cidrs: desired.include_cidrs.clone(),
                    exclude_cidrs: desired.exclude_cidrs.clone(),
                    dual_stack: desired.dual_stack,
                    strict_route: desired.strict_route,
                    dns_hijack: desired.dns_hijack,
                },
                managed_config: Some(desired.clone()),
                prepared_network,
                external_fd: None,
                protector_pin: None,
            },
            TunStartPreparation {
                #[cfg(feature = "raw-ip-runtime")]
                config: candidate,
                #[cfg(feature = "raw-ip-runtime")]
                recovery: None,
            },
        )
        .await
    }

    pub(crate) async fn stop_tun_if_running(&self) -> Result<(), EngineError> {
        let _operation = self.tun_operation_lock.lock().await;
        if self.tun_control.lock().unwrap().is_none() {
            return Ok(());
        }
        self.stop_tun_locked(true, false).await
    }

    #[cfg(not(feature = "raw-ip-runtime"))]
    pub(super) async fn prepare_tun_network(
        &self,
        auto_route: bool,
        dns_hijack: bool,
        strict_route: bool,
        addresses: &[(IpAddr, IpAddr)],
    ) -> Result<PreparedTunNetwork, EngineError> {
        let (dns_hijack, dns_route_exclusions) = self
            .prepare_tun_dns_hijack(dns_hijack, auto_route, strict_route)
            .await?;
        let mut route_exclusions = if auto_route {
            dns_route_exclusions
        } else {
            Vec::new()
        };
        if auto_route {
            let local = zero_tun::tun_local_addresses(addresses).map_err(EngineError::Io)?;
            config::filter_route_exclusions(&mut route_exclusions, &local);
            route_exclusions.retain(|address| tun_route_exclusion_required(*address));
            route_exclusions.sort_unstable();
            route_exclusions.dedup();
        }
        Ok(PreparedTunNetwork {
            dns_hijack,
            route_exclusions,
        })
    }

    #[cfg(not(feature = "raw-ip-runtime"))]
    async fn prepare_tun_dns_hijack(
        &self,
        requested: bool,
        auto_route: bool,
        strict: bool,
    ) -> Result<(bool, Vec<IpAddr>), EngineError> {
        let config = self.engine().config();
        let result = tokio::task::spawn_blocking(move || {
            config::prepare_dns_routes(
                config.as_ref(),
                requested,
                auto_route,
                zero_platform_tokio::system_dns_servers,
            )
        })
        .await
        .map_err(|error| io::Error::other(format!("system DNS discovery task failed: {error}")))
        .and_then(|result| result);
        match result {
            Ok(plan) => Ok(plan),
            Err(error) if strict => Err(EngineError::Io(error)),
            Err(error) => {
                tracing::warn!(error = %error, "TUN DNS route protection unavailable; DNS hijack disabled");
                Ok((false, Vec::new()))
            }
        }
    }

    pub async fn stop_tun(&self) -> Result<(), EngineError> {
        self.stop_tun_internal(false).await
    }

    async fn stop_tun_internal(&self, allow_configured: bool) -> Result<(), EngineError> {
        let _operation = self.tun_operation_lock.lock().await;
        self.stop_tun_locked(allow_configured, false).await
    }

    pub(super) async fn stop_tun_locked(
        &self,
        allow_configured: bool,
        preserve_budget: bool,
    ) -> Result<(), EngineError> {
        #[cfg(not(feature = "raw-ip-runtime"))]
        let _ = preserve_budget;
        #[cfg(feature = "raw-ip-runtime")]
        if !allow_configured && self.has_tun_packet_budget_recovery() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "System TUN budget replacement still retains its original recovery",
            )
            .into());
        }
        if !allow_configured
            && self
                .tun_info
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|info| info.managed_config.is_some())
        {
            return Err(EngineError::Io(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TUN is managed by `runtime.tun`; remove it with config.apply instead",
            )));
        }
        let (id, shutdown, completion) = self
            .tun_control
            .lock()
            .unwrap()
            .as_ref()
            .map(|control| {
                (
                    control.id,
                    control.shutdown.clone(),
                    control.completion.clone(),
                )
            })
            .ok_or_else(|| {
                EngineError::Io(io::Error::new(
                    io::ErrorKind::NotFound,
                    "TUN is not running",
                ))
            })?;
        shutdown.send_replace(true);
        #[cfg(feature = "raw-ip-runtime")]
        completion.request_source_stop();
        // Both notifications and the actual original JoinHandles remain in
        // this same published control if this waiter is cancelled or expires.
        let stopped = completion
            .wait_main(tokio::time::Instant::now() + Duration::from_secs(15))
            .await;
        let route_cleanup = completion
            .wait_routes(tokio::time::Instant::now() + Duration::from_secs(15))
            .await;
        let result = completion::join_results(stopped, route_cleanup);
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "windows"
        ))]
        let result = completion::join_results(
            result,
            completion
                .wait_native(tokio::time::Instant::now() + Duration::from_secs(15))
                .await,
        );
        let result = result.map_err(EngineError::Io);
        if completion.resources_complete().await {
            let retired = {
                let mut control = self.tun_control.lock().unwrap();
                if control.as_ref().is_some_and(|control| control.id == id) {
                    #[cfg(feature = "raw-ip-runtime")]
                    let keep = preserve_budget
                        && control
                            .as_ref()
                            .is_some_and(|control| control.budget_recovery.is_some());
                    #[cfg(not(feature = "raw-ip-runtime"))]
                    let keep = false;
                    if !keep {
                        control.take()
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            drop(retired);
            clear_egress_after_route_cleanup(&self.egress_interface, true);
            clear_matching_tun_info(self, id);
        }
        match &result {
            Ok(()) => {
                self.tun_last_error.lock().unwrap().take();
            }
            Err(error) => {
                *self.tun_last_error.lock().unwrap() = Some(error.to_string());
            }
        }
        result
    }
}

pub(super) fn clear_egress_after_route_cleanup(
    control: &zero_platform_tokio::EgressInterfaceControl,
    cleanup_complete: bool,
) {
    if cleanup_complete {
        clear_egress_control(control, "tun_stopped");
    }
}

pub(super) fn clear_egress_control(
    control: &zero_platform_tokio::EgressInterfaceControl,
    cause: &'static str,
) {
    let previous_generation = control.generation();
    control.clear();
    log_tun_generation_change(control, previous_generation, cause, None);
}

pub(super) fn log_tun_generation_change(
    control: &zero_platform_tokio::EgressInterfaceControl,
    previous_generation: u64,
    cause: &'static str,
    reconciliation_changed: Option<bool>,
) {
    let generation = control.generation();
    if generation != previous_generation {
        info!(
            event_type = "tun_network_generation_changed",
            previous_generation,
            generation,
            cause,
            reconciliation_changed,
            "TUN network generation changed"
        );
    }
}

#[cfg(test)]
pub(super) async fn finalize_tun_runtime_exit(proxy: &Proxy, id: u64) {
    clear_matching_tun_info(proxy, id);
    let retained = proxy
        .tun_control
        .lock()
        .unwrap()
        .as_ref()
        .filter(|control| control.id == id)
        .map(|control| (control.shutdown.clone(), control.completion.clone()));
    let Some((shutdown, completion)) = retained else {
        return;
    };
    shutdown.send_replace(true);
    // Main body exit cannot consume its own JoinHandle. Preserve its original
    // control until the actual stop observer joins it; routes have their own
    // independent original handle in the same retained completion.
    let route_cleanup = completion
        .wait_routes(tokio::time::Instant::now() + Duration::from_secs(5))
        .await;
    match route_cleanup {
        Ok(()) => clear_egress_control(&proxy.egress_interface, "tun_runtime_exited"),
        Err(error) => {
            tracing::warn!(%error, "retaining TUN physical egress after route cleanup failure");
            let mut last_error = proxy.tun_last_error.lock().unwrap();
            let error = format!("TUN route cleanup failed after runtime exit: {error}");
            *last_error = Some(match last_error.take() {
                Some(runtime_error) => format!("{runtime_error}; {error}"),
                None => error,
            });
        }
    }
}

pub(super) fn clear_matching_tun_info(proxy: &Proxy, id: u64) {
    let mut info = proxy.tun_info.lock().unwrap();
    if info.as_ref().is_some_and(|info| info.id == id) {
        debug!(id, "clearing TUN runtime state");
        info.take();
    }
}
