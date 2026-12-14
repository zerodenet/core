//! Concrete `ZeroHandle` backed by a real `zero-proxy` runtime.

use std::sync::Mutex;
use std::time::Duration;

use tokio::runtime::{Builder as RuntimeBuilder, Runtime};
use tokio::time::Instant;
use zero_api::{CommandRequest, CommandService, QueryRequest, QueryService};
use zero_config::{RuntimeConfig, RuntimeProfile};
use zero_engine::EngineHandle;
use zero_proxy::{Proxy, ProxyHandle, RunningProxy, TunInterfaceOptions};
use zero_tun::{HostPacketBridge, HostPacketEndpoint, HostPacketError};

use crate::callbacks::ZeroHostCallbacks;
use crate::options::{
    parse_dns_servers, ZeroNetworkChangeOptions, ZeroStartOptions, ZeroTunMode, ZeroTunOptions,
};

#[cfg(test)]
mod tests;

pub struct ZeroHandle {
    rt: Runtime,
    running: Mutex<Option<RunningProxy>>,
    proxy_handle: ProxyHandle,
    packet_endpoint: Mutex<Option<HostPacketEndpoint>>,
    profile: Option<RuntimeProfile>,
}

impl ZeroHandle {
    pub(crate) fn start(
        options: ZeroStartOptions,
        callbacks: Option<ZeroHostCallbacks>,
    ) -> Result<Self, String> {
        let mut config = load_config(&options)?;
        config.runtime.profile = config.runtime.profile.or(options.profile);
        config.runtime.apply_configured_profile();
        config.validate().map_err(|err| err.to_string())?;
        zero_proxy::validate_config(&config).map_err(|err| err.to_string())?;

        let system_dns = options
            .system_dns
            .as_deref()
            .map(parse_dns_servers)
            .transpose()?;

        let worker_threads = options.effective_worker_threads(config.runtime.profile);
        let rt = RuntimeBuilder::new_multi_thread()
            .worker_threads(worker_threads)
            .thread_name("zero-mobile-worker")
            .enable_all()
            .build()
            .map_err(|err| format!("failed to build tokio runtime: {err}"))?;

        let installed_protector = callbacks
            .as_ref()
            .and_then(ZeroHostCallbacks::socket_protector);
        let startup =
            (|| -> Result<(RunningProxy, ProxyHandle, Option<HostPacketEndpoint>), String> {
                let _entered = rt.enter();
                let proxy = Proxy::new(config)
                    .map_err(|err| format!("failed to initialize proxy: {err}"))?;
                if let Some(servers) = system_dns {
                    proxy
                        .egress_interface_control()
                        .set_system_dns_override((!servers.is_empty()).then_some(servers));
                }
                proxy
                    .set_socket_protector(installed_protector)
                    .map_err(|err| format!("failed to install socket protector: {err}"))?;
                let proxy_handle =
                    ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone());

                let ready_timeout = Duration::from_millis(options.ready_timeout_ms.max(100));
                let running = rt.block_on(async {
                    let running = proxy.spawn();
                    if let Err(err) = running.wait_ready(Instant::now() + ready_timeout).await {
                        let _ = running.shutdown().await;
                        return Err(format!("proxy failed to become ready: {err}"));
                    }
                    Ok::<RunningProxy, String>(running)
                })?;

                let packet_endpoint = match options.tun {
                    Some(tun) if tun.mode != ZeroTunMode::None => {
                        match start_initial_tun(&rt, &proxy_handle, &tun, callbacks.as_ref()) {
                            Ok(endpoint) => endpoint,
                            Err(err) => {
                                let _ = rt.block_on(running.shutdown());
                                return Err(err);
                            }
                        }
                    }
                    _ => None,
                };

                Ok((running, proxy_handle, packet_endpoint))
            })();

        match startup {
            Ok((running, proxy_handle, packet_endpoint)) => Ok(Self {
                rt,
                running: Mutex::new(Some(running)),
                proxy_handle,
                packet_endpoint: Mutex::new(packet_endpoint),
                profile: options.profile,
            }),
            Err(err) => Err(err),
        }
    }

    pub(crate) fn query(&self, request_json: &str) -> Result<String, String> {
        let request: QueryRequest =
            serde_json::from_str(request_json).map_err(|err| format!("invalid query: {err}"))?;
        let _entered = self.rt.enter();
        let response = self.proxy_handle.query(request);
        serde_json::to_string(&response)
            .map_err(|err| format!("failed to serialize query response: {err}"))
    }

    pub(crate) fn execute(&self, command_json: &str) -> Result<String, String> {
        let command: CommandRequest =
            serde_json::from_str(command_json).map_err(|err| format!("invalid command: {err}"))?;
        // Synchronous control commands drive their own async work through the
        // current Handle. Enter it without nesting Runtime::block_on.
        let _entered = self.rt.enter();
        let response = self.proxy_handle.execute(command);
        serde_json::to_string(&response)
            .map_err(|err| format!("failed to serialize command response: {err}"))
    }

    pub(crate) fn reload_config_json(
        &self,
        config_json: &str,
        timeout_ms: u64,
    ) -> Result<(), String> {
        let mut config = RuntimeConfig::parse(config_json)
            .map_err(|err| format!("invalid RuntimeConfig JSON: {err}"))?;
        config.runtime.profile = config.runtime.profile.or(self.profile);
        config.runtime.apply_configured_profile();
        let timeout = Duration::from_millis(if timeout_ms == 0 { 15_000 } else { timeout_ms });
        self.rt.block_on(
            self.proxy_handle
                .apply_runtime_config_and_wait(config, timeout),
        )
    }

    pub(crate) fn notify_network_change(&self, network_json: Option<&str>) -> Result<u64, String> {
        let options: ZeroNetworkChangeOptions = match network_json {
            Some(raw) if !raw.trim().is_empty() => serde_json::from_str(raw)
                .map_err(|err| format!("invalid network change JSON: {err}"))?,
            _ => ZeroNetworkChangeOptions::default(),
        };
        let ipv4 = options
            .ipv4_interface
            .map(|spec| spec.into_egress())
            .transpose()?;
        let ipv6 = options
            .ipv6_interface
            .map(|spec| spec.into_egress())
            .transpose()?;
        let dns = options
            .dns_servers
            .as_deref()
            .map(parse_dns_servers)
            .transpose()?;
        Ok(self
            .rt
            .block_on(self.proxy_handle.notify_network_change(ipv4, ipv6, dns)))
    }

    pub(crate) fn trim_memory(&self) -> Result<String, String> {
        let report = self.rt.block_on(self.proxy_handle.trim_memory());
        serde_json::to_string(&report)
            .map_err(|err| format!("failed to serialize memory trim report: {err}"))
    }

    pub(crate) fn set_system_dns(&self, servers: Option<Vec<std::net::IpAddr>>) {
        self.rt.block_on(self.proxy_handle.set_system_dns(servers));
    }

    pub(crate) fn tun_push_packet(&self, packet: &[u8]) -> Result<i32, String> {
        let endpoint = self
            .packet_endpoint
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .ok_or_else(|| "packet-bridge TUN is not active".to_owned())?;
        match endpoint.push_inbound(packet) {
            Ok(()) => Ok(0),
            Err(HostPacketError::QueueFull) => Ok(1),
            Err(err) => Err(err.to_string()),
        }
    }

    pub(crate) fn tun_pop_packet(
        &self,
        out_buf: &mut [u8],
        timeout_ms: u32,
    ) -> Result<i32, String> {
        let endpoint = self
            .packet_endpoint
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .ok_or_else(|| "packet-bridge TUN is not active".to_owned())?;
        let packet = if timeout_ms == 0 {
            endpoint.try_pop_outbound()
        } else {
            endpoint.pop_outbound_timeout(Duration::from_millis(u64::from(timeout_ms)))
        };
        match packet {
            Some(bytes) => {
                if bytes.len() > out_buf.len() {
                    return Err(format!(
                        "outbound packet ({} bytes) exceeds caller buffer ({} bytes)",
                        bytes.len(),
                        out_buf.len()
                    ));
                }
                out_buf[..bytes.len()].copy_from_slice(&bytes);
                i32::try_from(bytes.len()).map_err(|_| "packet length exceeds i32".to_owned())
            }
            None => {
                if endpoint.is_closed() {
                    Err("host packet bridge is closed".to_owned())
                } else {
                    Ok(0)
                }
            }
        }
    }

    pub(crate) fn tun_attach_fd(
        &self,
        fd: i32,
        tun_options_json: Option<&str>,
    ) -> Result<(), String> {
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios"
        ))]
        {
            let tun: ZeroTunOptions = match tun_options_json {
                Some(raw) if !raw.trim().is_empty() => serde_json::from_str(raw)
                    .map_err(|err| format!("invalid TUN options JSON: {err}"))?,
                _ => ZeroTunOptions::default(),
            };
            self.rt
                .block_on(super::tun::start_fd(
                    &self.proxy_handle,
                    fd,
                    TunInterfaceOptions {
                        name: tun.interface.as_deref(),
                        addr: &tun.addr,
                        mask: &tun.mask,
                        secondary_addr: tun.secondary_addr.as_deref(),
                    },
                    tun.mtu,
                    &tun.tag,
                    tun.dual_stack,
                    tun.dns_hijack,
                ))
                .map_err(|err| format!("failed to attach TUN fd {fd}: {err}"))
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios"
        )))]
        {
            let _ = (fd, tun_options_json);
            Err(
                "native TUN fd adoption is unsupported on this platform; use packet_bridge mode"
                    .to_owned(),
            )
        }
    }

    pub(crate) fn tun_stop(&self) -> Result<(), String> {
        let stop_result = self
            .rt
            .block_on(self.proxy_handle.stop_tun())
            .map_err(|err| format!("failed to stop TUN: {err}"));
        if let Some(endpoint) = self
            .packet_endpoint
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            endpoint.close();
        }
        stop_result
    }

    pub(crate) fn shutdown(self) {
        let _ = self.rt.block_on(self.proxy_handle.stop_tun());
        if let Some(endpoint) = self
            .packet_endpoint
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            endpoint.close();
        }
        if let Some(running) = self
            .running
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = self.rt.block_on(running.shutdown());
        }
    }
}

fn load_config(options: &ZeroStartOptions) -> Result<RuntimeConfig, String> {
    match (&options.config_json, &options.config_path) {
        (Some(json), _) => {
            RuntimeConfig::parse(json).map_err(|err| format!("failed to parse config_json: {err}"))
        }
        (None, Some(path)) => {
            let raw = std::fs::read_to_string(path)
                .map_err(|err| format!("failed to read config_path `{path}`: {err}"))?;
            let source_dir = std::path::Path::new(path)
                .parent()
                .map(std::path::Path::to_path_buf);
            RuntimeConfig::parse_with_source_dir(&raw, source_dir)
                .map_err(|err| format!("failed to parse config_path `{path}`: {err}"))
        }
        (None, None) => {
            Err("options must specify either `config_json` or `config_path`".to_owned())
        }
    }
}

fn start_initial_tun(
    rt: &Runtime,
    proxy_handle: &ProxyHandle,
    tun: &ZeroTunOptions,
    callbacks: Option<&ZeroHostCallbacks>,
) -> Result<Option<HostPacketEndpoint>, String> {
    match tun.mode {
        ZeroTunMode::None => Ok(None),
        ZeroTunMode::PacketBridge => {
            let name = tun
                .interface
                .clone()
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| "zero-bridge0".to_owned());
            let (device, endpoint) =
                HostPacketBridge::pair(name.clone(), tun.mtu, tun.rx_capacity, tun.tx_capacity);
            if let Some(cb) = callbacks.and_then(ZeroHostCallbacks::outbound_packet_callback) {
                endpoint.set_outbound_callback(Some(cb));
            }
            rt.block_on(proxy_handle.start_host_packet_tun(
                device,
                TunInterfaceOptions {
                    name: Some(&name),
                    addr: &tun.addr,
                    mask: &tun.mask,
                    secondary_addr: tun.secondary_addr.as_deref(),
                },
                tun.mtu,
                &tun.tag,
                tun.dual_stack,
                tun.dns_hijack,
            ))
            .map_err(|err| format!("failed to start packet-bridge TUN: {err}"))?;
            Ok(Some(endpoint))
        }
        ZeroTunMode::Fd => {
            let fd = tun
                .fd
                .ok_or_else(|| "tun.mode = \"fd\" requires a non-negative `tun.fd`".to_owned())?;
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios"
            ))]
            {
                rt.block_on(super::tun::start_fd(
                    proxy_handle,
                    fd,
                    TunInterfaceOptions {
                        name: tun.interface.as_deref(),
                        addr: &tun.addr,
                        mask: &tun.mask,
                        secondary_addr: tun.secondary_addr.as_deref(),
                    },
                    tun.mtu,
                    &tun.tag,
                    tun.dual_stack,
                    tun.dns_hijack,
                ))
                .map_err(|err| format!("failed to start adopted TUN fd {fd}: {err}"))?;
                Ok(None)
            }
            #[cfg(not(any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios"
            )))]
            {
                let _ = fd;
                Err(
                    "tun.mode = \"fd\" is unsupported on this platform; use `packet_bridge`"
                        .to_owned(),
                )
            }
        }
    }
}
