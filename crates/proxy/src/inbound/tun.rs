//! TUN inbound lifecycle and proxy-kernel integration.

#[cfg(feature = "raw-ip-runtime")]
pub(crate) mod budget;
pub(crate) mod completion;
mod config;
#[cfg(feature = "raw-ip-runtime")]
pub(crate) mod exit;
mod lifecycle;
#[cfg(feature = "raw-ip-runtime")]
mod managed;
#[cfg(all(test, feature = "raw-ip-runtime"))]
mod packet;
#[cfg(feature = "raw-ip-runtime")]
mod policy;
mod recovery;
#[cfg(feature = "raw-ip-runtime")]
pub(crate) use policy::TunIngressOptions;
#[cfg(feature = "raw-ip-runtime")]
mod routes;
#[cfg(any(test, feature = "raw-ip-runtime"))]
mod runtime;
#[cfg(feature = "raw-ip-runtime")]
pub(crate) use runtime::serve_dns_tcp_owned;
#[cfg(feature = "raw-ip-runtime")]
pub(crate) use sniff::sniff_tcp_target_with_options;
#[cfg(feature = "raw-ip-runtime")]
mod sniff;
#[cfg(feature = "raw-ip-runtime")]
pub(crate) mod source;
#[cfg(feature = "raw-ip-runtime")]
mod statistics;
#[cfg(all(feature = "udp-runtime", any(test, feature = "raw-ip-runtime")))]
pub(crate) mod udp;

use std::io;
use std::net::IpAddr;
#[cfg(feature = "raw-ip-runtime")]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(feature = "raw-ip-runtime")]
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "raw-ip-runtime")]
use tracing::info;
use zero_engine::EngineError;

#[cfg(feature = "raw-ip-runtime")]
use crate::runtime::TunControl;
use crate::runtime::{Proxy, TunInfo};
use config::parse_interface_addresses;
#[cfg(test)]
use lifecycle::finalize_tun_runtime_exit;
#[cfg(feature = "raw-ip-runtime")]
use lifecycle::log_tun_generation_change;
use lifecycle::{clear_egress_after_route_cleanup, clear_matching_tun_info};

#[cfg(feature = "raw-ip-runtime")]
static NEXT_TUN_ID: AtomicU64 = AtomicU64::new(1);
const MAX_CAPTURE_ROUTE_PREFIXES: usize = 512;

#[derive(Clone, Debug)]
pub struct TunRuntimeOptions {
    pub auto_route: bool,
    pub include_cidrs: Vec<ipnet::IpNet>,
    pub exclude_cidrs: Vec<ipnet::IpNet>,
    pub dual_stack: bool,
    pub strict_route: bool,
    pub dns_hijack: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct TunInterfaceOptions<'a> {
    pub name: Option<&'a str>,
    pub addr: &'a str,
    pub mask: &'a str,
    pub secondary_addr: Option<&'a str>,
}

#[derive(Default)]
struct TunStartPreparation {
    #[cfg(feature = "raw-ip-runtime")]
    config: Option<Arc<zero_config::RuntimeConfig>>,
    #[cfg(feature = "raw-ip-runtime")]
    recovery: Option<Arc<budget::TunBudgetRecovery>>,
}

struct TunStartSpec<'a> {
    name: Option<&'a str>,
    addr: &'a str,
    mask: &'a str,
    secondary_addr: Option<&'a str>,
    mtu: u16,
    tag: &'a str,
    options: TunRuntimeOptions,
    managed_config: Option<zero_config::TunConfig>,
    prepared_network: Option<PreparedTunNetwork>,
    #[cfg(feature = "raw-ip-runtime")]
    binding_override: Option<zero_platform_tokio::contract::component::PacketDeviceBinding>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PreparedTunNetwork {
    dns_hijack: bool,
    route_exclusions: Vec<IpAddr>,
}

fn tun_route_exclusion_required(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            !address.is_unspecified()
                && !address.is_loopback()
                && !address.is_multicast()
                && !address.is_broadcast()
                && !address.is_link_local()
        }
        IpAddr::V6(address) => {
            !address.is_unspecified()
                && !address.is_loopback()
                && !address.is_multicast()
                && !address.is_unicast_link_local()
                && (address.segments()[0] & 0xffc0) != 0xfec0
        }
    }
}

fn configured_tun_is_current(
    current: &TunInfo,
    desired: &zero_config::TunConfig,
    network_mtu: u16,
    prepared: &PreparedTunNetwork,
) -> bool {
    current.managed_config.as_ref() == Some(desired)
        && current.mtu == desired.effective_mtu(network_mtu)
        && current.dns_hijack == prepared.dns_hijack
        && current.route_exclusions == prepared.route_exclusions
}

impl Proxy {
    pub async fn start_tun(
        &self,
        interface: TunInterfaceOptions<'_>,
        mtu: u16,
        tag: &str,
        options: TunRuntimeOptions,
    ) -> Result<(), EngineError> {
        let TunInterfaceOptions {
            name,
            addr,
            mask,
            secondary_addr,
        } = interface;
        self.start_tun_internal(TunStartSpec {
            name,
            addr,
            mask,
            secondary_addr,
            mtu,
            tag,
            options,
            managed_config: None,
            prepared_network: None,
            #[cfg(feature = "raw-ip-runtime")]
            binding_override: None,
        })
        .await
    }

    /// Start the TUN inbound over an in-process [`zero_tun::HostPacketDevice`]
    /// (e.g. iOS `NEPacketTunnelFlow` or cross-platform mobile FFI bridge).
    ///
    /// Automatic host routing and strict firewall guards are disabled because
    /// the mobile VPN framework owns interface addresses and route tables.
    #[cfg(feature = "raw-ip-runtime")]
    pub async fn start_host_packet_tun(
        &self,
        device: zero_tun::HostPacketDevice,
        interface: TunInterfaceOptions<'_>,
        mtu: u16,
        tag: &str,
        dual_stack: bool,
        dns_hijack: bool,
    ) -> Result<(), EngineError> {
        use zero_tun::TunDevice;
        let iface_name: Arc<str> = Arc::from(
            interface
                .name
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| device.name()),
        );
        let bridge_id = zero_tun::register_host_packet_bridge(device);
        let result = self
            .start_tun_internal(TunStartSpec {
                name: Some(&iface_name),
                addr: interface.addr,
                mask: interface.mask,
                secondary_addr: interface.secondary_addr,
                mtu,
                tag,
                options: TunRuntimeOptions {
                    auto_route: false,
                    include_cidrs: Vec::new(),
                    exclude_cidrs: Vec::new(),
                    dual_stack,
                    strict_route: false,
                    dns_hijack,
                },
                managed_config: None,
                prepared_network: None,
                binding_override: Some(
                    zero_platform_tokio::contract::component::PacketDeviceBinding::HostBridge {
                        bridge_id,
                        interface: iface_name.clone(),
                        mtu,
                    },
                ),
            })
            .await;
        if result.is_err() {
            zero_tun::drop_host_packet_bridge(bridge_id);
        }
        result
    }

    /// Start the TUN inbound by adopting a host-owned native TUN descriptor
    /// (Android `VpnService.Builder.establish()` fd, iOS `utun` fd, or
    /// pre-opened Linux/macOS TUN fd).
    #[cfg(all(
        feature = "raw-ip-runtime",
        any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios"
        )
    ))]
    pub async fn start_adopted_tun(
        &self,
        fd: i32,
        interface: TunInterfaceOptions<'_>,
        mtu: u16,
        tag: &str,
        dual_stack: bool,
        dns_hijack: bool,
    ) -> Result<(), EngineError> {
        let iface_name: Arc<str> = Arc::from(
            interface
                .name
                .filter(|name| !name.is_empty())
                .unwrap_or("tun0"),
        );
        self.start_tun_internal(TunStartSpec {
            name: Some(&iface_name),
            addr: interface.addr,
            mask: interface.mask,
            secondary_addr: interface.secondary_addr,
            mtu,
            tag,
            options: TunRuntimeOptions {
                auto_route: false,
                include_cidrs: Vec::new(),
                exclude_cidrs: Vec::new(),
                dual_stack,
                strict_route: false,
                dns_hijack,
            },
            managed_config: None,
            prepared_network: None,
            binding_override: Some(
                zero_platform_tokio::contract::component::PacketDeviceBinding::Descriptor {
                    fd,
                    interface: iface_name.clone(),
                },
            ),
        })
        .await
    }

    async fn start_tun_internal(&self, spec: TunStartSpec<'_>) -> Result<(), EngineError> {
        let _operation = self.tun_operation_lock.lock().await;
        self.start_tun_prepared(spec, TunStartPreparation::default())
            .await
    }

    async fn start_tun_prepared(
        &self,
        spec: TunStartSpec<'_>,
        prepared: TunStartPreparation,
    ) -> Result<(), EngineError> {
        #[cfg(not(feature = "raw-ip-runtime"))]
        let _ = prepared;
        let TunStartSpec {
            name,
            addr,
            mask,
            secondary_addr,
            mtu,
            tag,
            options,
            managed_config,
            prepared_network,
            #[cfg(feature = "raw-ip-runtime")]
            binding_override,
        } = spec;
        let TunRuntimeOptions {
            auto_route,
            include_cidrs,
            exclude_cidrs,
            dual_stack,
            strict_route,
            dns_hijack,
        } = options;
        #[cfg(not(feature = "raw-ip-runtime"))]
        let _ = (&name, &tag, strict_route, dns_hijack);
        if (!include_cidrs.is_empty() || !exclude_cidrs.is_empty()) && !auto_route {
            return Err(EngineError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN include/exclude CIDRs require automatic routes",
            )));
        }
        if include_cidrs.len() > 128 {
            return Err(EngineError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN include CIDRs support at most 128 entries",
            )));
        }
        if exclude_cidrs.len() > 128 {
            return Err(EngineError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN exclude CIDRs support at most 128 entries",
            )));
        }
        let unique_include_cidrs = include_cidrs
            .iter()
            .collect::<std::collections::HashSet<_>>();
        if unique_include_cidrs.len() != include_cidrs.len() {
            return Err(EngineError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN include CIDRs must not contain duplicates",
            )));
        }
        let unique_exclude_cidrs = exclude_cidrs
            .iter()
            .collect::<std::collections::HashSet<_>>();
        if unique_exclude_cidrs.len() != exclude_cidrs.len() {
            return Err(EngineError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN exclude CIDRs must not contain duplicates",
            )));
        }
        if !cfg!(feature = "udp-runtime") {
            return Err(EngineError::Io(io::Error::new(
                io::ErrorKind::Unsupported,
                "TUN requires the zero-proxy `udp-runtime` feature",
            )));
        }
        let current = self.tun_control.lock().unwrap().as_ref().map(|control| {
            (
                control.id,
                *control.shutdown.borrow(),
                control.completion.clone(),
                {
                    #[cfg(feature = "raw-ip-runtime")]
                    {
                        control.budget_recovery.clone()
                    }
                    #[cfg(not(feature = "raw-ip-runtime"))]
                    {
                        None::<()>
                    }
                },
            )
        });
        if let Some((id, stopping, completion, recovery)) = current {
            #[cfg(feature = "raw-ip-runtime")]
            let replacing = prepared.recovery.as_ref().is_some_and(|expected| {
                recovery
                    .as_ref()
                    .is_some_and(|actual| Arc::ptr_eq(actual, expected))
            }) && completion.resources_complete().await;
            #[cfg(not(feature = "raw-ip-runtime"))]
            let replacing = {
                let _ = &recovery;
                false
            };
            #[cfg(feature = "raw-ip-runtime")]
            let no_budget_recovery = prepared.recovery.is_none() && recovery.is_none();
            #[cfg(not(feature = "raw-ip-runtime"))]
            let no_budget_recovery = true;
            if !replacing {
                if stopping && no_budget_recovery {
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                    let _ = completion.wait_main(deadline).await;
                    let _ = completion.wait_routes(deadline).await;
                    #[cfg(any(
                        target_os = "linux",
                        target_os = "android",
                        target_os = "macos",
                        target_os = "ios",
                        target_os = "windows"
                    ))]
                    let _ = completion.wait_native(deadline).await;
                    if completion.resources_complete().await {
                        let retired = {
                            let mut control = self.tun_control.lock().unwrap();
                            if control.as_ref().is_some_and(|actual| {
                                actual.id == id && {
                                    #[cfg(feature = "raw-ip-runtime")]
                                    {
                                        actual.budget_recovery.is_none()
                                    }
                                    #[cfg(not(feature = "raw-ip-runtime"))]
                                    {
                                        true
                                    }
                                }
                            }) {
                                control.take()
                            } else {
                                None
                            }
                        };
                        drop(retired);
                        clear_egress_after_route_cleanup(&self.egress_interface, true);
                        clear_matching_tun_info(self, id);
                        self.tun_last_error.lock().unwrap().take();
                    } else {
                        let message = match self.tun_last_error.lock().unwrap().as_deref() {
                            Some(detail) => format!(
                                "previous TUN cleanup remains unconfirmed ({detail}); cannot start a new TUN instance"
                            ),
                            None => {
                                "previous TUN cleanup remains unconfirmed; cannot start a new TUN instance"
                                    .to_owned()
                            }
                        };
                        return Err(io::Error::new(io::ErrorKind::WouldBlock, message).into());
                    }
                } else {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "TUN is already running",
                    )
                    .into());
                }
            }
        } else {
            #[cfg(feature = "raw-ip-runtime")]
            if prepared.recovery.is_some() {
                return Err(
                    io::Error::other("System TUN budget recovery lost its actual control").into(),
                );
            }
        }
        if mtu < 576 {
            return Err(EngineError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN MTU must be at least 576",
            )));
        }
        let interface_addresses =
            parse_interface_addresses(addr, mask, secondary_addr, dual_stack)?;
        if let Some(cidr) = include_cidrs.iter().chain(&exclude_cidrs).find(|cidr| {
            !interface_addresses
                .iter()
                .any(|address| address.address.is_ipv6() == cidr.addr().is_ipv6())
        }) {
            return Err(EngineError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("TUN capture CIDR `{cidr}` has no configured interface address family"),
            )));
        }
        let compiled_route_count = interface_addresses
            .iter()
            .map(|address| {
                zero_tun::capture_route_prefixes_with_exclusions(
                    address.address,
                    &include_cidrs,
                    &exclude_cidrs,
                )
                .len()
            })
            .sum::<usize>();
        if compiled_route_count > MAX_CAPTURE_ROUTE_PREFIXES {
            return Err(EngineError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "TUN capture plan expands to {compiled_route_count} routes; maximum is {MAX_CAPTURE_ROUTE_PREFIXES}"
                ),
            )));
        }
        let route_addresses = interface_addresses
            .iter()
            .filter(|address| {
                !zero_tun::capture_route_prefixes_with_exclusions(
                    address.address,
                    &include_cidrs,
                    &exclude_cidrs,
                )
                .is_empty()
            })
            .map(|address| (address.address, address.netmask))
            .collect::<Vec<_>>();
        if auto_route && route_addresses.is_empty() {
            return Err(EngineError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN include/exclude CIDRs leave no captured route for a configured interface family",
            )));
        }
        let mut tun_owned_addresses = interface_addresses
            .iter()
            .map(|address| address.address)
            .collect::<Vec<_>>();
        tun_owned_addresses.extend(
            interface_addresses
                .iter()
                .filter_map(|address| next_ip(address.address)),
        );
        // Declarative TUN/Fake-IP pairs are cross-validated together before
        // the runtime config is staged. Command-driven TUN starts have no such
        // candidate config, so they must still validate against the committed
        // resolver here.
        if managed_config.is_none() {
            if let Some(conflict) = self.resolver.fake_ip_conflict(&tun_owned_addresses) {
                return Err(EngineError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Fake-IP pool overlaps TUN-owned address `{conflict}`; choose a non-overlapping DNS fake-IP CIDR"
                    ),
                )));
            }
        }
        #[cfg(feature = "raw-ip-runtime")]
        {
            let _ = prepared_network;
            self.start_managed_tun(
                managed::Start {
                    name: name.map(str::to_owned),
                    raw_addr: addr.to_owned(),
                    addresses: interface_addresses,
                    route_addresses,
                    mtu,
                    tag: tag.to_owned(),
                    options: TunRuntimeOptions {
                        auto_route,
                        include_cidrs,
                        exclude_cidrs,
                        dual_stack,
                        strict_route,
                        dns_hijack,
                    },
                    managed_config,
                    dns_hijacked_queries: Arc::new(AtomicU64::new(0)),
                    binding_override,
                },
                prepared
                    .config
                    .unwrap_or_else(|| self.engine().runtime_snapshot().resource_config().clone()),
                prepared.recovery,
            )
            .await
        }
        #[cfg(not(feature = "raw-ip-runtime"))]
        {
            // udp-runtime implies raw-ip-runtime. No legal enabled TUN build
            // can reach a second native creator or private stack executor.
            let _ = (prepared_network, route_addresses, interface_addresses);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "TUN requires the zero-proxy `udp-runtime` feature",
            )
            .into())
        }
    }
}

fn next_ip(address: IpAddr) -> Option<IpAddr> {
    match address {
        IpAddr::V4(address) => address
            .to_bits()
            .checked_add(1)
            .map(std::net::Ipv4Addr::from_bits)
            .map(IpAddr::V4),
        IpAddr::V6(address) => address
            .to_bits()
            .checked_add(1)
            .map(std::net::Ipv6Addr::from_bits)
            .map(IpAddr::V6),
    }
}

#[cfg(test)]
mod tests;
