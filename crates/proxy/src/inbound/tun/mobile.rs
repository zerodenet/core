//! Host-owned packet devices use the existing System TUN lifecycle.
use super::*;
use zero_platform_tokio::contract::component::PacketDeviceBinding;

impl Proxy {
    /// Attach a bounded in-process packet bridge without changing host routes.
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
        #[cfg(target_os = "android")]
        let protector_pin = Some(Arc::new(
            self.egress_interface
                .pin_socket_protector()
                .map_err(EngineError::Io)?,
        ));
        #[cfg(not(target_os = "android"))]
        let protector_pin = None;
        let name: Arc<str> = interface
            .name
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| device.name())
            .into();
        let bridge_id = zero_tun::register_host_packet_bridge(device);
        // Cancellation before acquisition must also remove the pending device.
        struct PendingBridge(u64);
        impl Drop for PendingBridge {
            fn drop(&mut self) {
                zero_tun::drop_host_packet_bridge(self.0);
            }
        }
        let _pending = PendingBridge(bridge_id);
        self.start_tun_internal(TunStartSpec {
            name: Some(&name),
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
            external_fd: None,
            protector_pin,
            binding_override: Some(PacketDeviceBinding::HostBridge {
                bridge_id,
                interface: name.clone(),
                mtu,
            }),
        })
        .await
    }

    /// Adopt a borrowed native utun descriptor on Apple platforms.
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    pub async fn start_adopted_tun(
        &self,
        fd: i32,
        interface: TunInterfaceOptions<'_>,
        mtu: u16,
        tag: &str,
        dual_stack: bool,
        dns_hijack: bool,
    ) -> Result<(), EngineError> {
        let name: Arc<str> = interface
            .name
            .filter(|name| !name.is_empty())
            .unwrap_or("utun0")
            .into();
        self.start_tun_internal(TunStartSpec {
            name: Some(&name),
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
            external_fd: None,
            protector_pin: None,
            binding_override: Some(PacketDeviceBinding::Descriptor {
                fd,
                interface: name.clone(),
            }),
        })
        .await
    }
}
