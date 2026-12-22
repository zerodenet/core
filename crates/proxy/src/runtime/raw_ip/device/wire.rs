//! A validated wire peer uses the same original client worker owner.
use super::*;
mod carrier;
mod native;
pub(super) use carrier::Carrier;
pub(super) use native::{HostedWireRebind, NativeWireInput, WireReads};
pub(crate) use native::{PendingNativeWire, WireRebindRequest};
enum WireOriginal {
    #[cfg(test)]
    Existing(Arc<dyn RawIpWireCarrier>),
    Hosted(NativeWireInput),
    Logical(NativeWireInput),
}

pub(crate) struct WireStackRecipe {
    local_addresses: Vec<IpAddr>,
    mtu: u16,
    endpoint: SocketAddr,
    original: WireOriginal,
    tunnel: Box<dyn RawIpTunnel>,
    options: super::super::RawIpStackOptions,
}
impl WireStackRecipe {
    pub(crate) fn prepare_hosted(
        local_addresses: Vec<IpAddr>,
        mtu: u16,
        endpoint: SocketAddr,
        tunnel: Box<dyn RawIpTunnel>,
        options: super::super::RawIpStackOptions,
    ) -> Result<
        (
            Self,
            PendingNativeWire,
            Arc<super::super::carrier::HostedRawIpWireCarrier>,
        ),
        EngineError,
    > {
        ClientUdpStack::validate_configuration(&local_addresses, mtu, options.udp_receive_queue)
            .map_err(stack_udp_error)?;
        let carrier = super::super::carrier::HostedRawIpWireCarrier::new();
        let (input, pending) = NativeWireInput::channel(carrier.clone());
        Ok((
            Self {
                local_addresses,
                mtu,
                endpoint,
                original: WireOriginal::Hosted(input),
                tunnel,
                options,
            },
            pending,
            carrier,
        ))
    }

    /// No path is opened here. The same actual wire first waits at its input
    /// gate; only its registered Source may hand in the exact logical path.
    pub(crate) fn prepare_logical(
        local_addresses: Vec<IpAddr>,
        mtu: u16,
        endpoint: SocketAddr,
        tunnel: Box<dyn RawIpTunnel>,
        options: super::super::RawIpStackOptions,
        memory: &zero_platform_tokio::contract::component::PacketDriverMetadataView,
    ) -> Result<(Self, PendingNativeWire), EngineError> {
        ClientUdpStack::validate_configuration(&local_addresses, mtu, options.udp_receive_queue)
            .map_err(stack_udp_error)?;
        let carrier = Carrier::logical(memory)?;
        let (input, pending) = NativeWireInput::logical_channel(carrier);
        Ok((
            Self {
                local_addresses,
                mtu,
                endpoint,
                original: WireOriginal::Logical(input),
                tunnel,
                options,
            },
            pending,
        ))
    }

    /// Native acquisition belongs to the original provider before this unique
    /// carrier view is transferred. This constructor starts no driver/task.
    /// Explicit library regressions supply their original carrier directly.
    /// Ordinary standalone production uses the hosted unique-input recipe.
    #[cfg(test)]
    pub(crate) fn prepare(
        local_addresses: Vec<IpAddr>,
        mtu: u16,
        endpoint: SocketAddr,
        carrier: Arc<dyn RawIpWireCarrier>,
        tunnel: Box<dyn RawIpTunnel>,
        options: super::super::RawIpStackOptions,
    ) -> Result<Self, EngineError> {
        ClientUdpStack::validate_configuration(&local_addresses, mtu, options.udp_receive_queue)
            .map_err(stack_udp_error)?;
        Ok(Self {
            local_addresses,
            mtu,
            endpoint,
            original: WireOriginal::Existing(carrier),
            tunnel,
            options,
        })
    }
    pub(in crate::runtime::raw_ip::device) fn start_with_workers(
        self,
        workers: Arc<super::workers::DeviceWorkers>,
    ) -> Result<Arc<SharedRawIpDevice>, EngineError> {
        SharedRawIpDevice::start_wire_stack(
            self.local_addresses,
            self.mtu,
            self.endpoint,
            self.original,
            self.tunnel,
            self.options,
            workers,
        )
    }
}

impl SharedRawIpDevice {
    #[cfg(test)]
    pub(crate) fn start(
        local_addresses: Vec<IpAddr>,
        mtu: u16,
        endpoint: SocketAddr,
        socket: TokioDatagramSocket,
        tunnel: Box<dyn RawIpTunnel>,
    ) -> Result<Arc<Self>, EngineError> {
        Self::start_with_carrier(
            local_addresses,
            mtu,
            endpoint,
            Arc::new(DirectRawIpWireCarrier::new(socket)),
            tunnel,
        )
    }

    #[cfg(test)]
    pub(crate) fn start_with_carrier(
        local_addresses: Vec<IpAddr>,
        mtu: u16,
        endpoint: SocketAddr,
        carrier: Arc<dyn RawIpWireCarrier>,
        tunnel: Box<dyn RawIpTunnel>,
    ) -> Result<Arc<Self>, EngineError> {
        Self::start_metered(
            local_addresses,
            mtu,
            endpoint,
            carrier,
            tunnel,
            Default::default(),
        )
    }

    #[cfg(test)]
    pub(crate) fn start_metered(
        local_addresses: Vec<IpAddr>,
        mtu: u16,
        endpoint: SocketAddr,
        carrier: Arc<dyn RawIpWireCarrier>,
        tunnel: Box<dyn RawIpTunnel>,
        options: super::super::RawIpStackOptions,
    ) -> Result<Arc<Self>, EngineError> {
        let task = workers::DeviceWorkers::new();
        Self::start_wire_stack(
            local_addresses,
            mtu,
            endpoint,
            WireOriginal::Existing(carrier),
            tunnel,
            options,
            task,
        )
    }

    fn start_wire_stack(
        local_addresses: Vec<IpAddr>,
        mtu: u16,
        endpoint: SocketAddr,
        original: WireOriginal,
        tunnel: Box<dyn RawIpTunnel>,
        options: super::super::RawIpStackOptions,
        task: Arc<workers::DeviceWorkers>,
    ) -> Result<Arc<Self>, EngineError> {
        let (carrier, input): (Carrier, Option<NativeWireInput>) = match original {
            #[cfg(test)]
            WireOriginal::Existing(carrier) => (Carrier::Existing(carrier), None),
            WireOriginal::Hosted(mut input) | WireOriginal::Logical(mut input) => {
                input.workers = Arc::downgrade(&task);
                (input.carrier.clone(), Some(input))
            }
        };
        let returns = Arc::new(PacketReturns::new_for_options(
            &options,
            task.requires_packet_memory(),
            Some(Arc::new(options.traffic.clone())),
        )?);
        let traffic = options.traffic.clone();
        let (outbound, raw_packets) =
            mpsc::channel::<zero_stack::packet_output::ObservedPacket>(128);
        let (forwarded_packets, forwarded_rx) = mpsc::channel(128);
        let outbound = options.packet_output(outbound, task.requires_packet_memory())?;

        let udp = ClientUdpStack::new_with_queue(
            local_addresses.clone(),
            outbound.clone(),
            mtu,
            Some(Arc::new(traffic.clone())),
            options.udp_receive_queue,
        )
        .map_err(stack_udp_error)?;
        let tcp = Arc::new(
            ClientTcpStack::new_output_with_task_owner(
                local_addresses,
                outbound.clone(),
                mtu,
                task.clone(),
            )
            .map_err(stack_tcp_error)?,
        );
        let closed = Arc::new(AtomicBool::new(false));
        let health = Arc::new(Mutex::new(DeviceHealth::default()));
        let (ready_tx, ready) = watch::channel(None);
        let (rehandshake_tx, rehandshake_rx) = watch::channel(0_u64);
        let transition = traffic.transition_reporter();
        let driver = Device {
            users: task.flow_users(),
            input,
            traffic,
            endpoint,
            carrier: carrier.clone(),
            tunnel,
            udp: udp.clone(),
            tcp: tcp.clone(),
            returns: returns.clone(),
            fragments: FragmentReassembler::new(),
            raw_packets,
            forwarded_packets: forwarded_rx,
            rehandshake_rx,
            closed: closed.clone(),
            health: health.clone(),
            stale_send_logged: false,
            last_timer_phase: Default::default(),
        };
        task.spawn_driver_named("wire_driver", run_device(driver, ready_tx))?;
        Ok(Arc::new(Self {
            incarnation: super::super::next_incarnation(),
            udp,
            tcp,
            forwarded_packets,
            returns,
            closed,
            health,
            retired: AtomicBool::new(false),
            ready,
            rehandshake_tx: Some(rehandshake_tx),
            transition,
            task,
            carrier: Some(carrier),
            packet_wire_memory: options.packet_wire_memory,
        }))
    }
}

#[cfg(test)]
mod tests;
