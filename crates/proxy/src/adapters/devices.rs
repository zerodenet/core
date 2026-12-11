//! Finite compiled device assembly, sharing the actual inbound/outbound owners.
//! No dynamic lifecycle SPI or protocol lookup lives in the runtime registry.
#[cfg(feature = "raw-ip-runtime")]
mod component;
#[cfg(feature = "peer-raw-ip-runtime")]
pub(crate) use component::DeviceOuterMaterials;
mod endpoint_query;
pub(crate) use endpoint_query::EndpointDeviceRows;
#[cfg(feature = "raw-ip-runtime")]
mod context;
#[cfg(feature = "raw-ip-runtime")]
pub(crate) use context::OutboundDevicePreparationContext;
#[cfg(feature = "peer-raw-ip-runtime")]
pub(crate) use context::PreparedDevicePacketPath;
#[cfg(feature = "raw-ip-runtime")]
use std::sync::Arc;
#[cfg(feature = "raw-ip-runtime")]
use zero_config::RuntimeConfig;
#[cfg(feature = "raw-ip-runtime")]
use zero_engine::{EndpointAdmission, EngineError};

#[derive(Default)]
pub(crate) struct Devices {
    #[cfg(feature = "raw-ip-runtime")]
    pub(crate) packet_return_totals: Arc<crate::runtime::raw_ip::PacketReturnTotals>,
    pub(super) network: Option<std::sync::Weak<crate::component::background::BackgroundNetwork>>,
    #[cfg(feature = "raw-ip-runtime")]
    pub(crate) direct: Option<Arc<super::direct::DirectAdapter>>,
    #[cfg(feature = "wireguard")]
    pub(crate) wireguard: Option<Arc<super::wireguard::WireguardAdapter>>,
    #[cfg(feature = "tailscale")]
    pub(crate) tailscale: Option<Arc<super::tailscale::TailscaleAdapter>>,
}
pub(crate) struct HealthRow {
    pub(crate) outbound: usize,
    // The label stays in the original immutable config. This String is empty.
    pub(crate) facts: zero_api::OutboundDeviceHealthSnapshot,
}

#[cfg(feature = "raw-ip-runtime")]
pub(crate) struct PreparedDevices {
    direct: Option<super::direct::packet::Prepared>,
    #[cfg(feature = "wireguard")]
    wireguard: Option<super::wireguard::lifecycle::PreparedWireguardDevices>,
}
impl std::fmt::Debug for Devices {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Devices").finish_non_exhaustive()
    }
}
#[cfg(feature = "raw-ip-runtime")]
impl Devices {
    pub(crate) fn health_row_count(&self, config: &RuntimeConfig) -> std::io::Result<usize> {
        #[cfg_attr(
            not(any(feature = "wireguard", feature = "tailscale")),
            allow(unused_mut)
        )]
        let mut total = 0usize;
        #[cfg(feature = "wireguard")]
        if let Some(owner) = &self.wireguard {
            total = total
                .checked_add(owner.health_row_count(config)?)
                .ok_or_else(|| std::io::Error::other("device health row count overflow"))?;
        }
        #[cfg(feature = "tailscale")]
        if let Some(owner) = &self.tailscale {
            total = total
                .checked_add(owner.health_row_count(config)?)
                .ok_or_else(|| std::io::Error::other("device health row count overflow"))?;
        }
        let _ = config;
        Ok(total)
    }
    pub(crate) fn fill_health_rows(&self, config: &RuntimeConfig, rows: &mut Vec<HealthRow>) {
        #[cfg(feature = "wireguard")]
        if let Some(owner) = &self.wireguard {
            owner.fill_health_rows(config, rows);
        }
        #[cfg(feature = "tailscale")]
        if let Some(owner) = &self.tailscale {
            owner.fill_health_rows(config, rows);
        }
        let _ = (config, rows);
    }
    #[cfg(feature = "peer-raw-ip-runtime")]
    pub(crate) fn actual_packet_flow_sources(
        &self,
        previous: &RuntimeConfig,
    ) -> Result<
        Vec<(
            Arc<crate::runtime::raw_ip::SharedRawIpDevice>,
            zero_platform_tokio::controlled_carrier::CarrierOrigin,
        )>,
        EngineError,
    > {
        #[cfg(feature = "wireguard")]
        if let Some(owner) = &self.wireguard {
            return owner.actual_packet_flow_sources(previous);
        }
        let _ = previous;
        Ok(Vec::new())
    }

    pub(crate) async fn fence_direct_packet_acquisition(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<Option<crate::runtime::packet_route::host::NativeDeviceFenced>, EngineError> {
        match &self.direct {
            Some(direct) => direct.fence_packet_acquisition(deadline).await,
            None => Ok(None),
        }
    }

    pub(crate) async fn fence_standalone_packet_acquisition(
        &self,
        deadline: tokio::time::Instant,
        stopping: Option<&crate::component::catalog::ReplacementUsersPause>,
    ) -> Result<Vec<crate::runtime::packet_route::host::NativeDeviceFenced>, EngineError> {
        #[cfg(feature = "wireguard")]
        if let Some(owner) = &self.wireguard {
            return owner.fence_standalone_acquisition(deadline, stopping).await;
        }
        let _ = (deadline, stopping);
        Ok(Vec::new())
    }

    #[cfg(all(test, feature = "wireguard"))]
    pub(crate) fn test_current_wireguard_devices(
        &self,
        config: &RuntimeConfig,
    ) -> Vec<Arc<crate::runtime::raw_ip::SharedRawIpDevice>> {
        self.wireguard
            .as_ref()
            .map(|owner| owner.test_current_devices(config))
            .unwrap_or_default()
    }

    #[cfg(all(test, feature = "wireguard"))]
    pub(crate) fn test_current_wireguard_sources(
        &self,
        config: &RuntimeConfig,
    ) -> Vec<zero_platform_tokio::controlled_carrier::CarrierOrigin> {
        self.wireguard
            .as_ref()
            .map(|adapter| adapter.test_standard_source_origins(config))
            .unwrap_or_default()
    }

    pub(crate) async fn prepare(
        &self,
        config: &RuntimeConfig,
        context: OutboundDevicePreparationContext,
        admission: EndpointAdmission<'_>,
    ) -> Result<PreparedDevices, EngineError> {
        #[cfg(feature = "wireguard")]
        let wireguard = if let Some(owner) = &self.wireguard {
            let outbounds = config
                .outbounds
                .iter()
                .filter(|outbound| admission.device_enabled(&outbound.tag))
                .collect::<Vec<_>>();
            Some(
                owner
                    .prepare_devices_for_candidate(config, &outbounds, context.clone())
                    .await?,
            )
        } else {
            None
        };
        #[cfg(not(feature = "wireguard"))]
        let _ = (config, admission);
        let direct = if let Some(owner) = &self.direct {
            Some(owner.prepare_hosted_packet(config, context).await?)
        } else {
            None
        };
        Ok(PreparedDevices {
            direct,
            #[cfg(feature = "wireguard")]
            wireguard,
        })
    }
    pub(crate) fn health(
        &self,
        config: &RuntimeConfig,
    ) -> Vec<zero_api::OutboundDeviceHealthSnapshot> {
        #[cfg_attr(
            not(any(feature = "wireguard", feature = "tailscale")),
            allow(unused_mut)
        )]
        let mut rows = Vec::new();
        #[cfg(feature = "wireguard")]
        if let Some(owner) = &self.wireguard {
            rows.extend(owner.outbound_device_health(&config.outbounds.iter().collect::<Vec<_>>()));
        }
        #[cfg(feature = "tailscale")]
        if let Some(owner) = &self.tailscale {
            rows.extend(owner.outbound_device_health(&config.outbounds.iter().collect::<Vec<_>>()));
        }
        let _ = config;
        rows
    }
    pub(crate) fn request_shutdown(&self) {
        if let Some(owner) = &self.direct {
            owner.request_device_shutdown();
        }
        #[cfg(feature = "wireguard")]
        if let Some(owner) = &self.wireguard {
            owner.request_device_shutdown();
        }
        #[cfg(feature = "tailscale")]
        if let Some(owner) = &self.tailscale {
            owner.request_device_shutdown();
        }
    }
    pub(crate) async fn close(&self) -> Result<(), EngineError> {
        self.request_shutdown();
        #[cfg(feature = "wireguard")]
        let wireguard = if let Some(owner) = &self.wireguard {
            owner.close_devices().await
        } else {
            Ok(())
        };
        #[cfg(not(feature = "wireguard"))]
        let wireguard: Result<(), EngineError> = Ok(());
        #[cfg(feature = "tailscale")]
        let tailscale = if let Some(owner) = &self.tailscale {
            owner.close_devices()
        } else {
            Ok(())
        };
        #[cfg(not(feature = "tailscale"))]
        let tailscale: Result<(), EngineError> = Ok(());
        let direct = if let Some(owner) = &self.direct {
            owner.close_devices().await
        } else {
            Ok(())
        };
        if wireguard.is_err() {
            if let Err(error) = &tailscale {
                tracing::warn!(%error, "additional Tailscale device cleanup failure");
            }
            if let Err(error) = &direct {
                tracing::warn!(%error, "additional original Direct device cleanup failure");
            }
        } else if tailscale.is_err() {
            if let Err(error) = &direct {
                tracing::warn!(%error, "additional original Direct device cleanup failure");
            }
        }
        wireguard.and(tailscale).and(direct)
    }
}
#[cfg(feature = "raw-ip-runtime")]
impl PreparedDevices {
    /// Infallible same-owner map/activation step for the catalog commit closure.
    /// This guard remains responsible for fresh originals until confirmation.
    pub(crate) fn publish_sync(&mut self) {
        #[cfg(feature = "wireguard")]
        if let Some(wireguard) = self.wireguard.as_mut() {
            wireguard.publish_sync();
        }
        if let Some(direct) = self.direct.as_mut() {
            direct.publish_sync();
        }
    }
    /// Call synchronously after that exact catalog commit returned success.
    pub(crate) fn confirm_publication(&mut self) {
        #[cfg(feature = "wireguard")]
        if let Some(wireguard) = self.wireguard.as_mut() {
            wireguard.confirm_publication();
        }
        if let Some(direct) = self.direct.as_mut() {
            direct.confirm_publication();
        }
    }
    /// Wait only for the original stopped workers; no new publication occurs.
    pub(crate) async fn finish_publication(&mut self) {
        #[cfg(feature = "wireguard")]
        if let Some(wireguard) = self.wireguard.as_mut() {
            wireguard.finish_publication().await;
        }
    }
}

// Inbound endpoint state belongs to these same finite concrete owners. This is
// static assembly glue, not a protocol listener capability or execution SPI.
impl Devices {
    pub(crate) fn set_node_network(
        &mut self,
        network: Option<&std::sync::Arc<crate::component::background::BackgroundNetwork>>,
    ) {
        self.network = network.map(std::sync::Arc::downgrade);
        #[cfg(feature = "wireguard")]
        if let Some(adapter) = &self.wireguard {
            adapter.set_packet_return_totals(self.packet_return_totals.clone());
        }
        #[cfg(feature = "tailscale")]
        if let Some(adapter) = &self.tailscale {
            adapter.set_packet_return_totals(self.packet_return_totals.clone());
            adapter.set_node_network(network);
        }
    }
    pub(crate) fn prepare_inbound(
        &self,
        inbound: zero_config::InboundConfig,
        source_dir: Option<&std::path::Path>,
        candidate: Option<&zero_config::RuntimeConfig>,
    ) -> Result<Option<crate::protocol_registry::PreparedInboundBind>, zero_engine::EngineError>
    {
        #[cfg(feature = "wireguard")]
        if let Some(adapter) = &self.wireguard {
            return adapter.prepare_inbound_bind(inbound, source_dir, candidate);
        }
        let _ = (inbound, source_dir, candidate);
        Ok(None)
    }
    pub(crate) fn inbound_requires_restart(&self, inbound: &zero_config::InboundConfig) -> bool {
        #[cfg(feature = "wireguard")]
        if let Some(adapter) = &self.wireguard {
            if zero_traits::ProtocolMetadata::descriptor(adapter.as_ref()).protocol
                == inbound.protocol.protocol_name()
            {
                return adapter.inbound_listener_requires_restart(inbound);
            }
        }
        let _ = inbound;
        false
    }
    pub(crate) fn update_inbound(
        &self,
        inbound: zero_config::InboundConfig,
        source_dir: Option<&std::path::Path>,
    ) -> Result<bool, zero_engine::EngineError> {
        #[cfg(feature = "wireguard")]
        if let Some(adapter) = &self.wireguard {
            if zero_traits::ProtocolMetadata::descriptor(adapter.as_ref()).protocol
                == inbound.protocol.protocol_name()
            {
                return adapter.update_inbound_listener(inbound, source_dir);
            }
        }
        let _ = (inbound, source_dir);
        Ok(false)
    }
}
