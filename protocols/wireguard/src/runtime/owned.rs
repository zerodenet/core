//! Owned production packet submission. Its storage was admitted as one concrete
//! transform chain before entering the original driver's bounded queue.
mod operation;
use super::*;
use crate::engine::WgData;
pub use operation::OwnedTunnelResult;
use zero_traits::PacketDeriveError;

#[derive(Debug)]
pub struct OwnedTunnelFailure {
    pub error: TunnelError,
    pub storage: Option<PacketDeriveError>,
    pub original: Option<PacketBuffer>,
}
impl core::fmt::Display for OwnedTunnelFailure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "owned WireGuard packet: {:?}", self.error)?;
        if let Some(storage) = self.storage {
            write!(f, ": {storage}")?;
        }
        Ok(())
    }
}
impl std::error::Error for OwnedTunnelFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.storage.as_ref().map(|source| source as _)
    }
}
impl PeerTunnel {
    /// Pure padded plaintext/wire lengths. Owned transmission writes padding
    /// directly into the admitted ciphertext; only the second length is another
    /// allocation. This creates no grant or IO and preserves the public shape.
    pub fn transmit_buffer_lengths(&self, length: usize) -> Result<[usize; 2], TunnelError> {
        if length == 0 {
            return Err(TunnelError::EmptyPacket);
        }
        if length > self.mtu {
            return Err(TunnelError::PacketTooLarge);
        }
        let padded = length.div_ceil(16) * 16;
        Ok([padded, WgData::OVERHEAD + padded])
    }
    pub fn send_ip_packet_owned(
        &mut self,
        packet: PacketBuffer,
        control: PacketBuffer,
    ) -> OwnedTunnelResult<Vec<TunnelAction>> {
        if let Err((source, control)) = self.install_control(control) {
            return OwnedTunnelResult {
                result: Err(OwnedTunnelFailure {
                    error: TunnelError::Engine,
                    storage: Some(source),
                    original: Some(packet),
                }),
                unused_control: Some(control),
            };
        }
        let result = self.send_prepared_ip_packet(packet, false);
        self.finish_owned_operation(result)
    }
    pub fn send_ip_packet_batch(
        &mut self,
        packet: PacketBuffer,
        control: PacketBuffer,
    ) -> OwnedTunnelResult<Vec<TunnelAction>> {
        if let Err((source, control)) = self.install_control(control) {
            return OwnedTunnelResult {
                result: Err(OwnedTunnelFailure {
                    error: TunnelError::Engine,
                    storage: Some(source),
                    original: Some(packet),
                }),
                unused_control: Some(control),
            };
        }
        let result = self.send_prepared_ip_packet(packet, true);
        self.finish_owned_operation(result)
    }
    fn send_prepared_ip_packet(
        &mut self,
        packet: PacketBuffer,
        batch: bool,
    ) -> Result<Vec<TunnelAction>, OwnedTunnelFailure> {
        if self.engine.defer_outbound() {
            return Err(OwnedTunnelFailure {
                error: TunnelError::PeerBackoff,
                storage: None,
                original: Some(packet),
            });
        }
        let lengths =
            self.transmit_buffer_lengths(packet.len())
                .map_err(|error| OwnedTunnelFailure {
                    error,
                    storage: None,
                    original: None,
                });
        let lengths = match lengths {
            Ok(lengths) => lengths,
            Err(mut source) => {
                source.original = Some(packet);
                return Err(source);
            }
        };
        if self.emitted_data_messages >= MAX_DATA_MESSAGES {
            return Err(OwnedTunnelFailure {
                error: TunnelError::MessageLimit,
                storage: None,
                original: Some(packet),
            });
        }
        let claim = if batch {
            packet.try_derive_owned(&[lengths[1]])
        } else {
            packet
                .try_derive_zeroed(&[lengths[1]])
                .map(zero_traits::PacketBatch::from_library)
        };
        let mut buffers = match claim {
            Ok(buffers) if buffers.len() == 1 && buffers[0].len() == lengths[1] => buffers,
            Ok(_) => {
                return Err(OwnedTunnelFailure {
                    error: TunnelError::Engine,
                    storage: Some(PacketDeriveError::LayoutMismatch),
                    original: Some(packet),
                })
            }
            Err(source) => {
                return Err(OwnedTunnelFailure {
                    error: TunnelError::Engine,
                    storage: Some(source),
                    original: Some(packet),
                })
            }
        };
        let cipher = buffers.pop().expect("same admitted ciphertext");
        let cipher = match Packet::from_owned_buffer(cipher) {
            Ok(cipher) => cipher,
            Err(_) => {
                return Err(OwnedTunnelFailure {
                    error: TunnelError::Engine,
                    storage: Some(PacketDeriveError::Unreserved),
                    original: Some(packet),
                })
            }
        };
        // Keep any actual immutable/engine-backed source allocation intact.
        // The SDK copies its bytes and zero padding into this one paid cipher
        // output; no padded plaintext copy or movable-Vec fallback is needed.
        let mut plaintext = Packet::default();
        plaintext
            .install_prepaid_cipher(cipher)
            .unwrap_or_else(|_| unreachable!("one actual admitted cipher"));
        if let Err(packet) = plaintext.install_owned_plaintext(packet, lengths[0]) {
            return Err(OwnedTunnelFailure {
                error: TunnelError::Engine,
                storage: Some(PacketDeriveError::LayoutMismatch),
                original: Some(packet),
            });
        }
        let result = self.engine.handle_outgoing_packet(plaintext);
        result
            .map(|packet| self.collect_result(TunnResult::WriteToNetwork(packet)))
            .unwrap_or_else(|| Ok(Vec::new()))
            .map_err(|error| OwnedTunnelFailure {
                error,
                storage: None,
                original: None,
            })
    }
}

pub(super) fn receive_scratch(
    original: &Arc<PacketBuffer>,
    mut decode: zero_tun::packet_memory::NativeReadBuffer,
    data: bool,
    strip_reserved: bool,
) -> Result<Packet, PacketDeriveError> {
    if decode.as_mut_bytes().len() < original.len() {
        return Err(PacketDeriveError::LayoutMismatch);
    }
    decode.as_mut_bytes()[..original.len()].copy_from_slice(original);
    if strip_reserved && original.len() >= 4 {
        decode.as_mut_bytes()[1..4].copy_from_slice(&[0; 3]);
    }
    let mut buffer = decode
        .into_packet(original.len())
        .map_err(|_| PacketDeriveError::LayoutMismatch)?;
    if data {
        buffer.prepare_transmit(0, 0)?;
    }
    let mut packet =
        Packet::from_owned_buffer(buffer).map_err(|_| PacketDeriveError::Unreserved)?;
    packet
        .retain_shared_source(original.clone())
        .unwrap_or_else(|_| unreachable!("one original ciphertext"));
    Ok(packet)
}

// Kept protocol-private: neither the Host nor generic memory storage knows
// WireGuard packet types. Full structural/MAC/replay validation stays in SDK.
// Reserved header bytes [1..4] are validated independently by peer/device rules.
pub(super) fn is_data_datagram(packet: &[u8]) -> bool {
    packet.len() >= WgData::OVERHEAD && packet[0] == 4
}

#[cfg(test)]
mod tests;
