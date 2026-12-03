//! Transfer the protocol engine buffer with its original lifetime and custody.
use crate::engine::Packet;
use zero_traits::PacketBuffer;

pub(super) fn owned_packet(packet: Packet) -> PacketBuffer {
    packet.into_packet_buffer()
}

#[cfg(test)]
#[path = "buffer/tests.rs"]
mod tests;
