//! Checksums borrow transport payloads instead of allocating a joined packet.
use std::net::{Ipv4Addr, Ipv6Addr};

use super::{IPPROTO_TCP, IPPROTO_UDP};

fn word_sum_native(data: &[u8]) -> u64 {
    // Accumulate 32-bit native-endian chunks across four independent lanes so
    // LLVM auto-vectorizes widening adds without loop-carried dependencies.
    // RFC 1071 ones'-complement addition is endian-independent across 16-bit
    // boundaries; `finish_native` converts back to big-endian once at the end.
    let (blocks, rest) = data.as_chunks::<32>();
    let (mut a0, mut a1, mut a2, mut a3) = (0_u64, 0_u64, 0_u64, 0_u64);
    for block in blocks {
        a0 += u64::from(u32::from_ne_bytes([block[0], block[1], block[2], block[3]]));
        a1 += u64::from(u32::from_ne_bytes([block[4], block[5], block[6], block[7]]));
        a2 += u64::from(u32::from_ne_bytes([
            block[8], block[9], block[10], block[11],
        ]));
        a3 += u64::from(u32::from_ne_bytes([
            block[12], block[13], block[14], block[15],
        ]));
        a0 += u64::from(u32::from_ne_bytes([
            block[16], block[17], block[18], block[19],
        ]));
        a1 += u64::from(u32::from_ne_bytes([
            block[20], block[21], block[22], block[23],
        ]));
        a2 += u64::from(u32::from_ne_bytes([
            block[24], block[25], block[26], block[27],
        ]));
        a3 += u64::from(u32::from_ne_bytes([
            block[28], block[29], block[30], block[31],
        ]));
    }
    let mut sum =
        u64::from(fold(a0)) + u64::from(fold(a1)) + u64::from(fold(a2)) + u64::from(fold(a3));

    let (dwords, tail) = rest.as_chunks::<4>();
    for dword in dwords {
        sum += u64::from(u32::from_ne_bytes(*dword));
    }

    let (words, remainder) = tail.as_chunks::<2>();
    for word in words {
        sum += u64::from(u16::from_ne_bytes(*word));
    }
    if let Some(&byte) = remainder.first() {
        sum += u64::from(u16::from_ne_bytes([byte, 0]));
    }
    sum
}

#[inline]
fn fold(mut sum: u64) -> u16 {
    sum = (sum & 0xffff_ffff) + (sum >> 32);
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    sum as u16
}

#[inline]
fn finish_native(sum: u64) -> u16 {
    !u16::from_be(fold(sum))
}

/// RFC 1624 incremental checksum update when replacing an even-aligned byte
/// slice (`old_slice` -> `new_slice`) inside an IPv4 or TCP packet whose
/// existing ones'-complement checksum is `old_checksum` (host byte order).
pub(super) fn update_checksum_incremental(
    old_checksum: u16,
    old_slice: &[u8],
    new_slice: &[u8],
) -> u16 {
    debug_assert_eq!(old_slice.len(), new_slice.len());
    debug_assert!(old_slice.len().is_multiple_of(2));
    let old_sum = u16::from_be(fold(word_sum_native(old_slice)));
    let new_sum = u16::from_be(fold(word_sum_native(new_slice)));
    let acc = u64::from(!old_checksum) + u64::from(!old_sum) + u64::from(new_sum);
    let updated = !fold(acc);
    if updated == 0xffff {
        0
    } else {
        updated
    }
}

/// RFC 1071 ones' complement checksum. Serialize the result in network order.
pub fn checksum(data: &[u8]) -> u16 {
    finish_native(word_sum_native(data))
}

fn transport_checksum_v4(src: &Ipv4Addr, dst: &Ipv4Addr, protocol: u8, data: &[u8]) -> u16 {
    let mut header = [0_u8; 12];
    header[..4].copy_from_slice(&src.octets());
    header[4..8].copy_from_slice(&dst.octets());
    header[9] = protocol;
    header[10..].copy_from_slice(&(data.len() as u16).to_be_bytes());
    // The pseudo-header is even-sized, so only the payload can need padding.
    finish_native(word_sum_native(&header) + word_sum_native(data))
}

pub(super) fn transport_checksum_v6(
    src: &Ipv6Addr,
    dst: &Ipv6Addr,
    protocol: u8,
    data: &[u8],
) -> u16 {
    let mut header = [0_u8; 40];
    header[..16].copy_from_slice(&src.octets());
    header[16..32].copy_from_slice(&dst.octets());
    header[32..36].copy_from_slice(&(data.len() as u32).to_be_bytes());
    header[39] = protocol;
    finish_native(word_sum_native(&header) + word_sum_native(data))
}

pub(super) fn tcp_checksum_v4(src: &Ipv4Addr, dst: &Ipv4Addr, tcp: &[u8]) -> u16 {
    transport_checksum_v4(src, dst, IPPROTO_TCP, tcp)
}

pub(super) fn tcp_checksum_v6(src: &Ipv6Addr, dst: &Ipv6Addr, tcp: &[u8]) -> u16 {
    transport_checksum_v6(src, dst, IPPROTO_TCP, tcp)
}

fn udp_wire_value(checksum: u16) -> u16 {
    // RFC 768 encodes a computed zero checksum as all ones.
    if checksum == 0 {
        0xffff
    } else {
        checksum
    }
}

pub(super) fn udp_checksum_v4(src: &Ipv4Addr, dst: &Ipv4Addr, udp: &[u8]) -> u16 {
    udp_wire_value(transport_checksum_v4(src, dst, IPPROTO_UDP, udp))
}

pub(super) fn udp_checksum_v6(src: &Ipv6Addr, dst: &Ipv6Addr, udp: &[u8]) -> u16 {
    udp_wire_value(transport_checksum_v6(src, dst, IPPROTO_UDP, udp))
}

#[cfg(test)]
mod tests;
