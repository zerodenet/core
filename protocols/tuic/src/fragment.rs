//! Safe TUIC v5 UDP packet fragmenter and bounded reassembly table.

use crate::wire::{
    encode_packet_header, PacketHeader, WireAddress, WireError, PACKET_FIXED_HEADER_LEN,
    PACKET_NONE_ADDR_HEADER_LEN,
};
use std::collections::HashMap;
use std::fmt;
use std::time::{Duration, Instant};

/// Default maximum incomplete packets tracked concurrently in a reassembly table.
pub const DEFAULT_MAX_PENDING_PACKETS: usize = 1024;
/// Default maximum buffered fragment bytes in a reassembly table (`4 MiB`).
pub const DEFAULT_MAX_PENDING_BYTES: usize = 4 * 1024 * 1024;

/// Errors returned by TUIC v5 UDP fragmentation or reassembly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FragmentError {
    PacketTooSmall {
        max_pkt_size: usize,
        min_required: usize,
    },
    TooManyFragments(usize),
    InvalidAddress(&'static str),
    InvalidFragmentIndex {
        frag_id: u8,
        frag_total: u8,
    },
    MismatchedFragmentTotal {
        expected: u8,
        actual: u8,
    },
    DuplicateFragment(u8),
    PayloadLengthMismatch {
        expected: usize,
        actual: usize,
    },
    CapacityExceeded,
    Wire(WireError),
}

impl fmt::Display for FragmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PacketTooSmall {
                max_pkt_size,
                min_required,
            } => write!(
                f,
                "tuic max packet size {max_pkt_size} is smaller than minimum required {min_required}"
            ),
            Self::TooManyFragments(n) => {
                write!(f, "tuic packet requires {n} fragments, exceeding 255")
            }
            Self::InvalidAddress(msg) => write!(f, "tuic invalid fragment address: {msg}"),
            Self::InvalidFragmentIndex {
                frag_id,
                frag_total,
            } => write!(
                f,
                "tuic invalid fragment index {frag_id} for frag_total {frag_total}"
            ),
            Self::MismatchedFragmentTotal { expected, actual } => write!(
                f,
                "tuic mismatched frag_total: expected {expected}, got {actual}"
            ),
            Self::DuplicateFragment(id) => write!(f, "tuic duplicate fragment id {id}"),
            Self::PayloadLengthMismatch { expected, actual } => write!(
                f,
                "tuic fragment payload length mismatch: expected {expected}, got {actual}"
            ),
            Self::CapacityExceeded => f.write_str("tuic fragment reassembly capacity exceeded"),
            Self::Wire(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for FragmentError {}

impl From<WireError> for FragmentError {
    fn from(value: WireError) -> Self {
        Self::Wire(value)
    }
}

/// Fragment a UDP packet into complete wire-encoded TUIC v5 `Packet` frames.
///
/// Fragment `0` carries `addr`; all subsequent fragments carry `WireAddress::None`.
/// Safely handles 0-byte payloads (emits 1 fragment with `size = 0`) and exact
/// multiple payload sizes without off-by-one counts or out-of-bounds slicing.
pub fn fragment_packet(
    assoc_id: u16,
    pkt_id: u16,
    addr: WireAddress,
    payload: &[u8],
    max_pkt_size: usize,
) -> Result<Vec<Vec<u8>>, FragmentError> {
    if addr.is_none() {
        return Err(FragmentError::InvalidAddress(
            "first fragment requires non-None address",
        ));
    }

    let first_hdr_len = PACKET_FIXED_HEADER_LEN + addr.wire_len();
    if payload.is_empty() {
        if max_pkt_size < first_hdr_len {
            return Err(FragmentError::PacketTooSmall {
                max_pkt_size,
                min_required: first_hdr_len,
            });
        }
        let header = PacketHeader {
            assoc_id,
            pkt_id,
            frag_total: 1,
            frag_id: 0,
            size: 0,
            addr,
        };
        let mut frame = Vec::with_capacity(first_hdr_len);
        encode_packet_header(&header, &mut frame)?;
        return Ok(vec![frame]);
    }

    let min_required = first_hdr_len + 1;
    if max_pkt_size < min_required {
        return Err(FragmentError::PacketTooSmall {
            max_pkt_size,
            min_required,
        });
    }

    let first_frag_cap = (max_pkt_size - first_hdr_len).min(u16::MAX as usize);
    let next_frag_cap =
        (max_pkt_size.saturating_sub(PACKET_NONE_ADDR_HEADER_LEN)).min(u16::MAX as usize);

    let frag_total = if payload.len() <= first_frag_cap {
        1usize
    } else {
        if next_frag_cap == 0 {
            return Err(FragmentError::PacketTooSmall {
                max_pkt_size,
                min_required: PACKET_NONE_ADDR_HEADER_LEN + 1,
            });
        }
        1 + (payload.len() - first_frag_cap).div_ceil(next_frag_cap)
    };

    let frag_total_u8 =
        u8::try_from(frag_total).map_err(|_| FragmentError::TooManyFragments(frag_total))?;

    let mut frames = Vec::with_capacity(frag_total);
    let mut offset = 0usize;
    let mut first_addr = Some(addr);

    for frag_id in 0..frag_total_u8 {
        let cap = if frag_id == 0 {
            first_frag_cap
        } else {
            next_frag_cap
        };
        let end = offset.saturating_add(cap).min(payload.len());
        let slice = &payload[offset..end];
        offset = end;

        let frag_addr = if frag_id == 0 {
            first_addr.take().unwrap_or(WireAddress::None)
        } else {
            WireAddress::None
        };
        let header = PacketHeader {
            assoc_id,
            pkt_id,
            frag_total: frag_total_u8,
            frag_id,
            size: u16::try_from(slice.len())
                .map_err(|_| FragmentError::TooManyFragments(frag_total))?,
            addr: frag_addr,
        };
        let mut frame = Vec::with_capacity(header.wire_len() + slice.len());
        encode_packet_header(&header, &mut frame)?;
        frame.extend_from_slice(slice);
        frames.push(frame);
    }

    debug_assert_eq!(offset, payload.len());
    Ok(frames)
}

/// Fully reassembled UDP datagram with its association ID and peer address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssembledPacket {
    pub assoc_id: u16,
    pub addr: WireAddress,
    pub payload: Vec<u8>,
}

struct PendingPacket {
    frags: Vec<Option<Vec<u8>>>,
    frag_total: u8,
    frag_received: u8,
    addr: Option<WireAddress>,
    bytes: usize,
    created_at: Instant,
}

/// Bounded TUIC v5 fragment reassembly table with garbage collection.
pub struct ReassemblyTable {
    entries: HashMap<(u16, u16), PendingPacket>,
    gc_lifetime: Duration,
    max_pending_packets: usize,
    max_pending_bytes: usize,
    total_pending_bytes: usize,
}

impl ReassemblyTable {
    pub fn new(
        gc_lifetime: Duration,
        max_pending_packets: usize,
        max_pending_bytes: usize,
    ) -> Self {
        Self {
            entries: HashMap::new(),
            gc_lifetime,
            max_pending_packets: max_pending_packets.max(1),
            max_pending_bytes: max_pending_bytes.max(1),
            total_pending_bytes: 0,
        }
    }

    pub fn pending_packets(&self) -> usize {
        self.entries.len()
    }

    pub fn pending_bytes(&self) -> usize {
        self.total_pending_bytes
    }

    /// Push one fragment into the table. Returns `Ok(Some(packet))` once all
    /// fragments for `(assoc_id, pkt_id)` have arrived.
    pub fn push(
        &mut self,
        header: PacketHeader,
        payload: Vec<u8>,
        now: Instant,
    ) -> Result<Option<AssembledPacket>, FragmentError> {
        if payload.len() != header.size as usize {
            return Err(FragmentError::PayloadLengthMismatch {
                expected: header.size as usize,
                actual: payload.len(),
            });
        }
        if header.frag_total == 0 || header.frag_id >= header.frag_total {
            return Err(FragmentError::InvalidFragmentIndex {
                frag_id: header.frag_id,
                frag_total: header.frag_total,
            });
        }
        if header.frag_id == 0 && header.addr.is_none() {
            return Err(FragmentError::InvalidAddress(
                "no address in first fragment",
            ));
        }
        if header.frag_id != 0 && !header.addr.is_none() {
            return Err(FragmentError::InvalidAddress(
                "address in non-first fragment",
            ));
        }

        // Single-fragment fast path: bypass table allocation entirely.
        if header.frag_total == 1 {
            return Ok(Some(AssembledPacket {
                assoc_id: header.assoc_id,
                addr: header.addr,
                payload,
            }));
        }

        let key = (header.assoc_id, header.pkt_id);
        let frag_bytes = payload.len();

        if !self.entries.contains_key(&key) {
            if self.entries.len() >= self.max_pending_packets
                || self.total_pending_bytes.saturating_add(frag_bytes) > self.max_pending_bytes
            {
                self.gc(now);
            }
            if self.entries.len() >= self.max_pending_packets
                || self.total_pending_bytes.saturating_add(frag_bytes) > self.max_pending_bytes
            {
                return Err(FragmentError::CapacityExceeded);
            }
            let mut frags = vec![None; header.frag_total as usize];
            frags[header.frag_id as usize] = Some(payload);
            let addr = (header.frag_id == 0).then_some(header.addr);
            self.total_pending_bytes += frag_bytes;
            self.entries.insert(
                key,
                PendingPacket {
                    frags,
                    frag_total: header.frag_total,
                    frag_received: 1,
                    addr,
                    bytes: frag_bytes,
                    created_at: now,
                },
            );
            return Ok(None);
        }

        // Existing entry: validate before allocating or mutating.
        {
            let entry = self.entries.get(&key).unwrap();
            if entry.frag_total != header.frag_total {
                return Err(FragmentError::MismatchedFragmentTotal {
                    expected: entry.frag_total,
                    actual: header.frag_total,
                });
            }
            if entry.frags[header.frag_id as usize].is_some() {
                return Err(FragmentError::DuplicateFragment(header.frag_id));
            }
        }

        if self.total_pending_bytes.saturating_add(frag_bytes) > self.max_pending_bytes {
            self.gc(now);
            if !self.entries.contains_key(&key) {
                return Err(FragmentError::CapacityExceeded);
            }
            if self.total_pending_bytes.saturating_add(frag_bytes) > self.max_pending_bytes {
                return Err(FragmentError::CapacityExceeded);
            }
        }

        let complete = {
            let entry = self.entries.get_mut(&key).unwrap();
            entry.frags[header.frag_id as usize] = Some(payload);
            if header.frag_id == 0 {
                entry.addr = Some(header.addr);
            }
            entry.frag_received += 1;
            entry.bytes += frag_bytes;
            self.total_pending_bytes += frag_bytes;
            entry.frag_received == entry.frag_total
        };

        if !complete {
            return Ok(None);
        }

        let entry = self.entries.remove(&key).unwrap();
        self.total_pending_bytes = self.total_pending_bytes.saturating_sub(entry.bytes);
        let addr = entry.addr.ok_or(FragmentError::InvalidAddress(
            "no address in first fragment",
        ))?;
        let mut combined = Vec::with_capacity(entry.bytes);
        for frag in entry.frags.into_iter().flatten() {
            combined.extend_from_slice(&frag);
        }
        Ok(Some(AssembledPacket {
            assoc_id: header.assoc_id,
            addr,
            payload: combined,
        }))
    }

    /// Remove all incomplete packets belonging to `assoc_id` (called on `Dissociate`).
    pub fn remove_assoc(&mut self, assoc_id: u16) {
        let mut freed = 0usize;
        self.entries.retain(|&(id, _), entry| {
            if id == assoc_id {
                freed += entry.bytes;
                false
            } else {
                true
            }
        });
        self.total_pending_bytes = self.total_pending_bytes.saturating_sub(freed);
    }

    /// Evict expired incomplete packets older than `gc_lifetime`. Returns evicted count.
    pub fn gc(&mut self, now: Instant) -> usize {
        let lifetime = self.gc_lifetime;
        let mut evicted = 0usize;
        let mut freed = 0usize;
        self.entries.retain(|_, entry| {
            if now.saturating_duration_since(entry.created_at) >= lifetime {
                evicted += 1;
                freed += entry.bytes;
                false
            } else {
                true
            }
        });
        self.total_pending_bytes = self.total_pending_bytes.saturating_sub(freed);
        evicted
    }
}
