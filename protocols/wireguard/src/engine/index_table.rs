//! Shared local receiver index allocator for WireGuard peers.
use std::sync::{
    atomic::{AtomicU32, Ordering},
    Arc,
};

use rand::RngCore;

/// Generates non-zero local receiver indices without reusing recent values
/// across peers sharing the same device.
#[derive(Clone)]
pub(crate) struct IndexTable {
    state: Arc<IndexState>,
}

struct IndexState {
    next: AtomicU32,
    xor_mask: u32,
}

impl IndexTable {
    pub(crate) fn from_os_rng() -> Self {
        let mut bytes = [0u8; 8];
        rand::rng().fill_bytes(&mut bytes);
        let seed = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
        let mask = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        Self {
            state: Arc::new(IndexState {
                next: AtomicU32::new(seed),
                xor_mask: mask,
            }),
        }
    }

    pub(crate) fn next_index(&self) -> u32 {
        loop {
            let raw = self.state.next.fetch_add(1, Ordering::Relaxed);
            // Multiply by an odd constant for bit diffusion, then XOR with per-table mask.
            let candidate = raw.wrapping_mul(2_654_435_761) ^ self.state.xor_mask;
            if candidate != 0 {
                return candidate;
            }
        }
    }
}
