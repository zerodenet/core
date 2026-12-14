//! CIDR IP address pool and RAII lease management for inbound RFC 9484 `CONNECT-IP`.

use crate::validation::{parse_cidr, IpCidr};
use crate::wire::AssignedAddress;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

struct PoolState {
    cidrs: Vec<IpCidr>,
    in_use: HashSet<IpAddr>,
    v4_cursor: u32,
    v6_cursor: u128,
}

/// Thread-safe IPv4/IPv6 CIDR address pool shared across inbound `CONNECT-IP` sessions.
#[derive(Clone)]
pub(crate) struct IpPool {
    state: Arc<Mutex<PoolState>>,
}

impl IpPool {
    pub(crate) fn from_cidrs(cidrs: &[String]) -> Result<Self, &'static str> {
        let mut parsed = Vec::with_capacity(cidrs.len());
        for cidr in cidrs {
            parsed.push(parse_cidr(cidr)?);
        }
        if parsed.is_empty() {
            return Err("masque cidr_pool must contain at least one CIDR");
        }
        Ok(Self {
            state: Arc::new(Mutex::new(PoolState {
                cidrs: parsed,
                in_use: HashSet::new(),
                v4_cursor: 1,
                v6_cursor: 1,
            })),
        })
    }

    /// Allocate up to one IPv4 and one IPv6 address from the configured CIDR pools.
    pub(crate) fn allocate(&self) -> Option<IpLease> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut assigned = Vec::new();

        if let Some((ip, prefix_len)) = alloc_v4(&mut state) {
            assigned.push((ip, prefix_len));
        }
        if let Some((ip, prefix_len)) = alloc_v6(&mut state) {
            assigned.push((ip, prefix_len));
        }

        if assigned.is_empty() {
            return None;
        }
        Some(IpLease {
            pool: self.clone(),
            addresses: assigned,
        })
    }

    fn release(&self, addresses: &[(IpAddr, u8)]) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (ip, _) in addresses {
            state.in_use.remove(ip);
        }
    }
}

fn alloc_v4(state: &mut PoolState) -> Option<(IpAddr, u8)> {
    let v4_cidrs: Vec<IpCidr> = state
        .cidrs
        .iter()
        .copied()
        .filter(|c| matches!(c.network, IpAddr::V4(_)))
        .collect();
    for cidr in v4_cidrs {
        let IpAddr::V4(base_v4) = cidr.base_addr() else {
            continue;
        };
        let base = u32::from(base_v4);
        let host_bits = 32 - u32::from(cidr.prefix_len);
        let total_hosts: u64 = 1u64 << host_bits;
        let (first_offset, usable_count) = if cidr.prefix_len >= 31 {
            (0u64, total_hosts)
        } else {
            (1u64, total_hosts.saturating_sub(2))
        };
        if usable_count == 0 {
            continue;
        }
        let max_scan = usable_count.min(65536);
        let start = u64::from(state.v4_cursor) % usable_count;
        for step in 0..max_scan {
            let off = first_offset + ((start + step) % usable_count);
            let ip = IpAddr::V4(Ipv4Addr::from(base.wrapping_add(off as u32)));
            if state.in_use.insert(ip) {
                state.v4_cursor = state.v4_cursor.wrapping_add(step as u32 + 1);
                return Some((ip, 32));
            }
        }
    }
    None
}

fn alloc_v6(state: &mut PoolState) -> Option<(IpAddr, u8)> {
    let v6_cidrs: Vec<IpCidr> = state
        .cidrs
        .iter()
        .copied()
        .filter(|c| matches!(c.network, IpAddr::V6(_)))
        .collect();
    for cidr in v6_cidrs {
        let IpAddr::V6(base_v6) = cidr.base_addr() else {
            continue;
        };
        let base = u128::from(base_v6);
        let host_bits = 128 - u32::from(cidr.prefix_len);
        let usable_count: u128 = if host_bits >= 64 {
            1u128 << 63
        } else if host_bits == 0 {
            1
        } else {
            (1u128 << host_bits).saturating_sub(1)
        };
        let first_offset: u128 = if cidr.prefix_len == 128 { 0 } else { 1 };
        let max_scan = usable_count.min(65536);
        let start = state.v6_cursor % usable_count;
        for step in 0..max_scan {
            let off = first_offset + ((start + step) % usable_count);
            let ip = IpAddr::V6(Ipv6Addr::from(base.wrapping_add(off)));
            if state.in_use.insert(ip) {
                state.v6_cursor = state.v6_cursor.wrapping_add(step + 1);
                return Some((ip, 128));
            }
        }
    }
    None
}

/// RAII lease holding assigned client IPv4/IPv6 addresses for one `CONNECT-IP` stream.
pub(crate) struct IpLease {
    pool: IpPool,
    addresses: Vec<(IpAddr, u8)>,
}

impl IpLease {
    pub(crate) fn addresses(&self) -> &[(IpAddr, u8)] {
        &self.addresses
    }

    pub(crate) fn contains_ip(&self, ip: IpAddr) -> bool {
        self.addresses.iter().any(|(assigned, _)| *assigned == ip)
    }

    pub(crate) fn to_assigned_entries(&self, request_id: u64) -> Vec<AssignedAddress> {
        self.addresses
            .iter()
            .map(|&(ip, prefix_len)| AssignedAddress {
                request_id,
                ip,
                prefix_len,
            })
            .collect()
    }

    pub(crate) fn find_for_family(&self, ipv4: bool) -> Option<(IpAddr, u8)> {
        self.addresses
            .iter()
            .copied()
            .find(|(ip, _)| ip.is_ipv4() == ipv4)
    }
}

impl Drop for IpLease {
    fn drop(&mut self) {
        self.pool.release(&self.addresses);
    }
}
