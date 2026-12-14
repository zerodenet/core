//! Windows IPv4/IPv6 neighbor table lookup via `GetIpNetTable2`.

use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows_sys::Win32::Foundation::NO_ERROR;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIpNetTable2, MIB_IPNET_ROW2, MIB_IPNET_TABLE2,
};
use windows_sys::Win32::Networking::WinSock::{
    NlnsDelay, NlnsPermanent, NlnsProbe, NlnsReachable, NlnsStale, AF_INET, AF_INET6,
};
use zero_core::MacAddress;

struct MibTableGuard(*mut MIB_IPNET_TABLE2);

impl Drop for MibTableGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `GetIpNetTable2`.
            unsafe { FreeMibTable(self.0.cast::<c_void>()) };
        }
    }
}

pub(super) fn lookup(target: IpAddr) -> Option<MacAddress> {
    let family = match target {
        IpAddr::V4(_) => AF_INET,
        IpAddr::V6(_) => AF_INET6,
    };

    let mut raw_table: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
    // SAFETY: `GetIpNetTable2` allocates `raw_table` on `NO_ERROR`, freed by `MibTableGuard`.
    let status = unsafe { GetIpNetTable2(family, &mut raw_table) };
    if status != NO_ERROR || raw_table.is_null() {
        return None;
    }
    let _guard = MibTableGuard(raw_table);

    // SAFETY: `raw_table` is non-null and initialized with `NumEntries` rows in `Table`.
    let num_entries = unsafe { (*raw_table).NumEntries as usize };
    if num_entries == 0 {
        return None;
    }
    // SAFETY: `Table` is the flexible array member of `MIB_IPNET_TABLE2` of length `NumEntries`.
    let rows = unsafe { std::slice::from_raw_parts((*raw_table).Table.as_ptr(), num_entries) };

    let mut fallback: Option<MacAddress> = None;
    for row in rows {
        let Some(priority) = state_priority(row.State) else {
            continue;
        };
        if row.PhysicalAddressLength != 6 {
            continue;
        }
        let Some(row_ip) = row_ip(row) else {
            continue;
        };
        if row_ip != target {
            continue;
        }
        let mut octets = [0u8; 6];
        octets.copy_from_slice(&row.PhysicalAddress[..6]);
        let mac = MacAddress::new(octets);
        if mac.is_zero() || mac.is_broadcast() {
            continue;
        }
        if priority == 2 {
            return Some(mac);
        }
        if fallback.is_none() {
            fallback = Some(mac);
        }
    }
    fallback
}

fn state_priority(state: i32) -> Option<u8> {
    match state {
        s if s == NlnsReachable || s == NlnsPermanent => Some(2),
        s if s == NlnsStale || s == NlnsDelay || s == NlnsProbe => Some(1),
        _ => None,
    }
}

fn row_ip(row: &MIB_IPNET_ROW2) -> Option<IpAddr> {
    // SAFETY: `si_family` selects the active union member of `SOCKADDR_INET`.
    let family = unsafe { row.Address.si_family };
    if family == AF_INET {
        // SAFETY: `family == AF_INET` guarantees `Ipv4` is initialized.
        let raw = unsafe { row.Address.Ipv4.sin_addr.S_un.S_addr };
        Some(IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes())))
    } else if family == AF_INET6 {
        // SAFETY: `family == AF_INET6` guarantees `Ipv6` is initialized.
        let raw = unsafe { row.Address.Ipv6.sin6_addr.u.Byte };
        Some(IpAddr::V6(Ipv6Addr::from(raw)))
    } else {
        None
    }
}
