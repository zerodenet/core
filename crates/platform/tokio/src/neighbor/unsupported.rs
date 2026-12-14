//! Fallback neighbor lookup for targets without OS neighbor-table support.

use std::net::IpAddr;
use zero_core::MacAddress;

pub(super) fn lookup(_target: IpAddr) -> Option<MacAddress> {
    None
}
