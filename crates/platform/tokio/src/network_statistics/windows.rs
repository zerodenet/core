use super::{InterfaceStatistics, MAX_INTERFACES};
use std::{io, ptr, slice};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIfTable2, MIB_IF_ROW2, MIB_IF_TABLE2,
};

struct Table(*mut MIB_IF_TABLE2);

impl Drop for Table {
    fn drop(&mut self) {
        // SAFETY: this is the unique owner of a successful GetIfTable2 allocation.
        unsafe { FreeMibTable(self.0.cast()) };
    }
}

pub(super) fn read() -> io::Result<Vec<InterfaceStatistics>> {
    let mut table = ptr::null_mut();
    // SAFETY: writable output pointer, owned on success.
    let status = unsafe { GetIfTable2(&mut table) };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if table.is_null() {
        return Err(io::Error::other("missing interface table"));
    }
    let table = Table(table);
    // SAFETY: the original API allocation stays alive through the slice use.
    let count = unsafe { (*table.0).NumEntries as usize };
    if count == 0 {
        return Ok(Vec::new());
    }
    if count > MAX_INTERFACES {
        return Err(io::Error::other("excessive interface count"));
    }
    // SAFETY: Table is the trailing array of exactly NumEntries native rows.
    let rows: &[MIB_IF_ROW2] =
        unsafe { slice::from_raw_parts(ptr::addr_of!((*table.0).Table).cast(), count) };
    Ok(rows
        .iter()
        .map(|row| {
            // SAFETY: Value is the integral view of the initialized LUID.
            let luid = unsafe { row.InterfaceLuid.Value };
            InterfaceStatistics {
                name: format!("if-{luid:016x}"),
                display_name: alias(&row.Alias),
                index: row.InterfaceIndex,
                accounting_basis: "windows_ip_helper_if_row2",
                rx_bytes: row.InOctets,
                tx_bytes: row.OutOctets,
                rx_packets: row.InUcastPkts.saturating_add(row.InNUcastPkts),
                tx_packets: row.OutUcastPkts.saturating_add(row.OutNUcastPkts),
                rx_dropped_packets: Some(row.InDiscards),
                tx_dropped_packets: Some(row.OutDiscards),
                rx_errors: Some(row.InErrors),
                tx_errors: Some(row.OutErrors),
            }
        })
        .collect())
}

fn alias(value: &[u16]) -> Option<String> {
    let end = value
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(value.len());
    let value = String::from_utf16(&value[..end]).ok()?;
    (!value.is_empty() && value.len() <= 128).then_some(value)
}
