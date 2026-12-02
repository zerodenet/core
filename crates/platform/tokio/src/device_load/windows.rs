use super::{Capacity, ProcessMemory};
use std::{mem::size_of, ptr};
use windows_sys::Win32::{
    Storage::FileSystem::GetDiskFreeSpaceExW,
    System::{
        Performance::{
            PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData, PdhGetRawCounterValue,
            PdhOpenQueryW, PDH_CSTATUS_NEW_DATA, PDH_CSTATUS_VALID_DATA, PDH_HQUERY,
            PDH_RAW_COUNTER,
        },
        ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
        SystemInformation::{GetSystemWindowsDirectoryW, GlobalMemoryStatusEx, MEMORYSTATUSEX},
        Threading::GetCurrentProcess,
    },
};

pub(super) fn cpu() -> Option<(u64, u64)> {
    let mut query = ptr::null_mut();
    // SAFETY: a null source selects live local data and the output is writable.
    if unsafe { PdhOpenQueryW(ptr::null(), 0, &mut query) } != 0 {
        return None;
    }
    let sample = read_processor_total(query);
    // SAFETY: close this successful query exactly once, including on read
    // failure. The counter is owned and invalidated by this query.
    if unsafe { PdhCloseQuery(query) } != 0 {
        return None;
    }
    sample
}

fn read_processor_total(query: PDH_HQUERY) -> Option<(u64, u64)> {
    const PERF_100NSEC_TIMER_INV: u32 = 0x2151_0500;
    // The unqualified _Total is the machine aggregate, including all groups.
    let path: Vec<u16> = r"\Processor Information(_Total)\% Processor Time"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut counter = ptr::null_mut();
    // SAFETY: valid live query, terminated counter name and writable output.
    if unsafe { PdhAddEnglishCounterW(query, path.as_ptr(), 0, &mut counter) } != 0 {
        return None;
    }
    // SAFETY: both handles belong to this live query and are used synchronously.
    let mut raw = PDH_RAW_COUNTER::default();
    let mut kind = 0;
    if unsafe { PdhCollectQueryData(query) } != 0
        || unsafe { PdhGetRawCounterValue(counter, &mut kind, &mut raw) } != 0
        || kind != PERF_100NSEC_TIMER_INV
        || !matches!(raw.CStatus, PDH_CSTATUS_VALID_DATA | PDH_CSTATUS_NEW_DATA)
    {
        return None;
    }
    // The inverse 100 ns timer reports cumulative idle time and its time base.
    Some((
        u64::try_from(raw.FirstValue).ok()?,
        u64::try_from(raw.SecondValue).ok()?,
    ))
}

pub(super) fn memory() -> Option<Capacity> {
    let mut value = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: the size field matches the writable native output.
    if unsafe { GlobalMemoryStatusEx(&mut value) } == 0 {
        return None;
    }
    Capacity::new(
        value.ullTotalPhys,
        value.ullAvailPhys,
        value.ullAvailPhys,
        "windows_visible_physical_memory",
    )
}

pub(super) fn filesystem() -> Option<Capacity> {
    let mut path = [0u16; 1024];
    // SAFETY: a bounded writable UTF-16 buffer and its length.
    let length = unsafe { GetSystemWindowsDirectoryW(path.as_mut_ptr(), path.len() as u32) };
    if length == 0 || length as usize >= path.len() {
        return None;
    }
    let (mut available, mut total) = (0, 0);
    // SAFETY: the directory call placed a terminated path in the buffer.
    if unsafe {
        GetDiskFreeSpaceExW(
            path.as_ptr(),
            &mut available,
            &mut total,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return None;
    }
    // Both values honor the caller's volume quota when one is configured.
    Capacity::new(
        total,
        available,
        available,
        "windows_system_volume_visible_to_process",
    )
}

pub(super) fn process_memory() -> Option<ProcessMemory> {
    let mut counters = PROCESS_MEMORY_COUNTERS {
        cb: size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..Default::default()
    };
    // SAFETY: GetCurrentProcess returns a valid pseudo-handle and `counters`
    // matches `cb` as a writable native output struct.
    if unsafe {
        GetProcessMemoryInfo(
            GetCurrentProcess(),
            &mut counters,
            size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        )
    } == 0
    {
        return None;
    }
    Some(ProcessMemory {
        rss_bytes: Some(counters.WorkingSetSize as u64),
        cgroup_memory_bytes: None,
        cgroup_memory_limit_bytes: None,
        basis: "windows_process_working_set",
    })
}
