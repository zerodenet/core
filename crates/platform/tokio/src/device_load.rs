//! Read-only resource providers. Scheduling and differencing belong to the caller.
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
use linux as native;
#[cfg(target_os = "macos")]
use macos as native;
#[cfg(windows)]
use windows as native;

pub const SUPPORTED: bool = cfg!(any(target_os = "linux", target_os = "macos", windows));

#[cfg(target_os = "linux")]
pub const CPU_BASIS: &str = "linux_proc_stat_visible_to_process_iowait_idle";
#[cfg(target_os = "macos")]
pub const CPU_BASIS: &str = "macos_host_cpu_ticks";
#[cfg(windows)]
pub const CPU_BASIS: &str = "windows_pdh_processor_information_total";
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub const CPU_BASIS: &str = "unsupported";

#[derive(Clone, Copy)]
pub struct Capacity {
    pub used: u64,
    pub total: u64,
    pub available: u64,
    pub basis: &'static str,
}

impl Capacity {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    fn new(total: u64, free: u64, available: u64, basis: &'static str) -> Option<Self> {
        (total > 0 && available <= free).then_some(())?;
        Some(Self {
            used: total.checked_sub(free)?,
            total,
            available,
            basis,
        })
    }
}

#[derive(Clone, Copy)]
pub struct ProcessMemory {
    pub rss_bytes: Option<u64>,
    pub cgroup_memory_bytes: Option<u64>,
    pub cgroup_memory_limit_bytes: Option<u64>,
    pub basis: &'static str,
}

/// Idle and total CPU time in the same native units.
pub struct Capture {
    pub cpu: Option<(u64, u64)>,
    pub memory: Option<Capacity>,
    pub filesystem: Option<Capacity>,
    pub process: Option<ProcessMemory>,
}

pub fn read() -> Capture {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    return Capture {
        cpu: native::cpu(),
        memory: native::memory(),
        filesystem: native::filesystem(),
        process: native::process_memory(),
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    Capture {
        cpu: None,
        memory: None,
        filesystem: None,
        process: None,
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn root_filesystem() -> Option<Capacity> {
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: fixed NUL-terminated path and writable native output.
    if unsafe { libc::statvfs(c"/".as_ptr(), stat.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: successful statvfs initialized the result.
    let stat = unsafe { stat.assume_init() };
    Capacity::new(
        filesystem_bytes(stat.f_blocks, stat.f_frsize)?,
        filesystem_bytes(stat.f_bfree, stat.f_frsize)?,
        filesystem_bytes(stat.f_bavail, stat.f_frsize)?,
        "process_visible_root_filesystem",
    )
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn filesystem_bytes(blocks: impl Into<u64>, block_size: impl Into<u64>) -> Option<u64> {
    blocks.into().checked_mul(block_size.into())
}
