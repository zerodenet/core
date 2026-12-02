use super::{root_filesystem as root, Capacity, ProcessMemory};
use std::{
    mem::{size_of, MaybeUninit},
    ptr,
};

unsafe extern "C" {
    fn mach_port_deallocate(
        task: libc::mach_port_t,
        name: libc::mach_port_t,
    ) -> libc::kern_return_t;
}

struct Host(libc::mach_port_t);

impl Host {
    #[allow(deprecated)]
    fn new() -> Self {
        // SAFETY: obtains a send right owned by Host.
        Self(unsafe { libc::mach_host_self() })
    }
}

impl Drop for Host {
    #[allow(deprecated)]
    fn drop(&mut self) {
        // SAFETY: releases this owner's send right from the current task.
        unsafe { mach_port_deallocate(libc::mach_task_self(), self.0) };
    }
}

#[allow(deprecated)]
pub(super) fn cpu() -> Option<(u64, u64)> {
    let host = Host::new();
    let mut data = MaybeUninit::<libc::host_cpu_load_info>::uninit();
    let mut count = libc::HOST_CPU_LOAD_INFO_COUNT;
    // SAFETY: the count and out buffer match the native flavor.
    let status = unsafe {
        libc::host_statistics(
            host.0,
            libc::HOST_CPU_LOAD_INFO,
            data.as_mut_ptr().cast(),
            &mut count,
        )
    };
    if status != 0 || count != libc::HOST_CPU_LOAD_INFO_COUNT {
        return None;
    }
    // SAFETY: successful full-size native reply.
    let ticks = unsafe { data.assume_init() }.cpu_ticks;
    Some((
        ticks[libc::CPU_STATE_IDLE as usize].into(),
        ticks.into_iter().map(u64::from).sum(),
    ))
}

#[allow(deprecated)]
pub(super) fn memory() -> Option<Capacity> {
    let mut total = 0u64;
    let mut length = size_of::<u64>();
    // SAFETY: the sysctl name and output buffer have the expected native types.
    if unsafe {
        libc::sysctlbyname(
            c"hw.memsize".as_ptr(),
            (&mut total as *mut u64).cast(),
            &mut length,
            ptr::null_mut(),
            0,
        )
    } != 0
        || length != size_of::<u64>()
    {
        return None;
    }
    let host = Host::new();
    let mut data = MaybeUninit::<libc::vm_statistics64>::zeroed();
    let word_size = size_of::<libc::integer_t>();
    let capacity = size_of::<libc::vm_statistics64>() / word_size;
    let required = (std::mem::offset_of!(libc::vm_statistics64, inactive_count)
        + size_of::<libc::natural_t>())
    .div_ceil(word_size);
    let mut count = capacity as libc::mach_msg_type_number_t;
    // SAFETY: the count and out buffer match the native flavor.
    let status = unsafe {
        libc::host_statistics64(
            host.0,
            libc::HOST_VM_INFO64,
            data.as_mut_ptr().cast(),
            &mut count,
        )
    };
    if status != 0 || !(required..=capacity).contains(&(count as usize)) {
        return None;
    }
    // SAFETY: a successful reply contains the checked prefix; the unused tail
    // was zero initialized. sysconf has no pointer arguments.
    let (data, page_size) = unsafe { (data.assume_init(), libc::sysconf(libc::_SC_PAGESIZE)) };
    let available = (u64::from(data.free_count) + u64::from(data.inactive_count))
        .checked_mul(u64::try_from(page_size).ok()?)?;
    Capacity::new(
        total,
        available,
        available,
        "macos_host_memory_free_plus_inactive_estimate",
    )
}

pub(super) fn filesystem() -> Option<Capacity> {
    root()
}

pub(super) fn process_memory() -> Option<ProcessMemory> {
    let pid = i32::try_from(std::process::id()).ok()?;
    let info = libproc::libproc::proc_pid::pidinfo::<libproc::libproc::task_info::TaskInfo>(pid, 0)
        .ok()?;
    Some(ProcessMemory {
        rss_bytes: Some(info.pti_resident_size),
        cgroup_memory_bytes: None,
        cgroup_memory_limit_bytes: None,
        basis: "macos_proc_pidinfo_task_resident_size",
    })
}
