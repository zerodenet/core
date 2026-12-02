use super::{root_filesystem as root, Capacity, ProcessMemory};
use std::io::{BufRead, BufReader, Read};

fn read_proc(path: &str) -> Option<String> {
    const MAX_BYTES: u64 = 256 * 1024;
    let mut content = String::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_BYTES + 1)
        .read_to_string(&mut content)
        .ok()?;
    (content.len() as u64 <= MAX_BYTES).then_some(content)
}

pub(super) fn cpu() -> Option<(u64, u64)> {
    let mut line = String::new();
    let file = std::fs::File::open("/proc/stat").ok()?.take(4096);
    BufReader::new(file).read_line(&mut line).ok()?;
    (line.ends_with('\n')).then_some(())?;
    let mut fields = line.split_whitespace();
    (fields.next()? == "cpu").then_some(())?;
    let mut total = 0u64;
    let mut idle = 0u64;
    // guest and guest_nice are already included in user and nice.
    for index in 0..8 {
        let ticks = fields.next()?.parse::<u64>().ok()?;
        total = total.checked_add(ticks)?;
        if matches!(index, 3 | 4) {
            idle = idle.checked_add(ticks)?;
        }
    }
    (total > 0).then_some((idle, total))
}

pub(super) fn memory() -> Option<Capacity> {
    let content = read_proc("/proc/meminfo")?;
    let field = |name: &str| {
        content
            .lines()
            .find_map(|line| line.strip_prefix(name))?
            .split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()?
            .checked_mul(1024)
    };
    let total = field("MemTotal:")?;
    let available = field("MemAvailable:")?;
    Capacity::new(
        total,
        available,
        available,
        "linux_proc_meminfo_visible_to_process",
    )
}

pub(super) fn filesystem() -> Option<Capacity> {
    root()
}

pub(super) fn process_memory() -> Option<ProcessMemory> {
    let rss_bytes = read_proc("/proc/self/statm").and_then(|content| {
        let mut fields = content.split_whitespace();
        let _total_pages = fields.next()?;
        let resident_pages = fields.next()?.parse::<u64>().ok()?;
        // SAFETY: sysconf takes an integer constant with no pointer arguments.
        let page_size = u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).ok()?;
        resident_pages.checked_mul(page_size)
    });
    let (cgroup_memory_bytes, cgroup_memory_limit_bytes, basis) =
        if let Some(current) = read_u64("/sys/fs/cgroup/memory.current") {
            let limit = read_u64("/sys/fs/cgroup/memory.max");
            (Some(current), limit, "linux_proc_self_statm_and_cgroup_v2")
        } else if let Some(current) = read_u64("/sys/fs/cgroup/memory/memory.usage_in_bytes") {
            let limit = read_u64("/sys/fs/cgroup/memory/memory.limit_in_bytes")
                .filter(|value| *value < (1u64 << 60));
            (Some(current), limit, "linux_proc_self_statm_and_cgroup_v1")
        } else {
            (None, None, "linux_proc_self_statm")
        };
    if rss_bytes.is_none() && cgroup_memory_bytes.is_none() {
        return None;
    }
    Some(ProcessMemory {
        rss_bytes,
        cgroup_memory_bytes,
        cgroup_memory_limit_bytes,
        basis,
    })
}

fn read_u64(path: &str) -> Option<u64> {
    read_proc(path)?.trim().parse::<u64>().ok()
}
