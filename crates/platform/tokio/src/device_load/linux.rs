use super::{root_filesystem as root, Capacity};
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
