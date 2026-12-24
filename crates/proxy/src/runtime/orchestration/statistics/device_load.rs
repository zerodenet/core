use std::time::{Duration, Instant};
use zero_api::{DeviceCapacity, DeviceInterfaceLoad, DeviceLoadSnapshot, ProcessLoad};
use zero_platform_tokio::{
    device_load::{Capacity, Capture, ProcessMemory},
    network_statistics::InterfaceStatistics,
};

type Interfaces = Option<Vec<InterfaceStatistics>>;

#[derive(Default)]
pub(super) struct Baseline {
    previous: Option<Previous>,
}

struct Previous {
    sampled_at: Instant,
    interval: Duration,
    cpu: Option<(u64, u64)>,
    interfaces: Interfaces,
}

impl Baseline {
    pub(super) fn observe(
        &mut self,
        engine: &zero_engine::Engine,
        sampled_at_unix_ms: u64,
        sampled_at: Instant,
        interval: Duration,
        capture: Capture,
        interfaces: Interfaces,
    ) {
        engine.observe_device_load(self.snapshot(
            engine.core_instance_id(),
            sampled_at_unix_ms,
            sampled_at,
            interval,
            capture,
            interfaces,
        ));
    }

    fn snapshot(
        &mut self,
        instance: &str,
        wall: u64,
        now: Instant,
        interval: Duration,
        capture: Capture,
        interfaces: Interfaces,
    ) -> DeviceLoadSnapshot {
        let previous = self.previous.as_ref().and_then(|sample| {
            let elapsed = now.checked_duration_since(sample.sampled_at)?;
            let max_window = sample.interval.max(interval).saturating_mul(3);
            (!elapsed.is_zero() && elapsed <= max_window).then_some((
                elapsed,
                sample.cpu,
                &sample.interfaces,
            ))
        });
        let cpu = previous.and_then(|(_, old, _)| cpu_percent(old?, capture.cpu?));
        let network = interfaces.as_ref().map(|rows| {
            rows.iter()
                .map(|row| {
                    let rates = previous.and_then(|(elapsed, _, old)| {
                        let old = old.as_ref()?.iter().find(|old| {
                            old.index == row.index
                                && old.name == row.name
                                && old.accounting_basis == row.accounting_basis
                        })?;
                        Some((
                            rate(old.rx_bytes, row.rx_bytes, elapsed)?,
                            rate(old.tx_bytes, row.tx_bytes, elapsed)?,
                        ))
                    });
                    DeviceInterfaceLoad {
                        name: row.name.clone(),
                        display_name: row.display_name.clone(),
                        accounting_basis: row.accounting_basis.into(),
                        rx_bytes_per_second: rates.map(|rates| rates.0),
                        tx_bytes_per_second: rates.map(|rates| rates.1),
                    }
                })
                .collect()
        });
        let snapshot = DeviceLoadSnapshot {
            core_instance_id: instance.into(),
            sampled_at_unix_ms: wall,
            window_ms: previous.map(|(elapsed, _, _)| elapsed.as_millis() as u64),
            cpu_percent: cpu,
            cpu_accounting_basis: zero_platform_tokio::device_load::CPU_BASIS.into(),
            memory: capture.memory.map(capacity),
            filesystem: capture.filesystem.map(capacity),
            network,
            process: capture.process.map(process_load),
        };
        self.previous = Some(Previous {
            sampled_at: now,
            interval,
            cpu: capture.cpu,
            interfaces,
        });
        snapshot
    }
}

fn process_load(value: ProcessMemory) -> ProcessLoad {
    ProcessLoad {
        rss_bytes: value.rss_bytes,
        cgroup_memory_bytes: value.cgroup_memory_bytes,
        cgroup_memory_limit_bytes: value.cgroup_memory_limit_bytes,
        accounting_basis: value.basis.into(),
    }
}

fn capacity(value: Capacity) -> DeviceCapacity {
    DeviceCapacity {
        used_bytes: value.used,
        total_bytes: value.total,
        available_bytes: value.available,
        accounting_basis: value.basis.into(),
    }
}

fn cpu_percent((old_idle, old_total): (u64, u64), (idle, total): (u64, u64)) -> Option<f64> {
    let elapsed = total.checked_sub(old_total)?;
    let busy = elapsed.checked_sub(idle.checked_sub(old_idle)?)?;
    if elapsed == 0 {
        return None;
    }
    Some(busy as f64 * 100.0 / elapsed as f64)
}

fn rate(old: u64, new: u64, elapsed: Duration) -> Option<f64> {
    let bytes = new.checked_sub(old)?;
    Some(bytes as f64 / elapsed.as_secs_f64())
}

#[cfg(test)]
#[path = "../tests/device_load.rs"]
mod tests;
