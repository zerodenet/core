use serde::{Deserialize, Serialize};

/// One sampling cycle of the OS visible to the running Zero instance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceLoadSnapshot {
    pub core_instance_id: String,
    pub sampled_at_unix_ms: u64,
    /// Actual elapsed time between captures. Null before the first baseline.
    pub window_ms: Option<u64>,
    pub cpu_percent: Option<f64>,
    pub cpu_accounting_basis: String,
    pub memory: Option<DeviceCapacity>,
    pub filesystem: Option<DeviceCapacity>,
    /// Interfaces visible to the Zero process. Null means capture unavailable.
    /// Interfaces can overlap (for example, a tunnel and its carrier).
    pub network: Option<Vec<DeviceInterfaceLoad>>,
    /// Memory visible to the running Zero process itself (RSS and optional cgroup).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessLoad>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessLoad {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rss_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_memory_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_memory_limit_bytes: Option<u64>,
    #[serde(default)]
    pub accounting_basis: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCapacity {
    pub used_bytes: u64,
    pub total_bytes: u64,
    pub available_bytes: u64,
    /// Names the OS accounting source and its scope.
    pub accounting_basis: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceInterfaceLoad {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub accounting_basis: String,
    pub rx_bytes_per_second: Option<f64>,
    pub tx_bytes_per_second: Option<f64>,
}
