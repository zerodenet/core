use core::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// A serialized Tailscale credential whose diagnostic representation never exposes it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TailscaleSecret(String);

impl TailscaleSecret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for TailscaleSecret {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl fmt::Debug for TailscaleSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TailscaleSecret([REDACTED])")
    }
}

impl Drop for TailscaleSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

pub(super) fn default_tailscale_control_url() -> String {
    ::tailscale::validation::DEFAULT_CONTROL_URL.to_string()
}

pub(super) const fn default_tailscale_accept_dns() -> bool {
    true
}

pub(super) const fn default_tailscale_enable_portmap() -> bool {
    true
}

pub(super) const fn default_tailscale_mtu() -> u16 {
    ::tailscale::validation::DEFAULT_MTU
}
