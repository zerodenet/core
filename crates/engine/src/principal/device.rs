//! Principal-scoped concurrent source IP accounting. Each carrier or flow holds one reference.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, Weak};

type SourceIpCounts = HashMap<String, HashMap<IpAddr, usize>>;

#[derive(Debug, Default)]
pub(crate) struct PrincipalSourceIpRegistry {
    inner: Arc<Mutex<SourceIpCounts>>,
}

impl PrincipalSourceIpRegistry {
    pub(crate) fn acquire(
        &self,
        principal_key: &str,
        source_ip: IpAddr,
        limit: u32,
    ) -> Option<PrincipalDeviceRegistration> {
        debug_assert!(limit > 0);

        let mut principals = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        let sources = principals.entry(principal_key.to_owned()).or_default();
        if !sources.contains_key(&source_ip) && sources.len() >= limit as usize {
            return None;
        }
        *sources.entry(source_ip).or_default() += 1;

        Some(PrincipalDeviceRegistration {
            registry: Arc::downgrade(&self.inner),
            principal_key: principal_key.to_owned(),
            source_ip,
        })
    }

    #[cfg(test)]
    pub(crate) fn active_source_ip_count(&self, principal_key: &str) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(principal_key)
            .map_or(0, HashMap::len)
    }
}

#[derive(Debug)]
pub struct PrincipalDeviceRegistration {
    registry: Weak<Mutex<SourceIpCounts>>,
    principal_key: String,
    source_ip: IpAddr,
}

impl Drop for PrincipalDeviceRegistration {
    fn drop(&mut self) {
        let Some(registry) = self.registry.upgrade() else {
            return;
        };
        let mut principals = registry.lock().unwrap_or_else(|error| error.into_inner());
        let Some(sources) = principals.get_mut(&self.principal_key) else {
            return;
        };
        let Some(references) = sources.get_mut(&self.source_ip) else {
            return;
        };
        *references -= 1;
        if *references == 0 {
            sources.remove(&self.source_ip);
        }
        if sources.is_empty() {
            principals.remove(&self.principal_key);
        }
    }
}

#[cfg(test)]
mod tests;
