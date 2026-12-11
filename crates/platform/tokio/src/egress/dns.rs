use super::EgressInterfaceControl;
use std::{io, net::IpAddr};

impl EgressInterfaceControl {
    /// Replace this instance's host-provided upstream DNS discovery list.
    /// Changes invalidate network-dependent carriers, never other instances.
    pub fn set_system_dns_override(&self, servers: Option<Vec<IpAddr>>) {
        self.write_topology(|interfaces| {
            if interfaces.system_dns_override != servers {
                interfaces.system_dns_override = servers;
                super::bump_generation(interfaces);
            }
        });
    }

    pub fn system_dns_override(&self) -> Option<Vec<IpAddr>> {
        self.0
            .read()
            .expect("egress interface lock poisoned")
            .system_dns_override
            .clone()
    }

    /// Discover upstreams without crossing this instance's host override.
    pub fn system_dns_servers(&self) -> io::Result<Vec<IpAddr>> {
        match self.system_dns_override() {
            Some(servers) => crate::system_dns::normalize_system_dns_servers(servers),
            None => crate::system_dns::system_dns_servers(),
        }
    }
}
