//! Protocol-owned prefix advertisements compiled into ordinary router rules.
//! Runtime and engine only receive neutral `zero_router::Rule` values.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

use crate::{ConfigError, OutboundProtocolConfig, RuntimeConfig};

impl RuntimeConfig {
    /// Validated protocol-owned prefix advertisements, without resource I/O.
    pub fn automatic_route_prefixes(&self) -> Result<Vec<(IpNet, String)>, ConfigError> {
        let config = self;
        let mut selected = HashSet::new();
        let mut owners = HashMap::<IpNet, String>::new();
        let mut advertised = Vec::<(IpNet, String)>::new();

        let mut lan_bypasses = Vec::<IpNet>::new();

        for tag in &config.route.auto_outbounds {
            if !selected.insert(tag.as_str()) {
                return Err(ConfigError::InvalidRouteAction(format!(
                    "route.auto_outbounds contains duplicate tag `{tag}`"
                )));
            }
            let outbound = config
                .outbounds
                .iter()
                .find(|outbound| outbound.tag == *tag)
                .ok_or_else(|| ConfigError::UndefinedRouteTargetTag { tag: tag.clone() })?;
            let prefixes = match &outbound.protocol {
                OutboundProtocolConfig::Wireguard { peers, .. } => {
                    let mut list = Vec::new();
                    for peer in peers {
                        for allowed in &peer.allowed_ips {
                            let network =
                                wireguard::validation::parse_network(allowed).map_err(|_| {
                                    ConfigError::InvalidRouteAction(format!(
                                        "outbound `{tag}` has invalid allowed IP prefix"
                                    ))
                                })?;
                            let prefix =
                                IpNet::new(network.network_address(), network.prefix_len())
                                    .map_err(|_| {
                                        ConfigError::InvalidRouteAction(format!(
                                            "outbound `{tag}` has invalid allowed IP prefix"
                                        ))
                                    })?;
                            list.push(prefix);
                        }
                    }
                    list
                }
                OutboundProtocolConfig::Tailscale {
                    exit_node,
                    exit_node_allow_lan_access,
                    ..
                } => {
                    let mut list = vec![
                        IpNet::V4(
                            Ipv4Net::new(Ipv4Addr::new(100, 64, 0, 0), 10)
                                .expect("valid tailscale CGNAT prefix"),
                        ),
                        IpNet::V6(
                            Ipv6Net::new(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0), 48)
                                .expect("valid tailscale ULA prefix"),
                        ),
                    ];
                    if exit_node.is_some() {
                        list.push(IpNet::V4(
                            Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0)
                                .expect("valid IPv4 default prefix"),
                        ));
                        list.push(IpNet::V6(
                            Ipv6Net::new(Ipv6Addr::UNSPECIFIED, 0)
                                .expect("valid IPv6 default prefix"),
                        ));
                        if *exit_node_allow_lan_access {
                            lan_bypasses.extend(local_lan_prefixes());
                        }
                    }
                    list
                }
                _ => {
                    return Err(ConfigError::InvalidRouteAction(format!(
                        "outbound `{tag}` does not advertise automatic IP routes"
                    )));
                }
            };
            for prefix in prefixes {
                if let Some(other) = owners.insert(prefix, tag.clone()) {
                    return Err(ConfigError::InvalidRouteAction(format!(
                        "automatic IP route `{prefix}` is declared by both `{other}` and `{tag}`"
                    )));
                }
                advertised.push((prefix, tag.clone()));
            }
        }

        for prefix in lan_bypasses {
            if owners.contains_key(&prefix) {
                continue;
            }
            owners.insert(prefix, "direct".to_owned());
            advertised.push((prefix, "direct".to_owned()));
        }

        advertised.sort_by(|left, right| {
            right
                .0
                .prefix_len()
                .cmp(&left.0.prefix_len())
                .then_with(|| left.0.to_string().cmp(&right.0.to_string()))
        });
        Ok(advertised)
    }
}

fn local_lan_prefixes() -> [IpNet; 6] {
    [
        IpNet::V4(Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 0), 8).expect("valid 10/8")),
        IpNet::V4(Ipv4Net::new(Ipv4Addr::new(172, 16, 0, 0), 12).expect("valid 172.16/12")),
        IpNet::V4(Ipv4Net::new(Ipv4Addr::new(192, 168, 0, 0), 16).expect("valid 192.168/16")),
        IpNet::V4(Ipv4Net::new(Ipv4Addr::new(169, 254, 0, 0), 16).expect("valid 169.254/16")),
        IpNet::V6(
            Ipv6Net::new(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10).expect("valid fe80::/10"),
        ),
        IpNet::V6(
            Ipv6Net::new(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7).expect("valid fc00::/7"),
        ),
    ]
}
