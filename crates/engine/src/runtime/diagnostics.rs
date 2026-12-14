use std::net::IpAddr;

use zero_core::{Address, MacAddress};
use zero_router::{RouteContext, RouteMode};

use super::{Engine, RouteDecision, RouteTrace};
use crate::EngineError;

/// Validated, parsed diagnostic inputs shared by engine-only and proxy-backed
/// `diagnostics.trace_route` execution paths.
#[derive(Debug, Clone)]
pub struct ParsedTraceRoute {
    pub target: String,
    pub address: Address,
    pub port: u16,
    pub network: String,
    pub inbound_tag: Option<String>,
    pub sni: Option<String>,
    pub source_ip: Option<IpAddr>,
    pub source_port: Option<u16>,
    pub source_mac: Option<MacAddress>,
    pub app_protocol: Option<String>,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    pub process_uid: Option<u32>,
    pub user: Option<String>,
    pub principal: Option<String>,
    pub resolved_ips: Vec<IpAddr>,
}

impl ParsedTraceRoute {
    pub fn parse(cmd: &zero_api::DiagnosticsTraceRouteCommand) -> Result<Self, String> {
        let network = cmd
            .protocol
            .as_deref()
            .unwrap_or("tcp")
            .trim()
            .to_ascii_lowercase();
        if !matches!(network.as_str(), "tcp" | "udp" | "icmp") {
            return Err(format!(
                "unsupported protocol `{network}`; expected `tcp`, `udp`, or `icmp`"
            ));
        }
        let source_ip = cmd
            .source_ip
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(|raw| {
                raw.parse::<IpAddr>()
                    .map_err(|_| format!("invalid `source_ip` address `{raw}`"))
            })
            .transpose()?;
        let source_mac = cmd
            .source_mac
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(|raw| {
                MacAddress::parse(raw).ok_or_else(|| {
                    format!(
                        "invalid `source_mac` address `{raw}`: expected 6 hex octets separated by `:` or `-`"
                    )
                })
            })
            .transpose()?;
        let mut resolved_ips = Vec::with_capacity(cmd.resolved_ips.len());
        for raw in &cmd.resolved_ips {
            let trimmed = raw.trim();
            let ip = trimmed
                .parse::<IpAddr>()
                .map_err(|_| format!("invalid `resolved_ips` entry `{trimmed}`"))?;
            resolved_ips.push(ip);
        }
        Ok(Self {
            target: cmd.target.clone(),
            address: Address::from_host(cmd.target.clone()),
            port: cmd.port,
            network,
            inbound_tag: cmd.inbound_tag.clone(),
            sni: cmd.sni.clone(),
            source_ip,
            source_port: cmd.source_port,
            source_mac,
            app_protocol: cmd.app_protocol.clone(),
            process_name: cmd.process_name.clone(),
            process_path: cmd.process_path.clone(),
            process_uid: cmd.process_uid,
            user: cmd.user.clone(),
            principal: cmd.principal.clone(),
            resolved_ips,
        })
    }

    pub fn route_context(&self) -> RouteContext<'_> {
        RouteContext::new(&self.address)
            .with_sni(self.sni.as_deref())
            .with_inbound_tag(self.inbound_tag.as_deref())
            .with_port((self.port != 0).then_some(self.port))
            .with_source_ip(self.source_ip)
            .with_source_port(self.source_port)
            .with_source_mac(self.source_mac)
            .with_network((!self.network.is_empty()).then_some(self.network.as_str()))
            .with_protocol(self.app_protocol.as_deref())
            .with_process_name(self.process_name.as_deref())
            .with_process_path(self.process_path.as_deref())
            .with_process_uid(self.process_uid)
            .with_user(self.user.as_deref())
            .with_principal(self.principal.as_deref())
    }

    pub fn format_response(&self, trace: RouteTrace) -> serde_json::Value {
        let matched_rule = trace.matched_rule.map(
            |matched| serde_json::json!({"index": matched.index, "condition": matched.condition}),
        );
        let route_mode = match trace.route_mode {
            RouteMode::Auto => "auto",
            RouteMode::Packet => "packet",
            RouteMode::Flow => "flow",
            RouteMode::Translate => "translate",
        };
        serde_json::json!({
            "target": self.target,
            "port": self.port,
            "protocol": self.network,
            "inbound_tag": self.inbound_tag,
            "effective_mode": trace.mode,
            "route_mode": route_mode,
            "route_action": match trace.decision {
                RouteDecision::Route(tag) => serde_json::json!({"route": tag}),
                RouteDecision::Direct => serde_json::json!("direct"),
                RouteDecision::Reject => serde_json::json!("reject"),
            },
            "matched_rule": matched_rule,
        })
    }
}

impl Engine {
    pub fn trace_route(
        &self,
        target: &str,
        port: u16,
        protocol: &str,
        inbound_tag: Option<&str>,
    ) -> Result<serde_json::Value, EngineError> {
        let cmd = zero_api::DiagnosticsTraceRouteCommand {
            target: target.to_owned(),
            port,
            protocol: (!protocol.is_empty()).then(|| protocol.to_owned()),
            inbound_tag: inbound_tag.map(str::to_owned),
            ..Default::default()
        };
        let parsed = ParsedTraceRoute::parse(&cmd).map_err(|msg| {
            EngineError::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, msg))
        })?;
        Ok(self.trace_route_parsed(&parsed))
    }

    pub fn trace_route_parsed(&self, parsed: &ParsedTraceRoute) -> serde_json::Value {
        let snapshot = self.runtime_snapshot();
        let evaluation = self.evaluate_route_context_in_snapshot(
            &snapshot,
            parsed.route_context(),
            &parsed.resolved_ips,
        );
        parsed.format_response(evaluation.trace)
    }
}
