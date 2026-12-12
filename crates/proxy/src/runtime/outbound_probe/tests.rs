use super::{
    probe_deadline_for_dns, OutboundProbeDeadline, OutboundProbeError, ProbeKey, ProbeMeasurement,
    ProbeOriginal, SharedProbeEntry, SharedProbeWaiter, OUTBOUND_PROBE_TRANSPORT_TIMEOUT_MS,
};
use crate::runtime::tcp_dispatch::TcpDispatchIntent;
use futures_util::FutureExt;
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

#[cfg(feature = "http")]
mod network_round;
#[cfg(feature = "http")]
mod reentrant;

#[test]
fn shared_probe_identity_separates_policy_and_diagnostic_intents() {
    let key = |intent, egress_generation| ProbeKey {
        host_identity: 11,
        config_identity: 7,
        egress_generation,
        target_tag: "node-a".to_owned(),
        url: "https://example.com/generate_204".to_owned(),
        intent,
        deadline_cap: None,
    };

    assert_ne!(
        key(TcpDispatchIntent::PolicyProbe, 1),
        key(TcpDispatchIntent::DiagnosticProbe, 1),
        "read-only diagnostics must not join a policy probe that can restore candidate eligibility"
    );
    assert_ne!(
        key(TcpDispatchIntent::PolicyProbe, 1),
        key(TcpDispatchIntent::PolicyProbe, 2),
        "post-switch probes must not coalesce onto a pre-switch network generation"
    );
}

#[test]
fn dropping_the_last_shared_probe_waiter_removes_the_pending_entry() {
    let key = ProbeKey {
        host_identity: 11,
        config_identity: 7,
        egress_generation: 1,
        target_tag: "node-a".to_owned(),
        url: "https://example.com/generate_204".to_owned(),
        intent: TcpDispatchIntent::DiagnosticProbe,
        deadline_cap: None,
    };
    let future = async {
        Ok::<_, OutboundProbeError>(ProbeMeasurement {
            admission_wait_ms: 0,
            transport_setup_ms: 0,
            cold_latency_ms: 1,
            unified_latency_ms: None,
        })
    }
    .boxed()
    .shared();
    let original = Arc::new(ProbeOriginal::default());
    let probes = Arc::new(Mutex::new(HashMap::from([(
        key.clone(),
        SharedProbeEntry {
            future: future.clone(),
            waiters: 1,
            original: original.clone(),
        },
    )])));

    drop(SharedProbeWaiter {
        probes: probes.clone(),
        key,
        future,
        original: original.clone(),
        attached: true,
    });

    assert!(probes.lock().unwrap().is_empty());
    assert!(original.cancelled.load(Ordering::Acquire));
}

#[test]
fn probe_deadline_covers_the_complete_node_dns_fallback_chain() {
    let dns = serde_json::from_value::<zero_config::DnsConfig>(serde_json::json!({
        "servers": {
            "cloudflare-bootstrap": {
                "type": "doh",
                "host": "cloudflare-dns.com",
                "bootstrap": ["1.1.1.1"]
            },
            "google-bootstrap": {
                "type": "doh",
                "host": "dns.google",
                "bootstrap": ["8.8.8.8"]
            },
            "system": { "type": "system" }
        },
        "default_server": "cloudflare-bootstrap",
        "policy": {
            "timeout_ms": 5000,
            "node_server": "cloudflare-bootstrap",
            "node_fallback_servers": ["google-bootstrap", "system"]
        }
    }))
    .unwrap();

    assert_eq!(
        probe_deadline_for_dns(Some(&dns)),
        OutboundProbeDeadline {
            dns_budget_ms: 15_000,
            transport_budget_ms: 5_000,
            timeout_ms: 20_000,
            capped: false,
        }
    );
}

#[test]
fn probe_deadline_uses_per_server_timeouts_and_deduplicates_fallbacks() {
    let dns = serde_json::from_value::<zero_config::DnsConfig>(serde_json::json!({
        "servers": {
            "system": { "type": "system" },
            "backup": { "type": "system" }
        },
        "default_server": "system",
        "policy": {
            "timeout_ms": 5000,
            "server_timeout_ms": { "system": 1000, "backup": 2000 },
            "node_server": "system",
            "node_fallback_servers": ["system", "backup"]
        }
    }))
    .unwrap();

    assert_eq!(
        probe_deadline_for_dns(Some(&dns)),
        OutboundProbeDeadline {
            dns_budget_ms: 3_000,
            transport_budget_ms: 5_000,
            timeout_ms: 8_000,
            capped: false,
        }
    );
    assert_eq!(
        probe_deadline_for_dns(None),
        OutboundProbeDeadline {
            dns_budget_ms: 0,
            transport_budget_ms: OUTBOUND_PROBE_TRANSPORT_TIMEOUT_MS,
            timeout_ms: OUTBOUND_PROBE_TRANSPORT_TIMEOUT_MS,
            capped: false,
        }
    );
}

#[test]
fn probe_deadline_reports_when_the_dns_chain_exceeds_the_hard_cap() {
    let dns = serde_json::from_value::<zero_config::DnsConfig>(serde_json::json!({
        "servers": {
            "system": { "type": "system" }
        },
        "default_server": "system",
        "policy": {
            "timeout_ms": 120000,
            "node_server": "system"
        }
    }))
    .unwrap();

    assert_eq!(
        probe_deadline_for_dns(Some(&dns)),
        OutboundProbeDeadline {
            dns_budget_ms: 120_000,
            transport_budget_ms: 5_000,
            timeout_ms: 60_000,
            capped: true,
        }
    );
}
