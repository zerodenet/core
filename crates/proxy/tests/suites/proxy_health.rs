//! Related integration cases share one executable; feature gates stay on cases.
#![recursion_limit = "256"]

#[path = "../dns_lookup_diagnostics.rs"]
mod dns_lookup_diagnostics;
#[path = "../inbound_failure_budget_recovery.rs"]
mod inbound_failure_budget_recovery;
#[path = "../probe_outbound.rs"]
mod probe_outbound;
#[path = "../probe_tcp_half_close.rs"]
mod probe_tcp_half_close;
#[path = "../urltest_health_scope.rs"]
mod urltest_health_scope;

#[path = "../shared_probe.rs"]
mod shared_probe;
