#![recursion_limit = "256"]

//! Related integration cases share one executable; feature gates stay on cases.

#[path = "../cache_ttl.rs"]
mod cache_ttl;
#[path = "../cname_chain.rs"]
mod cname_chain;
#[path = "../dispatch.rs"]
mod dispatch;
#[path = "../ech.rs"]
mod ech;
#[path = "../ech_disabled.rs"]
mod ech_disabled;
#[path = "../localhost.rs"]
mod localhost;
#[path = "../lookup_trace.rs"]
mod lookup_trace;
#[path = "../resolution.rs"]
mod resolution;

#[path = "../family_policy.rs"]
mod family_policy;
#[path = "../hosts.rs"]
mod hosts;
