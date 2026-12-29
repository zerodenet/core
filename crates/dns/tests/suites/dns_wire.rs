#![recursion_limit = "256"]

//! Related integration cases share one executable; feature gates stay on cases.

#[path = "../ipv6_udp.rs"]
mod ipv6_udp;
#[path = "../wire.rs"]
mod wire;
