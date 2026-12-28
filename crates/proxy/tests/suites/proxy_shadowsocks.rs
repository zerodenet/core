//! Related integration cases share one executable; feature gates stay on cases.

#[path = "../support/mod.rs"]
mod support;

#[path = "../shadowsocks_inbound.rs"]
mod shadowsocks_inbound;
#[path = "../shadowsocks_isolation.rs"]
mod shadowsocks_isolation;
#[path = "../shadowsocks_plugins.rs"]
mod shadowsocks_plugins;
#[path = "../tcp_half_close_e2e.rs"]
mod tcp_half_close_e2e;
