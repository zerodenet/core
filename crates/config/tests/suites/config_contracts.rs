//! Related integration cases share one executable; feature gates stay on cases.

#[path = "../auth.rs"]
mod auth;
#[path = "../auth_impact.rs"]
mod auth_impact;
#[path = "../config_parse.rs"]
mod config_parse;
#[path = "../connector_webhook.rs"]
mod connector_webhook;
#[path = "../endpoints.rs"]
mod endpoints;
#[path = "../schema_version.rs"]
mod schema_version;

#[path = "../listener_addresses.rs"]
mod listener_addresses;
#[path = "../maintenance.rs"]
mod maintenance;
#[path = "../outbound_dial.rs"]
mod outbound_dial;
#[path = "../transparent_proxy.rs"]
mod transparent_proxy;
#[path = "../udp_receive_queue.rs"]
mod udp_receive_queue;
