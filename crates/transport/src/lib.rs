#[cfg(any(feature = "tls", feature = "grpc"))]
mod client_recipe;
#[cfg(any(feature = "tls", feature = "grpc"))]
pub use client_recipe::OwnedClientRecipe;
#[cfg(any(feature = "tls", feature = "quic"))]
pub mod fingerprint;
#[cfg(feature = "grpc")]
pub mod grpc;
#[cfg(feature = "h2")]
pub mod h2;
#[cfg(feature = "http_upgrade")]
pub mod http_upgrade;
#[cfg(feature = "tls")]
pub mod inbound_stack;
pub mod metered;
#[cfg(any(feature = "grpc", feature = "h2"))]
mod native_flush;
pub mod observed;
#[cfg(test)]
mod observed_datagram;
pub mod outbound_datagram;
#[cfg(any(
    feature = "tls",
    feature = "ws",
    feature = "grpc",
    feature = "h2",
    feature = "http_upgrade"
))]
pub mod outbound_stack;
pub mod pooled_driver;

// A non-inlined factory captures the concrete poll entry in this crate. Keep
// the future inline and owned by its caller, including on cancellation.
#[cfg(any(feature = "ws", feature = "split_http"))]
fn local_poll<F: std::future::Future>(future: F) -> impl std::future::Future<Output = F::Output> {
    use std::task::{Context, Poll};
    let poll: fn(std::pin::Pin<&mut F>, &mut Context<'_>) -> Poll<F::Output> = F::poll;
    async move {
        let mut future = std::pin::pin!(future);
        std::future::poll_fn(|cx| poll(future.as_mut(), cx)).await
    }
}

pub mod profile;
pub mod proxy_protocol;
#[cfg(feature = "quic")]
pub mod quic;
pub mod quic_initial;
pub mod rate_limit;
pub mod relay_connector;
pub mod runner;
#[cfg(feature = "split_http")]
pub mod split_http;
pub mod stream;
#[cfg(feature = "tls")]
pub mod tls;
pub mod udp_packet_path;
#[cfg(feature = "ws")]
pub mod ws;

pub use metered::MeteredStream;
pub use outbound_datagram::{
    OutboundDatagramSocketFactory, OutboundHostResolveFuture, OutboundHostResolver,
};
pub use stream::{
    ClientStream, PrefixedSocket, RecordingStream, RelayCarrier, ReplayStream, TcpRelayStream,
};
pub use zero_error::RuntimeError;
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct StreamTraffic {
    pub read_bytes: u64,
    pub written_bytes: u64,
}

impl StreamTraffic {
    pub fn is_empty(self) -> bool {
        self.read_bytes == 0 && self.written_bytes == 0
    }
}

#[cfg(feature = "http_client")]
pub mod http_client;
#[cfg(feature = "http_client")]
pub mod http_navigation;

#[cfg(feature = "http_server")]
pub mod http_server;

#[cfg(any(feature = "tls", feature = "quic", feature = "http_client"))]
mod certificate_verifier;

#[cfg(any(feature = "ws", feature = "http_upgrade", feature = "split_http"))]
mod http_early_data;

#[cfg(any(
    feature = "http_client",
    feature = "grpc",
    feature = "split_http",
    feature = "ws",
    feature = "http_upgrade"
))]
mod browser;

#[cfg(any(feature = "ws", feature = "split_http"))]
pub mod browser_dialer;

#[cfg(feature = "mkcp")]
pub mod mkcp;

#[cfg(feature = "hysteria")]
pub mod hysteria;

#[cfg(any(feature = "split_http", feature = "hysteria", feature = "quic_h3"))]
pub mod h3_quinn;

pub mod finalmask;

mod gorand;

mod datagram_queue;
pub mod datagram_relay;

pub mod datagram_hop;

pub mod handshake_target;

mod datagram_driver;

mod protocol_pending;
