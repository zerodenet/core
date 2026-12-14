#![no_std]
#![allow(async_fn_in_trait)]

extern crate alloc;
#[cfg(feature = "runtime")]
extern crate std;

#[cfg(feature = "runtime")]
pub mod component;

mod body;
mod inbound;
mod metadata;
pub mod outbound;
mod parse;
pub mod validation;
mod wire;

pub use body::{
    relay_close_delimited_as_chunked, relay_http_body, HttpBodyKind, HttpTransferCount,
};
pub use inbound::{
    HttpConnectInbound, HttpConnectResponse, HttpForwardCommand, HttpForwardRequest,
    HttpForwardResponse, HttpInboundCommand, HttpInboundMode, HttpInboundRequest,
};
pub use metadata::HttpConnectProtocol;
pub use outbound::{
    build_connect_request, encode_base64, format_connect_authority, parse_connect_response,
    ConnectProgress, HttpBasicAuth, HttpConnectError, HttpConnectOutbound, HttpOwnedBasicAuth,
};
