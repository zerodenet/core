//! Controller-neutral outbound reverse control link (`api.control.connect`).
//!
//! Connects outbound to a configured remote controller over a pluggable
//! bidirectional transport (`wss://` / `ws://`, or `grpcs://` / `grpc://`),
//! serving the exact same `zero_api::ControlRequest` / `ApiResponse` /
//! `ApiEvent` contract as local IPC through the shared `ProxyHandle` and
//! `ControlBudget`.

mod dial;
mod dispatch;
mod handle;
mod maintenance;
mod session;
mod status;
mod transport;
#[cfg(feature = "control-link-ws")]
mod ws;

pub use dial::{
    build_client_tls_config, resolve_server_name, ControlLinkConnectFuture, ControlLinkDialer,
    ControlLinkStream, SystemControlLinkDialer,
};
pub use handle::{
    prepare_control_link, ControlLinkHandle, ControlLinkOptions, PreparedControlLinkConfig,
};
pub use maintenance::MaintenanceAuthority;
pub use status::{ControlLinkPhase, ControlLinkStatus};
pub use transport::{
    ControlConnectMetadata, ControlLinkConnection, ControlLinkFrame, ControlLinkReader,
    ControlLinkTransport, ControlLinkTransports, ControlLinkWriter,
};
#[cfg(feature = "control-link-ws")]
pub use ws::WsControlLinkTransport;
