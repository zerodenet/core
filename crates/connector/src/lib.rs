//! Optional node-side event delivery for panels and external controllers.
//! Receivers use Zero's event envelope; business policy and control commands
//! remain outside this delivery module.

#[cfg(feature = "event-dispatcher")]
mod dispatcher;
mod error;
#[cfg(feature = "event-dispatcher")]
mod jsonl;
#[cfg(feature = "event-dispatcher")]
mod network;
#[cfg(feature = "event-dispatcher")]
pub use network::EventNetworkLimits;
#[cfg(feature = "event-dispatcher")]
mod registry;
#[cfg(feature = "event-dispatcher")]
mod state;
#[cfg(feature = "webhook")]
mod webhook;

#[cfg(feature = "event-dispatcher")]
pub use dispatcher::{
    prepare_event_dispatcher_paused_with_network, resume_event_dispatcher_with_network,
    spawn_event_dispatcher, spawn_event_dispatcher_with_engine_started,
    spawn_event_dispatcher_with_engine_started_and_network, spawn_event_dispatcher_with_network,
    DispatcherRetirementFailure, EventDispatcherContinuation, EventDispatcherHandle,
    EventDispatcherOptions, EventDispatcherStatusHandle,
};
pub use error::{ConnectorError, ConnectorResult};
#[cfg(feature = "event-dispatcher")]
pub use network::{
    DetourConnectFailureKind, EventDispatcherNetwork, EventSinkDetourConnectFuture,
    EventSinkDetourError, EventSinkDetourRoute, EventSinkDetourStream, EventSinkTcpConnectFuture,
    EventSinkTcpDialer, EventSinkTcpStream,
};
#[cfg(feature = "event-dispatcher")]
pub use state::{
    inspect_persistent_state, inspect_persistent_state_with_source, ConnectorStateFile,
    ConnectorStateInspection, ConnectorStateReport, ConnectorStateStatus,
    CONNECTOR_STATE_REPORT_SCHEMA,
};

#[cfg(feature = "event-dispatcher")]
mod encoding;

#[cfg(feature = "event-dispatcher")]
mod resources;

#[cfg(feature = "event-dispatcher")]
mod capacity;

#[cfg(feature = "kernel-events")]
pub use dispatcher::prepare_kernel_event_dispatcher_paused_with_network;

#[cfg(feature = "control-link")]
pub mod control_link;
#[cfg(feature = "control-link-ws")]
pub use control_link::WsControlLinkTransport;
#[cfg(feature = "control-link")]
pub use control_link::{
    prepare_control_link, ControlConnectMetadata, ControlLinkConnectFuture, ControlLinkConnection,
    ControlLinkDialer, ControlLinkFrame, ControlLinkHandle, ControlLinkOptions, ControlLinkPhase,
    ControlLinkReader, ControlLinkStatus, ControlLinkStream, ControlLinkTransport,
    ControlLinkTransports, ControlLinkWriter, PreparedControlLinkConfig, SystemControlLinkDialer,
};
