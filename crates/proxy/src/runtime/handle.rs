//! Control-plane handle facade.
//!
//! Keep the root thin so command/query/event interception details do not
//! accumulate back into a single runtime file.

mod command;
pub(in crate::runtime) mod configuration;
mod event;
mod mobile;
mod model;
mod query;
mod util;

pub use configuration::{ConfigApplyReconciler, ConfigReconcileResult};
pub use mobile::MemoryTrimReport;
pub use model::ProxyHandle;

mod control_query;
pub use control_query::{
    ProxyCapabilitiesQuery, ProxyControlQuery, ProxyDiagnosticsQuery, ProxyEndpointQuery,
    ProxyEndpointQueryError, ProxyEndpointQueryGuard, ProxyHealthQuery,
};
