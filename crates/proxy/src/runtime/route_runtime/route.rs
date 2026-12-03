mod access;
mod model;
#[cfg(feature = "raw-ip-runtime")]
mod packet;
#[cfg(any(test, feature = "raw-ip-runtime"))]
mod serve;
#[cfg(test)]
mod tests;

pub(crate) use model::{InboundRouteRuntime, InboundRouteRuntimeFactory};

mod source;
#[cfg(feature = "managed-datagram-runtime")]
pub(in crate::runtime) use source::DatagramContinuityHost;

#[cfg(feature = "managed-stream-runtime")]
mod service_sniffing;
