mod access;
#[cfg(feature = "datagram-codec-source-runtime")]
mod build;
mod model;

#[cfg(feature = "datagram-codec-source-runtime")]
pub(crate) use build::{
    udp_datagram_source, udp_datagram_source_from_build, UdpDatagramSourceBuild,
};
pub(crate) use model::{
    DatagramCodec, UdpDatagramDescriptor, UdpDatagramEndpoint, UdpDatagramKey, UdpDatagramSource,
};
