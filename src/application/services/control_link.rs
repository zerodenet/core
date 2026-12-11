//! Application wiring for outbound reverse control links (`api.control.connect`).

#[cfg(feature = "connector")]
use std::sync::Arc;

#[cfg(feature = "connector")]
use zero_connector::{
    ControlLinkConnectFuture, ControlLinkDialer, ControlLinkStream, ControlLinkTransports,
    WsControlLinkTransport,
};

#[cfg(feature = "connector")]
pub(in crate::application) struct ProxyControlLinkDialer {
    proxy: zero_proxy::ProxyHandle,
}

#[cfg(feature = "connector")]
impl ProxyControlLinkDialer {
    pub(in crate::application) fn new(proxy: zero_proxy::ProxyHandle) -> Self {
        Self { proxy }
    }
}

#[cfg(feature = "connector")]
impl ControlLinkDialer for ProxyControlLinkDialer {
    fn connect(&self, host: String, port: u16, detour: Option<String>) -> ControlLinkConnectFuture {
        let proxy = self.proxy.clone();
        Box::pin(async move {
            let stream = proxy
                .connect_outbound_tcp(detour.as_deref(), &host, port)
                .await?;
            Ok(Box::new(stream) as Box<dyn ControlLinkStream>)
        })
    }
}

#[cfg(feature = "connector")]
pub(in crate::application) fn build_control_link_transports() -> ControlLinkTransports {
    let transports = ControlLinkTransports::new().with_transport(Arc::new(WsControlLinkTransport));
    #[cfg(feature = "grpc-api")]
    let transports = transports.with_transport(Arc::new(zero_grpc::GrpcControlLinkTransport));
    transports
}
