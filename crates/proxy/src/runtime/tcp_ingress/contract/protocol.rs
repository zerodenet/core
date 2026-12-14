use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite};
use zero_engine::EngineError;

use super::accounting::{record_tcp_download, record_tcp_upload};
use super::activity::{TcpActivityStream, TcpRelayActivity};
use crate::protocol_registry::TcpRuntimeServices;
use crate::runtime::principal_rate_limit::TrafficRateLimiters;
#[cfg(not(target_os = "linux"))]
use crate::transport::relay_bidirectional_metered_throttled;
use zero_platform_tokio::contract::stream::BoxStream;

#[async_trait]
pub(crate) trait InboundProtocol: Send + Sync {
    type ClientStream: AsyncRead + AsyncWrite + Unpin + Send;

    async fn send_ok(&self, client: &mut Self::ClientStream) -> Result<(), EngineError>;

    async fn send_blocked(&self, client: &mut Self::ClientStream) -> Result<(), EngineError>;

    async fn send_upstream_failure(
        &self,
        client: &mut Self::ClientStream,
    ) -> Result<(), EngineError>;

    #[cfg(target_os = "linux")]
    fn client_zero_copy_tcp_handle(
        &self,
        _client: &Self::ClientStream,
    ) -> Option<zero_platform_tokio::splice::SpliceTcpHandle> {
        None
    }

    async fn relay(
        &self,
        client: Self::ClientStream,
        upstream: BoxStream,
        services: TcpRuntimeServices,
        session_id: u64,
        rate_limiters: TrafficRateLimiters,
        activity: TcpRelayActivity,
    ) -> Result<(), EngineError> {
        let upload_services = services.clone();
        let download_services = services;
        let mut first_response = zero_platform_tokio::net_telemetry::is_tracing();
        let download = move |bytes| {
            if first_response && bytes != 0 {
                first_response = false;
                zero_platform_tokio::net_telemetry::first_response();
            }
            record_tcp_download(&download_services, session_id, bytes);
        };
        #[cfg(target_os = "linux")]
        let left_handle = self.client_zero_copy_tcp_handle(&client);
        #[cfg(target_os = "linux")]
        let right_handle = crate::transport::extract_box_stream_splice_handle(&upstream);
        let client = TcpActivityStream::new(client, activity.clone());
        let upstream = TcpActivityStream::new(upstream, activity.clone());
        #[cfg(target_os = "linux")]
        let result = crate::transport::relay_bidirectional_metered_throttled_zero_copy(
            client,
            upstream,
            left_handle,
            right_handle,
            Some(activity),
            move |bytes| {
                record_tcp_upload(&upload_services, session_id, bytes);
            },
            download,
            rate_limiters.upload(),
            rate_limiters.download(),
        )
        .await;
        #[cfg(not(target_os = "linux"))]
        let result = relay_bidirectional_metered_throttled(
            client,
            upstream,
            move |bytes| {
                record_tcp_upload(&upload_services, session_id, bytes);
            },
            download,
            rate_limiters.upload(),
            rate_limiters.download(),
        )
        .await;
        drop(rate_limiters);
        result.map(|_| ()).map_err(EngineError::Io)
    }
}
