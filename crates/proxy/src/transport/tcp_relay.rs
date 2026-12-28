use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
#[cfg(target_os = "linux")]
use zero_platform_tokio::{
    contract::{inbound::StreamActivity, stream::BoxStream},
    splice::{splice_bidirectional_metered_throttled, SpliceError, SpliceSide, SpliceTcpHandle},
};

#[cfg(target_os = "linux")]
use super::failure::attributed_error;
use super::failure::TransportFailureOrigin;
use super::SharedRateLimiter;

mod endpoint;
use endpoint::RelayEndpoint;

#[cfg(target_os = "linux")]
pub(crate) fn extract_box_stream_splice_handle(stream: &BoxStream) -> Option<SpliceTcpHandle> {
    let mut current: &dyn zero_platform_tokio::contract::stream::StreamIo =
        stream.as_ref().get_ref();
    let mut revocation_tokens = Vec::new();
    // Peel only transparent BoxStream and component-lease Transferred wrappers
    // (preserving their revocation tokens); never penetrate ReplayStream,
    // MeteredStream, TLS, or protocol framing layers.
    for _ in 0..8 {
        if let Some(handle) = current.zero_copy_tcp_handle() {
            return Some(handle.with_revocation_tokens(revocation_tokens));
        }
        if let Some(direct) = current
            .as_any()
            .downcast_ref::<crate::component::direct_bridge::controlled::DirectIo>()
        {
            return direct
                .zero_copy_tcp_handle()
                .map(|handle| handle.with_revocation_tokens(revocation_tokens));
        }
        if let Some((inner, tokens)) =
            zero_runtime::component::inspect_transferred_stream_for_splice(current.as_any())
        {
            revocation_tokens.extend(tokens);
            current = inner.as_ref().get_ref();
            continue;
        }
        if let Some(nested) = current.as_any().downcast_ref::<BoxStream>() {
            current = nested.as_ref().get_ref();
            continue;
        }
        break;
    }
    None
}

// ── Bidirectional relay ───────────────────────────────────────────────

#[cfg(test)]
pub(crate) async fn relay_bidirectional_metered<L, R, F1, F2>(
    left: L,
    right: R,
    left_to_right: F1,
    right_to_left: F2,
) -> io::Result<(u64, u64)>
where
    L: AsyncRead + AsyncWrite + Send + Unpin,
    R: AsyncRead + AsyncWrite + Send + Unpin,
    F1: FnMut(u64),
    F2: FnMut(u64),
{
    relay_bidirectional_metered_throttled(left, right, left_to_right, right_to_left, None, None)
        .await
}

/// Bidirectional metered relay with optional rate limiting.
///
/// `upload_limiter` limits left→right (client upload).
/// `download_limiter` limits right→left (client download).
pub(crate) async fn relay_bidirectional_metered_throttled<L, R, F1, F2>(
    left: L,
    right: R,
    left_to_right: F1,
    right_to_left: F2,
    upload_limiter: Option<SharedRateLimiter>,
    download_limiter: Option<SharedRateLimiter>,
) -> io::Result<(u64, u64)>
where
    L: AsyncRead + AsyncWrite + Send + Unpin,
    R: AsyncRead + AsyncWrite + Send + Unpin,
    F1: FnMut(u64),
    F2: FnMut(u64),
{
    // Both halves are polled by the same task. No heap allocation or
    // shutdown coordination: a client FIN must still allow a response.
    let client_fin = std::sync::atomic::AtomicBool::new(false);
    let (left_read, left_write) = tokio::io::split(RelayEndpoint::new(
        left,
        TransportFailureOrigin::Client,
        &client_fin,
    ));
    let (right_read, right_write) = tokio::io::split(RelayEndpoint::new(
        right,
        TransportFailureOrigin::Upstream,
        &client_fin,
    ));

    tokio::try_join!(
        copy_one_way(left_read, right_write, left_to_right, upload_limiter),
        copy_one_way(right_read, left_write, right_to_left, download_limiter)
    )
}

/// Bidirectional metered relay that attempts Linux `splice(2)` zero-copy when
/// both sides expose host-safe TCP splice handles, transparently falling back
/// to userspace `copy_one_way` when unavailable or rejected before moving bytes.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn relay_bidirectional_metered_throttled_zero_copy<L, R, F1, F2>(
    left: L,
    right: R,
    left_handle: Option<SpliceTcpHandle>,
    right_handle: Option<SpliceTcpHandle>,
    activity: Option<StreamActivity>,
    mut left_to_right: F1,
    mut right_to_left: F2,
    upload_limiter: Option<SharedRateLimiter>,
    download_limiter: Option<SharedRateLimiter>,
) -> io::Result<(u64, u64)>
where
    L: AsyncRead + AsyncWrite + Send + Unpin,
    R: AsyncRead + AsyncWrite + Send + Unpin,
    F1: FnMut(u64),
    F2: FnMut(u64),
{
    if let (Some(left_splice), Some(right_splice)) = (left_handle, right_handle) {
        match splice_bidirectional_metered_throttled(
            left_splice,
            right_splice,
            &mut left_to_right,
            &mut right_to_left,
            upload_limiter.clone(),
            download_limiter.clone(),
            activity,
        )
        .await
        {
            Ok(totals) => return Ok(totals),
            Err(SpliceError::Unsupported) => {
                // Kernel/socket rejected splice before moving bytes: fall back cleanly.
            }
            Err(SpliceError::Io { side, error }) => {
                let origin = match side {
                    SpliceSide::Left => TransportFailureOrigin::Client,
                    SpliceSide::Right => TransportFailureOrigin::Upstream,
                };
                return Err(attributed_error(origin, "splice", error));
            }
        }
    }
    relay_bidirectional_metered_throttled(
        left,
        right,
        left_to_right,
        right_to_left,
        upload_limiter,
        download_limiter,
    )
    .await
}

/// Uni-directional byte copy with optional rate limiting.
pub(crate) async fn copy_one_way<R, W, F>(
    mut reader: R,
    mut writer: W,
    mut on_bytes: F,
    limiter: Option<SharedRateLimiter>,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    F: FnMut(u64),
{
    let mut buf = [0_u8; 16 * 1024];
    let mut total = 0_u64;

    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            shutdown_writer(&mut writer).await?;
            return Ok(total);
        }
        if let Some(limiter) = limiter.as_ref() {
            limiter.throttle(n).await;
        }
        writer.write_all(&buf[..n]).await?;
        writer.flush().await?;
        total = total.saturating_add(n as u64);
        on_bytes(n as u64);
    }
}

async fn shutdown_writer(writer: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
    match writer.shutdown().await {
        Ok(()) => Ok(()),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotConnected | io::ErrorKind::BrokenPipe
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests;
