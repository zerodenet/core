//! Taskless read/write/idle driver composed via `zero_transport::pooled_driver::join`.

use super::{SessionCore, SessionStream, WriteCommand, CONTROL_WRITE_TIMEOUT};
use crate::padding::PaddedShaper;
use crate::wire::{decode_string_map, encode_frame, encode_string_map, Command, FrameHeader};
use bytes::Bytes;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use zero_transport::pooled_driver::{self, Driver};

pub type IdleHook = Arc<dyn Fn() + Send + Sync>;

pub(crate) fn build_driver<R, W>(
    session: Arc<SessionCore>,
    reader: R,
    writer: W,
    write_rx: mpsc::Receiver<WriteCommand>,
    on_new_stream: Option<mpsc::Sender<SessionStream>>,
    idle_check: Option<(Duration, IdleHook)>,
) -> Driver
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let read_session = session.clone();
    let write_session = session.clone();
    let idle_session = session.clone();
    let exit_session = session;

    let read_fut = run_read_loop(read_session, reader, on_new_stream);
    let write_fut = run_write_loop(write_session, writer, write_rx);
    let idle_fut = run_idle_loop(idle_session, idle_check);

    pooled_driver::join(read_fut, write_fut, idle_fut, move || {
        exit_session.close();
    })
}

async fn read_exact_cancellable<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    cancel: &zero_platform_tokio::contract::CancellationToken,
) -> Option<io::Result<()>> {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => None,
        res = reader.read_exact(buf) => Some(res.map(|_| ())),
    }
}

async fn run_read_loop<R: AsyncRead + Unpin + Send + 'static>(
    session: Arc<SessionCore>,
    mut reader: R,
    on_new_stream: Option<mpsc::Sender<SessionStream>>,
) {
    let cancel = session.cancel.clone();
    let mut received_settings_from_client = false;
    let mut deferred_alert_close = false;

    loop {
        let hdr = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            res = FrameHeader::read_from(&mut reader) => match res {
                Ok(Some(hdr)) => hdr,
                Ok(None) => break,
                Err(err) => {
                    tracing::debug!(error = %err, is_client = session.is_client, "anytls read loop ended");
                    break;
                }
            },
        };

        match hdr.cmd {
            Command::Psh => {
                if hdr.len == 0 {
                    continue;
                }
                let mut data = vec![0u8; usize::from(hdr.len)];
                match read_exact_cancellable(&mut reader, &mut data, &cancel).await {
                    Some(Ok(())) => {}
                    _ => break,
                }
                if let Some(tx) = session.stream_sender(hdr.sid) {
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => break,
                        _ = tx.send(Bytes::from(data)) => {}
                    }
                }
            }
            Command::Syn => {
                if session.is_client {
                    continue;
                }
                if !received_settings_from_client {
                    if let Ok(frame) =
                        encode_frame(Command::Alert, 0, b"client did not send its settings")
                    {
                        if session
                            .write_tx
                            .try_send(WriteCommand::AlertAndClose(frame))
                            .is_ok()
                        {
                            deferred_alert_close = true;
                        }
                    }
                    break;
                }
                if let Some(stream) = session.accept_remote_stream(hdr.sid) {
                    if let Some(ref on_new) = on_new_stream {
                        if on_new.try_send(stream).is_err() {
                            session.remove_stream(hdr.sid);
                            session.enqueue_control_frame(Command::Fin, hdr.sid, &[]);
                        }
                    } else {
                        session.remove_stream(hdr.sid);
                        session.enqueue_control_frame(Command::Fin, hdr.sid, &[]);
                    }
                }
            }
            Command::SynAck => {
                if session.is_client {
                    session.clear_syn_ack_deadline();
                }
                if hdr.len > 0 {
                    let mut data = vec![0u8; usize::from(hdr.len)];
                    match read_exact_cancellable(&mut reader, &mut data, &cancel).await {
                        Some(Ok(())) => {}
                        _ => break,
                    }
                    let msg = String::from_utf8_lossy(&data);
                    session.fail_stream_with_remote_error(
                        hdr.sid,
                        io::Error::other(format!("remote: {msg}")),
                    );
                }
            }
            Command::Fin => {
                session.close_stream_from_remote(hdr.sid);
            }
            Command::Waste => {
                if hdr.len == 0 {
                    continue;
                }
                let mut discard = vec![0u8; usize::from(hdr.len)];
                match read_exact_cancellable(&mut reader, &mut discard, &cancel).await {
                    Some(Ok(())) => {}
                    _ => break,
                }
            }
            Command::Settings => {
                let mut data = vec![0u8; usize::from(hdr.len)];
                if hdr.len > 0 {
                    match read_exact_cancellable(&mut reader, &mut data, &cancel).await {
                        Some(Ok(())) => {}
                        _ => break,
                    }
                }
                if !session.is_client {
                    received_settings_from_client = true;
                    let map = decode_string_map(&data);
                    let server_padding = session.padding.load();
                    let client_md5 = map.get("padding-md5").map(String::as_str);
                    if client_md5 != Some(server_padding.md5_hex()) {
                        session.enqueue_control_frame(
                            Command::UpdatePaddingScheme,
                            0,
                            server_padding.raw_scheme(),
                        );
                    }
                    if let Some(v) = map.get("v").and_then(|s| s.parse::<i32>().ok()) {
                        if v >= 2 {
                            session.set_peer_version(v.min(255) as u8);
                            let payload = encode_string_map(&[("v", "2")]);
                            session.enqueue_control_frame(Command::ServerSettings, 0, &payload);
                        }
                    }
                }
            }
            Command::Alert => {
                if hdr.len > 0 {
                    let mut data = vec![0u8; usize::from(hdr.len)];
                    match read_exact_cancellable(&mut reader, &mut data, &cancel).await {
                        Some(Ok(())) => {}
                        _ => break,
                    }
                    let text = String::from_utf8_lossy(&data);
                    tracing::warn!(alert = %text, "[Alert from server]");
                    break;
                }
            }
            Command::UpdatePaddingScheme => {
                if hdr.len > 0 {
                    let mut data = vec![0u8; usize::from(hdr.len)];
                    match read_exact_cancellable(&mut reader, &mut data, &cancel).await {
                        Some(Ok(())) => {}
                        _ => break,
                    }
                    if session.is_client && !session.padding.update_raw(&data) {
                        tracing::warn!("anytls received invalid padding scheme update");
                    }
                }
            }
            Command::HeartRequest => {
                session.enqueue_control_frame(Command::HeartResponse, hdr.sid, &[]);
            }
            Command::HeartResponse => {
                session.complete_heartbeat(hdr.sid);
            }
            Command::ServerSettings => {
                if hdr.len > 0 {
                    let mut data = vec![0u8; usize::from(hdr.len)];
                    match read_exact_cancellable(&mut reader, &mut data, &cancel).await {
                        Some(Ok(())) => {}
                        _ => break,
                    }
                    if session.is_client {
                        let map = decode_string_map(&data);
                        if let Some(v) = map.get("v").and_then(|s| s.parse::<i32>().ok()) {
                            if v > 0 {
                                session.set_peer_version(v.min(255) as u8);
                            }
                        }
                    }
                }
            }
            Command::Unknown(_) => {
                // Skip any payload bytes on unknown commands to preserve frame alignment.
                if hdr.len > 0 {
                    let mut discard = vec![0u8; usize::from(hdr.len)];
                    match read_exact_cancellable(&mut reader, &mut discard, &cancel).await {
                        Some(Ok(())) => {}
                        _ => break,
                    }
                }
            }
        }
    }

    if !deferred_alert_close {
        session.close();
    }
}

async fn write_records<W: AsyncWrite + Unpin>(
    writer: &mut W,
    records: &[Vec<u8>],
) -> io::Result<()> {
    for record in records {
        if !record.is_empty() {
            writer.write_all(record).await?;
            writer.flush().await?;
        }
    }
    Ok(())
}

async fn run_write_loop<W: AsyncWrite + Unpin + Send + 'static>(
    session: Arc<SessionCore>,
    mut writer: W,
    mut write_rx: mpsc::Receiver<WriteCommand>,
) {
    let cancel = session.cancel.clone();
    let mut shaper = PaddedShaper::new(session.is_client, session.padding.clone());

    loop {
        let cmd = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            cmd = write_rx.recv() => match cmd {
                Some(cmd) => cmd,
                None => break,
            },
        };

        match cmd {
            WriteCommand::SetBuffering(buffering) => {
                shaper.set_buffering(buffering);
            }
            WriteCommand::Control(frame) => {
                let records = shaper.shape_write(&frame);
                if records.is_empty() {
                    continue;
                }
                let res = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    res = tokio::time::timeout(CONTROL_WRITE_TIMEOUT, write_records(&mut writer, &records)) => res,
                };
                match res {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => {
                        tracing::debug!(error = %err, "anytls control frame write failed");
                        break;
                    }
                    Err(_) => {
                        tracing::debug!("anytls control frame write timed out");
                        break;
                    }
                }
            }
            WriteCommand::AlertAndClose(frame) => {
                shaper.set_buffering(false);
                let records = shaper.shape_write(&frame);
                let _ = tokio::time::timeout(
                    CONTROL_WRITE_TIMEOUT,
                    write_records(&mut writer, &records),
                )
                .await;
                break;
            }
            WriteCommand::Data { frame, _permit } => {
                let records = shaper.shape_write(&frame);
                if records.is_empty() {
                    continue;
                }
                let res = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    res = write_records(&mut writer, &records) => res,
                };
                if let Err(err) = res {
                    tracing::debug!(error = %err, "anytls data frame write failed");
                    break;
                }
            }
        }
    }

    session.close();
}

async fn run_idle_loop(session: Arc<SessionCore>, idle_check: Option<(Duration, IdleHook)>) {
    let cancel = session.cancel.clone();
    let mut next_idle_tick = idle_check
        .as_ref()
        .map(|(d, _)| tokio::time::Instant::now() + *d);

    loop {
        let notified = session.syn_ack_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let syn_deadline = session.syn_ack_deadline();

        let next_wake = match (syn_deadline, next_idle_tick) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };

        match next_wake {
            Some(wake_at) => {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    _ = &mut notified => continue,
                    _ = tokio::time::sleep_until(wake_at) => {
                        let now = tokio::time::Instant::now();
                        if session.syn_ack_deadline().is_some_and(|d| now >= d) {
                            tracing::debug!("anytls cmdSYNACK 3s deadline expired; closing session");
                            session.close();
                            break;
                        }
                        if let Some((interval, ref hook)) = idle_check {
                            if next_idle_tick.is_some_and(|t| now >= t) {
                                hook();
                                next_idle_tick = Some(now + interval);
                            }
                        }
                    }
                }
            }
            None => {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    _ = &mut notified => continue,
                }
            }
        }
    }
}
