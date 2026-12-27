//! Per-frame storage is charged before allocation and released with its owner.
use super::*;
use tokio::io::AsyncBufRead;

pub(super) struct RequestFrame {
    pub(super) received: (std::time::Instant, std::time::Instant),
    bytes: Vec<u8>,
    _storage: ControlBudgetPermit,
}
impl RequestFrame {
    pub(super) fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// The decoded envelope may coexist with its original wire bytes. Its
    /// independent reservation follows that envelope through command join.
    #[cfg(test)]
    pub(super) fn reserve_decoded(
        &self,
        budget: &Arc<ControlBudget>,
    ) -> io::Result<ControlBudgetPermit> {
        budget
            .reserve(ControlCharge::RequestBytes(self.bytes.len()))
            .map_err(input::budget)
    }
}
pub(super) async fn next_request(
    reader: &mut (impl AsyncBufRead + Unpin),
    budget: &Arc<ControlBudget>,
    commands: &mut ConcurrentCommandTasks,
) -> io::Result<Option<RequestFrame>> {
    // Pin this exact read once. A command join must not discard bytes already
    // consumed by a partial frame, nor wait for another client request to free
    // that completed command's original join/credits.
    let reading = read_request_frame(reader, budget);
    tokio::pin!(reading);
    loop {
        let commands_pending = commands.has_tasks();
        tokio::select! {
            result=&mut reading=>return result,
            _=commands.receive_next(),if commands_pending=>{},
        }
    }
}
pub(super) async fn read_request_frame(
    reader: &mut (impl AsyncBufRead + Unpin),
    budget: &Arc<ControlBudget>,
) -> io::Result<Option<RequestFrame>> {
    let mut storage = budget
        .reserve(ControlCharge::RequestBytes(0))
        .map_err(input::budget)?;
    let mut first = None;
    let mut bytes = Vec::new();
    loop {
        let input = reader.fill_buf().await?;
        let started = *first.get_or_insert_with(std::time::Instant::now);
        if input.is_empty() {
            return Ok((!bytes.is_empty()).then_some(RequestFrame {
                bytes,
                received: (started, std::time::Instant::now()),
                _storage: storage,
            }));
        }
        let complete = input.iter().position(|byte| *byte == b'\n');
        let take = complete.map_or(input.len(), |index| index + 1);
        let length = bytes.len().checked_add(take).ok_or_else(input::too_large)?;
        if length > budget.limits().messages.ipc_frame_bytes {
            return Err(input::too_large());
        }
        // Exact reserve avoids geometric idle capacity. This entire buffer is
        // dropped after its frame, rather than clear() retaining an uncharged allocation.
        if length > bytes.capacity() {
            storage
                .grow(length - bytes.capacity())
                .map_err(input::budget)?;
            bytes
                .try_reserve_exact(length - bytes.len())
                .map_err(io::Error::other)?;
        }
        bytes.extend_from_slice(&input[..take]);
        reader.consume(take);
        if complete.is_some() {
            return Ok(Some(RequestFrame {
                bytes,
                received: (started, std::time::Instant::now()),
                _storage: storage,
            }));
        }
    }
}

pub(super) async fn write_response_until<W: tokio::io::AsyncWrite + Unpin>(
    writer: &Arc<TokioMutex<BufWriter<W>>>,
    response: &impl Serialize,
    budget: &Arc<ControlBudget>,
    stop: &CancellationToken,
) -> io::Result<()> {
    tokio::select! {
        biased;
        _ = stop.cancelled() => Ok(()),
        result = async {
            let mut writer = timing::lock(writer).await;
            write_budgeted_response(&mut *writer, response, budget, stop).await
        } => result,
    }
}
pub(super) async fn write_budgeted_response(
    writer: &mut (impl AsyncWriteExt + Unpin),
    response: &impl Serialize,
    budget: &Arc<ControlBudget>,
    stop: &CancellationToken,
) -> io::Result<()> {
    let start = std::time::Instant::now();
    let bytes = super::super::owner::serialized_len(response)?
        .checked_add(1)
        .ok_or_else(|| io::Error::other("control response envelope length overflow"))?;
    if bytes > budget.limits().messages.response_bytes {
        return Err(input::too_large());
    }
    let _storage = budget
        .reserve(ControlCharge::ResponseBytes(bytes))
        .map_err(input::budget)?;
    let frame = serialize_measured(response, bytes)?;
    timing::encoded(start);
    timing::write(writer, &frame, budget, stop).await
}

pub(super) const STALL: Duration = Duration::from_secs(2);

/// Bound lack of write progress, not execution time or total transfer time.
/// Cancel the connection *under* its writer lock: no sibling can append an
/// ACK to a truncated event or reuse a partially flushed BufWriter.
pub(super) async fn send(
    writer: &mut (impl AsyncWriteExt + Unpin),
    mut bytes: &[u8],
    stop: &CancellationToken,
) -> io::Result<()> {
    let stalled = |_| {
        stop.cancel();
        tracing::info!("IPC peer stopped draining; reconnect and reconcile");
        io::Error::new(io::ErrorKind::BrokenPipe, "stalled IPC peer")
    };
    if stop.is_cancelled() {
        return Err(io::ErrorKind::BrokenPipe.into());
    }
    while !bytes.is_empty() {
        let written = tokio::time::timeout(STALL, writer.write(bytes))
            .await
            .map_err(stalled)??;
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        bytes = &bytes[written..];
    }
    tokio::time::timeout(STALL, writer.flush())
        .await
        .map_err(stalled)?
}

pub(super) fn serialize_measured(response: &impl Serialize, bytes: usize) -> io::Result<Vec<u8>> {
    let mut frame = Vec::new();
    frame.try_reserve_exact(bytes).map_err(io::Error::other)?;
    serde_json::to_writer(&mut frame, response).map_err(io::Error::other)?;
    frame.push(b'\n');
    Ok(frame)
}

#[cfg(test)]
mod tests;
