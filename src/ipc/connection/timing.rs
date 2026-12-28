//! Request-local timing, never a second execution queue. No frame bodies,
//! secrets, unbounded IDs or high-cardinality metrics in the event bus.
use super::*;
use std::{cell::Cell, future::Future, time::Instant};

tokio::task_local! {
    static CURRENT: Option<Trace>;
}

#[derive(Clone)]
struct Trace {
    instance: Arc<str>,
    connection: u64,
    id: String,
    kind: &'static str,
    receive: Duration,
    decode: Duration,
    admitted: Instant,
    executing: Cell<Instant>,
    encoded: Cell<Duration>,
    lock: Cell<Duration>,
    depth: usize,
}

pub(super) struct RequestScope(Option<Trace>);

impl RequestScope {
    pub(super) async fn run<T>(self, work: impl Future<Output = T>) -> T {
        if self.0.is_some() {
            CURRENT.scope(self.0, work).await
        } else {
            work.await
        }
    }
}

pub(super) fn request(
    source: &diagnostics::SubscriptionDiagnostics<'_>,
    request: &IpcRequest,
    received: (Instant, Instant),
    budget: &ControlBudget,
) -> RequestScope {
    if !tracing::enabled!(target: "zero_ipc", tracing::Level::DEBUG) {
        return RequestScope(None);
    }
    let (id, kind) = match request {
        IpcRequest::Ping { id } => (id, "ping"),
        IpcRequest::Subscribe { id, .. } => (id, "subscribe"),
        IpcRequest::Query { id, request } => (id, query::class(request)),
        IpcRequest::Command { id, method, .. } => (
            id,
            match method.as_str() {
                "diagnostics.probe_outbound"
                | "diagnostics.probe_tcp_half_close"
                | "probes.run" => "probe",
                "config.apply" | "config.apply_runtime" => "apply",
                _ => "command",
            },
        ),
    };
    let id = match id {
        Some(serde_json::Value::Number(id)) => id.to_string(),
        Some(serde_json::Value::String(id))
            if id.len() <= 64
                && id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_:.".contains(&c)) =>
        {
            id.clone()
        }
        _ => "-".to_owned(),
    };
    let admitted = Instant::now();
    let trace = Trace {
        instance: source.core_instance_id.into(),
        connection: source.connection_id,
        id,
        kind,
        receive: received.1.duration_since(received.0),
        decode: admitted.duration_since(received.1),
        admitted,
        executing: Cell::new(admitted),
        encoded: Cell::default(),
        lock: Cell::default(),
        depth: budget.usage().pending_commands,
    };
    RequestScope(Some(trace))
}

fn record(f: impl FnOnce(&Trace)) {
    let _ = CURRENT.try_with(|t| {
        if let Some(t) = t {
            f(t)
        }
    });
}

/// Carry the correlation through the real JoinSet gate and ordered predecessor.
pub(super) fn command<T>(work: impl Future<Output = T>) -> impl Future<Output = T> {
    CURRENT.scope(CURRENT.try_with(Clone::clone).ok().flatten(), work)
}

pub(super) fn executing() {
    record(|t| t.executing.set(Instant::now()));
}

pub(super) fn result(accepted: bool) {
    record(|t| {
        tracing::debug!(target:"zero_ipc",core_instance_id=%t.instance,
        connection_id=t.connection,request_id=%t.id,kind=t.kind,accepted,
        "IPC command outcome before write")
    });
}

pub(crate) fn encoded(start: Instant) {
    record(|t| t.encoded.set(t.encoded.get() + start.elapsed()));
}

pub(super) async fn lock<W>(writer: &TokioMutex<W>) -> tokio::sync::MutexGuard<'_, W> {
    let start = Instant::now();
    let guard = writer.lock().await;
    record(|t| t.lock.set(t.lock.get() + start.elapsed()));
    guard
}

pub(super) async fn write(
    writer: &mut (impl AsyncWriteExt + Unpin),
    bytes: &[u8],
    budget: &ControlBudget,
    stop: &CancellationToken,
) -> io::Result<()> {
    let writing = Instant::now();
    let result = frames::send(writer, bytes, stop).await;
    record(|t| {
        let elapsed = writing.elapsed();
        let used = budget.usage();
        let execution = writing
            .duration_since(t.executing.get())
            .saturating_sub(t.encoded.get())
            .saturating_sub(t.lock.get());
        tracing::debug!(target:"zero_ipc",core_instance_id=%t.instance,
            connection_id=t.connection, request_id=%t.id,kind=t.kind,
            receive_us=t.receive.as_micros() as u64, decode_us=t.decode.as_micros() as u64,
            queue_us=t.executing.get().duration_since(t.admitted).as_micros() as u64,
            execute_us=execution.as_micros() as u64, writer_lock_us=t.lock.get().as_micros() as u64,
            serialize_us=t.encoded.get().as_micros() as u64, write_us=elapsed.as_micros() as u64,
            pending_commands=t.depth, connections=used.connections, subscriptions=used.subscriptions,
            queued_event_bytes=used.queued_event_bytes, response_bytes=bytes.len(), wrote=result.is_ok(),
            "IPC frame timeline");
    });
    result
}
