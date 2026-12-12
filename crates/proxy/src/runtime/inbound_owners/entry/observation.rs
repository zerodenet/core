//! A disposition travels with the existing real supervisor error message.
use super::*;
#[cfg(test)]
mod tests;
use std::sync::atomic::AtomicU8;
const UNREPORTED: u8 = 0;
const PUBLISHED: u8 = 1;
const OBSERVED: u8 = 2;
const COMPLETE: u8 = 3;
#[derive(Debug)]
pub(super) struct ObservationDisposition {
    identity: ComponentInstanceId,
    phase: AtomicU8,
}
impl ObservationDisposition {
    pub(super) fn new(identity: ComponentInstanceId) -> Self {
        Self {
            identity,
            phase: AtomicU8::new(UNREPORTED),
        }
    }
    pub(super) fn publish(&self) {
        let mut phase = self.phase.load(Ordering::Acquire);
        loop {
            let next = match phase {
                UNREPORTED => PUBLISHED,
                OBSERVED => COMPLETE,
                _ => return,
            };
            match self
                .phase
                .compare_exchange_weak(phase, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(actual) => phase = actual,
            }
        }
    }
    fn consume(&self) -> bool {
        let mut phase = self.phase.load(Ordering::Acquire);
        loop {
            let (next, reported) = match phase {
                UNREPORTED => (OBSERVED, false),
                PUBLISHED => (COMPLETE, true),
                OBSERVED | COMPLETE => return true,
                _ => unreachable!("private observation phase"),
            };
            match self
                .phase
                .compare_exchange_weak(phase, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return reported,
                Err(actual) => phase = actual,
            }
        }
    }
}
#[derive(Debug)]
struct ObservedInboundError {
    identity: ComponentInstanceId,
    disposition: Arc<ObservationDisposition>,
    source: EngineError,
}
impl std::fmt::Display for ObservedInboundError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.source, f)
    }
}
impl std::error::Error for ObservedInboundError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}
impl InboundOwner {
    pub(crate) fn observer_error(&self, source: EngineError) -> EngineError {
        let kind = original_io_kind(&source);
        std::io::Error::new(
            kind,
            ObservedInboundError {
                identity: self.identity,
                disposition: self.observation.clone(),
                source,
            },
        )
        .into()
    }
}
/// Read the original supervisor identity without consuming its disposition or
/// changing the retained source. A tag or current generation is not evidence.
pub(crate) fn observed_failure_identity(error: &EngineError) -> Option<ComponentInstanceId> {
    let EngineError::Io(error) = error else {
        return None;
    };
    let observed = error.get_ref()?.downcast_ref::<ObservedInboundError>()?;
    (observed.identity == observed.disposition.identity).then_some(observed.identity)
}

/// True only after the same original terminal was physically confirmed and
/// published by release_closed; consuming a message cannot create this proof.
pub(crate) fn observed_failure_released(error: &EngineError) -> bool {
    if !zero_runtime::component::catalog::supervision::safe_component_source(error) {
        return false;
    }
    let EngineError::Io(error) = error else {
        return false;
    };
    let Some(observed) = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<ObservedInboundError>())
    else {
        return false;
    };
    observed.identity == observed.disposition.identity
        && matches!(
            observed.disposition.phase.load(Ordering::Acquire),
            PUBLISHED | COMPLETE
        )
}

/// False is the first unreported real failure: the supervisor must retain it.
/// True acknowledges only this exact host-issued instance's existing message.
pub(crate) fn consume_reported_error(error: &EngineError) -> bool {
    if !zero_runtime::component::catalog::supervision::safe_component_source(error) {
        return false;
    }
    let EngineError::Io(error) = error else {
        return false;
    };
    let Some(observed) = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<ObservedInboundError>())
    else {
        return false;
    };
    observed.identity == observed.disposition.identity && observed.disposition.consume()
}

// Cross-crate tests subscribe before the host constructs its private Proxy.
// Borrow the original failure; never consume the owner's disposition or join.
#[cfg(feature = "test-support")]
type BindFailure = (String, String, std::net::SocketAddr, std::io::ErrorKind);
#[cfg(feature = "test-support")]
static BIND_FAILURES: OnceLock<tokio::sync::broadcast::Sender<BindFailure>> = OnceLock::new();

#[cfg(feature = "test-support")]
impl crate::Proxy {
    #[doc(hidden)]
    pub fn startup_bind_failures_for_test() -> tokio::sync::broadcast::Receiver<BindFailure> {
        BIND_FAILURES
            .get_or_init(|| tokio::sync::broadcast::channel(16).0)
            .subscribe()
    }

    pub(in crate::runtime) fn observe_startup_bind_failure(
        &self,
        inbound: &zero_config::InboundConfig,
        error: &EngineError,
    ) {
        let Some(events) = BIND_FAILURES.get() else {
            return;
        };
        if let Some(address) =
            zero_core::address::socket_addr(&inbound.listen.address, inbound.listen.port)
        {
            let _ = events.send((
                self.engine().core_instance_id().to_owned(),
                inbound.tag.clone(),
                address,
                original_io_kind(error),
            ));
        }
    }
}

fn original_io_kind(source: &EngineError) -> std::io::ErrorKind {
    let mut kind = std::io::ErrorKind::Other;
    let mut current: &(dyn std::error::Error + 'static) = source;
    // Error::source is foreign code and may cycle. Keep diagnostic kind
    // recovery finite without replacing or consuming any original node.
    for _ in 0..64 {
        // Transparent domain wrappers can skip the boxed io::Error in
        // Error::source, including an OS error whose source is None.
        if let Some(EngineError::Io(io)) = current.downcast_ref::<EngineError>() {
            current = io;
            continue;
        }
        if let Some(io) = current.downcast_ref::<Arc<std::io::Error>>() {
            current = io.as_ref();
            continue;
        }
        if let Some(io) = current.downcast_ref::<std::io::Error>() {
            if io.kind() != std::io::ErrorKind::Other {
                kind = io.kind();
                break;
            }
            if let Some(inner) = io.get_ref() {
                current = inner;
                continue;
            }
        }
        match current.source() {
            Some(inner) => current = inner,
            None => break,
        }
    }
    kind
}

pub(crate) fn preserve_io_kind(error: EngineError) -> EngineError {
    let kind = original_io_kind(&error);
    match error {
        EngineError::Io(io)
            if io.kind() == std::io::ErrorKind::Other
                && kind != std::io::ErrorKind::Other
                && io.get_ref().is_some() =>
        {
            // Move the exact boxed source; do not wrap it again or lose the
            // observation marker consumed by the existing supervisor.
            std::io::Error::new(kind, io.into_inner().unwrap()).into()
        }
        error => error,
    }
}
