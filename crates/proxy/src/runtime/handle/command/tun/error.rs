//! Read-only classification of the original retained startup cause graph.
use std::{error::Error, io, sync::Arc};
use zero_engine::EngineError;
use zero_platform_tokio::contract::{ChannelError, Impact, Reason, RetainedError};

// Arc/Box Error::source implementations can skip the wrapped node itself.
// Recover it before inspecting its kind, impact, or own source.
fn original_node<'a>(error: &'a (dyn Error + 'static)) -> Option<&'a (dyn Error + 'static)> {
    macro_rules! unwrap {
        ($($ty:ty),+ $(,)?) => {
            $(
                if let Some(inner) = error.downcast_ref::<Arc<$ty>>() {
                    return Some(inner.as_ref());
                }
                if let Some(inner) = error.downcast_ref::<Box<$ty>>() {
                    return Some(inner.as_ref());
                }
            )+
        };
    }
    unwrap!(
        io::Error,
        EngineError,
        ChannelError,
        RetainedError,
        Arc<io::Error>,
        Box<io::Error>,
        Arc<EngineError>,
        Box<EngineError>,
        Arc<ChannelError>,
        Box<ChannelError>,
        Arc<RetainedError>,
        Box<RetainedError>,
    );
    if let Some(inner) = error.downcast_ref::<Arc<dyn Error + Send + Sync>>() {
        return Some(inner.as_ref());
    }
    if let Some(inner) = error.downcast_ref::<RetainedError>() {
        return Some(inner.as_ref());
    }
    if let Some(EngineError::Io(inner)) = error.downcast_ref::<EngineError>() {
        return Some(inner);
    }
    None
}

struct Classification {
    kind: Option<io::ErrorKind>,
    matches: usize,
    budget: usize,
}
impl Classification {
    fn inspect(&mut self, mut error: &(dyn Error + 'static)) -> Option<()> {
        loop {
            self.budget = self.budget.checked_sub(1)?;
            if let Some(original) = original_node(error) {
                error = original;
                continue;
            }
            if let Some(channel) = error.downcast_ref::<ChannelError>() {
                if channel.impact == Impact::Host || channel.reason == Reason::Timeout {
                    return None;
                }
            }
            if let Some(io) = error.downcast_ref::<io::Error>() {
                match io.kind() {
                    kind @ (io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidInput) => {
                        if self.kind.is_some_and(|prior| prior != kind) {
                            return None;
                        }
                        self.kind = Some(kind);
                        self.matches += 1;
                    }
                    io::ErrorKind::Other => {} // Custody/observation wrappers carry no kind.
                    _ => return None,
                }
                // Custom I/O payloads are original graph nodes, not their
                // source() which may jump straight past a leaf Host failure.
                if let Some(inner) = io.get_ref() {
                    error = inner;
                    continue;
                }
            }
            if let Some(branches) =
                zero_runtime::component::catalog::supervision::original_failure_branches(error)
            {
                if branches.is_empty() {
                    return None;
                }
                for branch in &branches {
                    let before = self.matches;
                    self.inspect(branch.as_ref())?;
                    if self.matches == before {
                        return None;
                    }
                }
                return Some(());
            }
            match error.source() {
                Some(inner) => error = inner,
                None => return Some(()),
            }
        }
    }
}

pub(super) fn original_io_kind(error: &EngineError) -> Option<io::ErrorKind> {
    // One shared budget covers every original branch, including cycles.
    let mut classification = Classification {
        kind: None,
        matches: 0,
        budget: 64,
    };
    classification.inspect(error)?;
    classification.kind
}

#[cfg(test)]
mod tests;
