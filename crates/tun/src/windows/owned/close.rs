//! Await the exact saved native reader, then consume the same session and adapter.
use super::*;
use std::sync::atomic::Ordering;
impl OwnedWintunOwner {
    pub fn stop(&self) {
        if !self.closing.swap(true, Ordering::AcqRel) {
            if let Some(control) = self.reader_control.get() {
                // This same control persists any signal failure. Do not block
                // a cancelling async caller behind a native acquisition mutex.
                let _ = control.stop();
                self.close_notify.notify_waiters();
                return;
            }
            let session = self.state().session.clone();
            if let Some(session) = session {
                if let Err(source) = session.shutdown() {
                    self.state().errors.push(Arc::new(io::Error::from(source)));
                }
            }
            self.close_notify.notify_waiters();
        }
    }
    /// Cancellation leaves the saved JoinHandle and all native originals in
    /// place. No blocking thread join occurs until that exact thread finished.
    pub async fn close(&self) -> Result<Option<Arc<TunCloseReceipt>>, Arc<io::Error>> {
        self.stop();
        loop {
            let notified = self.close_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut state = self.state();
                if let Some(source) = &state.native_failure {
                    return Err(source.clone());
                }
                if !state.view_live
                    && state
                        .prepared_reader
                        .as_ref()
                        .is_none_or(|reader| reader.done)
                    && state
                        .reader
                        .as_ref()
                        .is_none_or(|reader| reader.is_finished())
                {
                    if let Some(reader) = &mut state.prepared_reader {
                        if reader.event_close.is_none() {
                            reader.event_close = Some(reader.control.close());
                        }
                    }
                    if let Some(reader) = state.reader.take() {
                        let joined = reader
                            .join()
                            .map_err(|payload| {
                                Arc::new(io::Error::other(ThreadPanic(Mutex::new(Some(payload)))))
                            })
                            .and_then(|result| result.map_err(Arc::new));
                        if let Err(source) = &joined {
                            state.errors.push(source.clone());
                        }
                        state.reader_joined = Some(joined);
                    }
                    if let Some(session) = state.session.take() {
                        match Arc::try_unwrap(session) {
                            Err(original) => {
                                state.session = Some(original);
                            }
                            Ok(original) => match original.close_owned() {
                                Ok(receipt) => state.ended = Some(Arc::new(receipt)),
                                Err(source) => {
                                    state.native_failure = Some(Arc::new(io::Error::other(source)))
                                }
                            },
                        }
                    }
                    if state.session.is_none() {
                        if let Some(adapter) = state.adapter.take() {
                            match Arc::try_unwrap(adapter) {
                                Err(original) => state.adapter = Some(original),
                                Ok(original) => state.adapter_closed = Some(original.close_owned()),
                            }
                        }
                        if state.adapter.is_none() {
                            if let Some(source) = &state.native_failure {
                                return Err(source.clone());
                            }
                            if let Some(Err(source)) = state
                                .prepared_reader
                                .as_ref()
                                .and_then(|reader| reader.event_close.as_ref())
                            {
                                return Err(source.clone());
                            }
                            if state.receipt.is_none() {
                                if let (Some(identity), Some(ended), Some(adapter)) = (
                                    state.identity.clone(),
                                    state.ended.clone(),
                                    state.adapter_closed.clone(),
                                ) {
                                    match TunCloseReceipt::from_wintun(
                                        state.name.clone(),
                                        identity,
                                        ended,
                                        adapter,
                                    ) {
                                        Ok(receipt) => state.receipt = Some(Arc::new(receipt)),
                                        Err(source) => {
                                            let source = Arc::new(source);
                                            state.native_failure = Some(source.clone());
                                            return Err(source);
                                        }
                                    }
                                }
                            }
                            if !state.errors.is_empty() {
                                return Err(Arc::new(io::Error::other(CloseErrors(
                                    state.errors.clone(),
                                ))));
                            }
                            return Ok(state.receipt.clone());
                        }
                    }
                }
            }
            tokio::select! {
                _ = &mut notified => {}
                _ = tokio::time::sleep(std::time::Duration::from_millis(5)) => {}
            }
        }
    }
}
struct ThreadPanic(Mutex<Option<Box<dyn std::any::Any + Send>>>);
impl std::fmt::Debug for ThreadPanic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OriginalWintunReaderPanic")
            .field("payload_retained", &self.0.lock().unwrap().is_some())
            .finish()
    }
}
impl std::fmt::Display for ThreadPanic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self, f)
    }
}
impl std::error::Error for ThreadPanic {}
#[derive(Debug)]
struct CloseErrors(Vec<Arc<io::Error>>);
impl std::fmt::Display for CloseErrors {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (index, source) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str("; ")?;
            }
            source.fmt(f)?;
        }
        Ok(())
    }
}
impl std::error::Error for CloseErrors {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.first().map(|source| source.as_ref() as _)
    }
}
