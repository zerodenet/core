//! Same actual connection future and original delegate drain.
use super::*;
use crate::split_http::managed_h2::{IoOperation, ObservedIo};
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

type Http1 = hyper::client::conn::http1::Connection<TokioIo<TcpRelayStream>, Body>;
type Http2 = super::super::super::super::h2_client::Connection;

enum Driver {
    Http1(Box<Http1>),
    Http2(Box<Http2>),
}
impl Driver {
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Self::Http1(driver) => Pin::new(&mut **driver)
                .poll(cx)
                .map(|result| result.map_err(io::Error::other)),
            Self::Http2(driver) => Pin::new(&mut **driver)
                .poll(cx)
                .map(|result| result.map_err(io::Error::other)),
        }
    }
}

struct ConnectionDriver {
    inner: Option<Driver>,
    _memory: PacketMetadataCredit,
}
struct Stop(PacketMetadataArc<State>);
impl Drop for Stop {
    fn drop(&mut self) {
        self.0.runtime.stop();
    }
}
pub(super) async fn run(
    io: TcpRelayStream,
    state: PacketMetadataArc<State>,
    version: TcpVersion,
    ready: Sender,
    credit: PacketMetadataCredit,
) -> Result<(), ChannelError> {
    let _stop = Stop(state.clone());
    let (sender, driver): (carrier::Sender, Driver) = match version {
        TcpVersion::Http1 => {
            let (sender, driver) = hyper::client::conn::http1::handshake(TokioIo::new(io))
                .await
                .map_err(|source| {
                    failure(Stage::Handshake, Reason::Protocol).with_source(source)
                })?;
            (
                carrier::Sender::Http1(sender),
                Driver::Http1(Box::new(driver)),
            )
        }
        TcpVersion::Http2 { keepalive } => {
            let executor = executor::Executor(PacketMetadataArc::downgrade(&state));
            let mut builder = super::super::super::super::h2_client::Builder::new(executor);
            // Read the authenticated settings from this exact carrier before
            // moving its IO into h2. No extra peer-settings Vec clone.
            if let Some(settings) = io
                .application_settings()
                .filter(|settings| settings.protocol == b"h2")
            {
                builder.peer_application_settings(&settings.peer);
            }
            let period = if keepalive == 0 {
                Some(std::time::Duration::from_secs(45))
            } else if keepalive > 0 {
                Some(std::time::Duration::from_secs(keepalive as u64))
            } else {
                None
            };
            builder
                .keep_alive_interval(period)
                .keep_alive_timeout(std::time::Duration::from_secs(15));
            // h2 keeps the I/O kind and display text, so observe the original
            // structured rejection on this same carrier before h2 converts it.
            let state_ref = PacketMetadataArc::downgrade(&state);
            let io = ObservedIo::new(io, move |operation, error| {
                if let Some(state) = state_ref.upgrade() {
                    let unsent = rejected_h2_return(&state.runtime, operation, &error);
                    state
                        .retired_h2_return_rejected
                        .store(unsent, Ordering::Release);
                }
                error
            });
            let (sender, driver) = builder.handshake::<_, Body>(io).await.map_err(|source| {
                failure(Stage::Handshake, Reason::Protocol).with_source(source)
            })?;
            (
                carrier::Sender::Http2(sender),
                Driver::Http2(Box::new(driver)),
            )
        }
    };
    // Keep future and ticket in explicit field destruction order on every
    // early return, error, or cancellation as well as the normal path.
    let mut driver = ConnectionDriver {
        inner: Some(driver),
        _memory: credit,
    };
    if ready.send(Ok(sender)).is_err() {
        return Ok(());
    }
    let mut returning = false;
    let result = loop {
        let changed = state.changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        if let Some(source) = state.causes.get(0) {
            return Err(
                failure(Stage::Receive, Reason::Capacity).with_metadata_source(source.clone())
            );
        }
        tokio::select! {biased;
            // Logical cancellation closes the real body producers. Keep Hyper
            // and its delegates alive to flush their actual EOF/trailers before
            // the Root can receive this driver's genuine join and close its IO.
            _=state.runtime.stopped.cancelled(), if !returning=>{
                returning = true;
                state.runtime.ledger.request_logical_return();
            },
            result=std::future::poll_fn(|cx| driver.inner.as_mut().expect("live original HTTP driver").poll(cx))=>break result,
            _=state.runtime.run_work()=>return Ok(()),
            _=&mut changed=>{},
        }
    };
    // A nested carrier can reject a final H2 control write after the local
    // return has already fenced the donor. With no logical work left, the
    // rejection belongs to that return, since no frame was submitted.
    let returned = !state.runtime.has_logical_work()
        && state.retired_h2_return_rejected.load(Ordering::Acquire)
        && result.as_ref().is_err_and(|source| {
            source
                .get_ref()
                .and_then(|source| source.downcast_ref::<h2::Error>())
                .is_some_and(h2::Error::is_io)
        });
    // Release Hyper's completed request dispatch before polling logical work.
    // H1 senders can otherwise wait on a receiver that will never be polled
    // again. Keep the extracted original IO/loan through the logical drain.
    // Dropping the H2 dispatcher releases its conn_drop_ref. The same ledger
    // still polls its actual wire delegate to completion below.
    let retained_io = match driver.inner.take().expect("completed original HTTP driver") {
        Driver::Http1(connection) => Some(connection.into_parts().io),
        Driver::Http2(_) => None,
    };
    // A successful H1 connection EOF can belong to a different exchange than
    // the logical work using this driver. Retain the same actual task until
    // that work returns. A real wire failure still cancels affected work and
    // remains the original task's failure below.
    if result.is_ok() || returned {
        state.runtime.drain().await;
    } else {
        state.runtime.ledger.cancel_logical();
    }
    loop {
        let changed = state.changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        if state.delegates.load(Ordering::Acquire) == 0 {
            break;
        }
        tokio::select! {biased;_=state.runtime.run_work()=>break,_=&mut changed=>{}}
    }
    drop(retained_io);
    drop(driver);
    match result {
        Ok(()) => Ok(()),
        Err(_) if returned => Ok(()),
        Err(source) => {
            let source = state.causes.record(1, source);
            Err(failure(Stage::Receive, Reason::Io).with_metadata_source(source))
        }
    }
}

fn rejected_h2_return(runtime: &Runtime, operation: IoOperation, error: &io::Error) -> bool {
    // H2 may flush the closing connection before polling shutdown. Capture
    // the live state here, before H2 erases the structured donor error.
    matches!(operation, IoOperation::Flush | IoOperation::Shutdown)
        && runtime.stopped.is_cancelled()
        && !runtime.has_logical_work()
        && unsent_on_retired_carrier(error)
}

fn unsent_on_retired_carrier(error: &io::Error) -> bool {
    use std::error::Error;
    use zero_platform_tokio::contract::DeliveryState;

    let cause = error
        .get_ref()
        .map(|source| source as &(dyn Error + 'static));
    std::iter::successors(cause, |source| {
        if let Some(io) = source.downcast_ref::<io::Error>() {
            io.get_ref().map(|inner| inner as &(dyn Error + 'static))
        } else if let Some(crate::RuntimeError::Io(io)) = source.downcast_ref() {
            // RuntimeError::Io is transparent and its Error::source skips
            // the io::Error that owns the typed carrier rejection.
            Some(io)
        } else {
            Error::source(*source)
        }
    })
    .take(16)
    .filter_map(|source| source.downcast_ref::<ChannelError>())
    .any(|source| {
        source.stage == Stage::Prepare
            && source.impact == Impact::Component
            && source.reason == Reason::StalePlan
            && source.delivery == DeliveryState::NotSubmitted
    })
}

#[cfg(test)]
#[path = "../../../../../tests/split_http/tcp_driver.rs"]
mod tests;
