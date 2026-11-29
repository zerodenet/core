mod accepted;

use super::super::bind::tests::{lease, proxy};
use super::*;
use tokio::time::Duration;
use zero_platform_tokio::contract::{Impact, Reason, Stage};

impl InboundOwner {
    // A clone of the existing original watch, exposed only by this test module.
    pub(crate) fn original_stop_watch_for_test(&self) -> watch::Receiver<bool> {
        self.source_stop_receiver()
    }
}

fn fault() -> Arc<ChannelError> {
    Arc::new(ChannelError::new(
        Stage::Receive,
        Reason::Io,
        Impact::Component,
    ))
}

#[tokio::test]
async fn isolation_retains_original_native_owner_first_failure_and_close_receipt() {
    let proxy = proxy();
    let config = proxy.engine().config();
    proxy
        .protocols
        .start_components(config.clone(), Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    proxy
        .protocols
        .commit_components(&config, || Ok(()))
        .unwrap();
    let mut lease = lease(&proxy, &config, 0);
    let native_context = lease.context();
    lease.bind_tcp().unwrap();
    let (_, view, installed) = lease.finish().unwrap().promote_definition().unwrap();
    let owner = installed.owner();
    owner.seal_listener_installation();
    let instance = owner.identity();
    let observed =
        owner.observer_error(std::io::Error::other("original supervisor failure").into());
    assert_eq!(observed_failure_identity(&observed), Some(instance));
    assert!(!observed_failure_released(&observed));
    // Reading identity/retirement is not consuming the existing message.
    assert!(!consume_reported_error(&observed));
    assert!(!observed_failure_released(&observed));
    assert!(consume_reported_error(&observed));
    assert!(!observed_failure_released(&observed));

    let first = fault();
    assert!(proxy
        .inbound_owners
        .isolate_source_failure(instance, first.clone()));
    assert!(
        owner.task_access().cancellation().is_cancelled(),
        "a bound Source with no running accepted consumer may cancel immediately"
    );
    let denied = match native_context.listen_tcp() {
        Ok(_) => panic!("stopped original grant admitted another bind"),
        Err(error) => error,
    };
    assert!(super::super::preparing::preparation_stopped(&denied));
    assert!(proxy
        .inbound_owners
        .isolate_source_failure(instance, fault()));
    assert!(Arc::ptr_eq(
        &proxy.inbound_owners.owner("first").unwrap(),
        &owner
    ));
    assert!(
        owner.terminal().is_none(),
        "fencing cannot invent native closure"
    );
    assert!(owner.preparation_tasks().is_err());
    // Dropping the borrowed view is not proof. Only the original owner's full
    // observer below obtains the real controller and Scope receipts.
    drop(view);
    let receipt = proxy
        .inbound_owners
        .confirm_shutdown("first", Instant::now() + Duration::from_secs(2))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(receipt.terminal().identity(), instance);
    assert_eq!(receipt.terminal().joined_tasks(), 0);
    assert_eq!(receipt.terminal().closed_io_receipts(), 1);
    assert!(std::ptr::eq(
        receipt.terminal().failure().unwrap().as_ref(),
        first.as_ref()
    ));
    assert!(!observed_failure_released(&observed));
    proxy
        .inbound_owners
        .release_closed(receipt, |_| Ok(()))
        .unwrap();
    assert!(observed_failure_released(&observed));

    let replacement = super::super::bind::tests::lease(&proxy, &config, 0);
    let next = replacement.owner();
    assert_ne!(next.identity(), instance);
    assert!(!proxy.inbound_owners.isolate_source_failure(instance, first));
    assert!(!next.task_access().cancellation().is_cancelled());
    drop(replacement);
    proxy
        .inbound_owners
        .retire_bind_reservation_reported("first", Instant::now() + Duration::from_secs(2), |_| {
            Ok(())
        })
        .await
        .unwrap();
    proxy
        .protocols
        .shutdown_components(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
}

#[tokio::test]
async fn nested_host_failure_is_not_demoted_or_stored_in_source() {
    let proxy = proxy();
    let config = proxy.engine().config();
    let lease = lease(&proxy, &config, 0);
    let owner = lease.owner();
    let failure = Arc::new(
        ChannelError::new(Stage::Close, Reason::Io, Impact::Component).with_source(
            std::io::Error::other(ChannelError::new(Stage::Receive, Reason::Io, Impact::Host)),
        ),
    );
    assert!(!proxy
        .inbound_owners
        .isolate_source_failure(owner.identity(), failure));
    assert!(!owner.task_access().cancellation().is_cancelled());
    assert!(owner.terminal().is_none());
    drop(lease);
    proxy
        .inbound_owners
        .retire_bind_reservation_reported(
            "first",
            Instant::now() + Duration::from_secs(2),
            |terminal| {
                assert!(terminal.failure().is_none());
                assert_eq!(terminal.closed_io_receipts(), 0);
                Ok(())
            },
        )
        .await
        .unwrap();
}
