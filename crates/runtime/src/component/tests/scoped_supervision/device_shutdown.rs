use super::*;
use crate::component::catalog::supervision::testing::TestContext;
use tokio::time::{timeout, Duration, Instant};

#[tokio::test]
async fn stalled_device_borrower_keeps_donor_but_not_independent_originals() {
    let catalog = ComponentCatalog::default();
    let (donor, donor_io) = fixtures::slot(730, false);
    let (borrower, borrower_io) = fixtures::slot(731, false);
    let (independent, independent_io) = fixtures::slot(732, false);
    let mut actual = plan(vec![donor.clone(), borrower.clone(), independent.clone()]);
    let assembly = Arc::get_mut(&mut actual).unwrap();
    assembly.deferred_devices.insert(donor.id);
    assembly.borrowing = catalog.admission.clone();
    TestContext::new(actual.order.iter().map(AsRef::as_ref))
        .drive(async {
            donor.start(end()).await?;
            actual.start(end()).await
        })
        .await
        .unwrap();
    current(&catalog, actual.clone());
    catalog
        .admission
        .publish(actual.order.iter().map(|slot| slot.admission_grant()));
    catalog
        .admission
        .borrow_from(
            borrower.admission_grant(),
            vec![donor.admission_grant()],
            &[],
            &Default::default(),
        )
        .unwrap();

    let retirement = catalog.shutdown_device_borrowers(Instant::now() + Duration::from_millis(500));
    tokio::pin!(retirement);
    tokio::select! {
        _ = borrower_io.pending.notified() => {},
        closed = &mut retirement => panic!("must first suspend on the original read: {closed:?}"),
    }
    let failure = retirement.await.unwrap_err();
    assert_eq!(failure.reason, Reason::Timeout);
    drop(independent_io.peer.lock().unwrap().take());
    timeout(
        Duration::from_secs(2),
        catalog.shutdown_independent_of_devices(end()),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(independent_io.closed.load(Ordering::Acquire));
    assert!(actual.confirmed(&[independent.instance_id()].into_iter().collect()));
    assert!(!borrower_io.closed.load(Ordering::Acquire));
    assert!(!donor_io.closed.load(Ordering::Acquire));

    // Finish the exact outstanding close in dependency order.
    drop(borrower_io.peer.lock().unwrap().take());
    catalog.shutdown_device_borrowers(end()).await.unwrap();
    drop(donor_io.peer.lock().unwrap().take());
    catalog.shutdown(end()).await.unwrap();
    assert!(donor_io.closed.load(Ordering::Acquire));
}
