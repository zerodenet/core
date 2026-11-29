use super::*;

fn config() -> Arc<RuntimeConfig> {
    Arc::new(RuntimeConfig::parse(r#"{"outbounds":[{"tag":"direct","protocol":{"type":"direct"}}],"route":{"final":{"type":"direct"}}}"#).unwrap())
}
fn deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + std::time::Duration::from_secs(3)
}
#[tokio::test]
async fn same_config_explicit_device_candidate_keeps_actual_ordinary_slots_and_wins_the_cold_lookup(
) {
    let catalog = ComponentCatalog::default();
    let config = config();
    catalog.start(config.clone(), deadline()).await.unwrap();
    catalog.commit(&config, || Ok(())).unwrap();
    let current = catalog.current(&config).unwrap();
    let candidate = catalog
        .prepare_with_device_resources(config.clone(), |_| Ok(BTreeSet::new()))
        .unwrap();
    assert!(!Arc::ptr_eq(&current, &candidate));
    assert!(Arc::ptr_eq(
        &current.direct(None).unwrap(),
        &candidate.direct(None).unwrap()
    ));
    assert!(Arc::ptr_eq(
        &candidate,
        &catalog.prepare(config.clone()).unwrap()
    ));
    assert!(Arc::ptr_eq(
        &candidate,
        &catalog.prepared_candidate(&config).unwrap().unwrap()
    ));
    catalog.start(config.clone(), deadline()).await.unwrap();
    catalog.commit(&config, || Ok(())).unwrap();
    assert!(Arc::ptr_eq(&candidate, &catalog.current(&config).unwrap()));
    catalog.shutdown(deadline()).await.unwrap();
}

#[tokio::test]
async fn owning_network_restart_describes_all_old_users_before_any_actual_owner_is_stopped() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let catalog = ComponentCatalog::default();
    let config = config();
    catalog.start(config.clone(), deadline()).await.unwrap();
    catalog.commit(&config, || Ok(())).unwrap();
    let previous = catalog.current(&config).unwrap();
    let original = previous.direct(None).unwrap();
    let users = original.own_user_root();
    let lease = crate::component::instance::users::Lease::enter(
        original.id,
        std::slice::from_ref(&users),
        None,
    )
    .unwrap()
    .unwrap();
    let (io, mut peer) = tokio::io::duplex(16);
    let mut business = lease.stream(Box::pin(io));
    let candidate = catalog
        .prepare_restarting_device_resources(config.clone(), false, |_| Ok(BTreeSet::new()))
        .unwrap();
    assert!(candidate.order.iter().all(|slot| previous
        .order
        .iter()
        .find(|old| old.id == slot.id)
        .is_none_or(|old| !Arc::ptr_eq(old, slot) && slot.generation > old.generation)));
    let error = match catalog.try_pause_replacement_users(&candidate) {
        Err(error) => error,
        Ok(_) => panic!("a live original Business cannot authorize network restart"),
    };
    assert_eq!(error.reason, Reason::Capacity);
    peer.write_all(b"still alive").await.unwrap();
    let mut bytes = [0; 11];
    business.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"still alive");
    assert!(candidate
        .order
        .iter()
        .all(|slot| slot.original_carrier_owner(0).is_none()));
    drop(business);
    assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
    let pause = catalog.try_pause_replacement_users(&candidate).unwrap();
    let mut prepared = catalog
        .prepare_resource_start(config.clone(), deadline())
        .await
        .unwrap();
    drop(pause);
    let refreshed = prepared
        .refresh_device_resources(deadline(), |_| Ok(BTreeSet::new()))
        .await
        .unwrap();
    assert!(refreshed.order.iter().all(|slot| candidate
        .order
        .iter()
        .find(|old| old.id == slot.id)
        .is_none_or(|old| !Arc::ptr_eq(old, slot) && slot.generation > old.generation)));
    assert!(Arc::ptr_eq(
        &refreshed,
        &catalog.prepared_candidate(&config).unwrap().unwrap()
    ));
    assert!(refreshed
        .order
        .iter()
        .all(|slot| slot.original_carrier_owner(0).is_none()));
    prepared.start(deadline()).await.unwrap();
    catalog.commit(&config, || Ok(())).unwrap();
    assert!(Arc::ptr_eq(&refreshed, &catalog.current(&config).unwrap()));
    catalog.shutdown(deadline()).await.unwrap();
}
#[tokio::test]
async fn faulted_unbuilt_candidate_cannot_refresh_into_a_new_startable_generation() {
    use std::error::Error;
    use zero_platform_tokio::contract::{Impact, Stage};

    let catalog = ComponentCatalog::default();
    let config = config();
    let mut prepared = catalog
        .prepare_resource_start(config.clone(), deadline())
        .await
        .unwrap();
    let candidate = prepared.plan().clone();
    let original = candidate.direct(None).unwrap();
    let instance = original.instance_id();
    assert!(!original.has_started());
    assert!(original.matches_scope_identity(None));
    assert!(original.original_carrier_owner(0).is_none());

    // This exact never-built generation has already been fenced. A cold
    // network refresh is not permission to erase its original scoped fault.
    let mut failure = ChannelError::new(Stage::Prepare, Reason::Io, Impact::Component)
        .with_source(std::io::Error::other("original cold component fault"));
    failure.component = Some(instance.component);
    let source = Arc::new(failure);
    assert!(catalog.isolate_component_failure(instance, source.clone()));
    assert!(Arc::ptr_eq(original.faulted_failure().unwrap(), &source));

    let mut prepared_again = false;
    let error = match prepared
        .refresh_device_resources(deadline(), |_| {
            prepared_again = true;
            Ok(BTreeSet::new())
        })
        .await
    {
        Err(error) => error,
        Ok(_) => panic!("cold refresh must not replace an isolated generation"),
    };
    assert_eq!(error.reason, Reason::StalePlan);
    let retained = error
        .source()
        .and_then(|cause| cause.downcast_ref::<Arc<ChannelError>>())
        .expect("refresh rejection must retain the exact original fault Arc");
    assert!(Arc::ptr_eq(retained, &source));
    assert!(!prepared_again);
    assert!(Arc::ptr_eq(prepared.plan(), &candidate));
    assert!(Arc::ptr_eq(
        &candidate,
        &catalog.prepared_candidate(&config).unwrap().unwrap()
    ));
    let unchanged = prepared.plan().direct(None).unwrap();
    assert!(Arc::ptr_eq(&unchanged, &original));
    assert_eq!(unchanged.instance_id(), instance);
    assert!(Arc::ptr_eq(unchanged.faulted_failure().unwrap(), &source));
    assert_eq!(
        original.start(deadline()).await.unwrap_err().reason,
        Reason::Revoked
    );
    assert!(!original.has_started());
    assert!(original.matches_scope_identity(None));
    assert!(original.original_carrier_owner(0).is_none());
    drop(prepared);
    catalog.shutdown(deadline()).await.unwrap();
}

#[tokio::test]
async fn actual_host_identity_outside_this_resource_pass_is_rejected_and_cannot_fall_back_to_current(
) {
    let catalog = ComponentCatalog::default();
    let config = config();
    catalog.start(config.clone(), deadline()).await.unwrap();
    catalog.commit(&config, || Ok(())).unwrap();
    // This really came from the original host, but was not issued for any
    // recipe in this actual resource pass. Scalar identity is not a grant.
    let foreign_to_pass = catalog.allocate_id().unwrap();
    let failed = catalog
        .prepare_with_device_resources(config.clone(), |_| Ok(BTreeSet::from([foreign_to_pass])))
        .unwrap_err();
    assert_eq!(failed.reason, Reason::InvalidConfig);
    assert!(Arc::ptr_eq(&failed, &catalog.prepare(config).unwrap_err()));
    catalog.shutdown(deadline()).await.unwrap();
}
