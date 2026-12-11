use super::*;

#[test]
fn confirmed_churn_bounds_labels_without_dropping_failure_receipts() {
    let mut state = State::default();
    use zero_core::component::{ComponentId, ResourceGeneration};
    let fault = Arc::new(crate::contract::lifecycle::ResourceFailure::new(
        ComponentInstanceId {
            component: ComponentId(771),
            generation: ResourceGeneration(19),
        },
        crate::contract::lifecycle::ResourceFailurePhase::DeclaredResources,
        Arc::new(crate::contract::ChannelError::new(
            Stage::Close,
            Reason::Io,
            crate::contract::Impact::Component,
        )),
    ));
    for _ in 0..100 {
        state.record_confirmed(CloseReport {
            closed_io: vec!["actual original".into()],
            released_resources: vec!["actual credit".into()],
            resource_failures: vec![fault.clone()],
            ..Default::default()
        });
    }
    let report = state.take_confirmed();
    assert_eq!(report.closed_io.len(), RETAINED_CLOSE_LABELS + 1);
    assert!(report.closed_io.last().unwrap().contains("36 additional"));
    assert_eq!(report.released_resources.len(), RETAINED_CLOSE_LABELS + 1);
    assert_eq!(report.resource_failures.len(), 1);
    assert!(Arc::ptr_eq(&report.resource_failures[0], &fault));
    assert!(state.take_confirmed().closed_io.is_empty());
}
