use super::*;

#[test]
fn selector_wrapped_urltest_skips_a_carrier_cooled_by_a_pinned_path() {
    let engine = engine(
        &["primary", "alternate"],
        vec![
            json!({"tag": "wrapper", "type": "selector", "outbounds": ["auto"]}),
            json!({"tag": "pinned", "type": "selector", "outbounds": ["primary"]}),
        ],
    );
    assert_eq!(single_index(resolve(&engine, "pinned")), 0);
    quarantine(&engine, "primary");

    let (resolved, _, selections) = engine
        .resolve_route_decision_for_flow(
            RouteDecision::Route("wrapper".to_owned()),
            &Address::Domain("application.example".to_owned()),
            443,
        )
        .expect("resolve wrapped URLTest");
    assert_eq!(single_index(resolved), 1);
    assert_eq!(selections.len(), 1);
    assert_eq!(selections[0].policy_tag, "auto");
    assert_eq!(selections[0].member_tag, "alternate");
    assert_eq!(single_index(resolve(&engine, "pinned")), 0);

    let snapshot = engine.runtime_snapshot();
    let plan = snapshot.plan();
    assert_eq!(
        snapshot.urltest_selected_target(plan.target_id("auto").unwrap()),
        plan.target_id("alternate")
    );
    engine.record_outbound_success("primary");
    assert_eq!(single_index(resolve(&engine, "wrapper")), 1);
    assert_eq!(single_index(resolve(&engine, "pinned")), 0);
}

#[test]
fn outer_fallback_retains_a_cooling_urltest_candidate_before_its_configured_backup() {
    let engine = engine(
        &["primary", "alternate"],
        vec![json!({"tag": "outer", "type": "fallback",
            "outbounds": ["auto", "direct"]})],
    );
    quarantine(&engine, "primary");
    quarantine(&engine, "alternate");

    let (resolved, _, selections) = engine
        .resolve_route_decision_for_flow(
            RouteDecision::Route("outer".to_owned()),
            &Address::Domain("application.example".to_owned()),
            443,
        )
        .expect("cooldown must not make URLTest unresolvable");
    let ResolvedOutbound::Fallback { candidates } = resolved else {
        panic!("expected configured fallback candidates");
    };
    assert_eq!(candidates.len(), 2);
    assert_eq!(
        single_index(ResolvedOutbound::Single(candidates[0].clone())),
        1
    );
    assert!(matches!(
        candidates[1],
        ResolvedLeafOutbound::Direct {
            tag: Some("direct"),
            ..
        }
    ));
    assert_eq!(selections.len(), 1);
    assert_eq!(selections[0].member_tag, "alternate");
}

#[test]
fn retained_winner_resumes_selection_only_beyond_tolerance_after_recovery() {
    use zero_engine::{UrlTestMemberState, UrlTestSelectionReason};
    let engine = engine(&["primary", "alternate"], vec![]);
    let snapshot = engine.runtime_snapshot();
    let plan = snapshot.plan();
    let group = plan.target_id("auto").unwrap();
    let primary = plan.target_id("primary").unwrap();
    let alternate = plan.target_id("alternate").unwrap();
    let tolerance = plan
        .target(group)
        .unwrap()
        .as_urltest()
        .unwrap()
        .tolerance_ms();
    let measure = |delta| {
        let members = [(primary, 10), (alternate, 10 + delta)]
            .into_iter()
            .map(|(member_id, latency)| UrlTestMemberState {
                member_id,
                healthy: true,
                latency_ms: Some(latency),
                last_checked_unix_ms: Some(123),
                last_error: None,
                effective_chains: vec![],
            })
            .collect();
        engine
            .apply_urltest_probe_result(&snapshot, group, members)
            .unwrap()
            .selection
            .unwrap()
    };
    quarantine(&engine, "primary");
    quarantine(&engine, "alternate");
    let cold = measure(tolerance + 1);
    assert_eq!(cold.reason, UrlTestSelectionReason::NoHealthyMember);
    assert_eq!(cold.best, None);
    assert_eq!(cold.selected, alternate);
    engine.record_outbound_success("primary");
    engine.record_outbound_success("alternate");
    assert_eq!(measure(tolerance).selected, alternate);
    assert_eq!(measure(tolerance + 1).selected, primary);
}

#[test]
fn retained_selector_reports_its_carrier_without_claiming_the_outer_backup() {
    let engine = engine(
        &["choice", "alternate"],
        vec![
            json!({"tag":"choice","type":"selector","outbounds":["primary","direct"]}),
            json!({"tag":"outer","type":"fallback","outbounds":["auto","direct"]}),
        ],
    );
    quarantine(&engine, "alternate");
    quarantine(&engine, "primary");
    let mut retained = Vec::new();
    let (outbound, _, _) = engine
        .resolve_flow_with_retained_members(
            &engine.runtime_snapshot(),
            RouteDecision::Route("outer".into()),
            &Address::Domain("application.example".into()),
            443,
            |selection, carrier| {
                retained.push((
                    selection.policy_tag.clone(),
                    selection.member_tag.clone(),
                    carrier.to_owned(),
                ))
            },
        )
        .unwrap();
    assert!(matches!(outbound, ResolvedOutbound::Fallback { candidates } if candidates.len() == 2));
    assert_eq!(
        retained,
        [("auto".to_owned(), "choice".to_owned(), "primary".to_owned())]
    );
}
