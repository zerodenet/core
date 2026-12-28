use super::*;
use zero_api::resource_usage::{ResourceUsage, CAPABILITY, MAX_ROWS};
use zero_platform_tokio::resource_metrics::{Kind, Rejection};
use zero_runtime::configuration::{ControlBudget, ControlBudgetLimits, ControlCharge};

#[test]
fn resource_usage_is_bounded_prepaid_and_absent_without_host_authority() {
    let (handle, _) = fixture();
    let diagnostics = || QueryRequest::Diagnostics(Default::default());
    let capabilities = || QueryRequest::Capabilities(Default::default());
    let engine = handle.proxy.engine();
    let bare = serde_json::to_value(engine.query(diagnostics()).unwrap()).unwrap();
    assert!(bare["diagnostics"].get("resource_usage").is_none());
    let codes = |response: zero_api::QueryResponse| {
        let zero_api::QueryResponse::Capabilities(caps) = response else {
            unreachable!()
        };
        caps.features.into_iter().any(|code| code == CAPABILITY)
    };
    assert!(!codes(engine.query(capabilities()).unwrap()));
    assert!(codes(handle.query(capabilities()).unwrap()));

    let roots = handle.proxy.protocols.runtime_host().original_budgets();
    let recorder = roots.carrier.metrics().recorder();
    let meters = (0..MAX_ROWS + 2)
        .map(|_| recorder.register(Kind::Task, None, 1))
        .collect::<Vec<_>>();
    let last = meters.last().unwrap();
    last.set(1, last.start());
    last.reject(Rejection::Capacity, None);

    let mut limits = ControlBudgetLimits::from_runtime(&Default::default());
    limits.messages.response_bytes_total = 1;
    let book = ControlBudget::new(limits);
    let mut permit = book.reserve(ControlCharge::ResponseBytes(0)).unwrap();
    assert!(handle.control_diagnostics_query(&mut permit).is_err());
    drop(permit);
    assert_eq!(book.usage().response_bytes, 0);

    let book = ControlBudget::new(ControlBudgetLimits::from_runtime(&Default::default()));
    let mut permit = book.reserve(ControlCharge::ResponseBytes(0)).unwrap();
    let view = handle.control_diagnostics_query(&mut permit).unwrap();
    assert!(
        book.usage().response_bytes
            >= MAX_ROWS * std::mem::size_of::<zero_api::resource_usage::ResourceRow>()
    );
    let frozen = serde_json::to_value(&view).unwrap();
    let usage: ResourceUsage =
        serde_json::from_value(frozen["diagnostics"]["resource_usage"].clone()).unwrap();
    assert_eq!(usage.rows.len(), MAX_ROWS);
    assert!(usage.truncated);
    assert!(usage
        .rows
        .iter()
        .any(|r| r.rejected.capacity == 1 && r.current == 1));
    assert_eq!(usage.engine_started_at_unix_ms, engine.started_at_unix_ms());
    last.set(0, None);
    assert_eq!(serde_json::to_value(&view).unwrap(), frozen);
    drop(view);
    drop(permit);
    assert_eq!(book.usage().response_bytes, 0);

    // The old DTO ignores the additive field. Neither a missing field nor a
    // missing row in a truncated response says that the resource is idle.
    #[derive(serde::Deserialize)]
    struct Legacy {
        healthy: bool,
        active_sessions: usize,
    }
    let old: Legacy = serde_json::from_value(frozen["diagnostics"].clone()).unwrap();
    assert_eq!(
        old.healthy,
        frozen["diagnostics"]["healthy"].as_bool().unwrap()
    );
    assert_eq!(old.active_sessions, 0);
    drop(meters);
    assert!(roots.carrier.metrics().len_hint() <= 9);
}
