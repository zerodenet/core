use std::sync::{Arc, Mutex};
use std::task::Wake;
use zero_api::{event_type, EventFilter};
use zero_engine::Engine;
use zero_platform_tokio::EgressInterfaceControl;

pub(super) struct Callbacks {
    pub engine: Engine,
    pub egress: EgressInterfaceControl,
    pub operation: String,
    pub order: Mutex<Vec<&'static str>>,
}

impl Callbacks {
    fn reenter(&self, source: &'static str) {
        // The actual completion is visible before any external callback. Query
        // Engine again, then synchronously take the real topology write lock.
        let events = self.engine.events_snapshot(&EventFilter {
            event_types: vec![event_type::POLICY_PROBE_COMPLETED.to_owned()],
            ..Default::default()
        });
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].payload["operation_id"], self.operation);
        self.engine.runtime_snapshot();
        self.egress.invalidate_network();
        self.order.lock().unwrap().push(source);
    }
}

impl Wake for Callbacks {
    fn wake(self: Arc<Self>) {
        self.reenter("selection");
    }
}

pub(super) struct Trace(pub Arc<Callbacks>);
impl tracing::Subscriber for Trace {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        #[derive(Default)]
        struct Completed(bool);
        impl tracing::field::Visit for Completed {
            fn record_debug(&mut self, _: &tracing::field::Field, _: &dyn std::fmt::Debug) {}
            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                self.0 |= field.name() == "event_type" && value == "policy.probe.completed";
            }
        }
        let mut completed = Completed::default();
        event.record(&mut completed);
        if completed.0 {
            self.0.reenter("tracing");
        }
    }
}
