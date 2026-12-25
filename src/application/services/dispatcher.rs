//! Application wiring and projection for the optional event dispatcher.
use super::*;
#[cfg(feature = "event-dispatcher")]
mod monitor;
#[cfg(feature = "event-dispatcher")]
pub(super) use monitor::StatusMonitor;

pub(super) fn dispatcher_enabled(config: &RuntimeConfig) -> bool {
    !config.api.event_sinks.is_empty()
        || config.api.dead_letter_path.is_some()
        || config.api.outbox_path.is_some()
}

pub(super) fn changed_components(previous: &RuntimeConfig, target: &RuntimeConfig) -> Vec<String> {
    let mut components = Vec::new();
    if zero_runtime::configuration::ControlBudgetLimits::from_runtime(&previous.runtime)
        != zero_runtime::configuration::ControlBudgetLimits::from_runtime(&target.runtime)
    {
        components.push("control-budget".to_owned());
    }
    if previous.api.hooks != target.api.hooks {
        components.push("flow-hooks".to_owned());
    }
    if dispatcher_changed(previous, target) {
        components.push("event-dispatcher".to_owned());
    }
    components
}

pub(super) fn dispatcher_changed(previous: &RuntimeConfig, target: &RuntimeConfig) -> bool {
    previous.api.event_sinks != target.api.event_sinks
        || previous.api.dead_letter_path != target.api.dead_letter_path
        || previous.api.outbox_path != target.api.outbox_path
        || previous.api.dispatcher != target.api.dispatcher
        || webhook_detour_targets_changed(previous, target)
        || ((previous.source_dir != target.source_dir
            || previous.runtime.effective_event_network_max_tasks()
                != target.runtime.effective_event_network_max_tasks()
            || previous.runtime.effective_event_network_max_originals()
                != target.runtime.effective_event_network_max_originals()
            || previous.runtime.effective_event_network_max_lookups()
                != target.runtime.effective_event_network_max_lookups()
            || shared_network_budget_changed(previous, target))
            && (dispatcher_enabled(previous) || dispatcher_enabled(target)))
}

/// True when any webhook sink uses a `detour` and the proxy outbound/endpoint/group
/// graph (or webhook sink list) changed. Stopping the dispatcher before Proxy
/// `StopOld` guarantees idle/in-flight detour streams release old outbounds cleanly.
pub(super) fn webhook_detour_targets_changed(
    previous: &RuntimeConfig,
    target: &RuntimeConfig,
) -> bool {
    let previous_has_detour = previous
        .api
        .event_sinks
        .iter()
        .any(|sink| sink.detour().is_some());
    let target_has_detour = target
        .api
        .event_sinks
        .iter()
        .any(|sink| sink.detour().is_some());
    if !previous_has_detour && !target_has_detour {
        return false;
    }
    previous.api.event_sinks != target.api.event_sinks
        || previous.outbounds != target.outbounds
        || previous.endpoints != target.endpoints
        || previous.outbound_groups != target.outbound_groups
}

/// Event Epochs charge these same Host roots. Retire them in the existing
/// application prepare phase before Proxy installs either replacement policy.
pub(super) fn shared_network_budget_changed(
    previous: &RuntimeConfig,
    target: &RuntimeConfig,
) -> bool {
    previous.runtime.effective_carrier_max_total_originals()
        != target.runtime.effective_carrier_max_total_originals()
        || previous.runtime.effective_component_total_max_tasks()
            != target.runtime.effective_component_total_max_tasks()
}

#[cfg(feature = "event-dispatcher")]
pub(super) fn start_status_monitor(
    owner: &StatusMonitor,
    engine: Engine,
    dispatcher: Option<&zero_connector::EventDispatcherHandle>,
) -> std::io::Result<()> {
    let dispatcher = dispatcher.map(zero_connector::EventDispatcherHandle::status_handle);

    owner.start(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
        loop {
            interval.tick().await;
            let mut status = Vec::new();
            if let Some(dispatcher) = &dispatcher {
                status.extend(dispatcher.sink_status());
            }
            engine.update_sink_status(status);
        }
    })
}

#[cfg(feature = "event-dispatcher")]
impl ApplicationServices {
    pub(super) async fn wait_status_failure(&self) -> std::io::Result<()> {
        loop {
            let changed = self.monitor_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let monitor = self.state.lock().await.status_monitor.clone();
            if let Some(monitor) = monitor {
                tokio::select! {
                    result = monitor.wait_terminated() => {
                        result?;
                        if !monitor.is_stopping() {
                            return Err(std::io::Error::other("actual status sampler terminated unexpectedly"));
                        }
                        // Ordinary config replacement stops this original. Its
                        // successful join is not an application runtime fault;
                        // observe the next actually published owner instead.
                        changed.await;
                    },
                    _ = &mut changed => {},
                }
            } else {
                changed.await;
            }
        }
    }
}
