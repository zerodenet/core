use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
#[cfg(feature = "sink-jsonl")]
use zero_api::EventSink;
use zero_config::{ApiConfig, EventSinkConfig};

use crate::network::EventDispatcherNetwork;
use crate::state::PersistentStateLease;
use crate::{ConnectorError, ConnectorResult};

pub(crate) struct ConfiguredEventSink {
    pub(crate) tag: String,
    pub(crate) event_types: Vec<String>,
    pub(crate) source_id: Option<String>,
    sink: Arc<dyn AsyncDeliverySink>,
    _persistent_lease: Option<PersistentStateLease>,
}

impl ConfiguredEventSink {
    #[cfg(test)]
    pub(crate) fn for_test(sink: Arc<dyn AsyncDeliverySink>, source_id: Option<String>) -> Self {
        Self {
            tag: "receiver".into(),
            event_types: Vec::new(),
            source_id,
            sink,
            _persistent_lease: None,
        }
    }

    pub(crate) async fn publish_prepared(
        &self,
        event: Arc<zero_api::RawApiEvent>,
    ) -> zero_api::ApiResult<zero_api::PublishResult> {
        self.sink.publish(event).await
    }

    pub(crate) fn supports_cancellation(&self) -> bool {
        self.sink.supports_cancellation()
    }

    pub(crate) fn egress_status(&self) -> Option<zero_api::SinkEgressStatus> {
        self.sink.egress_status()
    }

    pub(crate) fn sink_handle(&self) -> Arc<dyn AsyncDeliverySink> {
        self.sink.clone()
    }
}

/// Connector-local asynchronous delivery boundary.
///
/// `zero_api::EventSink` intentionally remains synchronous because the engine
/// also uses it for in-process durability hooks. Connector transports use this
/// narrower contract so network delivery can be cancelled without importing a
/// runtime into the API or engine crates.
#[async_trait]
pub(crate) trait AsyncDeliverySink: Send + Sync {
    async fn publish(
        &self,
        event: Arc<zero_api::RawApiEvent>,
    ) -> zero_api::ApiResult<zero_api::PublishResult>;

    fn supports_cancellation(&self) -> bool {
        false
    }

    fn egress_status(&self) -> Option<zero_api::SinkEgressStatus> {
        None
    }

    /// Returns `true` when this sink's underlying transport is ready to attempt
    /// deliveries. Proxy-routed sinks return `false` until proxy startup
    /// publication completes so cold-start or restart deliveries wait instead
    /// of burning retry attempts before outbounds are installed.
    fn is_delivery_ready(&self) -> bool {
        true
    }

    /// Resolves once [`Self::is_delivery_ready`] becomes `true`.
    async fn wait_delivery_ready(&self) {}
}

#[cfg(feature = "sink-jsonl")]
struct BlockingEventSink {
    children: Arc<crate::dispatcher::children::DispatcherChildren>,
    sink: Arc<dyn EventSink + Send + Sync>,
}

#[cfg(feature = "sink-jsonl")]
#[async_trait]
impl AsyncDeliverySink for BlockingEventSink {
    async fn publish(
        &self,
        event: Arc<zero_api::RawApiEvent>,
    ) -> zero_api::ApiResult<zero_api::PublishResult> {
        let sink = self.sink.clone();
        self.children
            .blocking_publish(move || sink.publish(&event))
            .await
    }
}

pub(crate) fn build_event_sinks(
    api: &ApiConfig,
    source_dir: Option<&Path>,
    network: &EventDispatcherNetwork,
    resources: &crate::resources::DispatcherResources,
    children: Arc<crate::dispatcher::children::DispatcherChildren>,
) -> ConnectorResult<Vec<ConfiguredEventSink>> {
    api.event_sinks
        .iter()
        .map(|config| {
            build_event_sink(
                config,
                source_dir,
                api.dispatcher,
                network,
                resources,
                children.clone(),
            )
        })
        .collect()
}

fn build_event_sink(
    config: &EventSinkConfig,
    source_dir: Option<&Path>,
    dispatcher_config: zero_config::EventDispatcherConfig,
    network: &EventDispatcherNetwork,
    resources: &crate::resources::DispatcherResources,
    children: Arc<crate::dispatcher::children::DispatcherChildren>,
) -> ConnectorResult<ConfiguredEventSink> {
    match config {
        EventSinkConfig::JsonLines {
            tag,
            path,
            events,
            source_id,
            max_bytes,
            max_files,
        } => build_json_line_sink(
            tag, path, events, source_id, *max_bytes, *max_files, source_dir, resources, children,
        ),
        EventSinkConfig::Webhook { .. } => build_webhook_sink(config, dispatcher_config, network),
    }
}

#[cfg(feature = "sink-jsonl")]
#[allow(clippy::too_many_arguments)]
fn build_json_line_sink(
    tag: &str,
    path: &str,
    events: &[String],
    source_id: &Option<String>,
    max_bytes: Option<u64>,
    max_files: Option<usize>,
    source_dir: Option<&Path>,
    resources: &crate::resources::DispatcherResources,
    children: Arc<crate::dispatcher::children::DispatcherChildren>,
) -> ConnectorResult<ConfiguredEventSink> {
    use std::fs::OpenOptions;

    let resolved = resolve_path(path, source_dir);
    let persistent_lease = PersistentStateLease::acquire(&resolved, resources)?;
    let file = resources
        .open(|| OpenOptions::new().create(true).append(true).open(&resolved))
        .map_err(|source| ConnectorError::OpenJsonLineSink {
            tag: tag.to_owned(),
            path: resolved.display().to_string(),
            source,
        })?;
    let rotation = crate::resources::JsonlRotation::from_config(max_bytes, max_files);
    let writer =
        crate::resources::JsonlWriter::new(file, resources.clone(), resolved.clone(), rotation)
            .map_err(|source| ConnectorError::OpenJsonLineSink {
                tag: tag.to_owned(),
                path: resolved.display().to_string(),
                source,
            })?;

    Ok(ConfiguredEventSink {
        tag: tag.to_owned(),
        event_types: events.to_vec(),
        source_id: source_id.clone(),
        sink: Arc::new(BlockingEventSink {
            children,
            sink: resources.jsonl(writer),
        }),
        _persistent_lease: Some(persistent_lease),
    })
}

#[cfg(not(feature = "sink-jsonl"))]
#[allow(clippy::too_many_arguments)]
fn build_json_line_sink(
    tag: &str,
    _path: &str,
    _events: &[String],
    _source_id: &Option<String>,
    _max_bytes: Option<u64>,
    _max_files: Option<usize>,
    _source_dir: Option<&Path>,
    _resources: &crate::resources::DispatcherResources,
    _children: Arc<crate::dispatcher::children::DispatcherChildren>,
) -> ConnectorResult<ConfiguredEventSink> {
    Err(ConnectorError::FeatureDisabled {
        feature: "sink-jsonl",
        sink_type: "jsonl",
        tag: tag.to_owned(),
    })
}

#[cfg(feature = "webhook")]
fn build_webhook_sink(
    registration: &EventSinkConfig,
    dispatcher_config: zero_config::EventDispatcherConfig,
    network: &EventDispatcherNetwork,
) -> ConnectorResult<ConfiguredEventSink> {
    let EventSinkConfig::Webhook {
        tag,
        url,
        events,
        source_id,
        headers,
        allow_insecure,
        detour,
        fallback_direct,
    } = registration
    else {
        unreachable!("webhook builder only receives webhook registrations")
    };
    let mut config = crate::webhook::WebhookEventSinkConfig::new(url.to_owned())
        .with_timeout(std::time::Duration::from_millis(
            dispatcher_config.webhook_timeout_ms,
        ))
        .with_detour(detour.clone())
        .with_fallback_direct(*fallback_direct)
        .with_detour_backoff(
            std::time::Duration::from_millis(dispatcher_config.retry_initial_delay_ms),
            std::time::Duration::from_millis(dispatcher_config.retry_max_delay_ms),
        );
    for (name, value) in headers {
        config = config.with_header(name.clone(), value.clone());
    }
    if *allow_insecure {
        config = config.with_allow_insecure(true);
    }
    let sink = crate::webhook::WebhookEventSink::with_config(config, network)?;

    Ok(ConfiguredEventSink {
        tag: tag.to_owned(),
        event_types: events.to_vec(),
        source_id: source_id.clone(),
        sink: Arc::new(sink),
        _persistent_lease: None,
    })
}

#[cfg(not(feature = "webhook"))]
fn build_webhook_sink(
    registration: &EventSinkConfig,
    _dispatcher_config: zero_config::EventDispatcherConfig,
    _network: &EventDispatcherNetwork,
) -> ConnectorResult<ConfiguredEventSink> {
    let EventSinkConfig::Webhook { tag, .. } = registration else {
        unreachable!("webhook builder only receives webhook registrations")
    };
    Err(ConnectorError::FeatureDisabled {
        feature: "connector",
        sink_type: "webhook",
        tag: tag.to_owned(),
    })
}

pub(crate) fn resolve_path(path: &str, source_dir: Option<&Path>) -> PathBuf {
    let path = PathBuf::from(path);
    if path.is_absolute() {
        path
    } else if let Some(source_dir) = source_dir {
        source_dir.join(path)
    } else {
        path
    }
}
