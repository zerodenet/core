use super::children::{AsyncChild, DispatcherChildren};
use std::sync::Arc;
use tokio::sync::mpsc;

use zero_api::RawApiEvent;

use super::{is_discardable_sample, outbox, PendingDelivery};
use crate::registry::{AsyncDeliverySink, ConfiguredEventSink};

pub(super) type SinkPublishResult = Result<zero_api::PublishResult, zero_api::ApiError>;

pub(super) struct SinkWorkerResult {
    pub(super) sink_tag: String,
    pub(super) event_id: String,
    pub(super) result: SinkPublishResult,
    pub(super) duration_ms: u64,
    pub(super) egress: Option<zero_api::SinkEgressStatus>,
}

pub(super) struct SinkWorker {
    pub(super) tag: String,
    event_types: Vec<String>,
    source_id: Option<String>,
    sink: Arc<dyn AsyncDeliverySink>,
    sender: Option<mpsc::Sender<Arc<RawApiEvent>>>,
    task: Arc<AsyncChild>,
    children: Arc<DispatcherChildren>,
    supports_cancellation: bool,
    pub(super) in_flight: Option<PendingDelivery>,
}

impl SinkWorker {
    pub(super) fn spawn(
        sink: ConfiguredEventSink,
        result_tx: mpsc::UnboundedSender<SinkWorkerResult>,
        children: Arc<DispatcherChildren>,
    ) -> Self {
        // Production cold validation includes all configured receivers and the
        // original source/parent. No publisher can be active before activation.
        let charge = children
            .task_charge()
            .unwrap_or_else(|source| std::panic::panic_any(source));
        let tag = sink.tag.clone();
        let event_types = sink.event_types.clone();
        let source_id = sink.source_id.clone();
        let sink_handle = sink.sink_handle();
        let supports_cancellation = sink.supports_cancellation();
        let worker_tag = tag.clone();
        let (sender, mut receiver) = mpsc::channel::<Arc<RawApiEvent>>(1);
        let (start, started) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            if started.await.is_err() {
                return;
            }
            while let Some(event) = receiver.recv().await {
                let event_id = event.event_id.clone();
                let started = std::time::Instant::now();
                let result = sink.publish_prepared(event).await;
                let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                let egress = sink.egress_status();
                if result_tx
                    .send(SinkWorkerResult {
                        sink_tag: worker_tag.clone(),
                        event_id,
                        result,
                        duration_ms,
                        egress,
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
        let task = children.register(task, charge);
        let _ = start.send(());
        Self {
            tag,
            event_types,
            source_id,
            sink: sink_handle,
            sender: Some(sender),
            task,
            children,
            supports_cancellation,
            in_flight: None,
        }
    }

    pub(super) fn is_delivery_ready(&self) -> bool {
        self.sink.is_delivery_ready()
    }

    pub(super) fn egress_status(&self) -> Option<zero_api::SinkEgressStatus> {
        self.sink.egress_status()
    }

    pub(super) fn sink_handle(&self) -> Arc<dyn AsyncDeliverySink> {
        self.sink.clone()
    }

    pub(super) fn accepts(&self, event: &RawApiEvent) -> bool {
        self.event_types.is_empty()
            || self
                .event_types
                .iter()
                .any(|event_type| event_type == &event.event_type)
    }

    pub(super) fn prepare_event(&self, event: &Arc<RawApiEvent>) -> Arc<RawApiEvent> {
        if self.source_id.is_none() || self.source_id == event.source_id {
            return event.clone();
        }
        let mut event = (**event).clone();
        if let Some(source_id) = &self.source_id {
            event.source_id = Some(source_id.clone());
        }
        Arc::new(event)
    }

    pub(super) fn try_submit(&mut self, delivery: PendingDelivery) -> Option<PendingDelivery> {
        if self.in_flight.is_some() {
            return Some(delivery);
        }
        let Some(sender) = self.sender.as_ref() else {
            return Some(delivery);
        };
        match sender.try_send(delivery.event.clone()) {
            Ok(()) => {
                self.in_flight = Some(delivery);
                None
            }
            Err(mpsc::error::TrySendError::Full(_)) | Err(mpsc::error::TrySendError::Closed(_)) => {
                Some(delivery)
            }
        }
    }

    pub(super) fn in_flight_key(&self) -> Option<outbox::DeliveryKey> {
        self.in_flight.as_ref().map(PendingDelivery::key)
    }

    pub(super) fn stop(&mut self) {
        self.sender.take();
    }

    pub(super) async fn join(&mut self) -> Result<(), Arc<tokio::task::JoinError>> {
        self.children.join(&self.task).await
    }

    /// Normal shutdown cancels recoverable deliveries and samples. Reload
    /// also cancels volatile requests, returning their existing identity and
    /// retry state to the bounded in-process continuation.
    pub(super) fn cancel_shutdown_in_flight(
        &mut self,
        has_outbox: bool,
        handing_off: bool,
    ) -> Option<super::PendingDelivery> {
        if !self.supports_cancellation
            || !self.in_flight.as_ref().is_some_and(|delivery| {
                handing_off
                    || delivery.uses_outbox
                    || (has_outbox && is_discardable_sample(&delivery.event))
            })
        {
            return None;
        }
        self.sender.take();
        self.children.abort(&self.task);
        self.in_flight
            .take()
            .filter(|delivery| !delivery.uses_outbox && !is_discardable_sample(&delivery.event))
    }
}
