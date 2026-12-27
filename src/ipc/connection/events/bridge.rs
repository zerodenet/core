//! One bounded transport queue per subscriber. Never pin a blocking-pool
//! thread per idle reader. A gap terminates this cursor; resubscription
//! installs the live receiver *before* its freshly frozen flow snapshot.
use super::*;
use zero_runtime::configuration::{
    ControlConnectionBudget, ControlConnectionCharge, ControlConnectionPermit,
};

pub(super) struct Producer {
    pub(super) budget: Arc<ControlBudget>,
    pub(super) local: ControlConnectionBudget,
    pub(super) instance: Arc<str>,
    pub(super) tx: tokio::sync::mpsc::Sender<QueuedFrame>,
}

impl Producer {
    pub(super) async fn run(
        self,
        subscriber: <ProxyHandle as EventSource>::Stream,
        initial: Option<(crate::ipc::owner::EncodedEvent, ControlConnectionPermit)>,
    ) {
        if let Some((frame, slot)) = initial {
            if self
                .tx
                .send(QueuedFrame {
                    bytes: frame.bytes,
                    _bytes: frame.credit,
                    _slot: slot,
                })
                .await
                .is_err()
            {
                return;
            }
        }
        loop {
            let event = subscriber.try_recv_retained();
            // Sample after dequeue: never deliver a newer delta across a
            // refusal. Also detect the loss of the *last* matching event.
            let (pending, missed) = subscriber.subscription_pressure();
            if missed != 0 {
                self.gap("subscriber_capacity", pending, missed).await;
                break;
            }
            let Some(event) = event else {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            };
            if !self.enqueue(&event).await {
                self.gap("event_capacity", pending, missed).await;
                break;
            }
            tokio::task::consume_budget().await;
        }
    }

    async fn gap(&self, reason: &str, pending: usize, missed: usize) {
        let connection_id = self.local.id();
        tracing::info!(core_instance_id=%self.instance,connection_id,reason,pending,missed,
            "IPC subscription gap; reconnect and snapshot required");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let mut event = zero_api::ApiEvent::new(
            format!("ipc.gap:{connection_id}"),
            "ipc.gap",
            now,
            serde_json::json!({"reason":reason,"missed_at_least":missed.max(1),"resubscribe":true,"snapshot_required":true}),
        );
        event.core_instance_id = Some(self.instance.to_string());
        // Not a published Engine event: never forge a global sequence. A
        // writer unable to deliver even the marker must signal loss by EOF.
        let _ = self.enqueue(&event).await;
    }

    async fn enqueue(&self, event: &(impl Serialize + Sync)) -> bool {
        let started = std::time::Instant::now();
        let bytes = crate::ipc::owner::serialized_len(event).expect("serializable IPC event") + 1;
        let measured = started.elapsed();
        if bytes > self.budget.limits().queued_event_bytes {
            return false;
        }
        let reserve = async {
            let slot = self
                .wait(|| self.local.reserve(ControlConnectionCharge::EventFrame))
                .await?;
            let credit = self
                .wait(|| self.budget.reserve(ControlCharge::QueuedEventBytes(bytes)))
                .await?;
            io::Result::Ok((slot, credit))
        };
        let Ok(Ok((slot, credit))) = tokio::time::timeout(STALL, reserve).await else {
            return false;
        };
        let encoding = std::time::Instant::now();
        let frame = frames::serialize_measured(event, bytes)
            .expect("measured event envelope serialization");
        tracing::debug!(target:"zero_ipc",core_instance_id=%self.instance,connection_id=self.local.id(),
            queue_us=encoding.duration_since(started).saturating_sub(measured).as_micros() as u64,
            serialize_us=(measured+encoding.elapsed()).as_micros() as u64,
            event_frames=self.tx.max_capacity()-self.tx.capacity(), "IPC event enqueue");
        self.tx
            .send(QueuedFrame {
                bytes: frame,
                _bytes: credit,
                _slot: slot,
            })
            .await
            .is_ok()
    }

    async fn wait<T>(&self, reserve: impl Fn() -> io::Result<T>) -> io::Result<T> {
        loop {
            let changed = self.budget.capacity_changed();
            tokio::pin!(changed);
            changed.as_mut().enable();
            match reserve() {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => changed.await,
                result => return result,
            }
        }
    }
}
