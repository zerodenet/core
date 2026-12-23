//! Same Source receiver before any native accept or child registration.
use super::*;

pub(crate) const DEFAULT_RETAINED_CLIENT_FAILURES: usize = 8;

impl InboundOwner {
    pub(in crate::runtime::inbound_owners) fn client_failure_receiver(
        &self,
    ) -> Option<&zero_platform_tokio::AcceptedTaskFailures> {
        self.client_task_failures.get()
    }
    pub(in crate::runtime::inbound_owners) fn prepare_client_failures(
        &self,
        originals: &zero_runtime::HostOriginalBudgets,
    ) -> Result<zero_platform_tokio::AcceptedTaskFailures, ChannelError> {
        let memory = originals.packet.driver_metadata_view();
        if self.client_task_failures.get().is_none() {
            let actual = zero_platform_tokio::AcceptedTaskFailures::prepare(
                self.identity,
                &self.registrar,
                &memory,
            )?;
            actual.set_retained_failure_limit(DEFAULT_RETAINED_CLIENT_FAILURES);
            // A concurrent cold installer may win. Neither candidate owns IO,
            // tasks or acceptance, so the unused paid allocation can return.
            if let Err(unused) = self.client_task_failures.set(actual) {
                drop(unused);
            }
        }
        let actual = self.client_failure_receiver().expect("installed receiver");
        if !actual.matches(self.identity, &self.registrar.scope_identity(), &memory) {
            return Err(ChannelError::new(
                Stage::Prepare,
                Reason::StalePlan,
                Impact::Component,
            ));
        }
        Ok(actual.clone())
    }
    pub(in crate::runtime::inbound_owners) fn listener_health(
        &self,
        tag: &str,
    ) -> zero_api::InboundListenerHealthSnapshot {
        let mut capacity_waiting = false;
        let mut capacity_wait_count = 0u64;
        let mut capacity_wait_since_unix_ms: Option<u64> = None;
        let receivers = self
            .accepted_receiver
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        for receiver in &receivers {
            if let Some(health) = receiver.capacity_health() {
                capacity_waiting |= health.capacity_waiting;
                capacity_wait_count =
                    capacity_wait_count.saturating_add(health.capacity_wait_count);
                if let Some(since) = health.capacity_wait_since_unix_ms {
                    capacity_wait_since_unix_ms =
                        Some(capacity_wait_since_unix_ms.map_or(since, |prev| prev.min(since)));
                }
            }
        }
        let stats = self
            .client_failure_receiver()
            .map(zero_platform_tokio::AcceptedTaskFailures::stats)
            .unwrap_or_default();
        zero_api::InboundListenerHealthSnapshot {
            tag: tag.to_owned(),
            capacity_waiting,
            capacity_wait_count,
            capacity_wait_since_unix_ms,
            retained_failures: stats.retained_failures,
            unhanded_off_failures: stats.unhanded_off_failures,
            handed_off_failures: stats.handed_off_failures,
            reserved_failure_cells: stats.reserved_cells,
            total_failure_cells: stats.total_cells,
            retained_failure_limit: stats.retained_failure_limit,
            total_received_failures: stats.total_received_failures,
            total_handed_off_failures: stats.total_handed_off_failures,
            total_reclaimed_failures: stats.total_reclaimed_failures,
            ..Default::default()
        }
    }
}

#[cfg(test)]
impl InboundOwner {
    pub(crate) fn diagnose_datagram_failures_for_test(&self) {
        use std::error::Error;
        eprintln!(
            "actual Source result {:?}: {:?}",
            self.identity,
            self.result()
        );
        let failure = self
            .failure
            .lock()
            .expect("inbound failure poisoned")
            .clone();
        let mut source: Option<&(dyn Error + 'static)> = failure.as_ref().map(|source| source as _);
        while let Some(actual) = source {
            eprintln!("actual Source failure: {actual:?}");
            source = actual.source();
        }
        if let Some(receiver) = self.client_failure_receiver() {
            for failure in receiver.iter() {
                eprintln!(
                    "actual Source accepted failure: task={:?} class={:?} result={:?}",
                    failure.id(),
                    failure.class(),
                    failure.result()
                );
                if let Err(error) = failure.result() {
                    let mut source: Option<&(dyn Error + 'static)> = Some(error);
                    for index in 0..32 {
                        let Some(actual) = source else {
                            break;
                        };
                        eprintln!("actual accepted failure source[{index}]: {actual:?}; {actual}");
                        source = actual.source();
                    }
                }
            }
        }
        #[cfg(feature = "managed-datagram-runtime")]
        {
            let groups = self.peers.lock().expect("peer owners poisoned").clone();
            for peers in groups {
                peers.diagnose_actual_retirement();
            }
        }
    }
}
