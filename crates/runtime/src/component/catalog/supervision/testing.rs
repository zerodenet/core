//! Explicit fixture driver for the same HostedScope consumer as production.
use super::*;

/// Feed the production receiver and return its original retained cause graph.
/// This fixture creates no replacement error type or native/Scope close receipt.
pub fn retained_failure_graph(
    instance: ComponentInstanceId,
    sources: impl IntoIterator<Item = zero_platform_tokio::contract::RetainedError>,
) -> zero_platform_tokio::contract::RetainedError {
    crate::component::instance::retained_failure_graph(instance, sources)
}

pub struct TestContext<'a> {
    slots: Vec<&'a ComponentSlot>,
    admission: Arc<crate::component::admission::HostAdmission>,
    driver: InlineSupervisor,
    originals: Arc<crate::original_budgets::HostOriginalBudgets>,
}
impl<'a> TestContext<'a> {
    /// An explicit fixture host supplies its actual roots before any slot starts.
    /// Reused slots retain the same original-root identity checks as production.
    pub fn with_original_budgets(
        slots: impl IntoIterator<Item = &'a ComponentSlot>,
        originals: Arc<crate::HostOriginalBudgets>,
    ) -> Self {
        let slots: Vec<_> = slots.into_iter().collect();
        for slot in &slots {
            slot.bind_original_budgets(originals.clone());
        }
        Self::new(slots)
    }

    pub fn new(slots: impl IntoIterator<Item = &'a ComponentSlot>) -> Self {
        let slots: Vec<_> = slots.into_iter().collect();
        let admission = slots
            .iter()
            .find_map(|slot| slot.host_admission())
            .unwrap_or_default();
        let originals = slots
            .iter()
            .find_map(|slot| slot.bound_original_budgets())
            .unwrap_or_default();
        for slot in &slots {
            slot.bind_original_budgets(originals.clone());
            slot.bind_admission(admission.clone());
        }
        admission.stage(
            slots
                .iter()
                .filter(|slot| slot.can_reuse())
                .map(|slot| slot.admission_grant()),
        );
        Self {
            slots,
            admission,
            originals,
            driver: Default::default(),
        }
    }
    /// Publish only the actual slots held by this fixture's host.
    pub fn publish(&self) {
        self.admission
            .publish(self.slots.iter().map(|slot| slot.admission_grant()));
    }
    pub fn withdraw(&self) {
        self.admission.publish(std::iter::empty());
    }
    pub async fn drive<T>(&self, work: impl Future<Output = T>) -> T {
        self.driver
            .drive(
                self.admission.signal(),
                |target| {
                    poll_component_slots(self.slots.iter().copied(), target, &self.originals);
                    // Same bound Host Root as production's elected inline scan.
                    // A real final work poll may publish the original Host ACK.
                    self.originals.poll_carrier_originals(target);
                },
                work,
            )
            .await
    }
}
