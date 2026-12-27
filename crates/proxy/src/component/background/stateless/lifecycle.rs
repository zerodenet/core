//! Same-slot taskless lifecycle; native and logical completion stay separate.
use super::*;
pub(super) struct Owner {
    pub(super) inner: Box<dyn DynResourceLifecycle>,
    pub(super) carrier: CarrierOwner,
    pub(super) resources: Arc<dyn ResourceAccess>,
    pub(super) tasks: TaskRegistrar,
    pub(super) ordinal: usize,
    pub(super) transfers: Transfers,
}
impl ResourceLifecycle for Owner {
    async fn start(&mut self, end: Instant) -> Result<(), BuildError> {
        self.resources.register_controlled_carrier(
            self.ordinal,
            self.carrier.registration(),
            &self.tasks,
        )?;
        self.carrier.start(end).await?;
        self.inner.start(end).await
    }
    fn revoke(&self, reason: CloseReason) {
        let transfers = self.transfers.lock().stop();
        self.inner.revoke(reason);
        self.carrier.revoke();
        for transfer in transfers {
            transfer.stop.cancel();
            transfer.refresh();
        }
    }
    async fn shutdown(&mut self, end: Instant) -> Result<CloseReport, BuildError> {
        self.revoke(CloseReason::Shutdown);
        let transfers = self.transfers.lock().snapshot();
        let mut report = self.inner.shutdown(end).await?;
        for transfer in transfers {
            report.append(transfer.close(end).await?);
        }
        report.append(self.carrier.shutdown(end).await?);
        if report.is_complete() && self.transfers.lock().len() != 0 {
            report.unfinished.push(
                zero_platform_tokio::contract::lifecycle::Unfinished::Resource(
                    "stateless transfer receipts still outstanding".into(),
                ),
            );
        }
        Ok(report)
    }
}
