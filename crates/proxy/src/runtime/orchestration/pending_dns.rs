//! One exact active candidate survives cancellation of a reconciliation poll.
use super::state::OrchestrationState;
use crate::{component::catalog::ComponentPlan, runtime::Proxy};
use std::{collections::BTreeSet, io, sync::Arc};
use zero_engine::EngineRuntimeSnapshot;
pub(super) struct PendingDnsReload {
    snapshot: Arc<EngineRuntimeSnapshot>,
    components: Arc<ComponentPlan>,
    resources: zero_dns::DnsReloadResources,
}
impl OrchestrationState {
    /// The same token already retired every affected donor for a complete
    /// network restart. Refresh its exact component association only; backend
    /// objects, Query Scopes and the original donor-pause custody stay intact.
    pub(super) fn refresh_dns_component_candidate(
        &mut self,
        snapshot: &Arc<EngineRuntimeSnapshot>,
        first: &Arc<ComponentPlan>,
        actual: Arc<ComponentPlan>,
    ) -> io::Result<()> {
        let pending = self
            .pending_dns_reload
            .as_mut()
            .filter(|pending| {
                Arc::ptr_eq(snapshot, &pending.snapshot) && Arc::ptr_eq(first, &pending.components)
            })
            .ok_or_else(|| io::Error::other("Source network restart lost its actual DNS token"))?;
        pending.components = actual;
        Ok(())
    }
    pub(super) fn prepare_dns_for_reload(
        &mut self,
        proxy: &Proxy,
        snapshot: &Arc<EngineRuntimeSnapshot>,
        components: &Arc<ComponentPlan>,
        affected: &BTreeSet<String>,
    ) -> io::Result<()> {
        if let Some(pending) = &self.pending_dns_reload {
            return if Arc::ptr_eq(snapshot, &pending.snapshot)
                && Arc::ptr_eq(components, &pending.components)
            {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "another actual host DNS/component candidate is still pending",
                ))
            };
        }
        let config = snapshot.config();
        let dispatch = snapshot.dns_dispatch();
        let resources = proxy
            .resolver
            .prepare_reload_resources_with_host_scopes_and_hosts(
                config.runtime.dns.as_ref(),
                &config.effective_hosts(),
                dispatch,
                affected,
                |instance, scope| {
                    components
                        .component(instance.component)
                        .is_some_and(|slot| {
                            slot.instance_id() == instance && slot.matches_live_scope(scope)
                        })
                },
            )?;
        proxy.resolver.prepare_fake_ip_journal_limit(
            &resources,
            config.runtime.effective_file_read_max_bytes(),
        )?;
        // No await or publication separates preparing the real backend map
        // from retaining its exact host snapshot/component association.
        self.pending_dns_reload = Some(PendingDnsReload {
            snapshot: snapshot.clone(),
            components: components.clone(),
            resources,
        });
        Ok(())
    }
    /// The same actual DNS token survives cancellation, just like its cold
    /// backend candidate. This is before Host user quiescence, never a bypass.
    pub(super) fn quiesce_dns_donors_for_reload<'a>(
        &'a mut self,
        proxy: &'a Proxy,
        snapshot: &'a Arc<EngineRuntimeSnapshot>,
        components: &'a Arc<ComponentPlan>,
        retire_active_queries: bool,
    ) -> zero_platform_tokio::contract::BoxFuture<'a, io::Result<bool>> {
        Box::pin(async move {
            let replaced = proxy
                .protocols
                .runtime_host()
                .components()
                .replacement_instances(components)
                .map_err(io::Error::other)?;
            let resources = self.dns_reload_resources(snapshot)?;
            // Install in the real existing token before the first await.
            proxy.resolver.prepare_donor_pause_for_reload(
                &resources,
                &replaced,
                retire_active_queries,
            )?;
            let end = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            proxy
                .protocols
                .drive_component_supervision(proxy.resolver.retire_paused_donors(&resources, end))
                .await?;
            let paused_providers = proxy.resolver.paused_provider_instances(&resources);
            if !paused_providers.is_empty() && !replaced.is_empty() {
                proxy
                    .protocols
                    .runtime_host()
                    .components()
                    .release_confirmed_loans(&paused_providers, &replaced);
                return Ok(true);
            }
            Ok(false)
        })
    }
    pub(super) fn dns_reload_resources(
        &self,
        snapshot: &Arc<EngineRuntimeSnapshot>,
    ) -> io::Result<zero_dns::DnsReloadResources> {
        self.pending_dns_reload
            .as_ref()
            .filter(|pending| Arc::ptr_eq(snapshot, &pending.snapshot))
            .map(|pending| pending.resources.clone())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "exact host DNS candidate is unavailable",
                )
            })
    }
}
