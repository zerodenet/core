use std::future::Future;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};

use tokio::sync::oneshot;
use zero_traits::IpAddress;

use super::{
    message, DnsLookupRecordType, DnsLookupTrace, DnsQueryRole, DnsSystem, SingleTypeTrace,
};

/// Early preferred-family candidates of a caller-owned Direct lookup.
#[derive(Debug)]
pub struct DirectDnsCandidates {
    pub record_type: DnsLookupRecordType,
    pub addresses: Vec<IpAddress>,
    pub cache_hit: bool,
    pub selected_server: Option<String>,
    pub effective_outbound: Option<String>,
    pub fallback_used: bool,
    generation: LookupGeneration,
}

impl DirectDnsCandidates {
    /// Recheck before dialing or publishing a connection using these answers.
    /// A reload, topology change, or different resolver invalidates them.
    pub fn is_current(&self, resolver: &DnsSystem) -> bool {
        self.generation.is_current(resolver)
    }
}

#[derive(Clone, Debug)]
struct LookupGeneration {
    resolver: Weak<AtomicU64>,
    config: u64,
    egress: u64,
}

impl LookupGeneration {
    fn capture(resolver: &DnsSystem) -> Self {
        Self {
            resolver: Arc::downgrade(&resolver.config_generation),
            config: resolver.config_generation.load(Ordering::Acquire),
            egress: resolver.egress_interface.generation(),
        }
    }

    fn is_current(&self, resolver: &DnsSystem) -> bool {
        std::ptr::eq(
            self.resolver.as_ptr(),
            Arc::as_ptr(&resolver.config_generation),
        ) && resolver.config_generation.load(Ordering::Acquire) == self.config
            && resolver.egress_interface.generation() == self.egress
    }

    fn check_current(&self, resolver: &DnsSystem) -> io::Result<()> {
        if self.is_current(resolver) {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Direct DNS lookup generation changed",
            ))
        }
    }
}

impl DnsSystem {
    /// Whether the current configuration can deliver two independently
    /// resolved families. System DNS and strict single-stack policy need not
    /// use the staged connection path.
    pub fn can_stage_direct_lookup(&self) -> bool {
        matches!(
            &*self.inner.read().expect("dns system lock poisoned"),
            crate::DnsSystemInner::Configured { policy, .. }
                if matches!(policy.address_family,
                    zero_config::DnsAddressFamilyPolicy::PreferIpv4
                    | zero_config::DnsAddressFamilyPolicy::PreferIpv6)
        )
    }

    /// Resolve a Direct target with optional early delivery. Built-in dual-stack
    /// queries may publish the preferred family's usable answer while the
    /// alternate is pending. An early alternate answer cannot get ahead of a
    /// pending preferred lookup; if the preferred family has no usable answer,
    /// the alternate is returned in the final trace. Local answers, single-stack
    /// policy and system mode also complete without a separate notification.
    ///
    /// Drive this future concurrently with the receiver; there is no detached
    /// lookup. Drop it when a dial wins to release the remaining coordinator
    /// waiter. Normal DNS failures are described by the final trace as in
    /// [`Self::resolve_traced`]. Final addresses retain configured family order.
    pub async fn resolve_direct_staged(
        &self,
        domain: &str,
        first: oneshot::Sender<DirectDnsCandidates>,
    ) -> io::Result<DnsLookupTrace> {
        let generation = LookupGeneration::capture(self);
        let result = self
            .resolve_traced_inner(
                domain,
                DnsQueryRole::Direct,
                None,
                Some(FirstFamily {
                    generation: generation.clone(),
                    sender: Some(first),
                }),
            )
            .await;
        generation.check_current(self)?;
        result
    }
}

pub(super) struct FirstFamily {
    generation: LookupGeneration,
    sender: Option<oneshot::Sender<DirectDnsCandidates>>,
}

impl FirstFamily {
    pub(super) fn check_current(&self, resolver: &DnsSystem) -> io::Result<()> {
        self.generation.check_current(resolver)
    }

    pub(super) async fn resolve_pair(
        &mut self,
        resolver: &DnsSystem,
        preferred_type: u16,
        preferred: impl Future<Output = io::Result<SingleTypeTrace>>,
        alternate: impl Future<Output = io::Result<SingleTypeTrace>>,
    ) -> io::Result<Vec<SingleTypeTrace>> {
        let preferred = async {
            let trace = preferred.await?;
            self.check_current(resolver)?;
            if let Ok(addresses) = &trace.result {
                if !addresses.is_empty() {
                    if let Some(sender) = self.sender.take().filter(|sender| !sender.is_closed()) {
                        let _ = sender.send(DirectDnsCandidates {
                            record_type: if preferred_type == message::TYPE_A {
                                DnsLookupRecordType::A
                            } else {
                                DnsLookupRecordType::Aaaa
                            },
                            addresses: addresses.clone(),
                            cache_hit: trace.cache_hit,
                            selected_server: trace.origin.server_tag.clone(),
                            effective_outbound: trace.origin.outbound.clone(),
                            fallback_used: trace.origin.fallback_used,
                            generation: self.generation.clone(),
                        });
                    }
                }
            }
            Ok::<_, io::Error>(trace)
        };
        let (preferred, alternate) = tokio::try_join!(preferred, alternate)?;
        Ok(vec![preferred, alternate])
    }
}
