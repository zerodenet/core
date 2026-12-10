//! Resolve only this actual cold candidate before deferred device startup.
use super::*;
use zero_platform_tokio::contract::{network::UpstreamBinding, CancellationToken};
impl WireguardAdapter {
    pub(crate) async fn resolve_component_resources(
        &self,
        config: &zero_config::RuntimeConfig,
        upstream: &crate::protocol_registry::UpstreamConnectServices,
        traffic: &zero_engine::Engine,
        deadline: tokio::time::Instant,
        cancel: CancellationToken,
    ) -> Result<(), EngineError> {
        let Some(candidate) = PendingEndpoints::staged(&self.pending_endpoints, config) else {
            return Ok(());
        };
        let roots = candidate
            .standalone
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .iter()
            .filter(|(_, candidate)| candidate.owns_candidate_originals())
            .map(|(tag, candidate)| (tag.clone(), candidate.root.clone()))
            .collect::<Vec<_>>();
        let mut standalone_tasks = Vec::with_capacity(roots.len());
        for (tag, root) in roots {
            let outbound = config
                .outbounds
                .iter()
                .find(|outbound| outbound.tag == tag)
                .ok_or_else(|| invalid("actual standalone root has no candidate outbound"))?;
            let prepared = config
                .endpoint_bindings()
                .iter()
                .find(|binding| binding.canonical && binding.outbound_tags.contains(&outbound.tag))
                .and_then(|binding| {
                    traffic.prepare_endpoint_traffic_for_config(
                        config,
                        binding,
                        &root.plan.peer_ids(),
                    )
                });
            let meters = (0..root.peers.len())
                .map(|peer| {
                    prepared
                        .as_ref()
                        .map(|prepared| {
                            crate::runtime::raw_ip::RawIpTraffic::new(
                                prepared.endpoint().clone(),
                                prepared.peers().get(peer).cloned(),
                            )
                        })
                        .unwrap_or_default()
                        .with_global(traffic.traffic_meter(&zero_api::TrafficScope::Global))
                })
                .collect();
            let cancel = cancel.clone();
            standalone_tasks.push(async move {
                root.resolve(upstream, meters, deadline, cancel).await?;
                Ok::<_, EngineError>((tag, prepared))
            });
        }
        for (tag, prepared) in futures_util::future::try_join_all(standalone_tasks).await? {
            if let Some(prepared) = prepared {
                candidate
                    .traffic
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .entry(tag)
                    .or_insert(prepared);
            }
        }
        let drained = {
            let mut guard = candidate.invocations.lock().await;
            std::mem::take(&mut *guard)
        };
        let mut linked_tasks = Vec::with_capacity(drained.len());
        let mut prepare_error = None;
        let mut untouched = Vec::new();
        for (tag, mut invocation) in drained {
            if prepare_error.is_some() {
                untouched.push((tag, invocation));
                continue;
            }
            let installed_generation = invocation.installed_generation();
            let setup = (|| -> Result<_, EngineError> {
                let outbound = config.outbounds.iter().find(|outbound|matches!(&outbound.protocol, OutboundProtocolConfig::Wireguard {inbound_tag:Some(inbound),..} if inbound == &tag)).ok_or_else(||invalid("actual linked invocation has no candidate outbound"))?;
                let pending = candidate
                    .get(&tag)
                    .ok_or_else(|| invalid("actual linked peer originals are missing"))?;
                let graph = pending
                    .actual_graph()
                    .ok_or_else(|| invalid("actual linked factory owner was released"))?;
                let (prepared, meters) = if installed_generation.is_none() {
                    let plan = WireguardRawIpPlan::from_protocol(&outbound.protocol)?;
                    let prepared = config
                        .endpoint_bindings()
                        .iter()
                        .find(|binding| {
                            binding.canonical && binding.outbound_tags.contains(&outbound.tag)
                        })
                        .and_then(|binding| {
                            traffic.prepare_endpoint_traffic_for_config(
                                config,
                                binding,
                                &plan.peer_ids(),
                            )
                        });
                    let meters = (0..graph.peer_count())
                        .map(|peer| {
                            prepared
                                .as_ref()
                                .map(|prepared| {
                                    crate::runtime::raw_ip::RawIpTraffic::new(
                                        prepared.endpoint().clone(),
                                        prepared.peers().get(peer).cloned(),
                                    )
                                })
                                .unwrap_or_default()
                                .with_global(traffic.traffic_meter(&zero_api::TrafficScope::Global))
                        })
                        .collect();
                    (prepared, meters)
                } else {
                    (None, Vec::new())
                };
                Ok((graph, prepared, meters, outbound.dial.to_policy()))
            })();
            match setup {
                Ok((graph, prepared, meters, dial)) => {
                    let cancel = cancel.clone();
                    linked_tasks.push(async move {
                        let outcome = invocation
                            .resolve(
                                upstream,
                                super::super::recipe::LinkedBuildContext {
                                    deadline: Some(deadline),
                                    cancel,
                                    binding: UpstreamBinding {
                                        prefix: Vec::new(),
                                        dial,
                                        network_generation: installed_generation.unwrap_or_else(
                                            || NetworkGeneration(upstream.egress_generation()),
                                        ),
                                    },
                                },
                            )
                            .await
                            .and_then(|()| {
                                if installed_generation.is_none() {
                                    graph.apply_traffic(meters)?;
                                    Ok(prepared)
                                } else {
                                    Ok(None)
                                }
                            });
                        (tag, invocation, outcome)
                    });
                }
                Err(error) => {
                    untouched.push((tag, invocation));
                    prepare_error = Some(error);
                }
            }
        }
        let completed = futures_util::future::join_all(linked_tasks).await;
        let mut first_error = prepare_error;
        {
            let mut guard = candidate.invocations.lock().await;
            for (tag, invocation) in untouched {
                guard.insert(tag, invocation);
            }
            for (tag, invocation, outcome) in completed {
                guard.insert(tag.clone(), invocation);
                match outcome {
                    Ok(Some(prepared)) => {
                        candidate
                            .traffic
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .entry(tag)
                            .or_insert(prepared);
                    }
                    Ok(None) => {}
                    Err(error) => {
                        first_error.get_or_insert(error);
                    }
                }
            }
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        Ok(())
    }
}
