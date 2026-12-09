//! The original cache owns preparation before its first suspend or native IO.
use super::*;
use std::sync::atomic::Ordering;
struct Pending(Arc<Record>, bool);
impl Drop for Pending {
    fn drop(&mut self) {
        if self.1 {
            self.0.stop();
        }
    }
}
impl Managed {
    pub(crate) async fn open(
        &self,
        binding: Option<UpstreamBinding>,
        end: Option<Instant>,
    ) -> Result<
        (
            ShadowsocksUdpSocketFlow,
            zero_platform_tokio::controlled_carrier::CarrierOrigin,
        ),
        ChannelError,
    > {
        let _opening = self.opening.lock().await;
        if !self.ready.load(Ordering::Acquire)
            || self.cancel.is_cancelled()
            || self.tasks.cancellation().is_cancelled()
        {
            return Err(error(self.instance, Stage::Prepare, Reason::Revoked));
        }
        let old = self.current.lock().unwrap().clone();
        if let Some(record) = old {
            let generation_changed = binding
                .as_ref()
                .is_some_and(|b| record.network_generation != b.network_generation);
            if !generation_changed {
                if let Some(flow) = record
                    .flow
                    .lock()
                    .unwrap()
                    .as_ref()
                    .filter(|flow| !flow.native_unavailable())
                    .cloned()
                {
                    return Ok((flow, record.origin()?));
                }
            } else {
                record.stop();
                if let Ok(origin) = record.origin() {
                    let stale: Vec<_> = self
                        .logical
                        .lock()
                        .unwrap()
                        .iter()
                        .filter(|logical| logical.same_original(&origin))
                        .cloned()
                        .collect();
                    for logical in stale {
                        logical.cancel_stale();
                    }
                }
            }
            if !record.confirmed() {
                if generation_changed {
                    let deadline =
                        end.unwrap_or_else(|| Instant::now() + std::time::Duration::from_secs(5));
                    let _ = record.adoption.retire(deadline).await?;
                    let driver = record.driver.lock().unwrap().clone();
                    if let Some(driver) = driver {
                        let _ =
                            tokio::time::timeout_at(deadline, driver.wait_registration_released())
                                .await;
                    }
                } else {
                    let _ = record.adoption.try_retire()?;
                }
            }
            if !record.confirmed() {
                return Err(error(self.instance, Stage::Prepare, Reason::Capacity));
            }
            let prior = self.current.lock().unwrap().take();
            drop(prior);
        }
        let mut grant = self.grants.reserve()?;
        let adoption = grant.adoption();
        let view = grant.claim_driver_view()?;
        let initial_generation = binding
            .as_ref()
            .map_or(self.options.binding.network_generation, |b| {
                b.network_generation
            });
        let record = Arc::new(Record {
            adoption: adoption.clone(),
            network_generation: initial_generation,
            flow: Mutex::new(None),
            driver: Mutex::new(None),
        });
        *self.current.lock().unwrap() = Some(record.clone());
        let mut pending = Pending(record.clone(), true);
        let stop = grant.cancellation();
        let call = CarrierContext {
            session: None,
            deadline: end,
            cancel: stop.clone(),
        };
        let upstream = self
            .upstream
            .select_background_carrier(binding, call.clone())
            .await?;
        let (io, plugin) = if let Some((process, startup)) = self.process {
            let io = upstream
                .acquire_process_endpoint_datagram(
                    zero_platform_tokio::contract::network::ProcessEndpointDatagramRequest {
                        process,
                        process_ordinal: 0,
                        endpoint: self.options.endpoint.clone(),
                        context: call,
                        grant,
                        startup_deadline: end.map_or_else(
                            || Instant::now() + startup,
                            |end| end.min(Instant::now() + startup),
                        ),
                    },
                )
                .await?;
            (io, None)
        } else {
            let candidates = upstream
                .resolve_controlled_carrier(self.options.endpoint.clone(), call)
                .await?;
            (candidates.prepare_datagram(0, grant)?, None)
        };
        let codec = self
            .options
            .resume
            .clone()
            .into_shared_managed_socket_flow_codec();
        let (flow, prepared) = ShadowsocksUdpSocketFlow::prepare_native(
            io,
            codec,
            plugin,
            self.options.pending.limits.per_cache,
            self.pending_budget.clone(),
            stop.clone(),
        );
        // The same persistent record holds the sender before spawn can fail or
        // its driver can complete. Sender aliases retain only a revocable cell.
        *record.flow.lock().unwrap() = Some(flow.clone());
        let witness = crate::transport::udp_socket::native::start(
            prepared,
            &adoption,
            &self.tasks,
            view,
            stop,
        )?;
        *record.driver.lock().unwrap() = Some(witness);
        pending.1 = false;
        Ok((flow, record.origin()?))
    }
}
