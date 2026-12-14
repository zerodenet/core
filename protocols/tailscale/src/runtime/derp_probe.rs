//! Lightweight concurrent DERP reachability and RTT probe (Netcheck) executed
//! inside a single host-spawned task without extra task fan-out.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use zero_platform_tokio::contract::CancellationToken;

use crate::tailcfg::DerpRegion;

use super::derp_selector::DerpProbeOutcome;
use super::derp_worker::{candidate_dial_hosts, parse_cert_pin, select_sni};
use super::transport::NodeTransport;

const DERP_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_PROBE_REGIONS: usize = 8;

/// Probes up to [`MAX_PROBE_REGIONS`] eligible DERP regions concurrently within
/// one task by establishing a TLS connection to each region's relay nodes and
/// measuring handshake RTT.
pub(crate) async fn probe_derp_regions(
    regions: Vec<DerpRegion>,
    transport: Arc<dyn NodeTransport>,
    cancel: CancellationToken,
) -> Vec<DerpProbeOutcome> {
    let mut futures: Vec<Option<Pin<Box<dyn Future<Output = DerpProbeOutcome> + Send>>>> = regions
        .into_iter()
        .take(MAX_PROBE_REGIONS)
        .map(|region| {
            let transport = Arc::clone(&transport);
            let cancel = cancel.clone();
            let fut: Pin<Box<dyn Future<Output = DerpProbeOutcome> + Send>> =
                Box::pin(probe_single_region(region, transport, cancel));
            Some(fut)
        })
        .collect();

    if futures.is_empty() {
        return Vec::new();
    }

    let mut results = Vec::with_capacity(futures.len());
    std::future::poll_fn(|cx| {
        let mut remaining = 0usize;
        for slot in &mut futures {
            if let Some(fut) = slot.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Ready(outcome) => {
                        results.push(outcome);
                        *slot = None;
                    }
                    Poll::Pending => {
                        remaining += 1;
                    }
                }
            }
        }
        if remaining == 0 {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;

    results
}

async fn probe_single_region(
    region: DerpRegion,
    transport: Arc<dyn NodeTransport>,
    cancel: CancellationToken,
) -> DerpProbeOutcome {
    let region_id = region.region_id;
    let deadline = Instant::now() + DERP_PROBE_TIMEOUT;
    let mut last_err = String::from("no usable DERP nodes in region");

    for node in &region.nodes {
        if node.stun_only {
            continue;
        }
        if cancel.is_cancelled() {
            return DerpProbeOutcome {
                region_id,
                latency: None,
                error: Some("cancelled".to_string()),
            };
        }
        let candidates = candidate_dial_hosts(node);
        if candidates.is_empty() {
            continue;
        }
        let port = node.effective_derp_port();
        let sni = select_sni(node);
        let cert_pin = parse_cert_pin(&node.cert_name);
        let verify_cert = !node.insecure_for_tests;

        for dial_host in candidates {
            if cancel.is_cancelled() {
                return DerpProbeOutcome {
                    region_id,
                    latency: None,
                    error: Some("cancelled".to_string()),
                };
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                last_err = format!("DERP region {region_id} probe timed out");
                break;
            };
            let started = Instant::now();

            match cancel
                .run_until_cancelled(tokio::time::timeout(
                    remaining,
                    transport.dial_tls(dial_host, port, sni, verify_cert, cert_pin),
                ))
                .await
            {
                None => {
                    return DerpProbeOutcome {
                        region_id,
                        latency: None,
                        error: Some("cancelled".to_string()),
                    };
                }
                Some(Err(_elapsed)) => {
                    last_err = format!("DERP probe to {dial_host}:{port} timed out");
                }
                Some(Ok(Ok(_stream))) => {
                    return DerpProbeOutcome {
                        region_id,
                        latency: Some(started.elapsed()),
                        error: None,
                    };
                }
                Some(Ok(Err(err))) => {
                    last_err = format!("DERP probe to {dial_host}:{port} failed: {err}");
                }
            }
        }
    }

    DerpProbeOutcome {
        region_id,
        latency: None,
        error: Some(last_err),
    }
}
