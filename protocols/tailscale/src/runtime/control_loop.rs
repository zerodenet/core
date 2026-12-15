//! Async ts2021 control-plane session loop.
//!
//! Coordinates registration (with `NodeKeyExpired` rotation), HTTP/2 driver
//! spawning (`"tailscale-h2"`), streaming zstd `/machine/map` polling with a
//! 120 s watchdog, `PingRequest` HEAD replies, lite map updates, and backoff.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::sync::mpsc;
use zero_platform_tokio::contract::CancellationToken;

use crate::control::{handshake_h2_at, ControlError, Ts2021Client};
use crate::key::{random_nl_public, DiscoPublic, NlPublic, NodePrivate, NodePublic};
use crate::state::NodeState;
use crate::tailcfg::{MapResponse, PingRequest, RegisterResponse};

use super::control_dial::{
    build_map_request, build_register_request, connect_ts2021_with_timeout, fetch_key_with_timeout,
    persist_node_state, CONTROL_DIAL_TIMEOUT,
};
use super::transport::{NodeTaskSpawner, NodeTransport};
use super::{NodeConfig, NodePhase, NodeSnapshot};

const MAP_WATCHDOG_TIMEOUT: Duration = Duration::from_secs(120);
const CONTROL_RPC_TIMEOUT: Duration = Duration::from_secs(15);
const NETWORK_CHANGE_RPC_TIMEOUT: Duration = Duration::from_secs(5);
const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
const MAX_SEEN_PING_URLS: usize = 64;

/// Events delivered from the control-plane task to the main driver task.
#[derive(Debug)]
pub(crate) enum ControlEvent {
    MapResponse(Box<MapResponse>),
    NodeKeyRotated(NodePrivate),
    PhaseChanged {
        phase: NodePhase,
        detail: Option<String>,
    },
}

/// Dynamic local state pushed from the driver to the control-plane task for lite map updates.
#[derive(Debug, Clone, Default)]
pub(crate) struct ControlDynamicState {
    pub endpoints: Vec<String>,
    pub endpoint_types: Vec<u32>,
    pub home_derp: u16,
    pub working_udp: Option<bool>,
    pub working_ipv6: Option<bool>,
    pub mapping_varies_by_dest_ip: Option<bool>,
    pub upnp: Option<bool>,
    pub pmp: Option<bool>,
    pub pcp: Option<bool>,
    pub exit_node_id: Option<String>,
    pub derp_latency: BTreeMap<String, f64>,
}

/// Incremental update message sent from the driver to trigger a lite `/machine/map` POST.
#[derive(Debug, Clone)]
pub(crate) enum ControlUpdate {
    Endpoints {
        endpoints: Vec<String>,
        endpoint_types: Vec<u32>,
    },
    HomeDerp(u16),
    DerpLatencies(BTreeMap<String, f64>),
    NatInfo {
        working_ipv6: Option<bool>,
        mapping_varies_by_dest_ip: Option<bool>,
        upnp: Option<bool>,
        pmp: Option<bool>,
        pcp: Option<bool>,
    },
    ExitNodeId(Option<String>),
    NetworkChanged,
}

impl ControlDynamicState {
    fn apply(&mut self, update: ControlUpdate) -> bool {
        match update {
            ControlUpdate::Endpoints {
                endpoints,
                endpoint_types,
            } => {
                self.endpoints = endpoints;
                self.endpoint_types = endpoint_types;
                false
            }
            ControlUpdate::HomeDerp(region_id) => {
                self.home_derp = region_id;
                false
            }
            ControlUpdate::DerpLatencies(latencies) => {
                self.derp_latency = latencies;
                false
            }
            ControlUpdate::NatInfo {
                working_ipv6,
                mapping_varies_by_dest_ip,
                upnp,
                pmp,
                pcp,
            } => {
                self.working_ipv6 = working_ipv6;
                self.mapping_varies_by_dest_ip = mapping_varies_by_dest_ip;
                self.upnp = upnp;
                self.pmp = pmp;
                self.pcp = pcp;
                false
            }
            ControlUpdate::ExitNodeId(stable_id) => {
                self.exit_node_id = stable_id;
                false
            }
            ControlUpdate::NetworkChanged => true,
        }
    }
}

/// Parameters required to run the control-plane background loop.
pub(crate) struct ControlLoopArgs {
    pub config: NodeConfig,
    pub node_state: NodeState,
    pub disco_pub: DiscoPublic,
    pub dynamic: ControlDynamicState,
    pub transport: Arc<dyn NodeTransport>,
    pub spawner: Arc<dyn NodeTaskSpawner>,
    pub cancel: CancellationToken,
    pub snapshot: Arc<RwLock<NodeSnapshot>>,
    pub event_tx: mpsc::Sender<ControlEvent>,
    pub update_rx: mpsc::Receiver<ControlUpdate>,
}

/// Runs the control-plane connect/register/map-poll loop until `cancel` triggers.
pub(crate) async fn run_control_loop(mut args: ControlLoopArgs) {
    let nl_key = random_nl_public();
    let mut backoff = INITIAL_BACKOFF;

    while !args.cancel.is_cancelled() {
        drain_pending_updates(&mut args.update_rx, &mut args.dynamic);

        match run_single_session(&mut args, nl_key, &mut backoff).await {
            Ok(()) => break,
            Err(err) => {
                if args.cancel.is_cancelled() {
                    break;
                }
                tracing::warn!(%err, backoff_secs = backoff.as_secs(), "tailscale control session degraded");
                set_degraded(&args.snapshot, err.clone());
                let _ = args.event_tx.try_send(ControlEvent::PhaseChanged {
                    phase: NodePhase::Degraded,
                    detail: Some(err),
                });

                if args
                    .cancel
                    .run_until_cancelled(tokio::time::sleep(backoff))
                    .await
                    .is_none()
                {
                    break;
                }
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
        }
    }
}

async fn run_single_session(
    args: &mut ControlLoopArgs,
    nl_key: NlPublic,
    backoff: &mut Duration,
) -> Result<(), String> {
    set_phase(&args.snapshot, NodePhase::ConnectingControl);

    let control_pub =
        fetch_key_with_timeout(&args.config, args.transport.as_ref(), &args.cancel).await?;

    let noise_stream = connect_ts2021_with_timeout(
        &args.config,
        &args.node_state.machine_private,
        control_pub,
        args.transport.as_ref(),
        &args.cancel,
    )
    .await?;

    let authority = args.config.control_url.authority();
    let base_path = args.config.control_url.base_path.clone();
    let (client, h2_conn) = args
        .cancel
        .run_until_cancelled(tokio::time::timeout(
            CONTROL_DIAL_TIMEOUT,
            handshake_h2_at(noise_stream, authority, base_path),
        ))
        .await
        .ok_or_else(|| "cancelled".to_string())?
        .map_err(|_| "ts2021 HTTP/2 handshake timed out".to_string())?
        .map_err(|err| format!("ts2021 HTTP/2 handshake failed: {err}"))?;

    let attempt_cancel = args.cancel.child_token();
    let _attempt_guard = attempt_cancel.clone().drop_guard();
    let h2_cancel = attempt_cancel.clone();
    args.spawner
        .spawn(
            "tailscale-h2",
            Box::pin(async move {
                let res = h2_cancel.run_until_cancelled(h2_conn.drive()).await;
                if let Some(Err(err)) = res {
                    tracing::debug!(%err, "tailscale HTTP/2 connection ended");
                }
                h2_cancel.cancel();
            }),
        )
        .map_err(|err| format!("spawn tailscale-h2 failed: {err}"))?;

    set_phase(&args.snapshot, NodePhase::Registering);
    register_with_retry(args, &client, nl_key).await?;

    drain_pending_updates(&mut args.update_rx, &mut args.dynamic);
    let poll_req = build_map_request(
        &args.config,
        &args.node_state,
        args.disco_pub,
        &args.dynamic,
        true,
    );
    let mut poll = args
        .cancel
        .run_until_cancelled(tokio::time::timeout(
            CONTROL_RPC_TIMEOUT,
            client.start_map_poll(&poll_req),
        ))
        .await
        .ok_or_else(|| "cancelled".to_string())?
        .map_err(|_| "start_map_poll timed out".to_string())?
        .map_err(|err| format!("start_map_poll failed: {err}"))?;

    let mut seen_pings: HashSet<String> = HashSet::new();

    loop {
        tokio::select! {
            _ = args.cancel.cancelled() => return Ok(()),
            _ = attempt_cancel.cancelled() => {
                return Err("ts2021 HTTP/2 connection closed".to_string());
            }
            next = tokio::time::timeout(MAP_WATCHDOG_TIMEOUT, poll.next_response()) => {
                match next {
                    Err(_) => return Err("map poll watchdog timeout (120s)".to_string()),
                    Ok(Err(err)) => return Err(format!("map poll stream error: {err}")),
                    Ok(Ok(None)) => return Err("map poll stream closed by control".to_string()),
                    Ok(Ok(Some(resp))) => {
                        if !resp.keep_alive {
                            *backoff = INITIAL_BACKOFF;
                            let _ = args.event_tx.try_send(ControlEvent::PhaseChanged {
                                phase: NodePhase::Running,
                                detail: None,
                            });
                        }
                        if let Some(ping) = resp.ping_request.as_ref() {
                            handle_ping_request(&client, ping, &mut seen_pings, &args.cancel).await;
                        }
                        if args
                            .cancel
                            .run_until_cancelled(
                                args.event_tx.send(ControlEvent::MapResponse(Box::new(resp))),
                            )
                            .await
                            .is_none_or(|res| res.is_err())
                        {
                            return Ok(());
                        }
                    }
                }
            }
            maybe_upd = args.update_rx.recv() => {
                let Some(first) = maybe_upd else {
                    return Ok(());
                };
                let mut network_changed = args.dynamic.apply(first);
                network_changed |= drain_pending_updates(&mut args.update_rx, &mut args.dynamic);

                let lite_req = build_map_request(
                    &args.config,
                    &args.node_state,
                    args.disco_pub,
                    &args.dynamic,
                    false,
                );
                let rpc_timeout = if network_changed {
                    NETWORK_CHANGE_RPC_TIMEOUT
                } else {
                    CONTROL_RPC_TIMEOUT
                };
                match args
                    .cancel
                    .run_until_cancelled(tokio::time::timeout(
                        rpc_timeout,
                        client.send_map_update(&lite_req),
                    ))
                    .await
                {
                    None => return Ok(()),
                    Some(Err(_)) if network_changed => {
                        *backoff = INITIAL_BACKOFF;
                        return Err("network changed; control map update timed out".to_string());
                    }
                    Some(Err(_)) => tracing::warn!("lite map update timed out"),
                    Some(Ok(Ok(()))) => {}
                    Some(Ok(Err(ControlError::NodeNotFound))) => {
                        return Err("control returned 404 on lite map update".to_string());
                    }
                    Some(Ok(Err(ControlError::H2(err)))) => {
                        if network_changed {
                            *backoff = INITIAL_BACKOFF;
                        }
                        return Err(format!("HTTP/2 error during lite map update: {err}"));
                    }
                    Some(Ok(Err(err))) if network_changed => {
                        *backoff = INITIAL_BACKOFF;
                        return Err(format!("network changed; control map update failed: {err}"));
                    }
                    Some(Ok(Err(err))) => {
                        tracing::warn!(%err, "lite map update failed");
                    }
                }
            }
        }
    }
}

async fn register_with_retry(
    args: &mut ControlLoopArgs,
    client: &Ts2021Client,
    nl_key: NlPublic,
) -> Result<(), String> {
    let mut old_node_key: Option<NodePublic> = None;

    for attempt in 0..2 {
        let req = build_register_request(
            &args.config,
            &args.node_state,
            &args.dynamic,
            nl_key,
            old_node_key,
        );
        let resp: RegisterResponse = args
            .cancel
            .run_until_cancelled(tokio::time::timeout(
                CONTROL_RPC_TIMEOUT,
                client.register(&req, old_node_key),
            ))
            .await
            .ok_or_else(|| "cancelled".to_string())?
            .map_err(|_| "register RPC timed out".to_string())?
            .map_err(|err| format!("register RPC failed: {err}"))?;

        if !resp.error.is_empty() {
            return Err(format!("control rejected registration: {}", resp.error));
        }

        if resp.node_key_expired && attempt == 0 {
            let prev_pub = args.node_state.node_private.public();
            let rotated = NodePrivate::generate();
            // Persist rotated identity BEFORE mutating live state or registering
            // the new key with the control server, so a disk/permission failure
            // cannot orphan the node key on disk from the server-side registration.
            if let Some(path) = &args.config.state_path {
                let mut candidate_state = args.node_state.clone();
                candidate_state.node_private = rotated.clone();
                persist_node_state(path, &candidate_state).map_err(|err| {
                    tracing::error!(
                        path = %path.display(),
                        %err,
                        "aborting node key rotation: failed to persist state_path"
                    );
                    format!(
                        "failed to persist rotated node key to {}: {err}",
                        path.display()
                    )
                })?;
            }
            args.node_state.node_private = rotated.clone();
            if let Ok(mut snap) = args.snapshot.write() {
                snap.self_node_key = rotated.public();
            }
            let _ = args
                .cancel
                .run_until_cancelled(args.event_tx.send(ControlEvent::NodeKeyRotated(rotated)))
                .await;
            old_node_key = Some(prev_pub);
            continue;
        }

        if resp.node_key_expired {
            return Err("node key expired even after rotation".to_string());
        }
        if !resp.auth_url.is_empty() {
            return Err(format!(
                "control requires interactive authentication: {}",
                resp.auth_url
            ));
        }
        if !resp.machine_authorized {
            tracing::warn!("tailscale node registered but machine approval is still pending");
        }
        return Ok(());
    }

    Err("registration retry limit exceeded".to_string())
}

async fn handle_ping_request(
    client: &Ts2021Client,
    ping: &PingRequest,
    seen: &mut HashSet<String>,
    cancel: &CancellationToken,
) {
    if !ping.types.is_empty() || !ping.url_is_noise || ping.url.is_empty() {
        return;
    }
    if seen.contains(&ping.url) {
        return;
    }
    if seen.len() >= MAX_SEEN_PING_URLS {
        seen.clear();
    }
    seen.insert(ping.url.clone());

    if let Some(Ok(Err(err))) = cancel
        .run_until_cancelled(tokio::time::timeout(
            CONTROL_RPC_TIMEOUT,
            client.ping_head(&ping.url),
        ))
        .await
    {
        tracing::debug!(url = %ping.url, %err, "control PingRequest HEAD failed");
    }
}

fn drain_pending_updates(
    rx: &mut mpsc::Receiver<ControlUpdate>,
    dynamic: &mut ControlDynamicState,
) -> bool {
    let mut network_changed = false;
    while let Ok(upd) = rx.try_recv() {
        network_changed |= dynamic.apply(upd);
    }
    network_changed
}

fn set_phase(snapshot: &RwLock<NodeSnapshot>, phase: NodePhase) {
    let mut guard = snapshot.write().unwrap_or_else(|e| e.into_inner());
    if guard.phase != NodePhase::Stopped {
        guard.phase = phase;
    }
}

fn set_degraded(snapshot: &RwLock<NodeSnapshot>, error: String) {
    let mut guard = snapshot.write().unwrap_or_else(|e| e.into_inner());
    if guard.phase != NodePhase::Stopped {
        guard.phase = NodePhase::Degraded;
        guard.last_error = Some(error);
    }
}
