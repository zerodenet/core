//! Control-plane dialing, request builders, and atomic state persistence helpers.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::RngCore;
use zero_platform_tokio::contract::CancellationToken;

use crate::control::fetch_control_key_at;
use crate::http1::PrefixedStream;
use crate::key::{DiscoPublic, MachinePrivate, MachinePublic, NlPublic, NodePublic};
use crate::noise::{NoiseInitiator, NoiseStream};
use crate::state::NodeState;
use crate::tailcfg::{Hostinfo, MapRequest, NetInfo, RegisterAuth, RegisterRequest};
use crate::CAPABILITY_VERSION;

use super::control_loop::ControlDynamicState;
use super::transport::{BoxNodeStream, NodeTransport};
use super::NodeConfig;

pub(crate) const CONTROL_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const IPN_VERSION: &str = "1.106.4-zero";
const PORT80_HEADSTART: Duration = Duration::from_millis(500);

pub(crate) async fn fetch_key_with_timeout(
    config: &NodeConfig,
    transport: &dyn NodeTransport,
    cancel: &CancellationToken,
) -> Result<MachinePublic, String> {
    let host = config.control_url.host.as_str();
    let port = config.control_url.effective_port();
    let authority = config.control_url.authority();
    let base_path = config.control_url.base_path.as_str();

    let fut = async {
        let mut stream = if config.control_url.scheme_https {
            transport.dial_tls(host, port, host, true, None).await
        } else {
            transport.dial_tcp(host, port).await
        }
        .map_err(|err| format!("dial control key endpoint {host}:{port} failed: {err}"))?;

        fetch_control_key_at(&mut stream, &authority, base_path, CAPABILITY_VERSION)
            .await
            .map_err(|err| format!("fetch control key failed: {err}"))
    };

    cancel
        .run_until_cancelled(tokio::time::timeout(CONTROL_DIAL_TIMEOUT, fut))
        .await
        .ok_or_else(|| "cancelled".to_string())?
        .map_err(|_| "fetch control key timed out".to_string())?
}

pub(crate) async fn connect_ts2021_with_timeout(
    config: &NodeConfig,
    machine_priv: &MachinePrivate,
    control_pub: MachinePublic,
    transport: &dyn NodeTransport,
    cancel: &CancellationToken,
) -> Result<NoiseStream<PrefixedStream<BoxNodeStream>>, String> {
    let host = config.control_url.host.as_str();
    let authority = config.control_url.authority();
    let base_path = config.control_url.base_path.as_str();
    let use_default_race = config.control_url.scheme_https && config.control_url.port.is_none();

    let fut = async {
        if use_default_race {
            connect_ts2021_default_ports(
                host,
                &authority,
                base_path,
                machine_priv,
                control_pub,
                transport,
            )
            .await
        } else {
            connect_ts2021_once(
                host,
                config.control_url.effective_port(),
                config.control_url.scheme_https,
                &authority,
                base_path,
                machine_priv,
                control_pub,
                transport,
            )
            .await
        }
    };

    cancel
        .run_until_cancelled(tokio::time::timeout(CONTROL_DIAL_TIMEOUT, fut))
        .await
        .ok_or_else(|| "cancelled".to_string())?
        .map_err(|_| "ts2021 Noise dial timed out".to_string())?
}

async fn connect_ts2021_default_ports(
    host: &str,
    authority: &str,
    base_path: &str,
    machine_priv: &MachinePrivate,
    control_pub: MachinePublic,
    transport: &dyn NodeTransport,
) -> Result<NoiseStream<PrefixedStream<BoxNodeStream>>, String> {
    let http80 = connect_ts2021_once(
        host,
        80,
        false,
        authority,
        base_path,
        machine_priv,
        control_pub,
        transport,
    );
    tokio::pin!(http80);

    let headstart = tokio::time::sleep(PORT80_HEADSTART);
    tokio::pin!(headstart);

    let mut http80_err: Option<String> = None;
    tokio::select! {
        res = &mut http80 => match res {
            Ok(stream) => return Ok(stream),
            Err(err) => http80_err = Some(err),
        },
        _ = &mut headstart => {}
    }

    if let Some(err80) = http80_err {
        return connect_ts2021_once(
            host,
            443,
            true,
            authority,
            base_path,
            machine_priv,
            control_pub,
            transport,
        )
        .await
        .map_err(|err443| format!("port 80 failed ({err80}); port 443 failed ({err443})"));
    }

    let https443 = connect_ts2021_once(
        host,
        443,
        true,
        authority,
        base_path,
        machine_priv,
        control_pub,
        transport,
    );
    tokio::pin!(https443);

    tokio::select! {
        res80 = &mut http80 => match res80 {
            Ok(stream) => Ok(stream),
            Err(err80) => https443.await.map_err(|err443| {
                format!("port 80 failed ({err80}); port 443 failed ({err443})")
            }),
        },
        res443 = &mut https443 => match res443 {
            Ok(stream) => Ok(stream),
            Err(err443) => http80.await.map_err(|err80| {
                format!("port 80 failed ({err80}); port 443 failed ({err443})")
            }),
        },
    }
}

#[allow(clippy::too_many_arguments)]
async fn connect_ts2021_once(
    host: &str,
    port: u16,
    use_tls: bool,
    authority: &str,
    base_path: &str,
    machine_priv: &MachinePrivate,
    control_pub: MachinePublic,
    transport: &dyn NodeTransport,
) -> Result<NoiseStream<PrefixedStream<BoxNodeStream>>, String> {
    let stream = if use_tls {
        // Security comes from Noise IK; TLS certificate validation is skipped per spec 1.2.
        transport.dial_tls(host, port, host, false, None).await
    } else {
        transport.dial_tcp(host, port).await
    }
    .map_err(|err| format!("dial ts2021 {host}:{port} failed: {err}"))?;

    let (noise_stream, _early) = NoiseInitiator::upgrade_and_handshake_at(
        stream,
        authority,
        base_path,
        CAPABILITY_VERSION,
        machine_priv,
        control_pub,
    )
    .await
    .map_err(|err| format!("ts2021 Noise upgrade on {host}:{port} failed: {err}"))?;

    Ok(noise_stream)
}

pub(crate) fn build_hostinfo(
    config: &NodeConfig,
    node_state: &NodeState,
    dynamic: &ControlDynamicState,
) -> Hostinfo {
    let mut routable_ips: Vec<String> = config
        .advertise_routes
        .iter()
        .map(|p| p.canonical().to_string())
        .collect();
    if config.advertise_exit_node {
        for exit_cidr in ["0.0.0.0/0", "::/0"] {
            if !routable_ips.iter().any(|existing| existing == exit_cidr) {
                routable_ips.push(exit_cidr.to_string());
            }
        }
    }

    Hostinfo {
        ipn_version: IPN_VERSION.to_string(),
        backend_log_id: node_state.backend_log_id.clone(),
        os: std::env::consts::OS.to_string(),
        hostname: config.hostname.clone(),
        package: "tsnet".to_string(),
        userspace: true,
        net_info: Some(NetInfo {
            preferred_derp: dynamic.home_derp,
            working_udp: dynamic.working_udp,
            working_ipv6: dynamic.working_ipv6,
            mapping_varies_by_dest_ip: dynamic.mapping_varies_by_dest_ip,
            upnp: dynamic.upnp,
            pmp: dynamic.pmp,
            pcp: dynamic.pcp,
            derp_latency: dynamic.derp_latency.clone(),
        }),
        routable_ips,
        exit_node_id: dynamic.exit_node_id.clone(),
        ..Default::default()
    }
}

pub(crate) fn build_register_request(
    config: &NodeConfig,
    node_state: &NodeState,
    dynamic: &ControlDynamicState,
    nl_key: NlPublic,
    old_node_key: Option<NodePublic>,
) -> RegisterRequest {
    RegisterRequest {
        version: CAPABILITY_VERSION,
        node_key: node_state.node_private.public(),
        old_node_key,
        nl_key,
        auth: config
            .auth_key
            .as_ref()
            .filter(|key| !key.is_empty())
            .map(|key| RegisterAuth {
                auth_key: key.clone(),
            }),
        hostinfo: Some(build_hostinfo(config, node_state, dynamic)),
        ephemeral: config.ephemeral,
        timestamp: Some(utc_now_rfc3339()),
        ..Default::default()
    }
}

pub(crate) fn build_map_request(
    config: &NodeConfig,
    node_state: &NodeState,
    disco_pub: DiscoPublic,
    dynamic: &ControlDynamicState,
    stream: bool,
) -> MapRequest {
    MapRequest {
        version: CAPABILITY_VERSION,
        compress: if stream {
            "zstd".to_string()
        } else {
            String::new()
        },
        keep_alive: stream,
        node_key: node_state.node_private.public(),
        disco_key: disco_pub,
        stream,
        omit_peers: !stream,
        hostinfo: Some(build_hostinfo(config, node_state, dynamic)),
        endpoints: dynamic.endpoints.clone(),
        endpoint_types: dynamic.endpoint_types.clone(),
    }
}

pub(crate) fn persist_node_state(path: &Path, state: &NodeState) -> io::Result<()> {
    let bytes = state
        .to_json_bytes()
        .map_err(|err| io::Error::other(err.to_string()))?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let tmp = temp_state_path(path);
    let write_res = (|| -> io::Result<()> {
        let mut file = open_restricted_temp(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

fn temp_state_path(path: &Path) -> PathBuf {
    let mut suffix = [0u8; 8];
    rand::rng().fill_bytes(&mut suffix);
    let pid = std::process::id();
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("tailscale-state");
    let tmp_name = format!(".{name}.{pid}.{}.tmp", hex::encode(suffix));
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    }
}

#[cfg(unix)]
fn open_restricted_temp(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn open_restricted_temp(path: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

fn utc_now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}
