use crate::validation::PluginConfig;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use tokio::process::Child;

pub(super) fn loopback(host: &str) -> IpAddr {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(_)) => Ipv6Addr::LOCALHOST.into(),
        _ => Ipv4Addr::LOCALHOST.into(),
    }
}
pub(crate) fn request(
    config: &PluginConfig,
    remote: (&str, u16),
    local: SocketAddr,
    server: bool,
) -> zero_platform_tokio::contract::component::ProcessRequest {
    use std::ffi::OsString;
    use zero_platform_tokio::contract::component::ProcessRequest;
    let mut request = ProcessRequest::new(&config.command);
    if config.command == "obfsproxy" {
        let remote = if remote.0.contains(':') {
            format!("[{}]:{}", remote.0, remote.1)
        } else {
            format!("{}:{}", remote.0, remote.1)
        };
        let data_dir = std::env::temp_dir().join(format!("zero-obfsproxy-{}", local.port()));
        request
            .arguments
            .extend([OsString::from("--data-dir"), data_dir.into_os_string()]);
        if let Some(options) = &config.options {
            request
                .arguments
                .extend(options.split(' ').map(OsString::from));
        }
        if server {
            request.arguments.extend([
                "--dest".into(),
                local.to_string().into(),
                "server".into(),
                remote.into(),
            ]);
        } else {
            request.arguments.extend([
                "--dest".into(),
                remote.into(),
                "client".into(),
                local.to_string().into(),
            ]);
        }
        request
            .arguments
            .extend(config.args.iter().map(OsString::from));
        return request;
    }
    request
        .arguments
        .extend(config.args.iter().map(OsString::from));
    for (name, value) in [
        ("SS_REMOTE_HOST", remote.0.to_owned()),
        ("SS_REMOTE_PORT", remote.1.to_string()),
        ("SS_LOCAL_HOST", local.ip().to_string()),
        ("SS_LOCAL_PORT", local.port().to_string()),
    ] {
        request.environment.insert(name.into(), Some(value.into()));
    }
    request.environment.insert(
        "SS_PLUGIN_OPTIONS".into(),
        config.options.as_ref().map(OsString::from),
    );
    request
}
pub(crate) fn ensure_supported() -> io::Result<()> {
    #[cfg(target_os = "android")]
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "shadowsocks external plugin subprocesses are unsupported on Android",
        ));
    }
    #[cfg(not(target_os = "android"))]
    Ok(())
}
pub(super) fn spawn_request(
    request: zero_platform_tokio::contract::component::ProcessRequest,
) -> io::Result<Child> {
    ensure_supported()?;
    request.command().spawn()
}
pub(super) async fn ready_with_probe<Status, Probe, Pending>(
    mut status: Status,
    endpoint: SocketAddr,
    tcp: bool,
    mut probe: Probe,
) -> io::Result<()>
where
    Status: FnMut() -> io::Result<Option<std::process::ExitStatus>>,
    Probe: FnMut() -> Pending,
    Pending: std::future::Future<Output = io::Result<tokio::net::TcpStream>>,
{
    let deadline = tokio::time::Instant::now() + super::STARTUP_TIMEOUT;
    loop {
        if status()?.is_some() {
            return Err(io::Error::other("shadowsocks plugin exited during startup"));
        }
        // Retain the same pending connect future while observing the actual
        // Child. A dead plugin must not wait for the TCP deadline (or become
        // ready through a later, unrelated use of the released endpoint).
        let tcp_ready = if tcp {
            let connecting = tokio::time::timeout_at(deadline, probe());
            tokio::pin!(connecting);
            let connected = loop {
                tokio::select! {
                    biased;
                    result = &mut connecting => break result,
                    _ = tokio::time::sleep(Duration::from_millis(10)) => {
                        if status()?.is_some() {
                            return Err(io::Error::other("shadowsocks plugin exited during startup"));
                        }
                    }
                }
            };
            connected.is_ok_and(|value| {
                value.is_ok_and(|stream| match (stream.local_addr(), stream.peer_addr()) {
                    (Ok(local), Ok(peer)) if local != peer && peer == endpoint => true,
                    (Ok(local), Ok(peer)) => {
                        tracing::debug!(%local, %peer, %endpoint, "plugin startup probe reached an unexpected socket");
                        false
                    }
                    _ => false,
                })
            })
        } else {
            true
        };
        // SIP003u has no UDP readiness handshake. Match the reference: only TCP
        // readiness is probed. Binding the child's UDP endpoint to test readiness
        // would race its own bind and can make a healthy plugin fail to start.
        if tcp_ready {
            if status()?.is_some() {
                return Err(io::Error::other("shadowsocks plugin exited during startup"));
            }
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "shadowsocks plugin startup timed out",
            ));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[cfg(all(test, unix))]
#[path = "../../../tests/plugin/process.rs"]
mod tests;
