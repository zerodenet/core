use std::collections::HashSet;

use crate::{parse_control_connect_url, ConfigError, ControlConnectConfig};

const RESERVED_CONTROL_HEADERS: &[&str] = &[
    "authorization",
    "x-zero-api-id",
    "x-zero-version",
    "x-zero-core-instance-id",
    "x-zero-source-id",
    "host",
    "connection",
    "upgrade",
    "sec-websocket-key",
    "sec-websocket-version",
    "sec-websocket-extensions",
    "sec-websocket-accept",
];

pub(super) fn validate_control_connect(
    connect: &ControlConnectConfig,
    route_target_tags: &HashSet<String>,
) -> Result<(), ConfigError> {
    if connect.urls.is_empty() {
        return Err(ConfigError::InvalidApi(
            "`api.control.connect.urls` must contain at least one controller URL".to_owned(),
        ));
    }

    let mut seen_urls = HashSet::with_capacity(connect.urls.len());
    for (index, raw_url) in connect.urls.iter().enumerate() {
        let parsed = parse_control_connect_url(raw_url).map_err(|reason| {
            ConfigError::InvalidApi(format!("`api.control.connect.urls[{index}]`: {reason}"))
        })?;
        if !seen_urls.insert(parsed.raw_url.clone()) {
            return Err(ConfigError::InvalidApi(format!(
                "`api.control.connect.urls` contains duplicate URL `{}`",
                parsed.raw_url
            )));
        }
        if !parsed.scheme.is_tls() && !parsed.is_loopback() && !connect.allow_insecure {
            return Err(ConfigError::InvalidApi(format!(
                "`api.control.connect.urls[{index}]`: plaintext `{}://` to non-loopback host `{}` requires `api.control.connect.allow_insecure: true`",
                parsed.scheme.as_str(),
                parsed.host
            )));
        }
    }

    if connect.api_key.is_some() && connect.api_key_env.is_some() {
        return Err(ConfigError::InvalidApi(
            "`api.control.connect` must not set both `api_key` and `api_key_env`".to_owned(),
        ));
    }
    if let Some(value) = &connect.api_key {
        validate_non_empty("api.control.connect.api_key", value)?;
    }
    if let Some(value) = &connect.api_key_env {
        validate_non_empty("api.control.connect.api_key_env", value)?;
    }
    if let Some(source_id) = &connect.source_id {
        validate_non_empty("api.control.connect.source_id", source_id)?;
    }

    for (name, value) in &connect.headers {
        validate_non_empty("api.control.connect.headers name", name)?;
        validate_non_empty("api.control.connect.headers value", value)?;
        if RESERVED_CONTROL_HEADERS
            .iter()
            .any(|reserved| name.trim().eq_ignore_ascii_case(reserved))
        {
            return Err(ConfigError::InvalidApi(format!(
                "`api.control.connect.headers` must not override reserved header `{name}`"
            )));
        }
    }

    if let Some(detour) = &connect.detour {
        validate_non_empty("api.control.connect.detour", detour)?;
        if !route_target_tags.contains(detour) {
            return Err(ConfigError::InvalidApi(format!(
                "`api.control.connect.detour` references undefined route target `{detour}`"
            )));
        }
    }

    if let Some(tls) = &connect.tls {
        if let Some(ca) = &tls.ca_cert_path {
            validate_non_empty("api.control.connect.tls.ca_cert_path", ca)?;
        }
        if let Some(server_name) = &tls.server_name {
            validate_non_empty("api.control.connect.tls.server_name", server_name)?;
        }
        match (&tls.client_cert_path, &tls.client_key_path) {
            (Some(cert), Some(key)) => {
                validate_non_empty("api.control.connect.tls.client_cert_path", cert)?;
                validate_non_empty("api.control.connect.tls.client_key_path", key)?;
            }
            (None, None) => {}
            _ => {
                return Err(ConfigError::InvalidApi(
                    "`api.control.connect.tls` must set both `client_cert_path` and `client_key_path` together"
                        .to_owned(),
                ));
            }
        }
    }

    if connect.heartbeat_interval_ms == 0 || connect.heartbeat_timeout_ms == 0 {
        return Err(ConfigError::InvalidApi(
            "`api.control.connect` heartbeat durations must be greater than zero".to_owned(),
        ));
    }
    if connect.connect_timeout_ms == 0 {
        return Err(ConfigError::InvalidApi(
            "`api.control.connect.connect_timeout_ms` must be greater than zero".to_owned(),
        ));
    }
    if connect.reconnect_initial_delay_ms == 0 || connect.reconnect_max_delay_ms == 0 {
        return Err(ConfigError::InvalidApi(
            "`api.control.connect` reconnect delays must be greater than zero".to_owned(),
        ));
    }
    if connect.reconnect_initial_delay_ms > connect.reconnect_max_delay_ms {
        return Err(ConfigError::InvalidApi(
            "`api.control.connect.reconnect_initial_delay_ms` must not exceed `reconnect_max_delay_ms`"
                .to_owned(),
        ));
    }
    if let Some(events) = &connect.auto_subscribe_events {
        let mut seen_events = HashSet::with_capacity(events.len());
        for (index, event_type) in events.iter().enumerate() {
            validate_non_empty("api.control.connect.auto_subscribe_events", event_type)?;
            if !zero_api::event_type::is_known(event_type) {
                return Err(ConfigError::InvalidApi(format!(
                    "`api.control.connect.auto_subscribe_events[{index}]`: unknown event type `{event_type}`"
                )));
            }
            if !seen_events.insert(event_type.as_str()) {
                return Err(ConfigError::InvalidApi(format!(
                    "`api.control.connect.auto_subscribe_events` contains duplicate event type `{event_type}`"
                )));
            }
        }
    }

    if let Some(permissions) = &connect.permissions {
        if permissions.is_empty() {
            return Err(ConfigError::InvalidApi(
                "`api.control.connect.permissions` must not be empty when specified".to_owned(),
            ));
        }
        let mut seen_perms = HashSet::with_capacity(permissions.len());
        for perm in permissions {
            if !seen_perms.insert(*perm) {
                return Err(ConfigError::InvalidApi(format!(
                    "`api.control.connect.permissions` contains duplicate permission `{perm:?}`"
                )));
            }
        }
        let has_bearer = connect.api_key.is_some() || connect.api_key_env.is_some();
        let has_mtls = connect
            .tls
            .as_ref()
            .is_some_and(|t| t.client_cert_path.is_some() && t.client_key_path.is_some());
        if permissions.contains(&zero_api::Permission::Admin) && !has_bearer && !has_mtls {
            return Err(ConfigError::InvalidApi(
                "`api.control.connect.permissions` cannot grant `admin` without bearer (`api_key`/`api_key_env`) or mTLS client authentication"
                    .to_owned(),
            ));
        }
    }

    Ok(())
}

fn validate_non_empty(field: &'static str, value: &str) -> Result<(), ConfigError> {
    if value.trim().is_empty() {
        return Err(ConfigError::InvalidApi(format!(
            "`{field}` must not be empty"
        )));
    }
    Ok(())
}
