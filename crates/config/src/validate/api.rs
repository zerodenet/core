use std::collections::HashSet;

use crate::{
    ConfigError, ControlApiConfig, ControlGrpcConfig, EventSinkConfig, ExhaustedDeliveryPolicy,
    OutboundGroupKind, OutboundProtocolConfig, RuntimeConfig,
};

use super::validate_tag;

pub(super) fn validate_api(
    config: &RuntimeConfig,
    route_target_tags: &HashSet<String>,
) -> Result<(), ConfigError> {
    let api = &config.api;
    for (field, value) in [
        (
            "max_worker_tasks",
            api.dispatcher.effective_max_worker_tasks(),
        ),
        (
            "max_open_originals",
            api.dispatcher.effective_max_open_originals(),
        ),
    ] {
        if value == 0 || value > usize::MAX >> 3 {
            return Err(ConfigError::InvalidApi(format!(
                "api.dispatcher.{field} must be a positive representable semaphore count"
            )));
        }
    }
    if !api.event_sinks.is_empty() || api.dead_letter_path.is_some() {
        let publisher = api
            .event_sinks
            .iter()
            .any(|sink| matches!(sink, EventSinkConfig::JsonLines { .. }));
        let minimum = api
            .event_sinks
            .len()
            .checked_add(2)
            .and_then(|n| n.checked_add(usize::from(publisher)))
            .ok_or_else(|| ConfigError::InvalidApi("dispatcher task layout overflow".into()))?;
        if api
            .dispatcher
            .max_worker_tasks
            .is_some_and(|limit| limit < minimum)
        {
            return Err(ConfigError::InvalidApi(format!(
                "api.dispatcher.max_worker_tasks must allow {minimum} actual receiver/source/initializer/publisher positions"
            )));
        }
    }
    if !api.event_sinks.is_empty() || api.dead_letter_path.is_some() {
        let files = api
            .event_sinks
            .iter()
            .filter(|sink| matches!(sink, EventSinkConfig::JsonLines { .. }))
            .count();
        let minimum = files
            .checked_mul(2)
            .and_then(|n| n.checked_add(2 * usize::from(api.dead_letter_path.is_some())))
            .and_then(|n| n.checked_add(6 * usize::from(api.outbox_path.is_some())))
            .ok_or_else(|| ConfigError::InvalidApi("dispatcher original layout overflow".into()))?;
        if api
            .dispatcher
            .max_open_originals
            .is_some_and(|limit| limit < minimum)
        {
            return Err(ConfigError::InvalidApi(format!(
                "api.dispatcher.max_open_originals must allow {minimum} actual configured providers and compaction position"
            )));
        }
    }
    if !(1..=256 * 1024 * 1024).contains(&api.dispatcher.max_in_memory_delivery_bytes) {
        return Err(ConfigError::InvalidApi(
            "api.dispatcher.max_in_memory_delivery_bytes must be between 1 and 268435456"
                .to_owned(),
        ));
    }
    if !(1..=256 * 1024 * 1024).contains(&api.dispatcher.source_queue_max_bytes) {
        return Err(ConfigError::InvalidApi(
            "api.dispatcher.source_queue_max_bytes must be between 1 and 268435456".to_owned(),
        ));
    }
    if !(1..=(u32::MAX >> 3) as usize).contains(&api.dispatcher.replay_batch_size) {
        return Err(ConfigError::InvalidApi(
            "api.dispatcher.replay_batch_size must be between 1 and 536870911".to_owned(),
        ));
    }
    if api.dispatcher.max_in_memory_deliveries == 0 && api.outbox_path.is_none() {
        return Err(ConfigError::InvalidApi(
            "api.dispatcher.max_in_memory_deliveries=0 requires api.outbox_path".to_owned(),
        ));
    }
    if api.dispatcher.max_retry_attempts == 0
        || api.dispatcher.retry_initial_delay_ms == 0
        || api.dispatcher.retry_max_delay_ms == 0
        || api.dispatcher.webhook_timeout_ms == 0
    {
        return Err(ConfigError::InvalidApi(
            "api.dispatcher retry and timeout values must be greater than zero".to_owned(),
        ));
    }
    if api.dispatcher.retry_initial_delay_ms > api.dispatcher.retry_max_delay_ms {
        return Err(ConfigError::InvalidApi(
            "api.dispatcher.retry_initial_delay_ms must not exceed retry_max_delay_ms".to_owned(),
        ));
    }
    if api.dispatcher.outbox_min_free_bytes == 0 {
        return Err(ConfigError::InvalidApi(
            "api.dispatcher.outbox_min_free_bytes must be greater than zero".to_owned(),
        ));
    }
    if !(1..=50).contains(&api.dispatcher.outbox_min_free_percent) {
        return Err(ConfigError::InvalidApi(
            "api.dispatcher.outbox_min_free_percent must be between 1 and 50".to_owned(),
        ));
    }
    if api.dispatcher.exhausted_delivery_policy == ExhaustedDeliveryPolicy::DeadLetter
        && api.dead_letter_path.is_none()
    {
        return Err(ConfigError::InvalidApi(
            "api.dispatcher exhausted_delivery_policy `dead_letter` requires api.dead_letter_path"
                .to_owned(),
        ));
    }
    let mut sink_tags = HashSet::new();
    for sink in &api.event_sinks {
        validate_tag("api event sink", sink.tag(), &mut sink_tags)?;
        validate_event_sink_events(sink.tag(), sink.events())?;
        if let Some(source_id) = sink.source_id() {
            validate_optional_non_empty("event sink source_id", source_id)?;
        }

        match sink {
            EventSinkConfig::JsonLines {
                path,
                max_bytes,
                max_files,
                ..
            } => {
                if path.trim().is_empty() {
                    return Err(ConfigError::InvalidApi(
                        "`jsonl` event sink requires a non-empty `path`".to_owned(),
                    ));
                }
                if matches!(max_bytes, Some(0)) {
                    return Err(ConfigError::InvalidApi(
                        "`jsonl` event sink `max_bytes` must be greater than zero".to_owned(),
                    ));
                }
                if matches!(max_files, Some(0)) {
                    return Err(ConfigError::InvalidApi(
                        "`jsonl` event sink `max_files` must be greater than zero".to_owned(),
                    ));
                }
                if max_files.is_some() && max_bytes.is_none() {
                    return Err(ConfigError::InvalidApi(
                        "`jsonl` event sink `max_files` requires `max_bytes`".to_owned(),
                    ));
                }
            }
            EventSinkConfig::Webhook {
                tag,
                url,
                headers,
                allow_insecure,
                detour,
                fallback_direct,
                ..
            } => {
                validate_webhook_url(url, *allow_insecure)?;
                for (name, value) in headers {
                    validate_optional_non_empty("webhook header name", name)?;
                    validate_optional_non_empty("webhook header value", value)?;
                }
                validate_webhook_detour(tag, detour.as_deref(), *fallback_direct, config)?;
            }
        }
    }

    if let Some(path) = &api.dead_letter_path {
        validate_optional_non_empty("dead_letter_path", path)?;
    }
    if let Some(path) = &api.outbox_path {
        validate_optional_non_empty("outbox_path", path)?;
    }

    validate_control_api(&api.control, route_target_tags)
}

fn validate_event_sink_events(tag: &str, events: &[String]) -> Result<(), ConfigError> {
    let mut seen = HashSet::new();
    for event in events {
        if event.trim().is_empty() {
            return Err(ConfigError::InvalidApi(format!(
                "event sink `{tag}` contains an empty event type"
            )));
        }

        if !zero_api::event_type::is_known(event) {
            return Err(ConfigError::InvalidApi(format!(
                "event sink `{tag}` references unknown event type `{event}`"
            )));
        }

        if !seen.insert(event.as_str()) {
            return Err(ConfigError::InvalidApi(format!(
                "event sink `{tag}` contains duplicate event type `{event}`"
            )));
        }
    }
    Ok(())
}

fn validate_webhook_url(url: &str, allow_insecure: bool) -> Result<(), ConfigError> {
    if url.trim().is_empty() {
        return Err(ConfigError::InvalidApi(
            "`webhook` event sink requires a non-empty `url`".to_owned(),
        ));
    }

    if url.starts_with("https://") {
        return Ok(());
    }

    if url.starts_with("http://") {
        if allow_insecure {
            return Ok(());
        }

        return Err(ConfigError::InvalidApi(
            "`http://` webhook urls require `allow_insecure: true`".to_owned(),
        ));
    }

    Err(ConfigError::InvalidApi(
        "`webhook` event sink `url` must start with `https://` or `http://`".to_owned(),
    ))
}

fn validate_webhook_detour(
    sink_tag: &str,
    detour: Option<&str>,
    fallback_direct: bool,
    config: &RuntimeConfig,
) -> Result<(), ConfigError> {
    let Some(target) = detour else {
        if fallback_direct {
            return Err(ConfigError::InvalidApi(format!(
                "webhook event sink `{sink_tag}` cannot enable `fallback_direct` without `detour`"
            )));
        }
        return Ok(());
    };

    if target.trim().is_empty() {
        return Err(ConfigError::InvalidApi(format!(
            "webhook event sink `{sink_tag}` `detour` must not be empty"
        )));
    }

    let mut visited = HashSet::new();
    let mut stack = Vec::new();
    validate_webhook_tcp_target(
        sink_tag,
        target,
        WebhookDetourContext::Any,
        config,
        &mut visited,
        &mut stack,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum WebhookDetourContext {
    Any,
    InsideRelayFirst,
    InsideRelayNonFirst,
    InsideCandidatePool,
}

fn validate_webhook_tcp_target<'a>(
    sink_tag: &str,
    target: &'a str,
    context: WebhookDetourContext,
    config: &'a RuntimeConfig,
    visited: &mut HashSet<(&'a str, WebhookDetourContext)>,
    stack: &mut Vec<&'a str>,
) -> Result<(), ConfigError> {
    if visited.contains(&(target, context)) {
        return Ok(());
    }

    if let Some(index) = stack.iter().position(|current| *current == target) {
        let mut cycle = stack[index..].to_vec();
        cycle.push(target);
        return Err(ConfigError::InvalidApi(format!(
            "webhook event sink `{sink_tag}` detour contains a reference cycle: {}",
            cycle.join(" -> ")
        )));
    }

    if let Some(endpoint) = config
        .endpoints
        .iter()
        .find(|endpoint| endpoint.tag == target)
    {
        if !endpoint.enabled {
            return Err(ConfigError::InvalidApi(format!(
                "webhook event sink `{sink_tag}` detour references disabled endpoint `{target}`"
            )));
        }
        if !endpoint.directions.outbound {
            return Err(ConfigError::InvalidApi(format!(
                "webhook event sink `{sink_tag}` detour target `{target}` cannot provide TCP because endpoint `{target}` disables outbound direction"
            )));
        }
        visited.insert((target, context));
        return Ok(());
    }

    if let Some(outbound) = config
        .outbounds
        .iter()
        .find(|outbound| outbound.tag == target)
    {
        validate_webhook_outbound_tcp(sink_tag, &outbound.tag, &outbound.protocol, context)?;
        visited.insert((target, context));
        return Ok(());
    }

    if let Some(group) = config
        .outbound_groups
        .iter()
        .find(|group| group.tag == target)
    {
        match (context, &group.group) {
            (
                WebhookDetourContext::InsideRelayFirst | WebhookDetourContext::InsideRelayNonFirst,
                OutboundGroupKind::Fallback { .. },
            ) => {
                return Err(ConfigError::InvalidApi(format!(
                    "webhook event sink `{sink_tag}` detour cannot execute `fallback` group `{target}` inside a `relay` chain"
                )));
            }
            (
                WebhookDetourContext::InsideRelayFirst | WebhookDetourContext::InsideRelayNonFirst,
                OutboundGroupKind::LoadBalance { .. },
            ) => {
                return Err(ConfigError::InvalidApi(format!(
                    "webhook event sink `{sink_tag}` detour cannot execute `load_balance` group `{target}` inside a `relay` chain"
                )));
            }
            (WebhookDetourContext::InsideCandidatePool, OutboundGroupKind::Relay { .. }) => {
                return Err(ConfigError::InvalidApi(format!(
                    "webhook event sink `{sink_tag}` detour cannot execute `relay` group `{target}` inside a `fallback` or `load_balance` group"
                )));
            }
            (_, OutboundGroupKind::Relay { proxies }) => {
                let first_context = match context {
                    WebhookDetourContext::InsideRelayNonFirst => {
                        WebhookDetourContext::InsideRelayNonFirst
                    }
                    WebhookDetourContext::Any | WebhookDetourContext::InsideRelayFirst => {
                        WebhookDetourContext::InsideRelayFirst
                    }
                    WebhookDetourContext::InsideCandidatePool => unreachable!(),
                };
                stack.push(target);
                for (index, member) in proxies.iter().enumerate() {
                    let member_context = if index == 0 {
                        first_context
                    } else {
                        WebhookDetourContext::InsideRelayNonFirst
                    };
                    validate_webhook_tcp_target(
                        sink_tag,
                        member.as_str(),
                        member_context,
                        config,
                        visited,
                        stack,
                    )?;
                }
                stack.pop();
            }
            (_, OutboundGroupKind::Fallback { .. } | OutboundGroupKind::LoadBalance { .. }) => {
                stack.push(target);
                for member in group.group.members() {
                    validate_webhook_tcp_target(
                        sink_tag,
                        member.as_str(),
                        WebhookDetourContext::InsideCandidatePool,
                        config,
                        visited,
                        stack,
                    )?;
                }
                stack.pop();
            }
            (_, OutboundGroupKind::Selector { .. } | OutboundGroupKind::UrlTest { .. }) => {
                stack.push(target);
                for member in group.group.members() {
                    validate_webhook_tcp_target(
                        sink_tag,
                        member.as_str(),
                        context,
                        config,
                        visited,
                        stack,
                    )?;
                }
                stack.pop();
            }
        }
        visited.insert((target, context));
        return Ok(());
    }

    Err(ConfigError::InvalidApi(format!(
        "webhook event sink `{sink_tag}` `detour` references undefined route target `{target}`"
    )))
}

fn validate_webhook_outbound_tcp(
    sink_tag: &str,
    outbound_tag: &str,
    protocol: &OutboundProtocolConfig,
    context: WebhookDetourContext,
) -> Result<(), ConfigError> {
    match protocol {
        OutboundProtocolConfig::Direct
            if context == WebhookDetourContext::InsideRelayNonFirst =>
        {
            Err(ConfigError::InvalidApi(format!(
                "webhook event sink `{sink_tag}` detour cannot use `direct` outbound `{outbound_tag}` as a non-first hop inside a `relay` chain"
            )))
        }
        OutboundProtocolConfig::Block => Err(ConfigError::InvalidApi(format!(
            "webhook event sink `{sink_tag}` detour target `{outbound_tag}` cannot provide TCP (`block` outbound)"
        ))),
        OutboundProtocolConfig::Masque {
            mode: Some(mode), ..
        } if ::masque::validation::parse_mode(mode)
            .is_ok_and(|parsed| !parsed.supports_ip()) =>
        {
            Err(ConfigError::InvalidApi(format!(
                "webhook event sink `{sink_tag}` detour target `{outbound_tag}` cannot provide TCP (MASQUE `{mode}` mode is UDP-only)"
            )))
        }
        _ => Ok(()),
    }
}

fn validate_control_api(
    control: &ControlApiConfig,
    route_target_tags: &HashSet<String>,
) -> Result<(), ConfigError> {
    if let Some(connect) = &control.connect {
        super::api_connect::validate_control_connect(connect, route_target_tags)?;
    }

    let has_control_fields = control.listen.is_some()
        || control.api_key.is_some()
        || control.api_key_env.is_some()
        || control.grpc.is_some();
    if !control.enabled {
        if has_control_fields {
            return Err(ConfigError::InvalidApi(
                "`api.control` fields require `enabled: true`".to_owned(),
            ));
        }

        return Ok(());
    }

    if control.listen.is_none() {
        return Err(ConfigError::InvalidApi(
            "`api.control.enabled` requires `listen`".to_owned(),
        ));
    }

    validate_api_key_fields("api control", &control.api_key, &control.api_key_env)?;
    match &control.grpc {
        Some(grpc) => validate_control_grpc(control, grpc),
        None => Ok(()),
    }
}

fn validate_control_grpc(
    control: &ControlApiConfig,
    grpc: &ControlGrpcConfig,
) -> Result<(), ConfigError> {
    let has_mtls = grpc
        .tls
        .as_ref()
        .and_then(|tls| tls.client_ca_cert_path.as_ref())
        .is_some();

    if let Some(tls) = &grpc.tls {
        validate_optional_non_empty("api.control.grpc.tls.cert_path", &tls.cert_path)?;
        validate_optional_non_empty("api.control.grpc.tls.key_path", &tls.key_path)?;
        if let Some(path) = &tls.client_ca_cert_path {
            validate_optional_non_empty("api.control.grpc.tls.client_ca_cert_path", path)?;
        }
        if grpc.allow_insecure_remote {
            return Err(ConfigError::InvalidApi(
                "`api.control.grpc.allow_insecure_remote` must be false when native TLS is configured"
                    .to_owned(),
            ));
        }
    }

    let listen = control
        .listen
        .as_ref()
        .expect("control listen was validated before gRPC policy");
    let listen_ip = zero_core::address::parse_ip_literal(&listen.address)
        .ok_or_else(|| {
            ConfigError::InvalidApi("`api.control.listen.address` must be an IP address".to_owned())
        })?
        .to_canonical();
    if grpc.tls.is_none() && !listen_ip.is_loopback() && !grpc.allow_insecure_remote {
        return Err(ConfigError::InvalidApi(
            "plaintext gRPC on a non-loopback control listener requires `api.control.grpc.allow_insecure_remote: true` or native TLS"
                .to_owned(),
        ));
    }
    if !grpc.bearer_auth && !listen_ip.is_loopback() && !has_mtls {
        return Err(ConfigError::InvalidApi(
            "remote gRPC without bearer authentication requires mTLS client authentication"
                .to_owned(),
        ));
    }

    Ok(())
}

fn validate_api_key_fields(
    scope: &'static str,
    api_key: &Option<String>,
    api_key_env: &Option<String>,
) -> Result<(), ConfigError> {
    if api_key.is_none() && api_key_env.is_none() {
        return Err(ConfigError::InvalidApi(format!(
            "`{scope}` requires `api_key` or `api_key_env`"
        )));
    }

    if api_key.is_some() && api_key_env.is_some() {
        return Err(ConfigError::InvalidApi(format!(
            "`{scope}` must not set both `api_key` and `api_key_env`"
        )));
    }

    if let Some(value) = api_key {
        validate_optional_non_empty("api_key", value)?;
    }
    if let Some(value) = api_key_env {
        validate_optional_non_empty("api_key_env", value)?;
    }

    Ok(())
}

fn validate_optional_non_empty(field: &'static str, value: &str) -> Result<(), ConfigError> {
    if value.trim().is_empty() {
        return Err(ConfigError::InvalidApi(format!(
            "`{field}` must not be empty"
        )));
    }

    Ok(())
}
