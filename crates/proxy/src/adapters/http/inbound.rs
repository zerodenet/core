pub(crate) fn component_options(
    inbound: &zero_config::InboundConfig,
) -> Result<http::component::InboundOptions, zero_config::ConfigError> {
    use std::num::NonZeroUsize;
    use zero_config::InboundProtocolConfig::{HttpConnect, HttpConnectAuthenticated};
    let basic_token = match &inbound.protocol {
        HttpConnect => None,
        HttpConnectAuthenticated { basic_token } => Some(basic_token.0.as_str()),
        _ => {
            return Err(zero_config::ConfigError::InvalidInbound(
                "HTTP factory received another protocol".into(),
            ));
        }
    };
    let address = zero_core::address::socket_addr(&inbound.listen.address, inbound.listen.port);
    http::component::InboundOptions::with_basic_token(
        zero_core::request::Destination::new(
            match address.map(|address| address.ip()) {
                Some(std::net::IpAddr::V4(ip)) => zero_core::Address::Ipv4(ip.octets()),
                Some(std::net::IpAddr::V6(ip)) => zero_core::Address::Ipv6(ip.octets()),
                None => zero_core::Address::Domain(inbound.listen.address.clone()),
            },
            inbound.listen.port,
        ),
        zero_platform_tokio::contract::component::AcceptedTcpLimits {
            max_sockets: NonZeroUsize::new(4096).unwrap(),
            max_tasks_per_socket: NonZeroUsize::new(1).unwrap(),
            max_resources_per_socket: 0,
        },
        NonZeroUsize::new(50).unwrap(),
        basic_token,
    )
    .map_err(|source| zero_config::ConfigError::InvalidInbound(source.to_string()))
}

pub(crate) fn component_options_in_runtime(
    inbound: &zero_config::InboundConfig,
    runtime: &zero_config::RuntimeOptionsConfig,
) -> Result<http::component::InboundOptions, zero_config::ConfigError> {
    let options = component_options(inbound)?;
    let limits = crate::adapters::source_budgets::limits(runtime, options.source_limits());
    options
        .with_inbound_source_limits(limits)
        .and_then(|options| {
            options.with_inbound_work_limits(
                std::num::NonZeroUsize::new(runtime.effective_inbound_max_tasks_per_carrier(1))
                    .unwrap(),
                runtime.effective_inbound_max_resources_per_carrier(0),
            )
        })
        .map_err(|source| zero_config::ConfigError::InvalidInbound(source.to_string()))
}
