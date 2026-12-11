mod tls;
use std::collections::HashSet;
pub(super) use tls::validate_ech_name;

use crate::{
    AnytlsUserConfig, ConfigError, Hysteria2UserConfig, InboundProtocolConfig,
    InboundRealityConfig, MasqueUserConfig, MieruUserConfig, OutboundProtocolConfig, RealityConfig,
    ShadowsocksUserConfig, ShadowtlsUserConfig, Socks5UserConfig, TailscaleSecret,
    TrojanUserConfig, TuicUserConfig, VlessUserConfig, VmessUserConfig, WireguardSecret,
};

pub(super) fn validate_inbound_protocol(
    protocol: &InboundProtocolConfig,
) -> Result<(), ConfigError> {
    tls::inbound(protocol)?;
    match protocol {
        InboundProtocolConfig::Socks5 { users } => validate_socks5_users("socks5 inbound", users),
        InboundProtocolConfig::Mixed { socks5_users } => {
            validate_socks5_users("mixed inbound socks5", socks5_users)
        }
        InboundProtocolConfig::HttpConnect => Ok(()),
        InboundProtocolConfig::HttpConnectAuthenticated { basic_token } => {
            http::validation::validate_basic_token(&basic_token.0)
                .map_err(|source| ConfigError::InvalidInbound(source.into()))
        }
        InboundProtocolConfig::Wireguard {
            private_key,
            addresses,
            mtu,
            peers,
        } => {
            let allowed_ips = peers
                .iter()
                .map(|peer| {
                    peer.allowed_ips
                        .iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>();
            let peers = peers
                .iter()
                .zip(&allowed_ips)
                .map(
                    |(peer, allowed_ips)| wireguard::validation::InboundPeerInput {
                        public_key: &peer.public_key,
                        pre_shared_key: peer.pre_shared_key.as_ref().map(WireguardSecret::as_str),
                        allowed_ips,
                        keepalive_secs: peer.keepalive_secs,
                        reserved: &peer.reserved,
                    },
                )
                .collect::<Vec<_>>();
            wireguard::validation::validate_inbound(wireguard::validation::InboundInput {
                private_key: private_key.as_str(),
                addresses: &addresses.iter().map(String::as_str).collect::<Vec<_>>(),
                mtu: *mtu,
                peers: &peers,
            })
            .map_err(|error| ConfigError::InvalidInbound(format!("`wireguard` inbound {error}")))?;
            Ok(())
        }
        InboundProtocolConfig::Vless {
            final_mask,
            mkcp,
            hysteria,
            decryption,
            users,
            mux_response_backlog_frames,
            mux_response_backlog_bytes,
            tls,
            reality,
            ws,
            grpc,
            h2,
            http_upgrade,
            fallback,
            quic,
            split_http,
        } => {
            if final_mask.as_ref().is_some_and(|mask| !mask.udp.is_empty())
                && mkcp.is_none()
                && quic.is_none()
            {
                return Err(ConfigError::InvalidInbound(
                    "UDP FinalMask requires a UDP carrier".to_owned(),
                ));
            }
            if final_mask.as_ref().is_some_and(|mask| !mask.tcp.is_empty())
                && (mkcp.is_some() || quic.is_some())
            {
                return Err(ConfigError::InvalidInbound(
                    "TCP FinalMask requires a TCP carrier".to_owned(),
                ));
            }
            if let Some(hysteria) = hysteria {
                hysteria
                    .validate()
                    .map_err(|error| ConfigError::InvalidInbound(error.to_owned()))?;
                if hysteria.auth.is_empty()
                    || quic.is_none()
                    || mkcp.is_some()
                    || tls.is_some()
                    || reality.is_some()
                    || ws.is_some()
                    || grpc.is_some()
                    || h2.is_some()
                    || http_upgrade.is_some()
                    || split_http.is_some()
                {
                    return Err(ConfigError::InvalidInbound("Hysteria carrier requires auth and QUIC TLS settings, without another carrier".to_owned()));
                }
            }

            if let Some(mkcp) = mkcp {
                mkcp.validate()
                    .map_err(|error| ConfigError::InvalidInbound(error.to_owned()))?;
                if quic.is_some()
                    || reality.is_some()
                    || ws.is_some()
                    || grpc.is_some()
                    || h2.is_some()
                    || http_upgrade.is_some()
                    || split_http.is_some()
                {
                    return Err(ConfigError::InvalidInbound(
                        "mKCP is an independent carrier and only accepts optional TLS".to_owned(),
                    ));
                }
            }
            let encryption = vless::encryption::config::EncryptionConfig::server(
                decryption.as_deref().unwrap_or("none"),
            )
            .map_err(|error| ConfigError::InvalidInbound(error.to_owned()))?;
            if encryption.is_some() && fallback.is_some() {
                return Err(ConfigError::InvalidInbound(
                    "VLESS decryption cannot be combined with fallback".to_owned(),
                ));
            }
            if let Some(fallback) = fallback {
                super::fallback::validate(fallback)?;
            }
            validate_vless_users(users)?;
            if encryption.is_none()
                && users.iter().any(|user| {
                    user.flow
                        .as_deref()
                        .is_some_and(vless::validation::is_vision_flow)
                })
                && (ws.is_some()
                    || grpc.is_some()
                    || h2.is_some()
                    || http_upgrade.is_some()
                    || quic.is_some()
                    || split_http.is_some())
            {
                return Err(ConfigError::InvalidInbound(
                    "Vision over a framed carrier requires VLESS Encryption".to_owned(),
                ));
            }

            if users
                .iter()
                .any(|user| user.flow.as_deref() == Some(vless::validation::FLOW_XTLS_RPRX_VISION))
                && reality.is_none()
                && tls.is_none()
                && encryption.is_none()
            {
                return Err(ConfigError::InvalidInbound(
                    "`vless` inbound flow `xtls-rprx-vision` requires TLS 1.3, REALITY or VLESS Encryption".to_owned(),
                ));
            }
            if let Some(reality) = reality {
                validate_vless_inbound_reality(reality)?;
            }
            if tls.is_some() && reality.is_some() {
                return Err(ConfigError::InvalidInbound(
                    "`vless` inbound cannot set both `tls` and `reality`".to_owned(),
                ));
            }
            if ws.is_some() && reality.is_some() {
                return Err(ConfigError::InvalidInbound(
                    "`vless` inbound `reality` supports raw TCP only, not `ws`".to_owned(),
                ));
            }
            if grpc.is_some() && reality.is_some() {
                return Err(ConfigError::InvalidInbound(
                    "`vless` inbound `reality` supports raw TCP only, not `grpc`".to_owned(),
                ));
            }
            if h2.is_some() && reality.is_some() {
                return Err(ConfigError::InvalidInbound(
                    "`vless` inbound `reality` supports raw TCP only, not `h2`".to_owned(),
                ));
            }
            if http_upgrade.is_some() && reality.is_some() {
                return Err(ConfigError::InvalidInbound(
                    "`vless` inbound `reality` supports raw TCP only, not `http_upgrade`"
                        .to_owned(),
                ));
            }
            if quic.is_some() && reality.is_some() {
                return Err(ConfigError::InvalidInbound(
                    "`vless` inbound `reality` supports raw TCP only, not `quic`".to_owned(),
                ));
            }
            if let Some(ws) = ws {
                if let Some(browser) = &ws.browser_dialer {
                    browser.validate().map_err(|message| {
                        ConfigError::InvalidInbound(format!("vless ws.{message}"))
                    })?;
                    return Err(ConfigError::InvalidInbound(
                        "vless ws.browser_dialer is outbound-only".to_owned(),
                    ));
                }
                validate_inbound_optional_non_empty("vless ws.path", &ws.path)?;
                validate_inbound_ws_headers("vless ws.headers", &ws.headers)?;
            }
            if let Some(grpc) = grpc {
                grpc.validate()
                    .map_err(|message| ConfigError::InvalidInbound(message.to_owned()))?;
                for name in &grpc.service_names {
                    validate_inbound_optional_non_empty("vless grpc.service_names", name)?;
                }
            }
            if let Some(h2) = h2 {
                validate_inbound_optional_non_empty("vless h2.path", &h2.path)?;
            }
            if let Some(http_upgrade) = http_upgrade {
                validate_inbound_optional_non_empty("vless http_upgrade.path", &http_upgrade.path)?;
                validate_inbound_ws_headers("vless http_upgrade.headers", &http_upgrade.headers)?;
            }
            if let Some(quic) = quic {
                if let Some(cert_path) = &quic.cert_path {
                    validate_inbound_optional_non_empty("vless quic.cert_path", cert_path)?;
                }
                if let Some(key_path) = &quic.key_path {
                    validate_inbound_optional_non_empty("vless quic.key_path", key_path)?;
                }
            }
            if let Some(split_http) = split_http {
                validate_xhttp_mode("inbound", &split_http.mode)?;
                super::xhttp::validate(split_http, true)?;
                if let Some(quic) = quic {
                    if tls.is_some()
                        || ws.is_some()
                        || grpc.is_some()
                        || h2.is_some()
                        || http_upgrade.is_some()
                    {
                        return Err(ConfigError::InvalidInbound(
                            "XHTTP over QUIC uses quic TLS settings and cannot wrap a TCP carrier"
                                .into(),
                        ));
                    }
                    if quic.cert_path.as_ref().is_none_or(|v| v.is_empty())
                        || quic.key_path.as_ref().is_none_or(|v| v.is_empty())
                    {
                        return Err(ConfigError::InvalidInbound(
                            "XHTTP over QUIC requires quic.cert_path and quic.key_path".into(),
                        ));
                    }
                }
            }
            validate_mux_response_backlog(
                "vless inbound",
                *mux_response_backlog_frames,
                *mux_response_backlog_bytes,
                vless::validation::validate_mux_response_backlog,
            )?;
            Ok(())
        }
        InboundProtocolConfig::Hysteria2 {
            up_bps,
            down_bps,
            transport,
            masquerade,
            password,
            users,
            cert_path,
            key_path,
            ..
        } => {
            transport
                .validated(*down_bps, *up_bps)
                .map_err(|e| ConfigError::InvalidInbound(e.into()))?;
            if let Some(obfs) = &transport.obfs {
                obfs.validate()
                    .map_err(|e| ConfigError::InvalidInbound(e.into()))?;
            }
            if transport.udp_hop.is_some() {
                return Err(ConfigError::InvalidInbound(
                    "hysteria2 udp_hop is outbound-only".into(),
                ));
            }
            masquerade
                .validate()
                .map_err(|e| ConfigError::InvalidInbound(e.into()))?;
            validate_hysteria2_users(password, users)?;
            if cert_path.is_some() != key_path.is_some() {
                return Err(ConfigError::InvalidInbound(
                    "hysteria2 tls requires both cert_path and key_path, or neither".to_owned(),
                ));
            }
            if let Some(cert_path) = cert_path {
                validate_inbound_optional_non_empty("hysteria2 cert_path", cert_path)?;
            }
            if let Some(key_path) = key_path {
                validate_inbound_optional_non_empty("hysteria2 key_path", key_path)?;
            }
            Ok(())
        }
        InboundProtocolConfig::Shadowsocks {
            password,
            identity_password,
            users,
            cipher,
            ..
        } => {
            if let InboundProtocolConfig::Shadowsocks {
                plugin: Some(plugin),
                ..
            } = protocol
            {
                plugin.validate().map_err(ConfigError::InvalidInbound)?;
            }
            if let InboundProtocolConfig::Shadowsocks { state_limits, .. } = protocol {
                state_limits
                    .validate()
                    .map_err(ConfigError::InvalidInbound)?;
            }
            validate_shadowsocks_cipher("inbound", cipher)?;
            validate_shadowsocks_users(password, identity_password.as_deref(), users, cipher)
        }
        InboundProtocolConfig::Trojan {
            password,
            users,
            ws,
            grpc,
            mux_response_backlog_frames,
            mux_response_backlog_bytes,
            ..
        } => {
            validate_trojan_users(password, users)?;
            if ws.is_some() && grpc.is_some() {
                return Err(ConfigError::InvalidInbound(
                    "`trojan` inbound cannot set both `ws` and `grpc`".to_owned(),
                ));
            }
            if let Some(ws) = ws {
                validate_inbound_optional_non_empty("trojan ws.path", &ws.path)?;
                validate_inbound_ws_headers("trojan ws.headers", &ws.headers)?;
            }
            if let Some(grpc) = grpc {
                grpc.validate()
                    .map_err(|message| ConfigError::InvalidInbound(message.to_owned()))?;
                for name in &grpc.service_names {
                    validate_inbound_optional_non_empty("trojan grpc.service_names", name)?;
                }
            }
            validate_mux_response_backlog(
                "trojan inbound",
                *mux_response_backlog_frames,
                *mux_response_backlog_bytes,
                trojan::validation::validate_mux_response_backlog,
            )
        }
        InboundProtocolConfig::Vmess {
            users,
            mux_response_backlog_frames,
            mux_response_backlog_bytes,
            tls: _,
            ws,
            grpc,
        } => {
            validate_vmess_users(users)?;
            // Native VMess, WS and h2c Sources retain optional TLS. The
            // protocol-owned staged constructor validates any supplied profile.
            if ws.is_some() && grpc.is_some() {
                return Err(ConfigError::InvalidInbound(
                    "`vmess` inbound cannot set both `ws` and `grpc`".to_owned(),
                ));
            }
            if let Some(ws) = ws {
                validate_inbound_optional_non_empty("vmess ws.path", &ws.path)?;
                validate_inbound_ws_headers("vmess ws.headers", &ws.headers)?;
            }
            if let Some(grpc) = grpc {
                grpc.validate()
                    .map_err(|message| ConfigError::InvalidInbound(message.to_owned()))?;
                for name in &grpc.service_names {
                    validate_inbound_optional_non_empty("vmess grpc.service_names", name)?;
                }
            }
            validate_mux_response_backlog(
                "vmess inbound",
                *mux_response_backlog_frames,
                *mux_response_backlog_bytes,
                vmess::validation::validate_mux_response_backlog,
            )?;
            Ok(())
        }
        InboundProtocolConfig::Direct { .. }
        | InboundProtocolConfig::Tproxy { .. }
        | InboundProtocolConfig::Redirect => Ok(()),
        InboundProtocolConfig::Mieru { users, options, .. } => {
            options
                .validate()
                .map_err(|error| ConfigError::InvalidInbound(error.to_string()))?;
            validate_mieru_users(users)
        }
        InboundProtocolConfig::Anytls {
            password,
            users,
            padding_scheme,
            tls,
            ..
        } => {
            if tls.is_none() {
                return Err(ConfigError::InvalidInbound(
                    "`anytls` inbound requires `tls`".to_owned(),
                ));
            }
            validate_anytls_users(password, users)?;
            if let Some(lines) = padding_scheme {
                ::anytls::validation::validate_padding_scheme(lines)
                    .map_err(|e| ConfigError::InvalidInbound(e.to_owned()))?;
            }
            Ok(())
        }
        InboundProtocolConfig::Tuic {
            uuid,
            password,
            users,
            cert_path,
            key_path,
            congestion_control,
            auth_timeout_secs,
            task_negotiation_timeout_secs,
            max_idle_time_secs,
            gc_interval_secs,
            gc_lifetime_secs,
            max_udp_relay_packet_size,
            alpn,
            ..
        } => {
            validate_tuic_users(uuid.as_deref(), password, users)?;
            let (Some(cert_path), Some(key_path)) = (cert_path.as_deref(), key_path.as_deref())
            else {
                return Err(ConfigError::InvalidInbound(
                    "tuic inbound requires both cert_path and key_path".to_owned(),
                ));
            };
            validate_inbound_optional_non_empty("tuic cert_path", cert_path)?;
            validate_inbound_optional_non_empty("tuic key_path", key_path)?;
            if let Some(cc) = congestion_control {
                ::tuic::validation::validate_congestion_control(cc)
                    .map_err(|e| ConfigError::InvalidInbound(e.to_owned()))?;
            }
            if let Some(v) = auth_timeout_secs {
                ::tuic::validation::validate_auth_timeout(*v)
                    .map_err(|e| ConfigError::InvalidInbound(e.to_owned()))?;
            }
            if let Some(v) = task_negotiation_timeout_secs {
                ::tuic::validation::validate_task_negotiation_timeout(*v)
                    .map_err(|e| ConfigError::InvalidInbound(e.to_owned()))?;
            }
            if let Some(v) = max_idle_time_secs {
                ::tuic::validation::validate_max_idle_time(*v)
                    .map_err(|e| ConfigError::InvalidInbound(e.to_owned()))?;
            }
            if let Some(v) = gc_interval_secs {
                ::tuic::validation::validate_gc_interval(*v)
                    .map_err(|e| ConfigError::InvalidInbound(e.to_owned()))?;
            }
            if let Some(v) = gc_lifetime_secs {
                ::tuic::validation::validate_gc_lifetime(*v)
                    .map_err(|e| ConfigError::InvalidInbound(e.to_owned()))?;
            }
            if let Some(v) = max_udp_relay_packet_size {
                ::tuic::validation::validate_max_udp_relay_packet_size(*v)
                    .map_err(|e| ConfigError::InvalidInbound(e.to_owned()))?;
            }
            ::tuic::validation::validate_alpn(alpn)
                .map_err(|e| ConfigError::InvalidInbound(e.to_owned()))?;
            Ok(())
        }
        InboundProtocolConfig::Masque {
            mode,
            auth_token,
            users,
            allow_anonymous,
            cidr_pool,
            mtu,
            cert_path,
            key_path,
            congestion_control,
            max_idle_time_secs,
            alpn,
            ..
        } => {
            if let Some(mode) = mode {
                ::masque::validation::validate_mode(mode)
                    .map_err(|e| ConfigError::InvalidInbound(e.to_owned()))?;
            }
            validate_masque_users(auth_token.as_deref(), users, *allow_anonymous)?;
            if !cidr_pool.is_empty() {
                ::masque::validation::validate_cidr_pool(cidr_pool)
                    .map_err(|e| ConfigError::InvalidInbound(e.to_owned()))?;
            }
            if let Some(mtu) = mtu {
                ::masque::validation::validate_mtu(*mtu)
                    .map_err(|e| ConfigError::InvalidInbound(e.to_owned()))?;
            }
            let (Some(cert_path), Some(key_path)) = (cert_path.as_deref(), key_path.as_deref())
            else {
                return Err(ConfigError::InvalidInbound(
                    "masque inbound requires both cert_path and key_path".to_owned(),
                ));
            };
            validate_inbound_optional_non_empty("masque cert_path", cert_path)?;
            validate_inbound_optional_non_empty("masque key_path", key_path)?;
            if let Some(cc) = congestion_control {
                ::masque::validation::validate_congestion_control(cc)
                    .map_err(|e| ConfigError::InvalidInbound(e.to_owned()))?;
            }
            if let Some(v) = max_idle_time_secs {
                ::masque::validation::validate_max_idle_time(*v)
                    .map_err(|e| ConfigError::InvalidInbound(e.to_owned()))?;
            }
            ::masque::validation::validate_alpn(alpn)
                .map_err(|e| ConfigError::InvalidInbound(e.to_owned()))?;
            Ok(())
        }
        InboundProtocolConfig::Shadowtls {
            version,
            password,
            users,
            handshake,
            handshake_for_server_name,
            detour_server,
            detour_port,
            ..
        } => {
            ::shadowtls::validation::validate_version(*version)
                .map_err(|e| ConfigError::InvalidInbound(e.to_owned()))?;
            validate_shadowtls_users(password, users)?;
            ::shadowtls::validation::validate_handshake_server(&handshake.server, handshake.port)
                .map_err(|e| ConfigError::InvalidInbound(e.to_owned()))?;
            for (sni, target) in handshake_for_server_name {
                ::shadowtls::validation::validate_server_name(sni)
                    .map_err(|e| ConfigError::InvalidInbound(e.to_owned()))?;
                ::shadowtls::validation::validate_handshake_server(&target.server, target.port)
                    .map_err(|e| ConfigError::InvalidInbound(e.to_owned()))?;
            }
            ::shadowtls::validation::validate_detour_target(detour_server, *detour_port)
                .map_err(|e| ConfigError::InvalidInbound(e.to_owned()))?;
            Ok(())
        }
    }
}

pub(super) fn validate_outbound_protocol(
    protocol: &OutboundProtocolConfig,
) -> Result<(), ConfigError> {
    tls::outbound(protocol)?;
    match protocol {
        OutboundProtocolConfig::Socks5 {
            username, password, ..
        } => validate_socks5_outbound_auth(username.as_deref(), password.as_deref()),
        OutboundProtocolConfig::Http {
            server,
            port,
            username,
            password,
            headers,
            tls,
        } => {
            validate_outbound_endpoint("http", server, *port)?;
            ::http::validation::validate_basic_credentials(
                username.as_deref(),
                password.as_deref(),
            )
            .map_err(|e| ConfigError::InvalidOutbound(e.to_owned()))?;
            let header_pairs: Vec<(String, String)> = headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            ::http::validation::validate_headers(&header_pairs)
                .map_err(|e| ConfigError::InvalidOutbound(e.to_owned()))?;
            if let Some(tls) = tls {
                if let Some(server_name) = &tls.server_name {
                    validate_outbound_optional_non_empty("http tls.server_name", server_name)?;
                }
                if let Some(ca_cert_path) = &tls.ca_cert_path {
                    validate_outbound_optional_non_empty("http tls.ca_cert_path", ca_cert_path)?;
                }
            }
            Ok(())
        }
        OutboundProtocolConfig::Anytls {
            server,
            port,
            password,
            idle_session_check_interval_secs,
            idle_session_timeout_secs,
            min_idle_session,
            tls,
        } => {
            validate_outbound_endpoint("anytls", server, *port)?;
            ::anytls::validation::validate_password(password)
                .map_err(|e| ConfigError::InvalidOutbound(e.to_owned()))?;
            if let Some(v) = idle_session_check_interval_secs {
                ::anytls::validation::validate_idle_session_check_interval(*v)
                    .map_err(|e| ConfigError::InvalidOutbound(e.to_owned()))?;
            }
            if let Some(v) = idle_session_timeout_secs {
                ::anytls::validation::validate_idle_session_timeout(*v)
                    .map_err(|e| ConfigError::InvalidOutbound(e.to_owned()))?;
            }
            if let Some(v) = min_idle_session {
                ::anytls::validation::validate_min_idle_session(*v)
                    .map_err(|e| ConfigError::InvalidOutbound(e.to_owned()))?;
            }
            if let Some(tls) = tls {
                if let Some(server_name) = &tls.server_name {
                    validate_outbound_optional_non_empty("anytls tls.server_name", server_name)?;
                }
                if let Some(ca_cert_path) = &tls.ca_cert_path {
                    validate_outbound_optional_non_empty("anytls tls.ca_cert_path", ca_cert_path)?;
                }
            }
            Ok(())
        }
        OutboundProtocolConfig::Tuic {
            server,
            port,
            uuid,
            password,
            congestion_control,
            udp_relay_mode,
            heartbeat_secs,
            gc_interval_secs,
            gc_lifetime_secs,
            max_idle_time_secs,
            max_udp_relay_packet_size,
            alpn,
            server_name,
            disable_sni,
            client_fingerprint,
            ca_cert_path,
            tls_options,
            ..
        } => {
            validate_outbound_endpoint("tuic", server, *port)?;
            ::tuic::validation::validate_uuid(uuid)
                .map_err(|e| ConfigError::InvalidOutbound(e.to_owned()))?;
            ::tuic::validation::validate_password(password)
                .map_err(|e| ConfigError::InvalidOutbound(e.to_owned()))?;
            if let Some(cc) = congestion_control {
                ::tuic::validation::validate_congestion_control(cc)
                    .map_err(|e| ConfigError::InvalidOutbound(e.to_owned()))?;
            }
            if let Some(mode) = udp_relay_mode {
                ::tuic::validation::validate_udp_relay_mode(mode)
                    .map_err(|e| ConfigError::InvalidOutbound(e.to_owned()))?;
            }
            if let Some(v) = heartbeat_secs {
                ::tuic::validation::validate_heartbeat(*v)
                    .map_err(|e| ConfigError::InvalidOutbound(e.to_owned()))?;
            }
            if let Some(v) = gc_interval_secs {
                ::tuic::validation::validate_gc_interval(*v)
                    .map_err(|e| ConfigError::InvalidOutbound(e.to_owned()))?;
            }
            if let Some(v) = gc_lifetime_secs {
                ::tuic::validation::validate_gc_lifetime(*v)
                    .map_err(|e| ConfigError::InvalidOutbound(e.to_owned()))?;
            }
            if let Some(v) = max_idle_time_secs {
                ::tuic::validation::validate_max_idle_time(*v)
                    .map_err(|e| ConfigError::InvalidOutbound(e.to_owned()))?;
            }
            if let Some(v) = max_udp_relay_packet_size {
                ::tuic::validation::validate_max_udp_relay_packet_size(*v)
                    .map_err(|e| ConfigError::InvalidOutbound(e.to_owned()))?;
            }
            ::tuic::validation::validate_alpn(alpn)
                .map_err(|e| ConfigError::InvalidOutbound(e.to_owned()))?;
            if let Some(name) = server_name {
                validate_outbound_optional_non_empty("tuic server_name", name)?;
            }
            if let Some(path) = ca_cert_path {
                validate_outbound_optional_non_empty("tuic ca_cert_path", path)?;
            }
            if let Some(fp) = client_fingerprint {
                fp.parse::<ztls::fingerprint::ClientHelloProfile>()
                    .map_err(|err| {
                        ConfigError::InvalidOutbound(format!("tuic client_fingerprint: {err}"))
                    })?;
            }
            let options = tls_options.to_options();
            ztls::settings::validate_client(&options, true)
                .map_err(ConfigError::InvalidOutbound)?;
            validate_ech_name(
                &options,
                server_name.as_deref().or(Some(server.as_str())),
                *disable_sni,
            )?;
            Ok(())
        }
        OutboundProtocolConfig::Masque {
            server,
            port,
            mode,
            auth_token,
            udp_uri_template,
            ip_uri_template,
            mtu,
            congestion_control,
            max_idle_time_secs,
            alpn,
            server_name,
            disable_sni,
            client_fingerprint,
            ca_cert_path,
            tls_options,
            ..
        } => {
            validate_outbound_endpoint("masque", server, *port)?;
            if let Some(mode) = mode {
                ::masque::validation::validate_mode(mode)
                    .map_err(|e| ConfigError::InvalidOutbound(e.to_owned()))?;
            }
            if let Some(token) = auth_token {
                ::masque::validation::validate_auth_token(token)
                    .map_err(|e| ConfigError::InvalidOutbound(e.to_owned()))?;
            }
            if let Some(template) = udp_uri_template {
                ::masque::validation::validate_uri_template(template)
                    .map_err(|e| ConfigError::InvalidOutbound(e.to_owned()))?;
            }
            if let Some(template) = ip_uri_template {
                ::masque::validation::validate_uri_template(template)
                    .map_err(|e| ConfigError::InvalidOutbound(e.to_owned()))?;
            }
            if let Some(mtu) = mtu {
                ::masque::validation::validate_mtu(*mtu)
                    .map_err(|e| ConfigError::InvalidOutbound(e.to_owned()))?;
            }
            if let Some(cc) = congestion_control {
                ::masque::validation::validate_congestion_control(cc)
                    .map_err(|e| ConfigError::InvalidOutbound(e.to_owned()))?;
            }
            if let Some(v) = max_idle_time_secs {
                ::masque::validation::validate_max_idle_time(*v)
                    .map_err(|e| ConfigError::InvalidOutbound(e.to_owned()))?;
            }
            ::masque::validation::validate_alpn(alpn)
                .map_err(|e| ConfigError::InvalidOutbound(e.to_owned()))?;
            if let Some(name) = server_name {
                validate_outbound_optional_non_empty("masque server_name", name)?;
            }
            if let Some(path) = ca_cert_path {
                validate_outbound_optional_non_empty("masque ca_cert_path", path)?;
            }
            if let Some(fp) = client_fingerprint {
                fp.parse::<ztls::fingerprint::ClientHelloProfile>()
                    .map_err(|err| {
                        ConfigError::InvalidOutbound(format!("masque client_fingerprint: {err}"))
                    })?;
            }
            let options = tls_options.to_options();
            ztls::settings::validate_client(&options, true)
                .map_err(ConfigError::InvalidOutbound)?;
            validate_ech_name(
                &options,
                server_name.as_deref().or(Some(server.as_str())),
                *disable_sni,
            )?;
            Ok(())
        }
        OutboundProtocolConfig::Shadowtls {
            server,
            port,
            version,
            password,
            sni,
            client_fingerprint,
            ca_cert_path,
            ..
        } => {
            validate_outbound_endpoint("shadowtls", server, *port)?;
            ::shadowtls::validation::validate_version(*version)
                .map_err(|e| ConfigError::InvalidOutbound(e.to_owned()))?;
            ::shadowtls::validation::validate_password(password)
                .map_err(|e| ConfigError::InvalidOutbound(e.to_owned()))?;
            ::shadowtls::validation::validate_server_name(sni)
                .map_err(|e| ConfigError::InvalidOutbound(e.to_owned()))?;
            if let Some(fp) = client_fingerprint {
                fp.parse::<ztls::fingerprint::ClientHelloProfile>()
                    .map_err(ConfigError::InvalidOutbound)?;
            }
            if let Some(path) = ca_cert_path {
                validate_outbound_optional_non_empty("shadowtls ca_cert_path", path)?;
            }
            Ok(())
        }
        OutboundProtocolConfig::Vless {
            final_mask,
            mkcp,
            hysteria,
            reverse_tag: _,
            reverse_sniffing: _,
            encryption,
            server,
            port,
            id,
            flow,
            testpre: _,
            testseed,
            mux_concurrency,
            xudp_concurrency,
            mux_idle_timeout_secs,
            mux_response_backlog_frames,
            mux_response_backlog_bytes,
            tls,
            reality,
            ws,
            grpc,
            h2,
            http_upgrade,
            quic,
            split_http,
        } => {
            if final_mask.as_ref().is_some_and(|mask| !mask.udp.is_empty())
                && mkcp.is_none()
                && quic.is_none()
            {
                return Err(ConfigError::InvalidOutbound(
                    "UDP FinalMask requires a UDP carrier".to_owned(),
                ));
            }
            if final_mask.as_ref().is_some_and(|mask| !mask.tcp.is_empty())
                && (mkcp.is_some() || quic.is_some())
            {
                return Err(ConfigError::InvalidOutbound(
                    "TCP FinalMask requires a TCP carrier".to_owned(),
                ));
            }
            if let Some(hysteria) = hysteria {
                hysteria
                    .validate()
                    .map_err(|error| ConfigError::InvalidOutbound(error.to_owned()))?;
                if hysteria.auth.is_empty()
                    || quic.is_none()
                    || mkcp.is_some()
                    || tls.is_some()
                    || reality.is_some()
                    || ws.is_some()
                    || grpc.is_some()
                    || h2.is_some()
                    || http_upgrade.is_some()
                    || split_http.is_some()
                {
                    return Err(ConfigError::InvalidOutbound("Hysteria carrier requires auth and QUIC TLS settings, without another carrier".to_owned()));
                }
            }

            if let Some(mkcp) = mkcp {
                mkcp.validate()
                    .map_err(|error| ConfigError::InvalidOutbound(error.to_owned()))?;
                if quic.is_some()
                    || reality.is_some()
                    || ws.is_some()
                    || grpc.is_some()
                    || h2.is_some()
                    || http_upgrade.is_some()
                    || split_http.is_some()
                {
                    return Err(ConfigError::InvalidOutbound(
                        "mKCP is an independent carrier and only accepts optional TLS".to_owned(),
                    ));
                }
            }
            let ws_browser = ws
                .as_deref()
                .and_then(|profile| profile.browser_dialer.as_ref());
            let xhttp_browser = split_http
                .as_deref()
                .and_then(|profile| profile.browser_dialer.as_ref());
            for browser in [ws_browser, xhttp_browser].into_iter().flatten() {
                browser
                    .validate()
                    .map_err(|message| ConfigError::InvalidOutbound(format!("vless {message}")))?;
            }
            if ws_browser.is_some() || xhttp_browser.is_some() {
                if ws_browser.is_some() == xhttp_browser.is_some() {
                    return Err(ConfigError::InvalidOutbound(
                        "vless Browser Dialer must belong to exactly one WS or XHTTP carrier"
                            .to_owned(),
                    ));
                }
                if reality.is_some()
                    || grpc.is_some()
                    || h2.is_some()
                    || http_upgrade.is_some()
                    || quic.is_some()
                    || mkcp.is_some()
                    || hysteria.is_some()
                    || final_mask
                        .as_ref()
                        .is_some_and(|mask| !mask.tcp.is_empty() || !mask.udp.is_empty())
                    || (ws_browser.is_some() && split_http.is_some())
                    || (xhttp_browser.is_some() && ws.is_some())
                {
                    return Err(ConfigError::InvalidOutbound(
                        "vless Browser Dialer cannot preserve the configured native carrier"
                            .to_owned(),
                    ));
                }
                if let Some(tls) = tls {
                    if tls.options != Default::default()
                        || tls.disable_sni
                        || tls.ca_cert_path.is_some()
                        || tls.insecure
                        || !tls.alpn.is_empty()
                        || tls.client_fingerprint.is_some()
                        || tls.server_name.as_deref().is_some_and(|name| {
                            !name.is_empty() && !name.eq_ignore_ascii_case(server)
                        })
                    {
                        return Err(ConfigError::InvalidOutbound(
                            "vless Browser Dialer cannot apply custom TLS settings".to_owned(),
                        ));
                    }
                }
                if let Some(profile) = ws.as_deref().filter(|_| ws_browser.is_some()) {
                    if profile.host.as_ref().is_some_and(|host| !host.is_empty())
                        || !profile.headers.is_empty()
                    {
                        return Err(ConfigError::InvalidOutbound(
                            "vless Browser Dialer WebSocket cannot apply custom Host or headers"
                                .to_owned(),
                        ));
                    }
                }
                if let Some(profile) = split_http.as_deref().filter(|_| xhttp_browser.is_some()) {
                    if profile.host.as_ref().is_some_and(|host| !host.is_empty())
                        || !profile.headers.is_empty()
                    {
                        return Err(ConfigError::InvalidOutbound(
                            "vless Browser Dialer XHTTP cannot apply custom Host or headers"
                                .to_owned(),
                        ));
                    }
                }
            }
            let encryption = vless::encryption::config::EncryptionConfig::client(
                encryption.as_deref().unwrap_or("none"),
            )
            .map_err(|error| ConfigError::InvalidOutbound(error.to_owned()))?;
            validate_outbound_endpoint("vless", server, *port)?;
            if encryption.is_none()
                && flow
                    .as_deref()
                    .is_some_and(vless::validation::is_vision_flow)
                && (ws.is_some()
                    || grpc.is_some()
                    || h2.is_some()
                    || http_upgrade.is_some()
                    || quic.is_some()
                    || split_http.is_some())
            {
                return Err(ConfigError::InvalidOutbound(
                    "Vision over a framed carrier requires VLESS Encryption".to_owned(),
                ));
            }

            vless::parse_uuid(id).map_err(|error| {
                let message = error.to_string();
                ConfigError::InvalidOutbound(format!("`vless` outbound `id` {message}"))
            })?;
            vless::validation::normalize_vision_testseed(testseed).map_err(|message| {
                ConfigError::InvalidOutbound(format!("`vless` outbound {message}"))
            })?;
            if let Some(flow) = flow {
                vless::validation::validate_flow(flow).map_err(|message| {
                    ConfigError::InvalidOutbound(format!("`vless` outbound {message}"))
                })?;
                if vless::validation::is_vision_flow(flow)
                    && reality.is_none()
                    && tls.is_none()
                    && encryption.is_none()
                {
                    return Err(ConfigError::InvalidOutbound(
                        "`vless` outbound flow `xtls-rprx-vision` requires TLS 1.3, REALITY or VLESS Encryption".to_owned(),
                    ));
                }
                if vless::validation::is_vision_flow(flow) && mux_concurrency.is_some() {
                    return Err(ConfigError::InvalidOutbound(
                        "`vless` outbound flow `xtls-rprx-vision` cannot be combined with `mux_concurrency`"
                            .to_owned(),
                    ));
                }
            }
            if let Some(tls) = tls {
                if let Some(server_name) = &tls.server_name {
                    validate_outbound_optional_non_empty("vless tls.server_name", server_name)?;
                }
                if let Some(ca_cert_path) = &tls.ca_cert_path {
                    validate_outbound_optional_non_empty("vless tls.ca_cert_path", ca_cert_path)?;
                }
            }
            if let Some(reality) = reality {
                validate_vless_reality(reality)?;
            }
            if tls.is_some() && reality.is_some() {
                return Err(ConfigError::InvalidOutbound(
                    "`vless` outbound cannot set both `tls` and `reality`".to_owned(),
                ));
            }
            if ws.is_some() && reality.is_some() {
                return Err(ConfigError::InvalidOutbound(
                    "`vless` outbound `reality` supports raw TCP only, not `ws`".to_owned(),
                ));
            }
            if grpc.is_some() && reality.is_some() {
                return Err(ConfigError::InvalidOutbound(
                    "`vless` outbound `reality` supports raw TCP only, not `grpc`".to_owned(),
                ));
            }
            if h2.is_some() && reality.is_some() {
                return Err(ConfigError::InvalidOutbound(
                    "`vless` outbound `reality` supports raw TCP only, not `h2`".to_owned(),
                ));
            }
            if http_upgrade.is_some() && reality.is_some() {
                return Err(ConfigError::InvalidOutbound(
                    "`vless` outbound `reality` supports raw TCP only, not `http_upgrade`"
                        .to_owned(),
                ));
            }
            if quic.is_some() && reality.is_some() {
                return Err(ConfigError::InvalidOutbound(
                    "`vless` outbound `reality` supports raw TCP only, not `quic`".to_owned(),
                ));
            }
            if let Some(ws) = ws {
                validate_outbound_optional_non_empty("vless ws.path", &ws.path)?;
                validate_outbound_ws_headers("vless ws.headers", &ws.headers)?;
            }
            if let Some(grpc) = grpc {
                grpc.validate()
                    .map_err(|message| ConfigError::InvalidOutbound(message.to_owned()))?;
                for name in &grpc.service_names {
                    validate_outbound_optional_non_empty("vless grpc.service_names", name)?;
                }
            }
            if let Some(h2) = h2 {
                validate_outbound_optional_non_empty("vless h2.path", &h2.path)?;
            }
            if let Some(http_upgrade) = http_upgrade {
                validate_outbound_ws_headers("vless http_upgrade.headers", &http_upgrade.headers)?;
                validate_outbound_optional_non_empty(
                    "vless http_upgrade.path",
                    &http_upgrade.path,
                )?;
            }
            if let Some(quic) = quic {
                if let Some(server_name) = &quic.server_name {
                    validate_outbound_optional_non_empty("vless quic.server_name", server_name)?;
                }
            }
            if let Some(split_http) = split_http {
                validate_xhttp_mode("outbound", &split_http.mode)?;
                super::xhttp::validate(split_http, false)?;
                if quic.is_some()
                    && (tls.is_some()
                        || ws.is_some()
                        || grpc.is_some()
                        || h2.is_some()
                        || http_upgrade.is_some())
                {
                    return Err(ConfigError::InvalidOutbound(
                        "XHTTP over QUIC uses quic TLS settings and cannot wrap a TCP carrier"
                            .into(),
                    ));
                }
            }
            validate_optional_mux_concurrency("vless mux_concurrency", *mux_concurrency)?;
            validate_optional_mux_concurrency("vless xudp_concurrency", *xudp_concurrency)?;
            validate_optional_positive("vless mux_idle_timeout_secs", *mux_idle_timeout_secs)?;
            validate_mux_response_backlog(
                "vless outbound",
                *mux_response_backlog_frames,
                *mux_response_backlog_bytes,
                vless::validation::validate_mux_response_backlog,
            )?;
            Ok(())
        }
        OutboundProtocolConfig::Hysteria2 {
            up_bps,
            down_bps,
            transport,
            server,
            port,
            server_name,
            ca_cert_path,
            tls_options,
            ..
        } => {
            transport
                .validated(*up_bps, *down_bps)
                .map_err(|e| ConfigError::InvalidOutbound(e.into()))?;
            if transport.ignore_client_bandwidth {
                return Err(ConfigError::InvalidOutbound(
                    "hysteria2 ignore_client_bandwidth is inbound-only".into(),
                ));
            }
            if let Some(obfs) = &transport.obfs {
                obfs.validate()
                    .map_err(|e| ConfigError::InvalidOutbound(e.into()))?;
            }
            if let Some(hop) = &transport.udp_hop {
                hop.validate()
                    .map_err(|e| ConfigError::InvalidOutbound(e.into()))?;
            }
            validate_outbound_endpoint("hysteria2", server, *port)?;
            if let Some(name) = server_name {
                validate_outbound_optional_non_empty("hysteria2 server_name", name)?;
            }
            if let Some(path) = ca_cert_path {
                validate_outbound_optional_non_empty("hysteria2 ca_cert_path", path)?;
            }
            ztls::settings::validate_client(&tls_options.to_options(), true)
                .map_err(ConfigError::InvalidOutbound)?;
            Ok(())
        }
        OutboundProtocolConfig::Shadowsocks {
            server,
            port,
            password,
            cipher,
            ..
        } => {
            if let OutboundProtocolConfig::Shadowsocks {
                plugin: Some(plugin),
                ..
            } = protocol
            {
                plugin.validate().map_err(ConfigError::InvalidOutbound)?;
            }
            if let OutboundProtocolConfig::Shadowsocks { state_limits, .. } = protocol {
                state_limits
                    .validate()
                    .map_err(ConfigError::InvalidOutbound)?;
            }
            validate_outbound_endpoint("shadowsocks", server, *port)?;
            validate_shadowsocks_cipher("outbound", cipher)?;
            validate_shadowsocks_password("outbound", cipher, password)?;
            Ok(())
        }
        OutboundProtocolConfig::Trojan {
            server,
            port,
            ws,
            grpc,
            mux_concurrency,
            mux_idle_timeout_secs,
            mux_response_backlog_frames,
            mux_response_backlog_bytes,
            ..
        } => {
            validate_outbound_endpoint("trojan", server, *port)?;
            if ws.is_some() && grpc.is_some() {
                return Err(ConfigError::InvalidOutbound(
                    "`trojan` outbound cannot set both `ws` and `grpc`".to_owned(),
                ));
            }
            if let Some(ws) = ws {
                validate_outbound_optional_non_empty("trojan ws.path", &ws.path)?;
                validate_outbound_ws_headers("trojan ws.headers", &ws.headers)?;
            }
            if let Some(grpc) = grpc {
                grpc.validate()
                    .map_err(|message| ConfigError::InvalidOutbound(message.to_owned()))?;
                for name in &grpc.service_names {
                    validate_outbound_optional_non_empty("trojan grpc.service_names", name)?;
                }
            }
            validate_optional_positive("trojan mux_concurrency", mux_concurrency.map(u64::from))?;
            validate_optional_positive("trojan mux_idle_timeout_secs", *mux_idle_timeout_secs)?;
            validate_mux_response_backlog(
                "trojan outbound",
                *mux_response_backlog_frames,
                *mux_response_backlog_bytes,
                trojan::validation::validate_mux_response_backlog,
            )?;
            Ok(())
        }
        OutboundProtocolConfig::Vmess {
            server,
            port,
            id,
            cipher,
            mux_concurrency,
            mux_idle_timeout_secs,
            mux_response_backlog_frames,
            mux_response_backlog_bytes,
            tls,
            ws,
            grpc,
        } => {
            validate_outbound_endpoint("vmess", server, *port)?;
            vmess::parse_uuid(id).map_err(|error| {
                ConfigError::InvalidOutbound(format!("`vmess` outbound `id` {error}"))
            })?;
            validate_vmess_cipher("outbound", cipher)?;
            if let Some(tls) = tls {
                if let Some(server_name) = &tls.server_name {
                    validate_outbound_optional_non_empty("vmess tls.server_name", server_name)?;
                }
                if let Some(ca_cert_path) = &tls.ca_cert_path {
                    validate_outbound_optional_non_empty("vmess tls.ca_cert_path", ca_cert_path)?;
                }
            }
            if ws.is_some() && grpc.is_some() {
                return Err(ConfigError::InvalidOutbound(
                    "`vmess` outbound cannot set both `ws` and `grpc`".to_owned(),
                ));
            }
            validate_optional_positive("vmess mux_concurrency", mux_concurrency.map(u64::from))?;
            validate_optional_positive("vmess mux_idle_timeout_secs", *mux_idle_timeout_secs)?;
            validate_mux_response_backlog(
                "vmess outbound",
                *mux_response_backlog_frames,
                *mux_response_backlog_bytes,
                vmess::validation::validate_mux_response_backlog,
            )?;
            if let Some(ws) = ws {
                validate_outbound_optional_non_empty("vmess ws.path", &ws.path)?;
                validate_outbound_ws_headers("vmess ws.headers", &ws.headers)?;
            }
            if let Some(grpc) = grpc {
                grpc.validate()
                    .map_err(|message| ConfigError::InvalidOutbound(message.to_owned()))?;
                for name in &grpc.service_names {
                    validate_outbound_optional_non_empty("vmess grpc.service_names", name)?;
                }
            }
            Ok(())
        }
        OutboundProtocolConfig::Direct
        | OutboundProtocolConfig::Block
        | OutboundProtocolConfig::VlessReverse => Ok(()),
        OutboundProtocolConfig::Mieru {
            server,
            port,
            username,
            password,
            options,
            ..
        } => {
            options
                .validate()
                .map_err(|error| ConfigError::InvalidOutbound(error.to_string()))?;
            validate_outbound_endpoint("mieru", server, *port)?;
            validate_outbound_optional_non_empty("mieru password", password)?;
            if let Some(username) = username {
                validate_outbound_optional_non_empty("mieru username", username)?;
            }
            Ok(())
        }
        OutboundProtocolConfig::Wireguard {
            private_key,
            addresses,
            mtu,
            peers,
            inbound_tag,
            outer_udp_proxy,
        } => {
            if inbound_tag.as_ref().is_some_and(String::is_empty) {
                return Err(ConfigError::InvalidOutbound(
                    "`wireguard` inbound_tag must be a non-empty inbound tag".to_owned(),
                ));
            }
            if outer_udp_proxy.as_ref().is_some_and(String::is_empty) {
                return Err(ConfigError::InvalidOutbound(
                    "`wireguard` outer_udp_proxy must be a non-empty outbound tag".to_owned(),
                ));
            }
            if outer_udp_proxy.is_some() && peers.iter().any(|peer| peer.endpoint.is_empty()) {
                return Err(ConfigError::InvalidOutbound(
                    "`wireguard` outer_udp_proxy requires a configured address for every peer"
                        .to_owned(),
                ));
            }
            let addresses = addresses.iter().map(String::as_str).collect::<Vec<_>>();
            let allowed_ips = peers
                .iter()
                .map(|peer| {
                    peer.allowed_ips
                        .iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>();
            let peers = peers
                .iter()
                .zip(&allowed_ips)
                .map(|(peer, allowed_ips)| wireguard::validation::PeerInput {
                    public_key: &peer.public_key,
                    pre_shared_key: peer.pre_shared_key.as_ref().map(WireguardSecret::as_str),
                    endpoint: &peer.endpoint,
                    allowed_ips,
                    keepalive_secs: peer.keepalive_secs,
                    reserved: &peer.reserved,
                })
                .collect::<Vec<_>>();
            let input = wireguard::validation::OutboundInput {
                private_key: private_key.as_str(),
                addresses: &addresses,
                mtu: *mtu,
                peers: &peers,
            };
            if inbound_tag.is_some() {
                wireguard::validation::validate_listening_endpoint(input)
            } else {
                wireguard::validation::validate_outbound(input)
            }
            .map_err(|error| {
                ConfigError::InvalidOutbound(format!("`wireguard` outbound {error}"))
            })?;
            Ok(())
        }
        OutboundProtocolConfig::Tailscale {
            control_url,
            auth_key,
            hostname,
            state_path,
            ephemeral,
            exit_node,
            exit_node_allow_lan_access,
            accept_routes,
            advertise_routes,
            advertise_exit_node,
            accept_dns,
            mtu,
            udp_port,
        } => {
            let advertise_routes = advertise_routes
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>();
            let input = tailscale::validation::EndpointInput {
                control_url,
                auth_key: auth_key.as_ref().map(TailscaleSecret::as_str),
                hostname: hostname.as_deref(),
                state_path: state_path.as_deref(),
                ephemeral: *ephemeral,
                exit_node: exit_node.as_deref(),
                exit_node_allow_lan_access: *exit_node_allow_lan_access,
                accept_routes: *accept_routes,
                advertise_routes: &advertise_routes,
                advertise_exit_node: *advertise_exit_node,
                accept_dns: *accept_dns,
                mtu: *mtu,
                udp_port: *udp_port,
            };
            tailscale::validation::validate_endpoint(&input).map_err(|error| {
                ConfigError::InvalidOutbound(format!("`tailscale` outbound {error}"))
            })?;
            Ok(())
        }
    }
}

fn validate_mieru_users(users: &[MieruUserConfig]) -> Result<(), ConfigError> {
    if users.is_empty() {
        return Err(ConfigError::InvalidInbound(
            "`mieru` inbound requires at least one user".to_owned(),
        ));
    }

    let mut usernames = HashSet::new();
    let mut principals = HashSet::new();
    for user in users {
        validate_inbound_optional_non_empty("mieru username", &user.username)?;
        validate_inbound_optional_non_empty("mieru password", &user.password)?;
        if !usernames.insert(user.username.as_str()) {
            return Err(ConfigError::InvalidInbound(format!(
                "`mieru` inbound contains duplicate username `{}`",
                user.username
            )));
        }
        let principal_key = user.principal_key.as_deref().unwrap_or(&user.username);
        validate_inbound_optional_non_empty("mieru principal_key", principal_key)?;
        if !principals.insert(principal_key) {
            return Err(ConfigError::InvalidInbound(format!(
                "`mieru` inbound contains duplicate effective principal_key `{principal_key}`"
            )));
        }
    }

    Ok(())
}

fn validate_vless_users(users: &[VlessUserConfig]) -> Result<(), ConfigError> {
    let mut seen = HashSet::new();
    for user in users {
        let id = vless::parse_uuid(&user.id).map_err(|error| {
            let message = error.to_string();
            ConfigError::InvalidInbound(format!("`vless` inbound user `id` {message}"))
        })?;

        if !seen.insert(id) {
            return Err(ConfigError::InvalidInbound(
                "`vless` inbound contains duplicate user id".to_owned(),
            ));
        }

        if let Some(principal_key) = &user.principal_key {
            validate_inbound_optional_non_empty("vless principal_key", principal_key)?;
        }
        if let Some(flow) = &user.flow {
            vless::validation::validate_inbound_flow(flow).map_err(|message| {
                ConfigError::InvalidInbound(format!("`vless` inbound user {message}"))
            })?;
        }
        vless::validation::normalize_vision_testseed(&user.testseed).map_err(|message| {
            ConfigError::InvalidInbound(format!("`vless` inbound user {message}"))
        })?;
    }

    Ok(())
}

fn validate_vmess_users(users: &[VmessUserConfig]) -> Result<(), ConfigError> {
    let mut seen = HashSet::new();
    for user in users {
        vmess::parse_uuid(&user.id).map_err(|error| {
            let message = error.to_string();
            ConfigError::InvalidInbound(format!("`vmess` inbound user `id` {message}"))
        })?;

        if !seen.insert(normalize_uuid_key(&user.id)) {
            return Err(ConfigError::InvalidInbound(
                "`vmess` inbound contains duplicate user id".to_owned(),
            ));
        }

        validate_vmess_cipher("inbound", &user.cipher)?;
        if let Some(principal_key) = &user.principal_key {
            validate_inbound_optional_non_empty("vmess principal_key", principal_key)?;
        }
    }

    Ok(())
}

fn validate_trojan_users(
    legacy_password: &str,
    users: &[TrojanUserConfig],
) -> Result<(), ConfigError> {
    if users.is_empty() {
        return if legacy_password.is_empty() {
            Ok(())
        } else {
            validate_inbound_optional_non_empty("trojan password", legacy_password)
        };
    }
    if !legacy_password.is_empty() {
        return Err(ConfigError::InvalidInbound(
            "`trojan` inbound cannot configure both legacy `password` and `users`".to_owned(),
        ));
    }

    let mut passwords = HashSet::new();
    let mut principals = HashSet::new();
    for user in users {
        validate_inbound_optional_non_empty("trojan user password", &user.password)?;
        if !passwords.insert(user.password.as_str()) {
            return Err(ConfigError::InvalidInbound(
                "`trojan` inbound contains duplicate user password".to_owned(),
            ));
        }
        if let Some(principal_key) = user.principal_key.as_deref() {
            validate_inbound_optional_non_empty("trojan principal_key", principal_key)?;
            if !principals.insert(principal_key) {
                return Err(ConfigError::InvalidInbound(format!(
                    "`trojan` inbound contains duplicate principal_key `{principal_key}`"
                )));
            }
        }
    }
    Ok(())
}

fn validate_hysteria2_users(
    legacy_password: &str,
    users: &[Hysteria2UserConfig],
) -> Result<(), ConfigError> {
    if users.is_empty() {
        return if legacy_password.is_empty() {
            Ok(())
        } else {
            validate_inbound_optional_non_empty("hysteria2 password", legacy_password)
        };
    }
    if !legacy_password.is_empty() {
        return Err(ConfigError::InvalidInbound(
            "`hysteria2` inbound cannot configure both legacy `password` and `users`".to_owned(),
        ));
    }

    let mut passwords = HashSet::new();
    let mut principals = HashSet::new();
    for user in users {
        validate_inbound_optional_non_empty("hysteria2 user password", &user.password)?;
        if !passwords.insert(user.password.as_str()) {
            return Err(ConfigError::InvalidInbound(
                "`hysteria2` inbound contains duplicate user password".to_owned(),
            ));
        }
        if let Some(principal_key) = user.principal_key.as_deref() {
            validate_inbound_optional_non_empty("hysteria2 principal_key", principal_key)?;
            if !principals.insert(principal_key) {
                return Err(ConfigError::InvalidInbound(format!(
                    "`hysteria2` inbound contains duplicate principal_key `{principal_key}`"
                )));
            }
        }
    }
    Ok(())
}

fn validate_anytls_users(
    legacy_password: &str,
    users: &[AnytlsUserConfig],
) -> Result<(), ConfigError> {
    if users.is_empty() {
        return ::anytls::validation::validate_password(legacy_password)
            .map_err(|e| ConfigError::InvalidInbound(e.to_owned()));
    }
    if !legacy_password.is_empty() {
        return Err(ConfigError::InvalidInbound(
            "`anytls` inbound cannot configure both legacy `password` and `users`".to_owned(),
        ));
    }

    let mut passwords = HashSet::new();
    let mut principals = HashSet::new();
    for user in users {
        ::anytls::validation::validate_password(&user.password)
            .map_err(|e| ConfigError::InvalidInbound(e.to_owned()))?;
        if !passwords.insert(user.password.as_str()) {
            return Err(ConfigError::InvalidInbound(
                "`anytls` inbound contains duplicate user password".to_owned(),
            ));
        }
        if let Some(principal_key) = user.principal_key.as_deref() {
            validate_inbound_optional_non_empty("anytls principal_key", principal_key)?;
            if !principals.insert(principal_key) {
                return Err(ConfigError::InvalidInbound(format!(
                    "`anytls` inbound contains duplicate principal_key `{principal_key}`"
                )));
            }
        }
    }
    Ok(())
}

fn validate_tuic_users(
    legacy_uuid: Option<&str>,
    legacy_password: &str,
    users: &[TuicUserConfig],
) -> Result<(), ConfigError> {
    if users.is_empty() {
        let Some(uuid) = legacy_uuid else {
            return Err(ConfigError::InvalidInbound(
                "`tuic` inbound requires either `uuid` or `users`".to_owned(),
            ));
        };
        ::tuic::validation::validate_uuid(uuid)
            .map_err(|e| ConfigError::InvalidInbound(e.to_owned()))?;
        ::tuic::validation::validate_password(legacy_password)
            .map_err(|e| ConfigError::InvalidInbound(e.to_owned()))?;
        return Ok(());
    }
    if legacy_uuid.is_some() || !legacy_password.is_empty() {
        return Err(ConfigError::InvalidInbound(
            "`tuic` inbound cannot configure both legacy `uuid`/`password` and `users`".to_owned(),
        ));
    }

    let mut uuids = HashSet::new();
    let mut principals = HashSet::new();
    for user in users {
        ::tuic::validation::validate_uuid(&user.uuid)
            .map_err(|e| ConfigError::InvalidInbound(e.to_owned()))?;
        let parsed = ::tuic::validation::parse_uuid(&user.uuid)
            .map_err(|e| ConfigError::InvalidInbound(e.to_owned()))?;
        ::tuic::validation::validate_password(&user.password)
            .map_err(|e| ConfigError::InvalidInbound(e.to_owned()))?;
        if !uuids.insert(parsed) {
            return Err(ConfigError::InvalidInbound(
                "`tuic` inbound contains duplicate user uuid".to_owned(),
            ));
        }
        if let Some(principal_key) = user.principal_key.as_deref() {
            validate_inbound_optional_non_empty("tuic principal_key", principal_key)?;
            if !principals.insert(principal_key) {
                return Err(ConfigError::InvalidInbound(format!(
                    "`tuic` inbound contains duplicate principal_key `{principal_key}`"
                )));
            }
        }
    }
    Ok(())
}

fn validate_masque_users(
    legacy_token: Option<&str>,
    users: &[MasqueUserConfig],
    allow_anonymous: bool,
) -> Result<(), ConfigError> {
    if users.is_empty() {
        if let Some(token) = legacy_token {
            ::masque::validation::validate_auth_token(token)
                .map_err(|e| ConfigError::InvalidInbound(e.to_owned()))?;
            return Ok(());
        }
        if allow_anonymous {
            return Ok(());
        }
        return Err(ConfigError::InvalidInbound(
            "`masque` inbound requires `auth_token`, `users`, or `allow_anonymous: true`"
                .to_owned(),
        ));
    }
    if legacy_token.is_some() {
        return Err(ConfigError::InvalidInbound(
            "`masque` inbound cannot configure both legacy `auth_token` and `users`".to_owned(),
        ));
    }
    let mut tokens = HashSet::new();
    let mut principals = HashSet::new();
    for user in users {
        ::masque::validation::validate_auth_token(&user.token)
            .map_err(|e| ConfigError::InvalidInbound(e.to_owned()))?;
        if !tokens.insert(user.token.as_str()) {
            return Err(ConfigError::InvalidInbound(
                "`masque` inbound contains duplicate user token".to_owned(),
            ));
        }
        if let Some(principal_key) = user.principal_key.as_deref() {
            validate_inbound_optional_non_empty("masque principal_key", principal_key)?;
            if !principals.insert(principal_key) {
                return Err(ConfigError::InvalidInbound(format!(
                    "`masque` inbound contains duplicate principal_key `{principal_key}`"
                )));
            }
        }
    }
    Ok(())
}

fn validate_shadowtls_users(
    legacy_password: &str,
    users: &[ShadowtlsUserConfig],
) -> Result<(), ConfigError> {
    if users.is_empty() {
        return ::shadowtls::validation::validate_password(legacy_password)
            .map_err(|e| ConfigError::InvalidInbound(e.to_owned()));
    }
    if !legacy_password.is_empty() {
        return Err(ConfigError::InvalidInbound(
            "`shadowtls` inbound cannot configure both legacy `password` and `users`".to_owned(),
        ));
    }
    let mut passwords = HashSet::new();
    let mut principals = HashSet::new();
    for user in users {
        ::shadowtls::validation::validate_password(&user.password)
            .map_err(|e| ConfigError::InvalidInbound(e.to_owned()))?;
        if !passwords.insert(user.password.as_str()) {
            return Err(ConfigError::InvalidInbound(
                "`shadowtls` inbound contains duplicate user password".to_owned(),
            ));
        }
        if let Some(principal_key) = user.principal_key.as_deref() {
            validate_inbound_optional_non_empty("shadowtls principal_key", principal_key)?;
            if !principals.insert(principal_key) {
                return Err(ConfigError::InvalidInbound(format!(
                    "`shadowtls` inbound contains duplicate principal_key `{principal_key}`"
                )));
            }
        }
    }
    Ok(())
}

fn validate_shadowsocks_users(
    legacy_password: &str,
    identity_password: Option<&str>,
    users: &[ShadowsocksUserConfig],
    cipher: &str,
) -> Result<(), ConfigError> {
    shadowsocks::validation::validate_inbound_users(
        cipher,
        legacy_password,
        identity_password,
        users.iter().map(|user| user.password.as_str()),
    )
    .map_err(ConfigError::InvalidInbound)?;
    let mut principals = HashSet::new();
    for user in users {
        if let Some(principal_key) = user.principal_key.as_deref() {
            validate_inbound_optional_non_empty("shadowsocks principal_key", principal_key)?;
            if !principals.insert(principal_key) {
                return Err(ConfigError::InvalidInbound(format!(
                    "`shadowsocks` inbound contains duplicate principal_key `{principal_key}`"
                )));
            }
        }
    }
    Ok(())
}

fn validate_vmess_cipher(kind: &'static str, cipher: &str) -> Result<(), ConfigError> {
    let valid_ciphers = [
        "aes-128-gcm",
        "chacha20-poly1305",
        "none",
        "zero",
        "zero-plus",
    ];
    if cipher != "auto" && vmess::VmessCipher::from_name(cipher).is_some() {
        return Ok(());
    }

    let message = format!(
        "`vmess` {kind} cipher `{cipher}` is not valid; expected one of: {}",
        valid_ciphers.join(", ")
    );
    match kind {
        "inbound" => Err(ConfigError::InvalidInbound(message)),
        _ => Err(ConfigError::InvalidOutbound(message)),
    }
}

fn validate_vless_inbound_reality(reality: &InboundRealityConfig) -> Result<(), ConfigError> {
    if reality.short_ids.is_empty() {
        return Err(ConfigError::InvalidInbound(
            "REALITY requires at least one short_id, which may be an empty string".into(),
        ));
    }
    if let Some(target) = &reality.target {
        if target.proxy_protocol > 2 {
            return Err(ConfigError::InvalidInbound(
                "REALITY target proxy_protocol must be 0, 1 or 2".into(),
            ));
        }
        match &target.destination {
            crate::FallbackDestinationConfig::Tcp { server, port }
                if !server.trim().is_empty() && *port > 0 => {}
            crate::FallbackDestinationConfig::Unix { path } if !path.is_empty() => {}
            _ => {
                return Err(ConfigError::InvalidInbound(
                    "REALITY target requires a valid TCP or Unix destination".into(),
                ))
            }
        }
    }

    vless::reality_policy::ServerPolicy::new(
        vless::reality_policy::PolicyRef {
            server_names: &reality.server_names,
            min_client_version: reality.min_client_version.as_deref(),
            max_client_version: reality.max_client_version.as_deref(),
            max_time_diff_ms: reality.max_time_diff_ms,
        },
        reality.server_name.as_deref(),
    )
    .map_err(|error| ConfigError::InvalidInbound(error.into()))?;
    if let Some(seed) = &reality.mldsa65_seed {
        vless::validation::validate_reality_key(seed).map_err(|error| {
            ConfigError::InvalidInbound(format!("REALITY ML-DSA-65 seed: {error}"))
        })?;
        if seed == &reality.private_key {
            return Err(ConfigError::InvalidInbound(
                "REALITY ML-DSA seed must differ from its X25519 private key".into(),
            ));
        }
    }
    validate_inbound_optional_non_empty("vless reality.private_key", &reality.private_key)?;
    if vless::validation::validate_reality_key(&reality.private_key).is_err() {
        return Err(ConfigError::InvalidInbound(
            "`vless` inbound `reality.private_key` must be a 32-byte base64url value without padding"
                .to_owned(),
        ));
    }

    for short_id in &reality.short_ids {
        vless::validation::validate_reality_short_id(short_id).map_err(|error| {
            ConfigError::InvalidInbound(format!("`vless` inbound `reality.short_id` {error}"))
        })?;
    }

    if let Some(server_name) = &reality.server_name {
        validate_inbound_optional_non_empty("vless reality.server_name", server_name)?;
    }

    vless::validation::validate_reality_cipher_suites(&reality.cipher_suites).map_err(|error| {
        ConfigError::InvalidInbound(format!(
            "`vless` inbound `reality.cipher_suites` contains {error}"
        ))
    })
}

pub(super) fn validate_vless_reality(reality: &RealityConfig) -> Result<(), ConfigError> {
    vless::reality_spider::Profile::parse(&reality.spider_x)
        .map_err(ConfigError::InvalidOutbound)?;
    if let Some(key) = &reality.mldsa65_verify {
        vless::validation::validate_reality_mldsa_verify(key).map_err(|error| {
            ConfigError::InvalidOutbound(format!("REALITY ML-DSA-65 verification key: {error}"))
        })?;
    }
    validate_outbound_optional_non_empty("vless reality.public_key", &reality.public_key)?;
    if vless::validation::validate_reality_key(&reality.public_key).is_err() {
        return Err(ConfigError::InvalidOutbound(
            "`vless` outbound `reality.public_key` must be a 32-byte base64url value without padding"
                .to_owned(),
        ));
    }

    vless::validation::validate_reality_short_id(&reality.short_id).map_err(|error| {
        ConfigError::InvalidOutbound(format!("`vless` outbound `reality.short_id` {error}"))
    })?;

    if let Some(server_name) = &reality.server_name {
        validate_outbound_optional_non_empty("vless reality.server_name", server_name)?;
    }

    vless::validation::validate_reality_cipher_suites(&reality.cipher_suites).map_err(|error| {
        ConfigError::InvalidOutbound(format!(
            "`vless` outbound `reality.cipher_suites` contains {error}"
        ))
    })?;
    vless::validation::validate_reality_client_fingerprint(&reality.client_fingerprint).map_err(
        |error| {
            ConfigError::InvalidOutbound(format!(
                "`vless` outbound `reality.client_fingerprint` {error}"
            ))
        },
    )
}

/// Validate the XHTTP `mode` field on a `vless` `split_http` transport config.
///
/// `auto` / `stream-one` resolve to the single-connection path; `packet-up` /
/// `stream-up` select the legacy two-connection model. Any other value is
/// rejected. An empty string is treated as the default `auto`.
fn validate_xhttp_mode(kind: &str, mode: &str) -> Result<(), ConfigError> {
    let ctor = if kind == "inbound" {
        ConfigError::InvalidInbound
    } else {
        ConfigError::InvalidOutbound
    };
    vless::validation::validate_xhttp_mode(mode)
        .map_err(|error| ctor(format!("`vless` {kind} split_http.{error}")))
}

fn validate_outbound_endpoint(
    protocol: &'static str,
    server: &str,
    port: u16,
) -> Result<(), ConfigError> {
    if server.trim().is_empty() {
        return Err(ConfigError::InvalidOutbound(format!(
            "`{protocol}` outbound requires a non-empty `server`"
        )));
    }

    if port == 0 {
        return Err(ConfigError::InvalidOutbound(format!(
            "`{protocol}` outbound `port` must be greater than 0"
        )));
    }

    Ok(())
}

fn validate_socks5_users(
    scope: &'static str,
    users: &[Socks5UserConfig],
) -> Result<(), ConfigError> {
    let mut seen = HashSet::new();

    for user in users {
        validate_socks5_credential_part(scope, "username", &user.username)?;
        validate_socks5_credential_part(scope, "password", &user.password)?;
        if !seen.insert(user.username.as_str()) {
            return Err(ConfigError::InvalidInbound(format!(
                "`{scope}` contains duplicate username `{}`",
                user.username
            )));
        }
    }

    Ok(())
}

fn validate_socks5_outbound_auth(
    username: Option<&str>,
    password: Option<&str>,
) -> Result<(), ConfigError> {
    match (username, password) {
        (None, None) => Ok(()),
        (Some(username), Some(password)) => {
            validate_socks5_outbound_credential_part("username", username)?;
            validate_socks5_outbound_credential_part("password", password)
        }
        _ => Err(ConfigError::InvalidOutbound(
            "`socks5` outbound requires both `username` and `password`, or neither".to_owned(),
        )),
    }
}

fn validate_socks5_outbound_credential_part(
    field: &'static str,
    value: &str,
) -> Result<(), ConfigError> {
    socks5::validate_credential_part(value, field).map_err(|error| {
        ConfigError::InvalidOutbound(format!("`socks5` outbound `{field}` is invalid: {error}"))
    })
}

fn validate_socks5_credential_part(
    scope: &'static str,
    field: &'static str,
    value: &str,
) -> Result<(), ConfigError> {
    socks5::validate_credential_part(value, field).map_err(|error| {
        ConfigError::InvalidInbound(format!("`{scope}` `{field}` is invalid: {error}"))
    })
}

fn validate_inbound_optional_non_empty(
    field: &'static str,
    value: &str,
) -> Result<(), ConfigError> {
    if value.trim().is_empty() {
        return Err(ConfigError::InvalidInbound(format!(
            "`{field}` must not be empty"
        )));
    }

    Ok(())
}

fn validate_outbound_optional_non_empty(
    field: &'static str,
    value: &str,
) -> Result<(), ConfigError> {
    if value.trim().is_empty() {
        return Err(ConfigError::InvalidOutbound(format!(
            "`{field}` must not be empty"
        )));
    }

    Ok(())
}

fn validate_inbound_ws_headers(
    field: &'static str,
    headers: &std::collections::HashMap<String, String>,
) -> Result<(), ConfigError> {
    for key in headers.keys() {
        let key_lower = key.to_lowercase();
        if is_reserved_ws_header(&key_lower) {
            return Err(ConfigError::InvalidInbound(format!(
                "`{field}` contains reserved header `{key}` which is managed by WebSocket handshake",
            )));
        }
    }

    Ok(())
}

fn validate_outbound_ws_headers(
    field: &'static str,
    headers: &std::collections::HashMap<String, String>,
) -> Result<(), ConfigError> {
    for key in headers.keys() {
        let key_lower = key.to_lowercase();
        if is_reserved_ws_header(&key_lower) {
            return Err(ConfigError::InvalidOutbound(format!(
                "`{field}` contains reserved header `{key}` which is managed by WebSocket handshake",
            )));
        }
    }

    Ok(())
}

fn is_reserved_ws_header(header: &str) -> bool {
    const RESERVED_HEADERS: &[&str] = &[
        "host",
        "connection",
        "upgrade",
        "sec-websocket-key",
        "sec-websocket-version",
        "sec-websocket-protocol",
        "sec-websocket-extensions",
        "sec-websocket-accept",
    ];
    RESERVED_HEADERS.contains(&header)
}

fn normalize_uuid_key(value: &str) -> String {
    value
        .bytes()
        .filter(|byte| *byte != b'-')
        .map(|byte| char::from(byte.to_ascii_lowercase()))
        .collect()
}

fn validate_shadowsocks_cipher(kind: &'static str, cipher: &str) -> Result<(), ConfigError> {
    shadowsocks::validation::validate_cipher(cipher)
        .map(|_| ())
        .map_err(|error| {
            let message = format!("`shadowsocks` {kind} cipher is not valid: {error}");
            match kind {
                "inbound" => ConfigError::InvalidInbound(message),
                _ => ConfigError::InvalidOutbound(message),
            }
        })
}

fn validate_optional_positive(name: &str, value: Option<u64>) -> Result<(), ConfigError> {
    if value == Some(0) {
        return Err(ConfigError::InvalidOutbound(format!(
            "`{name}` must be greater than 0"
        )));
    }
    Ok(())
}

fn validate_optional_mux_concurrency(name: &str, value: Option<u32>) -> Result<(), ConfigError> {
    validate_optional_positive(name, value.map(u64::from))?;
    if value.is_some_and(|value| value > u16::MAX as u32) {
        return Err(ConfigError::InvalidOutbound(format!(
            "`{name}` must not exceed {}",
            u16::MAX
        )));
    }
    Ok(())
}

fn validate_mux_response_backlog(
    name: &str,
    frames: Option<u32>,
    bytes: Option<u64>,
    validate: fn(Option<u32>, Option<u64>) -> Result<(), &'static str>,
) -> Result<(), ConfigError> {
    let invalid = |message: String| {
        if name.contains("inbound") {
            ConfigError::InvalidInbound(message)
        } else {
            ConfigError::InvalidOutbound(message)
        }
    };

    validate(frames, bytes).map_err(|error| invalid(format!("`{name}` {error}")))
}

fn validate_shadowsocks_password(
    kind: &'static str,
    cipher: &str,
    password: &str,
) -> Result<(), ConfigError> {
    shadowsocks::validation::validate_password(cipher, password).map_err(|error| {
        shadowsocks_password_error(
            kind,
            format!("`shadowsocks` {kind} password is invalid: {error}"),
        )
    })
}

fn shadowsocks_password_error(kind: &'static str, message: String) -> ConfigError {
    match kind {
        "inbound" => ConfigError::InvalidInbound(message),
        _ => ConfigError::InvalidOutbound(message),
    }
}
