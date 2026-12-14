# Protocols

外部代理协议的独立实现。每个 crate 以协议规范或上游实现为参考，能力状态以当前代码和测试为准。

具有上游实现的协议包，其版本与选定上游实现版本一一对应；对照固定 tag/commit，不默认追随最新版。包版本、锁文件、参考说明、默认互通脚本和基线 CI 应保持一致。版本号标识对标目标，完整度仍以逐项实现和验收为准。RFC 协议没有上游实现发行版本。

## 当前实现

| Crate | 协议 | 参照 | TCP | UDP | MUX | 传输 | 外部互通测试 |
|-------|------|------|-----|-----|-----|------|--------------|
| `vless` | VLESS | Xray-core | ✅ | ✅ | ✅ | TLS / REALITY / WS / gRPC / H2 / XHTTP / mKCP / QUIC | `vless_xray_interop` |
| `shadowsocks` | Shadowsocks | shadowsocks-rust | ✅ | ✅ | — | TCP / UDP (含 SIP003/2022) | `shadowsocks_xray_interop` |
| `trojan` | Trojan | trojan-go | ✅ | ✅ | ⚠️ (Mux.Cool; 无 smux) | TLS / WS / gRPC | `trojan_go_interop` / `trojan_xray_interop` |
| `hysteria2` | Hysteria2 | hysteria | ✅ | ✅ | — | QUIC (H3 / Salamander) | `hysteria2_official_interop` / `hysteria2_sing_box_interop` |
| `mieru` | Mieru | mieru v3.33.0 | ✅ | ✅ | ✅ | TCP / UDP | `mieru_official_interop` / `mieru_xray_interop` |
| `socks5` | SOCKS5 | RFC 1928 | ✅ | ✅ | — | TCP / UDP | 内置套件 |
| `http` | HTTP / HTTPS CONNECT | RFC 7231 / RFC 9110 | ✅ (入站+出站) | — | — | TCP / TLS | 内置套件 |
| `anytls` | AnyTLS | anytls-go v0.0.13 | ✅ | ✅ (UoT v2) | ✅ | TLS | `anytls_official_interop` |
| `tuic` | TUIC v5 | EAimTY/tuic 1.0.0 | ✅ | ✅ (native / quic) | ✅ (QUIC) | QUIC | `tuic_official_interop` |
| `masque` | MASQUE | RFC 9298 / RFC 9484 | ✅ (CONNECT-IP) | ✅ (CONNECT-UDP / IP) | ✅ (HTTP/3) | QUIC | 内置套件 (`proxy_masque_shadowtls`) |
| `shadowtls` | ShadowTLS v3 | ihciah/shadow-tls v0.2.25 | ✅ | — | — | TLS | `shadowtls_official_interop` |
| `vmess` | VMess | Xray-core | ✅ | ✅ | ✅ (Mux.Cool) | TCP / TLS / WS / gRPC | `vmess_xray_interop` |
| `wireguard` | WireGuard | wireguard-go | ✅ | ✅ | — | UDP | `wireguard_go_interop` / `wireguard_xray_interop` |
| `tailscale` | Tailscale | tailscale v1.106.4 | ✅ | ✅ | — | UDP / TLS (DERP + ts2021) | `tailscale_headscale_interop` / `proxy_tailscale` |

## 不是外部协议

`direct` 和 `block` 是内置出站动作，不是独立的外部协议，逻辑位于 `zero-engine` 和 `zero-proxy`。

## 各协议详情

每个协议 crate 下的 `README.md` 包含：
- 协议来源和能力状态
- 功能对齐状态表（✅ 已实现 / ❌ 待实现 / ⚠️ 部分实现）
- 架构文件说明
- 上游参考链接
