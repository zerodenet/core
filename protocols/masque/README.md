# MASQUE

> 参照 RFC 9298 (CONNECT-UDP) & RFC 9484 (CONNECT-IP) over HTTP/3 (RFC 9114 / RFC 9297) | Crate: `masque`

MASQUE 是基于 HTTP/3（QUIC / TLS 1.3）的标准化隧道协议，通过 Extended CONNECT（RFC 9220）、HTTP Datagrams 与 Capsule 协议（RFC 9297）实现 `CONNECT-UDP`（RFC 9298）UDP 数据报中继及 `CONNECT-IP`（RFC 9484）三层 IP 隧道传输。

## 协议来源

| 项目 | 来源 |
|------|------|
| 参照规范 | [RFC 9298 (CONNECT-UDP)](https://datatracker.ietf.org/doc/html/rfc9298) / [RFC 9484 (CONNECT-IP)](https://datatracker.ietf.org/doc/html/rfc9484) / [RFC 9297](https://datatracker.ietf.org/doc/html/rfc9297) / [RFC 9114](https://datatracker.ietf.org/doc/html/rfc9114) |
| 协议类型 | IETF RFC 标准协议（无固定上游实现发行版本） |
| 本实现 | `masque` crate (`version = "0.1.0"`) |

## 功能对齐状态

| 特性 | 状态 |
|------|------|
| 零外部依赖 HTTP/3 帧、Static QPACK（RFC 9204）与 RFC 7541 Huffman 编解码 | ✅ |
| QUIC VarInt（RFC 9000）、HTTP Datagrams（RFC 9297）与 Capsule 编解码 | ✅ |
| RFC 6570 URI Template 展开与解析（`CONNECT-UDP` / `CONNECT-IP`） | ✅ |
| `CONNECT-UDP`（RFC 9298）入站与出站 UDP 中继 | ✅ |
| `CONNECT-IP`（RFC 9484）入站与出站 IP 隧道（CIDR 地址池、`ADDRESS_ASSIGN` / `ROUTE_ADVERTISEMENT` Capsule 与 `zero-stack` 用户态协议栈终止） | ✅ |
| 运行模式选择（`connect-udp` / `connect-ip` / `both`） | ✅ |
| Bearer Token 鉴权（单令牌、多用户策略与可选匿名模式） | ✅ |
| QUIC 拥塞控制（`cubic` / `new_reno` / `bbr`）、0-RTT 握手与出站连接池 | ✅ |

## 架构

`default` / `validation` 特性仅包含协议元数据、HTTP/3 与 QPACK 编解码、Capsule / Datagram / URI 模板 wire 编解码及配置校验；`runtime` 特性启用 QUIC 连接配置、CIDR 地址池、`zero-stack` 生命周期集成及入站/出站运行时，并通过 `zero_transport::runner::quic_pool` 与 `RuntimeHost` 集成。

```text
src/lib.rs              — crate root and feature-gated exports
src/metadata.rs         — protocol identity and capability metadata
src/validation.rs       — validation-only mode, URI template, CIDR, MTU, and QUIC checks
src/h3/                 — zero-dependency HTTP/3 frame, Static QPACK (RFC 9204), and Huffman codecs
src/wire/               — QUIC VarInt, Capsule (RFC 9297/9484), HTTP/3 Datagram, and URI template codecs
src/quic_config.rs      — QUIC TLS 1.3 transport and congestion control (cubic/new_reno/bbr)
src/ip_pool.rs          — IPv4/IPv6 CIDR address pool allocation for CONNECT-IP
src/stack_owner.rs      — RuntimeHost-owned zero-stack lifecycle adapter for CONNECT-IP
src/inbound/            — HTTP/3 QUIC connection multiplexer, CONNECT-UDP and CONNECT-IP handlers
src/outbound/           — QuicPool wiring, HTTP/3 session driver, and Stream/Datagram role factories
src/component.rs        — RuntimeHost inbound and outbound component factories
src/component/limits.rs — component task and resource limit definitions
```

## 参考

- [RFC 9298 — Proxying UDP in HTTP](https://datatracker.ietf.org/doc/html/rfc9298)
- [RFC 9484 — Proxying IP in HTTP](https://datatracker.ietf.org/doc/html/rfc9484)
- [RFC 9297 — HTTP Datagrams and the Capsule Protocol](https://datatracker.ietf.org/doc/html/rfc9297)
- [RFC 9114 — HTTP/3](https://datatracker.ietf.org/doc/html/rfc9114)
