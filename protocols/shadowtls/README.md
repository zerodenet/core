# ShadowTLS v3

> 参照 ihciah/shadow-tls v0.2.25 | Crate: `shadowtls`

ShadowTLS v3 是伪装为真实 TLS 1.3 握手的传输层包装协议：服务端在握手阶段将连接透明中继至真实的伪装握手服务器（handshake server），并仅在校验客户端 `ClientHello.legacy_session_id` 中的 4 字节 HMAC-SHA1 标签后，将已认证连接切换至滚动 HMAC-SHA1 认证的 TLS `ApplicationData`（`0x17`）通道并转发至后端 `detour` 目标；未认证连接继续原样回落至握手服务器以抵抗主动探测。

## 协议来源

| 项目 | 来源 |
|------|------|
| 参照实现 | [ihciah/shadow-tls](https://github.com/ihciah/shadow-tls) |
| 对标版本 | `v0.2.25` |
| 上游提交 | `dee3a5a819d6f56cfdd56c44a0d42be186c44238` |
| 本实现 | `shadowtls` crate (`version = "0.2.25"`) |

## 功能对齐状态

| 特性 | 状态 |
|------|------|
| ShadowTLS v3 协议版本（仅支持 v3） | ✅ |
| `ClientHello.legacy_session_id` 4 字节 HMAC-SHA1 签名与恒定时间验签 | ✅ |
| 真实 TLS 1.3 握手服务器中继与按 SNI 映射（`handshake_for_server_name`） | ✅ |
| 握手阶段伪装 `ApplicationData` 记录 XOR 掩码与严格模式（`strict_mode`）TLS 1.3 校验 | ✅ |
| 握手后滚动 HMAC-SHA1 认证 `ApplicationData` 流（`ShadowTlsV3Stream`） | ✅ |
| 出站自定义 ClientHello TLS 指纹（基于 `zero-ztls` `Tls13Stream`）与自定义 CA | ✅ |
| 入站多用户（`users` / 策略属性）、单密码兼容及后端 `detour_server` / `detour_port` 转发 | ✅ |
| 未认证连接透明回落至伪装握手服务器（抗主动探测） | ✅ |

## 架构

`default` / `validation` 特性仅暴露元数据和配置校验逻辑，保持与具体运行时解耦；`runtime` 特性启用 TLS 1.3 记录解析、滚动 HMAC-SHA1 密码学原语、客户端/服务端握手与流包装，并通过 `zero_transport::runner`（`StandardTcpInboundFactory` / `StatelessOutboundFactory`）与 `RuntimeHost` 集成。

```text
src/lib.rs                — crate root and feature-gated exports
src/metadata.rs           — protocol identity and capability metadata
src/validation.rs         — validation-only version (v3), password, SNI, handshake, and detour checks
src/crypto.rs             — rolling HMAC-SHA1 engine and decoy ApplicationData XOR masking
src/tls_parser.rs         — TLS 1.3 record, ClientHello/ServerHello parsing, and SessionID HMAC helpers
src/stream.rs             — authenticated post-handshake ApplicationData stream (ShadowTlsV3Stream)
src/client.rs             — outbound ShadowTLS v3 client handshake powered by ztls::Tls13Stream
src/server.rs             — inbound ShadowTLS v3 server handshake, multi-user store, and decoy relay
src/component/mod.rs      — hosted inbound and outbound runtime component exports
src/component/inbound.rs  — RuntimeHost StandardTcpInboundFactory wiring for ShadowTLS inbound
src/component/outbound.rs — RuntimeHost StatelessOutboundFactory wiring for ShadowTLS outbound
```

## 参考

- [ihciah/shadow-tls](https://github.com/ihciah/shadow-tls)
