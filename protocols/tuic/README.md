# TUIC v5

> 参照 EAimTY/tuic 1.0.0 | Crate: `tuic`

TUIC v5 是基于 QUIC（TLS 1.3）的代理协议，利用 QUIC 原生流复用与无序数据报传输，支持 TCP 中继以及 `native` / `quic` 双模式 UDP 中继。

## 协议来源

| 项目 | 来源 |
|------|------|
| 参照实现 | [EAimTY/tuic](https://github.com/EAimTY/tuic) |
| 对标版本 | `tuic-client-1.0.0` / `tuic-server-1.0.0` (commit `a299ef02d9f4ab5a0edbf58b9998f41bf768b332`) |
| 本实现 | `tuic` crate (`version = "1.0.0"`) |

## 功能对齐状态

| 特性 | 状态 |
|------|------|
| QUIC TLS 1.3 载体与 `export_keying_material` 令牌鉴权 | ✅ |
| `Connect` / `Packet` / `Dissociate` / `Heartbeat` 命令 | ✅ |
| TCP 入站与出站（QUIC 双向流） | ✅ |
| UDP `native`（QUIC Datagram）与 `quic`（QUIC 单向流）中继模式 | ✅ |
| UDP 分片与有界重组 | ✅ |
| 拥塞控制（`cubic` / `new_reno` / `bbr`） | ✅ |
| 入站多用户（UUID + 密码）鉴权与出站连接池 | ✅ |

## 架构

`default` / `validation` 特性仅包含协议元数据、wire 编解码、分片器与配置校验；`runtime` 特性启用 QUIC 连接配置、入站/出站运行时，并通过 `zero_transport::runner::quic_pool` 与 `RuntimeHost` 集成。

```text
src/lib.rs            — crate root and feature-gated exports
src/metadata.rs       — protocol identity and metadata
src/validation.rs     — validation-only config and credential checks
src/wire.rs           — TUIC v5 command and address wire codec (Connect/Packet/Dissociate/Heartbeat)
src/fragment.rs       — UDP datagram fragmentation and bounded reassembly
src/quic_config.rs    — QUIC TLS 1.3 transport and congestion control (cubic/new_reno/bbr)
src/inbound/          — server profile, TLS export_keying_material auth, stream and datagram dispatch
src/outbound/         — client profile, QuicPool wiring, session driver, native/quic UDP relay
src/component.rs      — RuntimeHost inbound and outbound component factories
src/component/limits.rs — component task and resource limit definitions
```

## 参考

- [EAimTY/tuic](https://github.com/EAimTY/tuic)
