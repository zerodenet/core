# AnyTLS

> 参照 anytls/anytls-go v0.0.13 | Crate: `anytls`

AnyTLS 是基于 TLS 载体的代理协议，通过可配置填充方案（padding scheme）、单连接多路复用会话（协议 `v=2`）与空闲会话池缓解 TLS-in-TLS 流量特征。

## 协议来源

| 项目 | 来源 |
|------|------|
| 参照实现 | [anytls/anytls-go](https://github.com/anytls/anytls-go) |
| 对标版本 | `v0.0.13` (commit `9666872946857b50a74fdb692896d77b53773cb2`) |
| 本实现 | `anytls` crate (`version = "0.0.13"`) |

## 功能对齐状态

| 特性 | 状态 |
|------|------|
| SHA-256 密码鉴权 | ✅ |
| 协议 `v=2` 帧格式与多路复用会话 | ✅ |
| 可配置 padding scheme（默认方案 MD5 `75cff2ad89aadf5e257059ee571ebe11`） | ✅ |
| `cmdUpdatePaddingScheme` 服务端填充策略下发与协商 | ✅ |
| `cmdSYNACK` 流建连确认 | ✅ |
| 出站空闲会话池（检查间隔、空闲超时、最小空闲连接数） | ✅ |
| TCP 入站与出站（TLS 载体） | ✅ |
| UDP 中继（UoT v2） | ✅ |

## 架构

`default` / `validation` 特性仅暴露元数据和配置校验逻辑，保持与具体运行时解耦；`runtime` 特性启用完整协议会话、空闲会话池及基于 `zero_transport::runner` 的 `RuntimeHost` 组件集成。

```text
src/lib.rs            — crate root and feature-gated exports
src/metadata.rs       — protocol identity and metadata
src/validation.rs     — validation-only config and padding scheme checks
src/auth.rs           — SHA-256 authentication handshake
src/wire.rs           — protocol v=2 frame encoding/decoding (cmdSYN, cmdSYNACK, cmdUpdatePaddingScheme)
src/padding.rs        — configurable padding scheme and default MD5 75cff2ad89aadf5e257059ee571ebe11
src/session/          — multiplexed session driver and virtual stream state
src/pool.rs           — client idle session pool and idle reaping
src/client.rs         — outbound AnyTLS client handshake and session setup
src/server.rs         — inbound AnyTLS server handshake and session dispatch
src/uot.rs            — UDP-over-TCP (UoT v2) framing and relay
src/component/        — RuntimeHost inbound, outbound, and pool runner wiring
```

## 参考

- [anytls/anytls-go](https://github.com/anytls/anytls-go)
