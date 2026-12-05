# HTTP Proxy

> RFC 7231 / RFC 9110 / RFC 9112 | Crate: `http` (`version = "0.0.1"`)

该 crate 实现 Zero 的 HTTP 代理能力：入站支持 `CONNECT` 隧道与标准 absolute-form HTTP 正向代理请求；出站支持 HTTP/HTTPS `CONNECT` 隧道，支持可选 Basic 认证、自定义请求头以及可选 TLS 载体。

## 协议来源

| 项目 | 来源 |
|------|------|
| HTTP/1.1 语义（原规范 / 现行规范） | [RFC 7231](https://www.rfc-editor.org/rfc/rfc7231) / [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110) |
| HTTP/1.1 消息语法与 request-target | [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112) |
| 本实现 | `http` crate (`version = "0.0.1"`) |

## 功能对齐状态

| 特性 | 状态 |
|------|------|
| 入站：`CONNECT` authority-form 解析与 `200 Connection Established` 响应 | ✅ |
| 入站：absolute-form `http://` GET/POST 等请求解析与 origin-form 改写 | ✅ |
| 入站：目标地址提取并进入统一路由流程（`http` 与 `mixed` 复用） | ✅ |
| 入站：HTTPS 隧道 | ✅，通过 `CONNECT` |
| 入站：absolute-form `https://` 请求 | 不支持；客户端应使用 `CONNECT` |
| 出站：HTTP `CONNECT` 隧道（TCP 载体） | ✅ |
| 出站：HTTPS `CONNECT` 隧道（可选 TLS 载体） | ✅ |
| 出站：可选 `Proxy-Authorization: Basic` 认证 | ✅ |
| 出站：自定义请求头（`headers`） | ✅ |

## 入站流程

```text
accept request
  -> parse CONNECT authority or absolute HTTP URI
  -> return CONNECT or forward destination facts and wire metadata
  -> host mints one real Session identity for each admitted request
  -> evaluate route rules
  -> connect selected upstream
  -> CONNECT: reply 200 and relay tunnel
  -> forward request: replay origin-form request head and relay response
```

## 出站流程

```text
dial upstream proxy (TCP or optional TLS carrier)
  -> write CONNECT host:port HTTP/1.1 with Host, optional Proxy-Authorization (Basic), and custom headers
  -> parse HTTP/1.1 status line and response headers
  -> 2xx: confirm tunnel and hand off stream for relay
  -> 407 / non-2xx: report auth-required or upstream rejection error
```

## 关键文件

```text
src/lib.rs                   — crate root and public exports (#![no_std] core)
src/parse.rs                 — request-line, authority, and absolute URI parsing
src/wire.rs                  — HTTP/1.1 head encoding, reading, and header helpers
src/body.rs                  — HTTP message body and chunked transfer relay helpers
src/validation.rs            — validation-only credential and header checks
src/inbound.rs               — inbound request acceptance and responses
src/inbound/command.rs       — destination facts and compatibility request conversion
src/inbound/forward.rs       — forward wire metadata and legacy request wrapper
src/outbound.rs              — pure #![no_std] HTTP CONNECT outbound handshake
src/component.rs             — runtime-gated inbound/outbound component exports
src/component/outbound.rs    — StatelessOutboundFactory wiring with optional TLS carrier
src/component/outbound/options.rs — validated outbound options, Basic auth, and headers
```

`runtime` enables the inbound listener/reply components and the `StatelessOutboundFactory`-backed HTTP/HTTPS CONNECT outbound over Tokio and `zero-transport`. The default/`validation` feature set keeps parsing, wire framing, and validation `#![no_std]` and independent of a runtime. Production HTTP and mixed CONNECT use the same host admission, routing, accounting and relay path; the reply is emitted after local upstream readiness. HTTP forward messages use the same message executor with a host-minted identity for each message. Locally handled redirects consume destination facts directly. The legacy request API remains available for Rust callers.
