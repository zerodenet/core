# Vendor Baseline & Retirement Ledger (0.0.3)

`vendor/` is strictly frozen to a monotonically shrinking allowlist enforced by
`tests/workspace_architecture.rs` (`vendor_directory_and_crates_io_patches_are_frozen_to_shrinking_allowlist`).
Never add new crates to `vendor/` or `[patch.crates-io]`. When a vendored crate
is retired, shrink `ALLOWED_VENDOR_DIRS` in `tests/workspace_architecture.rs`,
`[patch.crates-io]` in root `Cargo.toml`, and this ledger in the same commit.

## Active Frozen Vendor Inventory (5 crates)

| Vendor Directory | Upstream Base | Patch Doc | Patch Surface | Retirement Condition |
| --- | --- | --- | --- | --- |
| `h2` | `h2` 0.4.14 (`e2826c54601a`) | `vendor/h2/ZERO-PATCH.md` | `client::Builder::peer_application_settings` (authenticated TLS ALPS pre-preface SETTINGS validation/apply without ACK) | Upstream `h2` ships RFC/ALPS pre-preface peer settings API |
| `openssl-sys-0.9.117-openssl4` | `openssl-sys` 0.9.117 (`db9c9e2f5db2`) | `vendor/openssl-sys-0.9.117-openssl4/PATCHED.md` | Pins `openssl-src = "=400.0.1"` (OpenSSL 4.0.2) required by `crates/transport/src/tls/openssl/context.rs::require_openssl_4_0_2`, plus target-keyed static artifact caching in `build/find_vendored.rs` | Upstream `openssl-sys` on crates.io switches/supports `openssl-src` 400.x (checked 2026-12-03: latest upstream `0.9.118` still pins `openssl-src = "^300.2.0"`) |
| `quinn` | `quinn` 0.11.9 (crates.io) | `vendor/quinn/ZERO-PATCH.md` | `Runtime::spawn_driver` (`DriverOrigin`/`DriverExit` preserving endpoint/connection identity, original `io::Error`, and `ConnectionError`), `Endpoint::retire_socket` (bridging `quinn-proto`'s `retire_closed`), and `Connection::peer_bidi_stopped` (idle HTTP/3 `STOP_SENDING` observation) | Upstream `quinn` exposes typed driver exit/origin hooks and early socket retirement, or Zero replaces `quinn` with a first-party async QUIC driver over `quinn-proto` / in-house QUIC |
| `quinn-proto` | `quinn-proto` 0.11.14 (crates.io) | `vendor/quinn-proto/ZERO-PATCH.md` | Protocol-neutral pacing-rate / exact per-packet feedback controller hooks, optional receive-window policy, close-only packet congestion bypass, `retire_closed` | Upstream `quinn-proto` exposes explicit pacing rate, per-packet loss/ack feedback, dynamic receive-window policy, and close-only congestion bypass |
| `rustls` | `rustls` 0.23.40 (`b44c09fbca51`) | `vendor/rustls/ZERO-PATCH.md` | `ClientHelloProfileProvider` presentation hook (surviving ECH/HRR), opt-in `legacy-client` TLS 1.2 CBC/RSA/DHE/3DES suites, TLS 1.3 ALPS (17513/17613) negotiation & ticket retention | Upstream `rustls` supports ClientHello presentation profiles, ALPS negotiation, and legacy TLS 1.2 client compatibility |

## Retired Vendor Crates

- **`gotatun` (0.9.2)** — Retired on 2026-12-03: replaced by a first-party pure-Rust WireGuard `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` engine directly inside `protocols/wireguard/src/engine/` (`crypto`, `packet`, `replay`, `session`, `handshake`, `rate_limiter`, `index_table`, `timers`, `tunn`) with native `ZeroizeOnDrop` (`chacha20poly1305` + `poly1305/zeroize` + `x25519-dalek/zeroize`), native prepaid `PacketBuffer` custody, deferred replay commitment (`PreparedDataCommit`), and exact `next_timer_delay` projection.
- **`hyper` (1.9.0)** — Retired on 2026-12-03: `zero-transport::split_http` now drives HTTP/2 clients directly via `split_http::h2_client` over `h2` (preserving TLS ALPS `peer_application_settings`, explicit executor delegation, keepalive pings, and owned `h2::Error` observation) and uses leading-prefix inspection (`PrefixedSocket`) in `split_http::server` to disable HTTP/1 `half_close` on `GET ` download streams without patching `hyper`.

## Verification & Governance Rules

- Every directory in `vendor/` MUST have a `ZERO-PATCH.md` or `PATCHED.md` file
  and MUST be listed in this ledger (enforced by `tests/workspace_architecture.rs`).
- Run vendor-specific regression suites whenever updating any vendored crate:
  - `h2` / `rustls`: `cargo test -p zero-transport --all-features h2_alps` and `cargo test -p zero-transport --all-features managed_h2`
  - `quinn` / `quinn-proto`: `cargo test --manifest-path vendor/quinn-proto/Cargo.toml --target-dir target --lib`
  - Workspace guard: `cargo test --test workspace_architecture --all-features`
