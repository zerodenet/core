# Mobile integration: latest upstream architecture

## Source baseline

- Develop: `2f120fc6d651ccf7ea7ff2c29aa9225917d463d5`.
- Mobile: `51d5135fbb52a14ffe83a061fcfbc711f4ef4521`.
- Integration merge: `0158948ac11f592fb78c27ef2c5a620627e9711b`.
- The independent SSH worktree is not part of this integration.

Latest upstream ownership, feature surfaces and protocol versions are canonical.
Client behavior is migrated into that design, not restored as a parallel legacy
runtime. The pre-integration client snapshot remains available in stash object
`35de5334074e1770281e69bf731000c6628fb0fa`; this is recovery evidence, not a build
input or an additional implementation shipped to clients.

## Migration decisions

| Behavior | Current implementation |
| --- | --- |
| Mobile embedding | Real Proxy, ABI 3, per-instance protector and system-DNS overrides; no global protector or duplicate Android TUN implementation. |
| Network transition | Upstream WireGuard in-place UDP rebind, Shadowsocks UDP rotation and local TUN route repair; no restored full-rebuild fallback. |
| Early Direct DNS | Latest hosts/attribution and resolver/network generations feed one candidate scheduler; only the preferred family is delivered early so a faster nonpreferred answer cannot monopolize the serial controlled connect. DNS may overlap one native connect. No unprepaid second FD and no TLS/protocol replay. |
| Async protection | Borrowed descriptors and existing persistent original owners; async acquisition shares synchronous policy validation and receipt machinery. |
| Native close settlement | A native-only caller can observe the original immutable close stamp without taking the native polling gate. Full settlement remains serialized through caller/view and Host acknowledgements and consumes the unique retained report; these are separate proofs. |
| Rustls reuse | The existing bounded config cache also holds stateless ordinary TCP configurations; per-handshake SNI remains independent. No second ticket cache or task-local cache-generation layer. |
| Packet admission | RX/control headroom inside the existing TX and metadata ceilings; impossible requests return Capacity rather than waiting forever on Busy. |
| TCP progress | Submitted retransmissions, not local queue refusal, trigger congestion reduction. Half-open accounting uses the same connection table. |
| Idle work | Domain-local notifications for quota storage, telemetry readers and empty Datagram retirement owners. The finite retirement budget starts only when an original needs retirement; no generic replacement notification/lifecycle framework. |
| Raw-IP retirement | Independent peers close concurrently through the latest common endpoint runtime and the same original close/view/Scope receipts; failed or cancelled originals remain owned for retry. No WireGuard-only replacement pool. |
| QUIC maintenance | Empty pools wait for entry notifications without a periodic timer; the same owner/Scope drives nonempty maintenance and awaits original receipts. |
| HTTP credentials | `http_basic` is a distinct, IPv4-loopback-only inbound configuration; protocol-owned validation, one authorization header, redacted diagnostics and the standard HTTP listener factory. |
| Probe timing | Default `runtime.latency_test_mode` remains `end_to_end` and is omitted when serialized. Opt-in `unified` measures a second HEAD only on the same clean persistent HTTP/1.1 stream, within the original deadline and a one-second warm budget; failure falls back to the cold sample. |
| Reverse control link | The direct underlay selects egress with the same canonical dial policy used to connect; no separate bypass or control-link lifecycle implementation. |

The old process-global telemetry ring and global TUN counters are not migrated:
they would mix independent hosts and offline probes. The old demand-LiveCell
catalog/start framework is not restored over upstream retirement waves. The
unmeasured slab allocator, UDP-DNS hedge, fixed duplicate Happy Eyeballs scheduler
and changed global concurrency/DNS defaults are not shipped by this integration.

An identical-config reload still restarts the bridge's active VLESS reverse
service and reconnects its control connection. This is existing upstream
behavior, unchanged by this integration. Reusing the catalog's wire component
does not preserve that separate service scope. Until the portal processes the
old connection's EOF, that stale worker can still appear live and selectable;
requests in this transition window can fail. Listener and ordinary component
reuse guarantees must not be presented as uninterrupted reverse-service reuse.

The reverse test fixture uses `RunningProxy::wait_ready` for initial startup,
not a configuration reload as a startup barrier. Its existing ten-second
startup and five-second accepted-carrier waits are unchanged. The accepted
original must be live and contained by the actual provider. This is not a
reservation or a general post-reload readiness guarantee. Shared gRPC and
metadata parents can outlive a logical worker, so the fixture does not demand
physical-parent replacement. Explicit source-budget reload tests and their
original closure assertions remain unchanged.

## Mobile size boundary

Production Android builds select the `zero-ffi` package explicitly:

```sh
cargo build --release --target aarch64-linux-android -p zero-ffi \
  --no-default-features --features mobile
cargo tree --locked --target aarch64-linux-android -p zero-ffi \
  --no-default-features --features mobile -e normal,build,features
```

The default `mobile` protocol allowlist is unchanged. New protocol runtimes are
opt-in through `zero-ffi/full` or explicitly selected dependency features; they
do not inherit the root CLI's all-feature defaults. Config validation-only
protocol dependencies do not enable those runtimes. Architecture tests enforce
both the mobile allowlist and the explicit full-feature additions.

TLS/QUIC still pulls the upstream vendored OpenSSL backend. Absence of a dynamic
`libssl.so` dependency is not evidence that static OpenSSL is absent. There is
no APK project in this repository: native library/dependency checks are not APK
size or Android-device performance measurements.

## Verification scope

Native checks use macOS arm64 and Rust 1.100.1. The all-feature test environment
sets `RUST_MIN_STACK=16777216`, `RUST_TEST_THREADS=2` and the real physical IPv4
interface for native UDP fixtures. Debug information and incremental compilation
are disabled for the native verification build to bound local disk usage.

Final verification on the combined source:

| Check | Result |
| --- | --- |
| `cargo test --locked --workspace --all-features --no-fail-fast` | Pass, exit 0; 6,163 passed, zero failed, 180 existing ignored across 189 target results. |
| `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings` | Pass, exit 0 on the final combined source. |
| `cargo fmt --all --check` and explicit test-layout validation | Pass; 370 integration source files, 110 targets, zero layout errors. |
| CI scope action tests | Pass; 24 tests. |
| Android arm64 minimal mobile cross-check | Final rerun passed, exit 0; 21 existing feature-dependent warnings. |

All seven XHTTP source hashes, the three final reverse-test source hashes and
the seven restored reverse production hashes match after the native checks.

Existing ignored official-interop, device and long-running qualification tests
remain ignored. These results do not claim those external environments were
exercised. Interrupted workspace attempts and failing fixture experiments were
not counted as successful runs.

Targeted post-fix evidence includes:

- Reverse startup: the retained-closed-original negative fails with the old
  nonempty-history condition and passes with the final startup observer. All
  seven reverse cases pass, including shared gRPC/metadata parents and the
  unchanged explicit source-budget replacement test. The original failing
  stream/datagram case passes sixty serial executions under six CPU-load
  workers on one binary. All seventy owned build, test and load PIDs are gone.
  Native, driver and Host closure assertions remain intact; there are no
  business retries or longer timeouts.
- Three original native-settlement tests, including concurrent full waiters,
  cancellation, a native-only caller queued before the close stamp, and delayed
  Host ACK. The taskless concurrent-retirement regression also passes twenty
  consecutive executions on the final combined close implementation.
- Thirty four-thread FFI rounds: all 120 executions passed with real TCP
  acceptance, per-instance protector counts and peer EOF; no five-second
  cleanup stall recurred.
- Thirty same-journal backpressure rounds and all four related connector cases
  pass. The fixture waits for the real source reservation before exposing the
  first event to history replay; Ready or a storage-blocked flag alone is not
  evidence that live admission happened. Production connector code is unchanged.
- The unchanged whole-Proxy sixty-second zero-wake assertion, real Datagram
  retirement notification/close receipts, UDP flows and reader-gated sampling.
- Android arm64 `zero-ffi --no-default-features --features mobile` cross-check
  with NDK 27.3.13750724. Feature-dependent upstream warnings remain; this is not
  a warning-free release build or an APK measurement.
- The Kotlin/JNI wrapper concurrency fixture on a JVM with JNI stubs. This
  validates wrapper ordering, not Android ART or on-device Rust/JNI behavior.

Dead-code cleanup removes the redundant private probe response length field,
an obsolete dead-code suppression and the unused Tailscale transport dependency.
Feature-gated runtime code and the production UDP protector accessor remain
intact.

The nested XHTTP shutdown failure is
[resolved](../issues/closed/xhttp-nested-retirement.md). A deterministic
regression reproduces a controlled pending GOAWAY Flush schedule that fails
against the old production code and passes with the final same-I/O control-tail
observer. The earlier loaded failure's diagnostic frame logs were lost, so its
exact schedule is not independently established by the retained evidence.
All-feature transport tests pass (426 passed, two existing ignored). Thirty
loaded native nested-chain runs pass with 900 physical/protocol retirements
and 900 original close reports, none unfinished; all three relay cases pass.
Read/write failures and unproven control tails still fail closed. Original
native, Scope and Host receipts are unchanged.

Fresh final raw evidence is retained on the validation host, not distributed
with the repository, at
`~/.local/state/zero-validation/20261211-xhttp-recovery/`, including source and
binary hashes, exact commands, per-step exit files and retirement counts.
Earlier temporary artifacts were lost. The earlier native-settlement, FFI,
connector and JVM targeted results were observed, but their lost raw files are
not claimed as available evidence. Fresh XHTTP and reverse-fixture evidence,
and the final workspace and Android runs, use this persistent directory.
