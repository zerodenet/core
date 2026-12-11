# Zero Android Bridge (`zero-ffi` + JNI + Kotlin `VpnService`)

This directory provides the Android host bridge for embedding the Zero proxy kernel (`crates/ffi`) inside an Android `VpnService`.

## Architecture

- **TUN data plane (`tun.mode = "fd"`)**: `VpnService.Builder.establish()` returns a `ParcelFileDescriptor`. Include `pfd.fd` in the start options or call `core.attachTunFd(pfd.fd)`. Zero duplicates the descriptor with `F_DUPFD_CLOEXEC` and enables `O_NONBLOCK` without calling SELinux-restricted `TUNGETIFF`. The nonblocking flag is shared with the host descriptor's open-file description; closing `pfd` remains Android's responsibility.
- **Loop prevention (`protect_fd`)**: Every outbound TCP, UDP, QUIC, WireGuard, ICMP, and DNS socket created by `zero-platform-tokio` invokes the C `protect_fd` callback before `connect()`/`send_to()`. `zero_jni.c` bridges that directly into `VpnService.protect(int fd)`.
- **Network handoff**: Call `core.notifyNetworkChange(networkJson)` from `ConnectivityManager.NetworkCallback`, with JSON such as `{"dns_servers":["1.1.1.1"]}`. This updates that instance's DNS discovery list, flushes stale DNS cache entries, and rotates stale carriers. `core.setSystemDns(serversJson)` also updates only that instance. Discovery overrides do not bypass the OS resolver's socket-protection restrictions.
- **Memory & battery profile**: Include `"profile":"mobile"` and `"worker_threads":2` in the start options, and wire `ComponentCallbacks2.onTrimMemory` to `core.trimMemory()`.

The Rust library, C header, JNI bridge and Kotlin wrapper must all use ABI 3. The wrapper validates the ABI before starting. Every handle operation is serialized against `close()` per instance; calls after close are rejected.

## Building

Prerequisites:
- Rust targets: `rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android`
- Android NDK (`ANDROID_NDK_HOME`)
- `cargo install cargo-ndk`

```bash
./bindings/android/scripts/build-android.sh
```

Artifacts are written to `bindings/android/out/jniLibs/<abi>/libzero_ffi.so` and `libzero_jni.so`.

The JVM-only wrapper regression fixture is documented in [`tests/README.md`](tests/README.md). It does not replace native lifecycle or Android device tests.
