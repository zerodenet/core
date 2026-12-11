# Zero Android Bridge (`zero-ffi` + JNI + Kotlin `VpnService`)

This directory provides the Android host bridge for embedding the Zero proxy kernel (`crates/ffi`) inside an Android `VpnService`.

## Architecture

- **TUN data plane (`tun.mode = "fd"`)**: `VpnService.Builder.establish()` returns a `ParcelFileDescriptor`. Pass `pfd.fd` into `ZeroCore.start(...)` or `attachTunFd(pfd.fd)`. Zero duplicates the descriptor with `F_DUPFD_CLOEXEC`, switches its duplicate to `O_NONBLOCK` without calling SELinux-restricted `TUNGETIFF`, and leaves closing `pfd` under Android's ownership.
- **Loop prevention (`protect_fd`)**: Every outbound TCP, UDP, QUIC, WireGuard, ICMP, and DNS socket created by `zero-platform-tokio` invokes the C `protect_fd` callback before `connect()`/`send_to()`. `zero_jni.c` bridges that directly into `VpnService.protect(int fd)`.
- **Network handoff**: Wire `ConnectivityManager.NetworkCallback.onAvailable` / `onLinkPropertiesChanged` to `ZeroCore.notifyNetworkChange(dnsServers)` so Zero updates host DNS (Android has no `/etc/resolv.conf`), flushes stale DNS cache entries, and rotates stale QUIC/TCP/DoH carriers.
- **Memory & battery profile**: Pass `profile = "mobile"` (and `workerThreads = 2`), and wire `ComponentCallbacks2.onTrimMemory` to `ZeroCore.trimMemory()`.

## Building

Prerequisites:
- Rust targets: `rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android`
- Android NDK (`ANDROID_NDK_HOME`)
- `cargo install cargo-ndk`

```bash
./bindings/android/scripts/build-android.sh
```

Artifacts are written to `bindings/android/out/jniLibs/<abi>/libzero_ffi.so` and `libzero_jni.so`.
