# Zero Apple Bridge (`zero-ffi` + Swift + `NEPacketTunnelProvider` / XCFramework)

This directory provides the Swift / Apple NetworkExtension host bridge for embedding the Zero proxy kernel (`crates/ffi`) inside an iOS / macOS `NEPacketTunnelProvider`.

## Why `packet_bridge` on iOS?

- **App Store safe (zero private KVC)**: Instead of extracting `utun` file descriptors via undocumented `packetFlow.value(forKeyPath: "socket.fileDescriptor")`, `ZeroPacketTunnelBridge` connects directly to `NEPacketTunnelFlow.readPackets` and `NEPacketTunnelFlow.writePackets` via `zero_tun_push_packet` and `ZeroHostCallbacks.packet_out`.
- **iOS resource profile**: Include `"profile":"mobile_ios"` and `"worker_threads":2` in the start options. Zero tightens packet memory, QUIC buffers, DNS wire pools, replay tables, and event log capacities, and disables periodic device-load polling. These limits are not a measured guarantee of total process RSS below the extension's jetsam ceiling.
- **Instant Wi-Fi <-> Cellular Handoff**: Wire `NWPathMonitor` to `ZeroCore.notifyNetworkChange(networkJson:)` to flush stale DNS answers and rotate QUIC/TCP/DoH carriers cleanly.
- **Memory Pressure Trim**: Call `ZeroCore.trimMemory()` when receiving low-memory pressure notifications.

Use matching ABI 3 Rust libraries, C headers and Swift bindings. `core.setSystemDns(serversJson:)` updates only that instance's DNS discovery list. Discovery overrides do not bypass the OS resolver's socket-protection restrictions. Native utun adoption requires an already nonblocking descriptor and never changes the host's shared open-file flags; the public packet bridge remains the preferred NetworkExtension entrypoint.

## Building `ZeroCore.xcframework` (macOS + Xcode)

```bash
rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios aarch64-apple-darwin x86_64-apple-darwin
./bindings/apple/scripts/build-xcframework.sh
```

Output: `bindings/apple/out/ZeroCore.xcframework`.
