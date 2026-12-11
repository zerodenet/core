# Zero Apple Bridge (`zero-ffi` + Swift + `NEPacketTunnelProvider` / XCFramework)

This directory provides the Swift / Apple NetworkExtension host bridge for embedding the Zero proxy kernel (`crates/ffi`) inside an iOS / macOS `NEPacketTunnelProvider`.

## Why `packet_bridge` on iOS?

- **App Store safe (zero private KVC)**: Instead of extracting `utun` file descriptors via undocumented `packetFlow.value(forKeyPath: "socket.fileDescriptor")`, `ZeroPacketTunnelBridge` connects directly to `NEPacketTunnelFlow.readPackets` and `NEPacketTunnelFlow.writePackets` via `zero_tun_push_packet` and `ZeroHostCallbacks.packet_out`.
- **iOS 50 MiB Jetsam Protection**: Pass `profile = "mobile_ios"` and `workerThreads = 2`. Zero automatically tightens packet memory, QUIC buffers, DNS wire pools, replay tables, and event log capacities, and disables periodic device-load polling.
- **Instant Wi-Fi <-> Cellular Handoff**: Wire `NWPathMonitor` to `ZeroCore.notifyNetworkChange(networkJson:)` to flush stale DNS answers and rotate QUIC/TCP/DoH carriers cleanly.
- **Memory Pressure Trim**: Call `ZeroCore.trimMemory()` when receiving low-memory pressure notifications.

## Building `ZeroCore.xcframework` (macOS + Xcode)

```bash
rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios aarch64-apple-darwin x86_64-apple-darwin
./bindings/apple/scripts/build-xcframework.sh
```

Output: `bindings/apple/out/ZeroCore.xcframework`.
