import Foundation
import ZeroCoreFFI
#if canImport(Network)
import Network
#endif
#if canImport(NetworkExtension)
import NetworkExtension
#endif

public enum ZeroCoreError: Error, LocalizedError {
    case abiMismatch(expected: UInt32, actual: UInt32)
    case runtime(String)
    case closed

    public var errorDescription: String? {
        switch self {
        case let .abiMismatch(expected, actual):
            return "Zero FFI ABI mismatch: expected \(expected), got \(actual)"
        case let .runtime(message):
            return message
        case .closed:
            return "ZeroCore handle is already closed"
        }
    }
}

/// Callback box kept alive for the exact lifetime of a `ZeroCore` instance.
private final class CallbackContext {
    let onOutboundPacket: ((Data) -> Void)?

    init(onOutboundPacket: ((Data) -> Void)?) {
        self.onOutboundPacket = onOutboundPacket
    }
}

private func cPacketOutTrampoline(
    data: UnsafePointer<UInt8>?,
    len: Int,
    userData: UnsafeMutableRawPointer?
) {
    guard let data, len > 0, let userData else { return }
    let ctx = Unmanaged<CallbackContext>.fromOpaque(userData).takeUnretainedValue()
    let packet = Data(bytes: data, count: len)
    ctx.onOutboundPacket?(packet)
}

/// Thread-safe Swift wrapper around `ZeroHandle` (`zero.h`).
public final class ZeroCore {
    public static let expectedAbiVersion: UInt32 = ZERO_FFI_ABI_VERSION

    private let lock = NSLock()
    private var handle: OpaquePointer?
    private var callbackContext: Unmanaged<CallbackContext>?

    public static var abiVersion: UInt32 {
        zero_abi_version()
    }

    public static var version: String {
        guard let ptr = zero_version() else { return "unknown" }
        return String(cString: ptr)
    }

    public static func validateConfigJson(_ configJson: String) throws {
        let rc = configJson.withCString { zero_validate_config_json($0) }
        if rc != 0 {
            throw ZeroCoreError.runtime(lastErrorMessage() ?? "invalid Zero configuration")
        }
    }

    public func setSystemDns(serversJson: String?) throws {
        try withHandle { handle in
            let rc: Int32
            if let serversJson {
                rc = serversJson.withCString { zero_set_system_dns(handle, $0) }
            } else {
                rc = zero_set_system_dns(handle, nil)
            }
            if rc != 0 {
                throw ZeroCoreError.runtime(Self.lastErrorMessage() ?? "zero_set_system_dns failed")
            }
        }
    }

    public init(
        optionsJson: String,
        onOutboundPacket: ((Data) -> Void)? = nil
    ) throws {
        let actualAbi = zero_abi_version()
        guard actualAbi == Self.expectedAbiVersion else {
            throw ZeroCoreError.abiMismatch(expected: Self.expectedAbiVersion, actual: actualAbi)
        }

        let ctxRef: Unmanaged<CallbackContext>?
        var callbacks = ZeroHostCallbacks(
            protect_fd: nil,
            packet_out: nil,
            user_data: nil
        )
        if onOutboundPacket != nil {
            let retained = Unmanaged.passRetained(CallbackContext(onOutboundPacket: onOutboundPacket))
            ctxRef = retained
            callbacks.packet_out = cPacketOutTrampoline
            callbacks.user_data = retained.toOpaque()
        } else {
            ctxRef = nil
        }

        let created: OpaquePointer? = optionsJson.withCString { cOptions in
            if ctxRef != nil {
                return withUnsafePointer(to: callbacks) { cbPtr in
                    zero_start_with_options(cOptions, cbPtr)
                }
            } else {
                return zero_start_with_options(cOptions, nil)
            }
        }

        guard let created else {
            ctxRef?.release()
            throw ZeroCoreError.runtime(Self.lastErrorMessage() ?? "zero_start_with_options failed")
        }

        self.handle = created
        self.callbackContext = ctxRef
    }

    deinit {
        shutdown()
    }

    public func query(_ requestJson: String) throws -> String {
        try withHandle { h in
            let ptr = requestJson.withCString { zero_query(h, $0) }
            guard let ptr else {
                throw ZeroCoreError.runtime(Self.lastErrorMessage() ?? "zero_query failed")
            }
            defer { zero_free_string(ptr) }
            return String(cString: ptr)
        }
    }

    public func execute(_ commandJson: String) throws -> String {
        try withHandle { h in
            let ptr = commandJson.withCString { zero_execute(h, $0) }
            guard let ptr else {
                throw ZeroCoreError.runtime(Self.lastErrorMessage() ?? "zero_execute failed")
            }
            defer { zero_free_string(ptr) }
            return String(cString: ptr)
        }
    }

    public func reloadConfigJson(_ configJson: String, timeoutMs: UInt64 = 15_000) throws {
        try withHandle { h in
            let rc = configJson.withCString { zero_reload_config_json(h, $0, timeoutMs) }
            if rc != 0 {
                throw ZeroCoreError.runtime(Self.lastErrorMessage() ?? "zero_reload_config_json failed")
            }
        }
    }

    @discardableResult
    public func notifyNetworkChange(networkJson: String? = nil) throws -> Int64 {
        try withHandle { h in
            let gen: Int64
            if let networkJson {
                gen = networkJson.withCString { zero_notify_network_change(h, $0) }
            } else {
                gen = zero_notify_network_change(h, nil)
            }
            if gen < 0 {
                throw ZeroCoreError.runtime(Self.lastErrorMessage() ?? "zero_notify_network_change failed")
            }
            return gen
        }
    }

    @discardableResult
    public func trimMemory() throws -> String {
        try withHandle { h in
            guard let ptr = zero_trim_memory(h) else {
                throw ZeroCoreError.runtime(Self.lastErrorMessage() ?? "zero_trim_memory failed")
            }
            defer { zero_free_string(ptr) }
            return String(cString: ptr)
        }
    }

    /// Push one raw IPv4/IPv6 packet captured from `NEPacketTunnelFlow.readPackets`.
    /// Returns `true` if accepted, `false` if dropped due to backpressure.
    @discardableResult
    public func pushTunPacket(_ packet: Data) throws -> Bool {
        try withHandle { h in
            let rc: Int32 = packet.withUnsafeBytes { raw in
                guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return -1 }
                return zero_tun_push_packet(h, base, raw.count)
            }
            if rc < 0 {
                throw ZeroCoreError.runtime(Self.lastErrorMessage() ?? "zero_tun_push_packet failed")
            }
            return rc == 0
        }
    }

    public func stopTun() throws {
        try withHandle { h in
            if zero_tun_stop(h) != 0 {
                throw ZeroCoreError.runtime(Self.lastErrorMessage() ?? "zero_tun_stop failed")
            }
        }
    }

    public func shutdown() {
        lock.lock()
        let h = handle
        handle = nil
        let ctx = callbackContext
        callbackContext = nil
        lock.unlock()

        if let h {
            zero_shutdown(h)
        }
        ctx?.release()
    }

    private func withHandle<T>(_ body: (OpaquePointer) throws -> T) throws -> T {
        lock.lock()
        defer { lock.unlock() }
        guard let handle else { throw ZeroCoreError.closed }
        return try body(handle)
    }

    private static func lastErrorMessage() -> String? {
        guard let ptr = zero_last_error() else { return nil }
        return String(cString: ptr)
    }
}

#if canImport(NetworkExtension)
/// App Store compliant bridge connecting `NEPacketTunnelFlow` directly to
/// Zero's `packet_bridge` TUN without private KVC APIs.
public final class ZeroPacketTunnelBridge {
    private let core: ZeroCore
    private weak var packetFlow: NEPacketTunnelFlow?
    private var running = false

    public init(optionsJson: String, packetFlow: NEPacketTunnelFlow) throws {
        self.packetFlow = packetFlow
        self.core = try ZeroCore(optionsJson: optionsJson) { [weak packetFlow] packet in
            guard let flow = packetFlow, let firstByte = packet.first else { return }
            let proto: NSNumber = (firstByte >> 4) == 6
                ? NSNumber(value: AF_INET6)
                : NSNumber(value: AF_INET)
            flow.writePackets([packet], withProtocols: [proto])
        }
    }

    public func startReading() {
        running = true
        pumpInbound()
    }

    private func pumpInbound() {
        guard running, let flow = packetFlow else { return }
        flow.readPackets { [weak self] packets, _ in
            guard let self, self.running else { return }
            for packet in packets {
                _ = try? self.core.pushTunPacket(packet)
            }
            self.pumpInbound()
        }
    }

    public func notifyNetworkChange(networkJson: String? = nil) {
        _ = try? core.notifyNetworkChange(networkJson: networkJson)
    }

    public func trimMemory() {
        _ = try? core.trimMemory()
    }

    public func stop() {
        running = false
        core.shutdown()
    }
}
#endif
