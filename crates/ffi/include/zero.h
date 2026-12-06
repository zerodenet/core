#ifndef ZERO_FFI_H
#define ZERO_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * ABI version bumped whenever struct layouts or function signatures change.
 * Mobile wrappers should verify `zero_abi_version() == ZERO_FFI_ABI_VERSION`
 * during initialization.
 */
#define ZERO_FFI_ABI_VERSION 2U

/** Opaque handle to a running Zero proxy instance. */
typedef struct ZeroHandle ZeroHandle;

/**
 * Callback invoked for every outbound kernel socket before connect/send_to.
 *
 * Android hosts wire this to `VpnService.protect(fd)`.
 * Return 0 on success, or non-zero to abort the socket before connecting.
 */
typedef int32_t (*zero_protect_fd_fn)(int32_t fd, void *user_data);

/**
 * Optional callback invoked synchronously when the kernel emits a raw IPv4/IPv6
 * packet for a host-bridged TUN device (e.g. iOS `NEPacketTunnelFlow.writePackets`).
 */
typedef void (*zero_packet_out_fn)(const uint8_t *data, size_t len, void *user_data);

/**
 * Optional host log callback.
 * level: 1=ERROR, 2=WARN, 3=INFO, 4=DEBUG, 5=TRACE.
 */
typedef void (*zero_log_fn)(
    int32_t level,
    const char *target,
    const char *message,
    void *user_data
);

/**
 * Optional host callbacks supplied to `zero_start_with_options()`.
 * Any function pointer may be NULL. When provided, callbacks must remain valid
 * until `zero_shutdown()` returns.
 */
typedef struct ZeroHostCallbacks {
    zero_protect_fd_fn protect_fd;
    zero_packet_out_fn packet_out;
    zero_log_fn log;
    void *user_data;
} ZeroHostCallbacks;

/** Return `ZERO_FFI_ABI_VERSION` for runtime ABI verification. */
uint32_t zero_abi_version(void);

/** Return the static Zero kernel version string (do NOT free). */
const char *zero_version(void);

/**
 * Validate a JSON RuntimeConfig without starting listeners or opening sockets.
 *
 * @return 0 if valid, or -1 on error (call `zero_last_error()`).
 */
int32_t zero_validate_config_json(const char *config_json);

/**
 * Start a Zero proxy instance from a configuration file path.
 *
 * Returns an opaque handle on success, or NULL on failure.
 * Call `zero_last_error()` for details on failure.
 */
ZeroHandle *zero_start(const char *config_path);

/**
 * Start a Zero proxy instance with mobile/embedded runtime options.
 *
 * `options_json` is a JSON object supporting:
 * - `config_json` (string) or `config_path` (string)
 * - `profile`: `"default"` | `"mobile"` | `"mobile_ios"`
 * - `worker_threads`: positive integer (defaults to 2 for mobile profiles)
 * - `ready_timeout_ms`: startup readiness timeout (default 15000)
 * - `system_dns`: array of IP strings (injected from Android/iOS host)
 * - `tun`: optional object `{ mode: "none" | "fd" | "packet_bridge", fd,
 *   interface, addr, mask, secondary_addr, mtu, tag, dual_stack, dns_hijack,
 *   rx_capacity, tx_capacity }`
 *
 * @param options_json UTF-8 JSON options string.
 * @param callbacks    Optional host callbacks (may be NULL).
 * @return             Opaque handle on success, or NULL on failure.
 */
ZeroHandle *zero_start_with_options(
    const char *options_json,
    const ZeroHostCallbacks *callbacks
);

/**
 * Gracefully stop TUN (if active), shut down the Zero proxy instance, and free
 * all owned resources. Passing NULL is safe (no-op).
 *
 * After this call the handle is no longer valid.
 */
void zero_shutdown(ZeroHandle *handle);

/**
 * Execute a read-only query against the running instance.
 *
 * @param handle       Proxy handle returned by `zero_start*()`.
 * @param request_json JSON-encoded `QueryRequest` object.
 * @return             JSON-encoded response string (caller must free with
 *                     `zero_free_string`), or NULL on error.
 */
char *zero_query(ZeroHandle *handle, const char *request_json);

/**
 * Execute a command against the running instance.
 *
 * @param handle       Proxy handle returned by `zero_start*()`.
 * @param command_json JSON-encoded `CommandRequest` object.
 * @return             JSON-encoded response string (caller must free with
 *                     `zero_free_string`), or NULL on error.
 */
char *zero_execute(ZeroHandle *handle, const char *command_json);

/**
 * Transactionally hot-reload a complete RuntimeConfig JSON on the running proxy
 * and wait for listener/component reconciliation.
 *
 * @param handle      Running proxy handle.
 * @param config_json Complete JSON RuntimeConfig document.
 * @param timeout_ms  Wait deadline in milliseconds (0 uses default 15000 ms).
 * @return            0 on success, or -1 on error (call `zero_last_error()`).
 */
int32_t zero_reload_config_json(
    ZeroHandle *handle,
    const char *config_json,
    uint64_t timeout_ms
);

/**
 * Notify the running proxy of a host network change (Wi-Fi <-> Cellular,
 * VPN interface rebind, or device wake).
 *
 * `network_json` may be NULL or a JSON object with optional fields:
 * - `ipv4_interface`: `{ "name": "en0", "index": 5 }`
 * - `ipv6_interface`: `{ "name": "en0", "index": 5 }`
 * - `dns_servers`: `["1.1.1.1", "8.8.8.8"]`
 *
 * @return The new monotonic egress generation (>= 1) on success, or -1 on error.
 */
int64_t zero_notify_network_change(ZeroHandle *handle, const char *network_json);

/**
 * Update or clear the host-injected system DNS server list.
 *
 * Pass a JSON array of IP strings (e.g. `["1.1.1.1","8.8.8.8"]`), or NULL /
 * empty JSON array to clear the override.
 *
 * @return 0 on success, or -1 on error.
 */
int32_t zero_set_system_dns(const char *dns_servers_json);

/**
 * Flush non-essential cached state (such as DNS caches) in response to mobile
 * OS memory pressure (`didReceiveMemoryWarning` / `onTrimMemory`).
 *
 * @return JSON trim report (caller must free with `zero_free_string`), or NULL
 *         on error.
 */
char *zero_trim_memory(ZeroHandle *handle);

/**
 * Inject one raw IPv4/IPv6 packet from the mobile VPN host (e.g. iOS
 * `NEPacketTunnelFlow.readPackets`) into the active packet-bridge TUN.
 *
 * Never blocks the calling thread.
 *
 * @return  0 if enqueued,
 *          1 if dropped due to backpressure (queue full),
 *         -1 on error or if packet-bridge TUN is not active/closed.
 */
int32_t zero_tun_push_packet(
    ZeroHandle *handle,
    const uint8_t *data,
    size_t len
);

/**
 * Pop one outbound raw IPv4/IPv6 packet emitted by Zero when using
 * packet-bridge mode without an asynchronous `packet_out` callback.
 *
 * @param handle     Running proxy handle.
 * @param out_buf    Destination buffer owned by caller.
 * @param out_cap    Capacity of `out_buf` in bytes (recommend >= MTU, e.g. 65536).
 * @param timeout_ms Maximum time to wait (0 for non-blocking poll).
 * @return           > 0 bytes written to `out_buf`,
 *                     0 on timeout / no packet available,
 *                    -1 on error / closed / buffer too small.
 */
int32_t zero_tun_pop_packet(
    ZeroHandle *handle,
    uint8_t *out_buf,
    size_t out_cap,
    uint32_t timeout_ms
);

/**
 * Attach (or re-attach after stop) a host-owned native TUN descriptor (Android
 * `VpnService` fd or iOS `utun` fd) to a running proxy instance.
 *
 * @param handle           Running proxy handle.
 * @param fd               Host-owned TUN descriptor (duplicated internally).
 * @param tun_options_json Optional JSON object overriding TUN addr/mask/mtu/etc.
 * @return                 0 on success, or -1 on error.
 */
int32_t zero_tun_attach_fd(
    ZeroHandle *handle,
    int32_t fd,
    const char *tun_options_json
);

/**
 * Stop the currently active TUN inbound on a running proxy instance.
 *
 * @return 0 on success, or -1 on error.
 */
int32_t zero_tun_stop(ZeroHandle *handle);

/**
 * Free a heap string previously returned by `zero_query()`, `zero_execute()`,
 * or `zero_trim_memory()`.
 *
 * Passing NULL is safe (no-op). Do NOT pass pointers returned by
 * `zero_last_error()` or `zero_version()`.
 */
void zero_free_string(char *s);

/**
 * Return the last error message for the current thread.
 *
 * The returned pointer is borrowed from thread-local storage and remains valid
 * until the next `zero_*` call on the same thread. Caller must NOT free it.
 * Returns NULL if no error occurred in the last call.
 */
const char *zero_last_error(void);

#ifdef __cplusplus
}
#endif

#endif /* ZERO_FFI_H */
