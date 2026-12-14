package net.zerode.core

import java.io.Closeable

class ZeroCoreException(message: String) : RuntimeException(message)

/**
 * Callback invoked from native Rust threads for every outbound kernel socket.
 * Wire this directly to `android.net.VpnService.protect(fd)`.
 */
fun interface ProtectCallback {
    fun protect(fd: Int): Boolean
}

/**
 * Idiomatic Kotlin wrapper around `libzero_ffi.so` + `libzero_jni.so`.
 *
 * Every handle-taking call runs under [lock]; [close] zeroes the handle under
 * that same lock, so it can never free a handle another thread is still using.
 *
 * Typical Android `VpnService` usage:
 * ```kotlin
 * val pfd = builder.addAddress("10.66.0.2", 24).setMtu(1400).establish()!!
 * val core = ZeroCore.start(
 *     optionsJson = buildOptionsJson(configJson, tunFd = pfd.fd, systemDns = activeDns),
 *     protectCallback = ProtectCallback { fd -> vpnService.protect(fd) }
 * )
 * ```
 */
class ZeroCore private constructor(handle: Long) : Closeable {
    /** Guards [handlePtr] for every native call so [close] cannot race a live handle. */
    private val lock = Any()
    private var handlePtr: Long = handle

    fun query(requestJson: String): String = withHandle { handle ->
        nativeQuery(handle, requestJson)
            ?: throw ZeroCoreException(nativeLastError() ?: "zero_query failed")
    }

    fun execute(commandJson: String): String = withHandle { handle ->
        nativeExecute(handle, commandJson)
            ?: throw ZeroCoreException(nativeLastError() ?: "zero_execute failed")
    }

    fun reloadConfigJson(configJson: String, timeoutMs: Long = 15_000L) {
        withHandle { handle ->
            if (nativeReloadConfigJson(handle, configJson, timeoutMs) != 0) {
                throw ZeroCoreException(nativeLastError() ?: "zero_reload_config_json failed")
            }
        }
    }

    /** `ConnectivityManager.NetworkCallback` handoff; returns the new egress generation. */
    fun notifyNetworkChange(networkJson: String? = null): Long = withHandle { handle ->
        val gen = nativeNotifyNetworkChange(handle, networkJson)
        if (gen < 0) {
            throw ZeroCoreException(nativeLastError() ?: "zero_notify_network_change failed")
        }
        gen
    }

    /** `ComponentCallbacks2.onTrimMemory` handoff. */
    fun trimMemory(): String = withHandle { handle ->
        nativeTrimMemory(handle)
            ?: throw ZeroCoreException(nativeLastError() ?: "zero_trim_memory failed")
    }

    /** Set or clear (`null`) this instance's host-injected system DNS servers. */
    fun setSystemDns(dnsServersJson: String?) {
        withHandle { handle ->
            if (nativeSetSystemDns(handle, dnsServersJson) != 0) {
                throw ZeroCoreException(nativeLastError() ?: "zero_set_system_dns failed")
            }
        }
    }

    fun attachTunFd(fd: Int, tunOptionsJson: String? = null) {
        withHandle { handle ->
            if (nativeTunAttachFd(handle, fd, tunOptionsJson) != 0) {
                throw ZeroCoreException(nativeLastError() ?: "zero_tun_attach_fd failed")
            }
        }
    }

    fun stopTun() {
        withHandle { handle ->
            if (nativeTunStop(handle) != 0) {
                throw ZeroCoreException(nativeLastError() ?: "zero_tun_stop failed")
            }
        }
    }

    /** Zeroes the handle under [lock] (waiting for in-flight calls), then shuts down. */
    override fun close() {
        val ptr = synchronized(lock) {
            val current = handlePtr
            handlePtr = 0L
            current
        }
        if (ptr != 0L) {
            nativeShutdown(ptr)
        }
    }

    private fun <T> withHandle(body: (Long) -> T): T = synchronized(lock) {
        val ptr = handlePtr
        if (ptr == 0L) {
            throw ZeroCoreException("ZeroCore handle is already closed")
        }
        body(ptr)
    }

    private external fun nativeShutdown(handlePtr: Long)
    private external fun nativeQuery(handlePtr: Long, requestJson: String): String?
    private external fun nativeExecute(handlePtr: Long, commandJson: String): String?
    private external fun nativeReloadConfigJson(
        handlePtr: Long,
        configJson: String,
        timeoutMs: Long,
    ): Int
    private external fun nativeNotifyNetworkChange(handlePtr: Long, networkJson: String?): Long
    private external fun nativeSetSystemDns(handlePtr: Long, dnsServersJson: String?): Int
    private external fun nativeTrimMemory(handlePtr: Long): String?
    private external fun nativeTunAttachFd(handlePtr: Long, fd: Int, tunOptionsJson: String?): Int
    private external fun nativeTunStop(handlePtr: Long): Int

    companion object {
        const val EXPECTED_ABI_VERSION: Int = 3

        init {
            System.loadLibrary("zero_ffi")
            System.loadLibrary("zero_jni")
        }

        fun abiVersion(): Int = nativeAbiVersion()

        fun version(): String = nativeVersion() ?: "unknown"

        fun validateConfigJson(configJson: String) {
            if (nativeValidateConfigJson(configJson) != 0) throw ZeroCoreException(
                nativeLastError() ?: "invalid Zero configuration"
            )
        }

        fun start(
            optionsJson: String,
            protectCallback: ProtectCallback? = null,
        ): ZeroCore {
            val actualAbi = nativeAbiVersion()
            if (actualAbi != EXPECTED_ABI_VERSION) {
                throw ZeroCoreException(
                    "Zero FFI ABI mismatch: expected $EXPECTED_ABI_VERSION, got $actualAbi"
                )
            }
            val ptr = nativeStartWithOptions(optionsJson, protectCallback)
            if (ptr == 0L) {
                throw ZeroCoreException(nativeLastError() ?: "zero_start_with_options failed")
            }
            return ZeroCore(ptr)
        }

        @JvmStatic private external fun nativeAbiVersion(): Int
        @JvmStatic private external fun nativeVersion(): String?
        @JvmStatic private external fun nativeLastError(): String?
        @JvmStatic private external fun nativeValidateConfigJson(configJson: String): Int
        @JvmStatic private external fun nativeStartWithOptions(
            optionsJson: String,
            protectCallback: ProtectCallback?,
        ): Long
    }
}