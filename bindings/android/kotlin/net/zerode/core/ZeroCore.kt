package net.zerode.core

import java.io.Closeable
import java.util.concurrent.atomic.AtomicLong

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
    private val handlePtr = AtomicLong(handle)

    fun query(requestJson: String): String {
        val ptr = requireHandle()
        return nativeQuery(ptr, requestJson)
            ?: throw ZeroCoreException(nativeLastError() ?: "zero_query failed")
    }

    fun execute(commandJson: String): String {
        val ptr = requireHandle()
        return nativeExecute(ptr, commandJson)
            ?: throw ZeroCoreException(nativeLastError() ?: "zero_execute failed")
    }

    fun reloadConfigJson(configJson: String, timeoutMs: Long = 15_000L) {
        val ptr = requireHandle()
        if (nativeReloadConfigJson(ptr, configJson, timeoutMs) != 0) {
            throw ZeroCoreException(nativeLastError() ?: "zero_reload_config_json failed")
        }
    }

    /**
     * Triggered from `ConnectivityManager.NetworkCallback` on Wi-Fi <-> Cellular transitions.
     * Returns the new monotonic egress generation.
     */
    fun notifyNetworkChange(networkJson: String? = null): Long {
        val ptr = requireHandle()
        val gen = nativeNotifyNetworkChange(ptr, networkJson)
        if (gen < 0) {
            throw ZeroCoreException(nativeLastError() ?: "zero_notify_network_change failed")
        }
        return gen
    }

    /**
     * Triggered from `ComponentCallbacks2.onTrimMemory` to flush DNS caches and non-essential state.
     */
    fun trimMemory(): String {
        val ptr = requireHandle()
        return nativeTrimMemory(ptr)
            ?: throw ZeroCoreException(nativeLastError() ?: "zero_trim_memory failed")
    }

    fun attachTunFd(fd: Int, tunOptionsJson: String? = null) {
        val ptr = requireHandle()
        if (nativeTunAttachFd(ptr, fd, tunOptionsJson) != 0) {
            throw ZeroCoreException(nativeLastError() ?: "zero_tun_attach_fd failed")
        }
    }

    fun stopTun() {
        val ptr = requireHandle()
        if (nativeTunStop(ptr) != 0) {
            throw ZeroCoreException(nativeLastError() ?: "zero_tun_stop failed")
        }
    }

    override fun close() {
        val ptr = handlePtr.getAndSet(0L)
        if (ptr != 0L) {
            nativeShutdown(ptr)
        }
    }

    private fun requireHandle(): Long {
        val ptr = handlePtr.get()
        if (ptr == 0L) {
            throw ZeroCoreException("ZeroCore handle is already closed")
        }
        return ptr
    }

    companion object {
        const val EXPECTED_ABI_VERSION: Int = 2

        init {
            System.loadLibrary("zero_ffi")
            System.loadLibrary("zero_jni")
        }

        fun abiVersion(): Int = nativeAbiVersion()

        fun version(): String = nativeVersion() ?: "unknown"

        fun validateConfigJson(configJson: String) {
            if (nativeValidateConfigJson(configJson) != 0) {
                throw ZeroCoreException(nativeLastError() ?: "invalid Zero configuration")
            }
        }

        fun setSystemDns(dnsServersJson: String?) {
            if (nativeSetSystemDns(dnsServersJson) != 0) {
                throw ZeroCoreException(nativeLastError() ?: "zero_set_system_dns failed")
            }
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
        @JvmStatic private external fun nativeShutdown(handlePtr: Long)
        @JvmStatic private external fun nativeQuery(handlePtr: Long, requestJson: String): String?
        @JvmStatic private external fun nativeExecute(handlePtr: Long, commandJson: String): String?
        @JvmStatic private external fun nativeReloadConfigJson(
            handlePtr: Long,
            configJson: String,
            timeoutMs: Long,
        ): Int
        @JvmStatic private external fun nativeNotifyNetworkChange(
            handlePtr: Long,
            networkJson: String?,
        ): Long
        @JvmStatic private external fun nativeSetSystemDns(dnsServersJson: String?): Int
        @JvmStatic private external fun nativeTrimMemory(handlePtr: Long): String?
        @JvmStatic private external fun nativeTunAttachFd(
            handlePtr: Long,
            fd: Int,
            tunOptionsJson: String?,
        ): Int
        @JvmStatic private external fun nativeTunStop(handlePtr: Long): Int
    }
}
