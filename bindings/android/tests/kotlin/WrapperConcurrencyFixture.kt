package fixture

import java.util.Collections
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread
import net.zerode.core.ZeroCore
import net.zerode.core.ZeroCoreException

/** Control surface of `jni/wrapper_fixture.c` (loaded with the same `ZeroCore` natives). */
object FixtureControl {
    init {
        System.loadLibrary("zero_jni")
    }

    external fun armLatch()

    external fun releaseLatch()

    external fun awaitQueryEntered(timeoutMs: Long): Boolean

    external fun queryCalls(): Int

    external fun shutdownCalls(): Int

    external fun lastQueryExitNanos(): Long

    external fun lastShutdownNanos(): Long
}

private const val JOIN_MS = 5_000L
private const val BLOCKED_OBSERVATION_MS = 300L

private class Harness {
    val threads: MutableList<Thread> = Collections.synchronizedList(mutableListOf())
    private val failures = AtomicReference<Throwable?>(null)

    fun start(name: String, body: () -> Unit): Thread {
        val worker = thread(isDaemon = true, name = name) {
            try {
                body()
            } catch (error: Throwable) {
                failures.compareAndSet(null, error)
            }
        }
        threads += worker
        return worker
    }

    fun join(worker: Thread, what: String) {
        worker.join(JOIN_MS)
        check(!worker.isAlive) { "$what did not finish within ${JOIN_MS}ms" }
        failures.get()?.let { throw AssertionError("$what failed", it) }
    }

    fun joinAll() {
        threads.forEach { worker ->
            runCatching { worker.join(JOIN_MS) }
        }
    }

    fun allStopped(): Boolean = threads.none { it.isAlive }
}

/**
 * Proves the wrapper's lock contract only:
 * - `close()` cannot return while a native call on that instance is in flight;
 * - `nativeShutdown` runs exactly once, after that call returns;
 * - use after close is rejected without re-entering native code;
 * - instances do not share a lock, so one blocked instance never wedges another.
 */
fun main() {
    thread(isDaemon = true, name = "fixture-watchdog") {
        Thread.sleep(60_000)
        System.err.println("[fixture] watchdog timeout: a native call never returned")
        Runtime.getRuntime().halt(2)
    }
    val harness = Harness()
    val first = ZeroCore.start("{}")
    val second = ZeroCore.start("{}")

    try {
        check(first.query("{}") == "{}") { "unlatched query must return the stub response" }

        // Explicit suspension point: nativeQuery blocks on a pthread latch, so
        // the in-flight state is guaranteed rather than assumed from a delay.
        FixtureControl.armLatch()
        val queryWorker = harness.start("query") { first.query("{}") }
        check(FixtureControl.awaitQueryEntered(JOIN_MS)) { "native query never entered its latch" }

        val closeWorker = harness.start("close-first") { first.close() }
        closeWorker.join(BLOCKED_OBSERVATION_MS)
        check(closeWorker.isAlive) {
            "close() returned while a native call on the same instance was still in flight"
        }
        check(FixtureControl.shutdownCalls() == 0) {
            "native shutdown ran before the in-flight native call returned"
        }

        // Separate instance: must not be blocked by first's in-flight call or close.
        harness.join(harness.start("second-query") { second.query("{}") }, "second.query()")
        harness.join(harness.start("second-close") { second.close() }, "second.close()")
        check(FixtureControl.shutdownCalls() == 1) {
            "second.close() must shut down only the second instance"
        }
        check(closeWorker.isAlive) {
            "closing the second instance released the first instance lock"
        }

        // Releasing the latch lets first's query return, then its close finishes.
        FixtureControl.releaseLatch()
        harness.join(queryWorker, "latched query")
        harness.join(closeWorker, "first.close()")
        check(FixtureControl.shutdownCalls() == 2) { "first.close() must shut down exactly once" }
        val queryExit = FixtureControl.lastQueryExitNanos()
        val shutdown = FixtureControl.lastShutdownNanos()
        check(queryExit in 1 until shutdown) {
            "native shutdown ($shutdown) must follow the native query exit ($queryExit)"
        }

        // Use after close: rejected by the wrapper and never reaches native code.
        val nativeQueries = FixtureControl.queryCalls()
        var rejected = false
        try {
            first.query("{}")
        } catch (_: ZeroCoreException) {
            rejected = true
        }
        check(rejected) { "query() after close() must throw ZeroCoreException" }
        check(FixtureControl.queryCalls() == nativeQueries) { "closed handle reached native code" }

        // Repeated close stays a no-op.
        first.close()
        first.close()
        check(FixtureControl.shutdownCalls() == 2) { "repeated close() must not shut down twice" }

        println("wrapper fixture OK: latch-ordered close, per-instance locks, single shutdown")
    } finally {
        // Never leave a latched native call or a live instance behind, even on
        // assertion failure: the JVM would otherwise hang on blocked threads.
        runCatching { FixtureControl.releaseLatch() }
        harness.joinAll()
        if (harness.allStopped()) {
            runCatching { second.close() }
            runCatching { first.close() }
        }
    }
}