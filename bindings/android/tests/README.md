# Android wrapper concurrency fixture

JVM-only regression check for the Kotlin wrapper's handle locking in
`bindings/android/kotlin/net/zerode/core/ZeroCore.kt`.

It compiles the **real** `ZeroCore.kt` and loads JNI stubs through
`System.loadLibrary`. Both `libzero_jni` and `libzero_ffi` are replaced;
the production `zero_jni.c` and Rust implementation are not compiled here.

## What it proves

1. `close()` blocks until an in-flight native call on that instance returns.
2. `nativeShutdown` runs exactly once per instance, strictly after that call.
3. Use after close throws `ZeroCoreException` **without** entering native code.
4. Repeated `close()` is a no-op (no double shutdown).
5. Instances own separate locks: a blocked/closed instance never wedges another.
6. The exercised JNI symbol names resolve: static ABI/start and instance
   query/shutdown natives on `ZeroCore`. Other wrapper methods are not exercised.

## What it does **not** prove

- Nothing about Rust/native lifecycle: close receipts, cancellation, task
  joins, `RuntimeHost` reconciliation, TUN/FD ownership.
- Nothing about Android runtime behavior: `VpnService` fd adoption, protector
  callbacks, ART/device JNI resolution, NDK ABI, or 32-bit ABIs.
- Nothing about ABI compatibility beyond the integer returned by the stub
  `zero_abi_version` equivalent (`nativeAbiVersion`).
- It is not part of Gradle or CI; run it manually when the wrapper changes.

## Requirements

- A **JDK** in `JAVA_HOME` (needs `bin/java`, `include/jni.h`, `include/<os>/jni_md.h`).
  A JRE-only home cannot build the stub.
- Either `kotlinc` on `PATH`, or `KOTLIN_COMPILER_CLASSPATH` pointing at
  `kotlin-compiler-embeddable.jar` (or a directory containing it plus its
  dependencies). When the classpath has no `kotlin-stdlib*.jar`, set
  `KOTLIN_STDLIB_JAR` explicitly.
- A C compiler (`CC`, default `cc`).
- `pthreads` (provided by libc on macOS, `-pthread` on Linux).

## Run

```sh
JAVA_HOME=/path/to/jdk \
KOTLIN_COMPILER_CLASSPATH=/path/to/kotlin-compiler-embeddable.jar:/path/to/kotlin-stdlib.jar \
bindings/android/tests/run-wrapper-fixture.sh
```

or, with `kotlinc` installed:

```sh
JAVA_HOME=/path/to/jdk bindings/android/tests/run-wrapper-fixture.sh
```

`ZERO_FIXTURE_KEEP=1` keeps the temporary build directory for inspection.
On success the driver prints
`wrapper fixture OK: latch-ordered close, per-instance locks, single shutdown`
and exits 0; any contract violation exits non-zero.

## Design notes

- **Deterministic suspension point.** `nativeQuery` blocks on a `pthread`
  condition variable (`FixtureControl.armLatch/releaseLatch/awaitQueryEntered`).
  The test never infers "still pending" from a sleep: it waits until the native
  frame is provably entered, then observes that `close()` has not returned.
- **Bounded JVM failure.** Worker threads are daemons, a 60 s watchdog halts a
  stuck driver, and `finally` releases the latch and attempts worker joins.
  Instances are closed only once all workers have stopped.
- The stub never dereferences the handle, so no Rust code and no device are
  needed; the fixture tests ordering and locking, not the kernel behind it.

## Files

- `run-wrapper-fixture.sh` — builds the stub libraries, compiles Kotlin, runs the driver.
- `kotlin/WrapperConcurrencyFixture.kt` — assertions (`fixture.WrapperConcurrencyFixtureKt`).
- `jni/wrapper_fixture.c` — `ZeroCore` native stubs plus the latch control surface.
