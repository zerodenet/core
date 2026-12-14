#!/usr/bin/env bash
#
# JVM-only fixture for the Zero Android wrapper (ZeroCore.kt + zero_jni.c).
#
# It compiles the REAL bindings/android/kotlin/net/zerode/core/ZeroCore.kt and
# loads stub libzero_jni/libzero_ffi built from tests/jni/wrapper_fixture.c.
# No Android device, no NDK, no Rust crate and no Gradle project are involved.
#
# Requires: a JDK (JAVA_HOME with include/jni.h) and either `kotlinc` on PATH
# or KOTLIN_COMPILER_CLASSPATH pointing at kotlin-compiler-embeddable(.jar|/dir).
# Optional: KOTLIN_STDLIB_JAR (auto-detected from KOTLIN_COMPILER_CLASSPATH).
#
# Exit code 0 means the wrapper's lock contract held. It says nothing about
# Rust/native lifecycle, real JNI symbols on device, or Android runtime.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo_root="$(cd "$here/../../.." && pwd)"

zero_core_kt="$repo_root/bindings/android/kotlin/net/zerode/core/ZeroCore.kt"
driver_kt="$here/kotlin/WrapperConcurrencyFixture.kt"
stub_c="$here/jni/wrapper_fixture.c"

for required in "$zero_core_kt" "$driver_kt" "$stub_c"; do
    if [ ! -f "$required" ]; then
        echo "error: missing $required" >&2
        exit 1
    fi
done

if [ -z "${JAVA_HOME:-}" ] && command -v /usr/libexec/java_home >/dev/null 2>&1; then
    JAVA_HOME="$(/usr/libexec/java_home 2>/dev/null || true)"
fi
if [ -z "${JAVA_HOME:-}" ] || [ ! -x "$JAVA_HOME/bin/java" ]; then
    echo "error: set JAVA_HOME to a JDK (needs bin/java and include/jni.h)" >&2
    exit 1
fi
java_bin="$JAVA_HOME/bin/java"
jni_include="$JAVA_HOME/include"
if [ ! -f "$jni_include/jni.h" ]; then
    echo "error: $jni_include/jni.h not found; a JRE-only JAVA_HOME cannot build the JNI stub" >&2
    exit 1
fi

case "$(uname -s)" in
    Darwin)
        platform_include="$jni_include/darwin"
        library_ext="dylib"
        shared_flag="-dynamiclib"
        ;;
    *)
        platform_include="$jni_include/linux"
        library_ext="so"
        shared_flag="-shared"
        ;;
esac
if [ ! -f "$platform_include/jni_md.h" ]; then
    echo "error: $platform_include/jni_md.h not found; point JAVA_HOME at a full JDK" >&2
    exit 1
fi

cc_bin="${CC:-cc}"
build_dir="$(mktemp -d "${TMPDIR:-/tmp}/zero-wrapper-fixture.XXXXXX")"
cleanup() {
    if [ "${ZERO_FIXTURE_KEEP:-0}" != "1" ]; then
        rm -rf "$build_dir"
    else
        echo "[fixture] kept build directory: $build_dir"
    fi
}
trap cleanup EXIT

mkdir -p "$build_dir/classes"
printf '/* placeholder: ZeroCore.init() loads this library before zero_jni. */\n' \
    > "$build_dir/empty_ffi.c"

echo "[fixture] building JNI stubs with $cc_bin"
"$cc_bin" "$shared_flag" -fPIC -pthread -Wall -Wextra -Werror \
    -I"$jni_include" -I"$platform_include" \
    -o "$build_dir/libzero_jni.$library_ext" "$stub_c"
"$cc_bin" "$shared_flag" -fPIC -Wall -Wextra -Werror \
    -o "$build_dir/libzero_ffi.$library_ext" "$build_dir/empty_ffi.c"

stdlib_jar="${KOTLIN_STDLIB_JAR:-}"
compiler_classpath="${KOTLIN_COMPILER_CLASSPATH:-}"
compiler_cp=""
if [ -n "$compiler_classpath" ] && [ -d "$compiler_classpath" ]; then
    if [ -z "$stdlib_jar" ]; then
        for candidate in "$compiler_classpath"/kotlin-stdlib*.jar; do
            if [ -e "$candidate" ]; then
                stdlib_jar="$candidate"
                break
            fi
        done
    fi
    compiler_cp="$compiler_classpath/*"
elif [ -n "$compiler_classpath" ]; then
    compiler_cp="$compiler_classpath"
    if [ -z "$stdlib_jar" ]; then
        remaining="$compiler_classpath"
        while [ -n "$remaining" ]; do
            entry="${remaining%%:*}"
            case "$(basename "$entry")" in
                kotlin-stdlib*.jar) stdlib_jar="$entry" ;;
            esac
            if [ "$entry" = "$remaining" ]; then
                remaining=""
            else
                remaining="${remaining#*:}"
            fi
        done
    fi
fi

echo "[fixture] compiling ZeroCore.kt + driver"
runtime_artifact="$build_dir/classes"
if [ -n "$compiler_cp" ]; then
    if [ -n "$stdlib_jar" ]; then
        "$java_bin" -cp "$compiler_cp" \
            org.jetbrains.kotlin.cli.jvm.K2JVMCompiler \
            "$zero_core_kt" "$driver_kt" -d "$build_dir/classes" -no-reflect -nowarn \
            -classpath "$stdlib_jar"
    else
        "$java_bin" -cp "$compiler_cp" \
            org.jetbrains.kotlin.cli.jvm.K2JVMCompiler \
            "$zero_core_kt" "$driver_kt" -d "$build_dir/classes" -no-reflect -nowarn
    fi
elif command -v kotlinc >/dev/null 2>&1; then
    runtime_artifact="$build_dir/fixture.jar"
    if [ -n "$stdlib_jar" ]; then
        kotlinc "$zero_core_kt" "$driver_kt" -include-runtime -d "$runtime_artifact" -nowarn \
            -classpath "$stdlib_jar"
    else
        kotlinc "$zero_core_kt" "$driver_kt" -include-runtime -d "$runtime_artifact" -nowarn
    fi
else
    echo "error: need kotlinc on PATH or KOTLIN_COMPILER_CLASSPATH set" >&2
    echo "       (KOTLIN_COMPILER_CLASSPATH may be kotlin-compiler-embeddable.jar or a dir of jars)" >&2
    exit 1
fi

runtime_classpath="$runtime_artifact"
if [ -n "$stdlib_jar" ]; then
    runtime_classpath="$runtime_classpath:$stdlib_jar"
fi

echo "[fixture] running fixture.WrapperConcurrencyFixtureKt"
"$java_bin" -Djava.library.path="$build_dir" -cp "$runtime_classpath" \
    fixture.WrapperConcurrencyFixtureKt
