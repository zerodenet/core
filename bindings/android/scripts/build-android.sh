#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
OUT_DIR="${ROOT_DIR}/bindings/android/out/jniLibs"
API_LEVEL="${ANDROID_API_LEVEL:-24}"
FEATURES="${ZERO_FFI_FEATURES:-mobile}"

if ! command -v cargo-ndk >/dev/null 2>&1; then
  echo "error: cargo-ndk is required (install via: cargo install cargo-ndk)" >&2
  exit 1
fi

if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
  echo "error: ANDROID_NDK_HOME must point to an installed Android NDK" >&2
  exit 1
fi

mkdir -p "${OUT_DIR}"

echo "[zero-android] Building libzero_ffi.so (features=${FEATURES}, api=${API_LEVEL})..."
(
  cd "${ROOT_DIR}"
  cargo ndk \
    -t arm64-v8a \
    -t armeabi-v7a \
    -t x86_64 \
    -p "${API_LEVEL}" \
    -o "${OUT_DIR}" \
    build --release -p zero-ffi --no-default-features --features "${FEATURES}"
)

HOST_TAG="$(uname -s | tr '[:upper:]' '[:lower:]')-x86_64"
TOOLCHAIN="${ANDROID_NDK_HOME}/toolchains/llvm/prebuilt/${HOST_TAG}/bin"

build_jni() {
  local abi="$1"
  local clang_prefix="$2"
  local cc="${TOOLCHAIN}/${clang_prefix}${API_LEVEL}-clang"
  if [[ ! -x "${cc}" ]]; then
    echo "warning: skipping libzero_jni.so for ${abi} (${cc} not found)" >&2
    return 0
  fi
  echo "[zero-android] Compiling libzero_jni.so for ${abi}..."
  "${cc}" -shared -fPIC -O2 -Wall -Wextra \
    "${ROOT_DIR}/bindings/android/jni/zero_jni.c" \
    -I"${ROOT_DIR}/crates/ffi/include" \
    -L"${OUT_DIR}/${abi}" -lzero_ffi \
    -Wl,-rpath,'$ORIGIN' \
    -o "${OUT_DIR}/${abi}/libzero_jni.so"
}

build_jni "arm64-v8a" "aarch64-linux-android"
build_jni "armeabi-v7a" "armv7a-linux-androideabi"
build_jni "x86_64" "x86_64-linux-android"

echo "[zero-android] Done. Libraries written to ${OUT_DIR}"
