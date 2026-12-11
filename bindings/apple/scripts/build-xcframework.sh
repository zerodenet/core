#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
OUT_DIR="${ROOT_DIR}/bindings/apple/out"
WORK_DIR="${OUT_DIR}/work"
XCFRAMEWORK_PATH="${OUT_DIR}/ZeroCore.xcframework"
FEATURES="${ZERO_FFI_FEATURES:-mobile}"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: build-xcframework.sh must be run on macOS with Xcode installed" >&2
  exit 1
fi

rm -rf "${WORK_DIR}" "${XCFRAMEWORK_PATH}"
mkdir -p "${WORK_DIR}/headers" "${WORK_DIR}/ios-sim" "${WORK_DIR}/macos"

cp "${ROOT_DIR}/crates/ffi/include/zero.h" "${WORK_DIR}/headers/zero.h"
cat > "${WORK_DIR}/headers/module.modulemap" <<'EOF'
module ZeroCoreFFI {
    header "zero.h"
    export *
}
EOF

build_target() {
  local target="$1"
  echo "[zero-apple] Building libzero_ffi.a for ${target} (features=${FEATURES})..."
  (
    cd "${ROOT_DIR}"
    cargo build --release --target "${target}" -p zero-ffi --no-default-features --features "${FEATURES}"
  )
}

build_target "aarch64-apple-ios"
build_target "aarch64-apple-ios-sim"
build_target "x86_64-apple-ios"
build_target "aarch64-apple-darwin"
build_target "x86_64-apple-darwin"

lipo -create \
  "${ROOT_DIR}/target/aarch64-apple-ios-sim/release/libzero_ffi.a" \
  "${ROOT_DIR}/target/x86_64-apple-ios/release/libzero_ffi.a" \
  -output "${WORK_DIR}/ios-sim/libzero_ffi.a"

lipo -create \
  "${ROOT_DIR}/target/aarch64-apple-darwin/release/libzero_ffi.a" \
  "${ROOT_DIR}/target/x86_64-apple-darwin/release/libzero_ffi.a" \
  -output "${WORK_DIR}/macos/libzero_ffi.a"

xcodebuild -create-xcframework \
  -library "${ROOT_DIR}/target/aarch64-apple-ios/release/libzero_ffi.a" \
  -headers "${WORK_DIR}/headers" \
  -library "${WORK_DIR}/ios-sim/libzero_ffi.a" \
  -headers "${WORK_DIR}/headers" \
  -library "${WORK_DIR}/macos/libzero_ffi.a" \
  -headers "${WORK_DIR}/headers" \
  -output "${XCFRAMEWORK_PATH}"

rm -rf "${WORK_DIR}"
echo "[zero-apple] Done. XCFramework written to ${XCFRAMEWORK_PATH}"
