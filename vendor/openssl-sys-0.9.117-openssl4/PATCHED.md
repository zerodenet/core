# OpenSSL 4 vendored-source pin

This is `openssl-sys` 0.9.117 from rust-openssl tag `openssl-sys-v0.9.117`
(commit `db9c9e2f5db2ad7b45fd894e8d297ee15bfd0c7c`, MIT license).
Source changes:
1. Pins `openssl-src` build dependency from `300.2.0` to exact `400.0.1`, which
   packages OpenSSL 4.0.2 (upstream tag commit
   `f089acdf4bc7ba94a79f4bf6eb7362c3e7d14aa9`, Apache-2.0 license).
2. Adds a target/CRT/ASM-keyed persistent static-artifact cache in
   `build/find_vendored.rs` (`ZERO_OPENSSL_CACHE_DIR`, defaulting to
   `$CARGO_HOME/zero-openssl-cache` / `~/.cargo/zero-openssl-cache`; set
   `ZERO_OPENSSL_CACHE_DIR=off` to disable) so compiled OpenSSL 4.0.2 static
   libraries are reused across `test`/`clippy`/release profiles and CI/Release
   jobs instead of rebuilding OpenSSL from C source on every target hash change.
