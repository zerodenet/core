# Zero Quinn runtime extensions

Base: `quinn` 0.11.9 (crates.io, MIT/Apache-2.0 licenses retained).

This vendored fork carries three targeted, protocol-neutral runtime extensions
that cannot be expressed externally without replacing Quinn's endpoint/connection
drivers:

1. **Typed driver ownership hooks (`Runtime::spawn_driver`, `DriverOrigin`, `DriverExit`)**
   (`src/runtime.rs`, `src/endpoint.rs`, `src/connection.rs`, `src/lib.rs`, `src/tests/driver_hooks.rs`):
   - Preserves the exact driver creation origin (`DriverOrigin::Endpoint` vs
     `DriverOrigin::Connection`) and original exit payload (`io::Result<()>` plus
     `Option<ConnectionError>`) instead of erasing them inside `Runtime::spawn`.
   - Required by `OwnedEndpointOwner` / `QuinnDriverOwner` (`crates/transport/src/quic/owned/drivers/`)
     to classify `TaskClass::Critical` vs `TaskClass::Auxiliary` and retain original
     `io::Error` / `ConnectionError` receipts in `RuntimeHost`.

2. **Dedicated socket retirement (`Endpoint::retire_socket`)** (`src/endpoint.rs`,
   `src/connection.rs`, `src/lib.rs`):
   - Permanently retires a dedicated endpoint and its datagram socket during
     `RuntimeHost` / QUIC pool shutdown.
   - Stops polling socket receives (`!endpoint.retiring_socket`) so late peer
     packets cannot trigger stateless responses, and calls `vendor/quinn-proto`'s
     `conn.inner.retire_closed()` once pending close packets flush instead of
     waiting out the full 3x PTO drain timer.
   - Shared listening sockets continue to use `Endpoint::close` unchanged.

3. **Idle bidi `STOP_SENDING` observation (`Connection::peer_bidi_stopped`)**
   (`src/connection.rs`, `src/send_stream.rs`):
   - Extracts `stopped_on` so `Connection::peer_bidi_stopped(StreamId)` can
     observe peer-initiated `STOP_SENDING` frames on an already accepted
     bidirectional stream without holding an active write handle.
   - Used by XHTTP HTTP/3 downloads to retire idle streams immediately when the
     peer cancels.
