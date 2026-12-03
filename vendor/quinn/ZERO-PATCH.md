# Zero Quinn runtime extensions

Base: `quinn` 0.11.9 (crates.io, MIT/Apache-2.0 licenses retained).

This vendored fork carries two targeted, protocol-neutral runtime extensions
that cannot be expressed externally without replacing Quinn's endpoint/connection
drivers:

1. **Dedicated socket retirement (`Endpoint::retire_socket`)** (`src/endpoint.rs`,
   `src/connection.rs`, `src/lib.rs`):
   - Permanently retires a dedicated endpoint and its datagram socket during
     `RuntimeHost` / QUIC pool shutdown.
   - Stops polling socket receives (`!endpoint.retiring_socket`) so late peer
     packets cannot trigger stateless responses, and calls
     `conn.inner.retire_closed()` once pending close packets flush instead of
     waiting out the full 3x PTO drain timer.
   - Shared listening sockets continue to use `Endpoint::close` unchanged.

2. **Idle bidi `STOP_SENDING` observation (`Connection::peer_bidi_stopped`)**
   (`src/connection.rs`, `src/send_stream.rs`):
   - Extracts `stopped_on` so `Connection::peer_bidi_stopped(StreamId)` can
     observe peer-initiated `STOP_SENDING` frames on an already accepted
     bidirectional stream without holding an active write handle.
   - Used by XHTTP HTTP/3 downloads to retire idle streams immediately when the
     peer cancels.
