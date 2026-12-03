# Zero Hyper 1.9.0 extensions

Base: `hyper` 1.9.0, commit `0d6c7d5469baa09e2fb127ee3758a79b3271a4f0`, from the
published crate (original MIT license retained). Adds no dependency, version
change, lockfile change, runtime, or protocol feature.

1. **HTTP/2 ALPS forwarding (`client::conn::http2::Builder::peer_application_settings`)**
   (`src/client/conn/http2.rs`, `src/proto/h2/client.rs`):
   - Forwards authenticated TLS ALPS settings bytes to the patched `h2` builder
     before starting a shared HTTP/2 connection (used by XHTTP). Decoding, state
     changes, and no-ACK semantics remain owned by `h2`.

2. **Connection error observation (`client::conn::http2::Builder::connection_error_observer`)**
   (`src/client/conn/http2.rs`, `src/proto/h2/client.rs`):
   - Optionally installs a synchronous typed callback invoked from
     `proto/h2/client.rs::ConnMapErr` with the owned `h2::Error` Hyper was about
     to discard to `()`. Default `None` behavior, logs, and future output are
     unchanged.
   - Used by `zero_transport::split_http::managed_h2` to retain the first real
     `h2::Error` object and wake connection waiters without fabricating errors.

3. **Per-response HTTP/1 read-EOF detection (`ext::CloseOnReadEof`)**
   (`src/ext/mod.rs`, `src/proto/h1/conn.rs`):
   - Lets a streaming HTTP/1 server response opt into mid-message read-EOF
     detection even when the HTTP/1 server enables `half_close(true)`.
   - XHTTP applies it to download responses while preserving half-close handling
     for upload acknowledgements.
