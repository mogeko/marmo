# ADR-0035: QUIC endpoint boundary and `quinn` adapter

- Status: Accepted (2026-11-29)
- Date: 2026-11-28
- Deciders: @mogeko
- Related: ADR-0004, ADR-0018, ADR-0031, ADR-0033

## Context

Phase 3 starts with P3-1/P3-2. The datagram half of P3-1 is already closed by
ADR-0033: `Datagram`, `BoxDatagram`, and `DatagramError::NoReply` exist in
`crates/marmo/src/outbound/datagram.rs`, every UDP outbound implements them, and
the inbound loops treat `NoReply` as a retry rather than an association failure.
What remains is the QUIC endpoint boundary and the `quinn` adapter.

QUIC cannot reuse the `Layer` composition. A QUIC endpoint owns one UDP socket
and multiplexes many connections; each connection multiplexes bidirectional and
unidirectional streams plus unreliable datagrams. HTTP/2 already moved to a
root connection manager under ADR-0031 for the same reason. ADR-0004 records
that Phase 3 needs a `QuicEndpoint` abstraction with per-stream adapters, and
ADR-0018 already selects `quinn` for streams, datagrams, and custom congestion
control.

The adapter must fit the repository's bounds and dependency policy:

- `quinn` 0.11.12 defaults to 100 bidirectional and 100 unidirectional streams,
  a 30 s idle timeout, a 1 MiB datagram send buffer, a 1.25 MiB stream receive
  window, an unbounded connection receive window, and a 65,536-entry server
  incoming queue. These are valid upstream defaults, not reviewed library
  bounds.
- `quinn` 0.11.12 default features select `rustls-ring`. ADR-0018 makes
  `aws-lc-rs` the only crypto provider, so `ring` must not enter the graph.
- `quinn`, `quinn-proto`, and `quinn-udp` contain `unsafe` and build scripts.
  ADR-0018 requires a recorded review before accepting them.
- No protocol uses QUIC yet. P3-2 must not add a config field or a
  `transport.network = "quic"` variant that nothing can validate or serve.

## Decision (recommended)

Add a root-level QUIC adapter in `marmo-transport`; keep the protocol layers in
`marmo`.

### Module and public surface

Create `crates/marmo-transport/src/quic/` with `mod.rs`, `endpoint.rs`,
`connection.rs`, `stream.rs`, and `error.rs`. Re-export from the crate root:

```rust
pub struct QuicClientOptions<'a> { /* server_name, alpn, tls, idle, handshake */ }
pub struct QuicServerOptions<'a> { /* certificate, key, alpn, client auth, idle */ }

pub struct QuicClientEndpoint { /* owns quinn::Endpoint */ }
pub struct QuicServerEndpoint { /* owns quinn::Endpoint */ }
pub struct QuicConnection { /* cloneable handle */ }

pub struct QuicStream;      // bidirectional: AsyncRead + AsyncWrite
pub struct QuicSendStream;  // unidirectional send half
pub struct QuicRecvStream;  // unidirectional receive half

pub enum QuicError { /* thiserror, #[non_exhaustive] */ }
```

- `QuicClientEndpoint::bind(local, options)` and `connect(remote)` dial one
  connection. `QuicServerEndpoint::bind(local, max_connections, options)` and
  `accept()` return one connection. Both expose `local_addr`, `close`, and a
  bounded `wait_idle`.
- `QuicConnection` exposes `open_bi`, `accept_bi`, `open_uni`, `accept_uni`,
  `send_datagram`, `read_datagram`, `max_datagram_size`, `is_closed`, and
  `close`. Streams are bridged to the existing `AsyncStream`/`BoxStream`
  boundary.
- TLS options reuse the existing `tls` builders: TLS 1.3, ALPN, mTLS,
  platform verifier, and the test-only `insecure` verifier. Certificate and key
  parsing is not duplicated.
- The adapter exposes primitives only. `marmo` keeps the crate-private
  `Datagram` wrapper from ADR-0033 for TUIC and Hysteria2, so the datagram
  trait does not become public API.

### Dependency

```toml
quinn = { version = "0.11.12", default-features = false, features = [
    "runtime-tokio",
    "rustls-aws-lc-rs",
] }
```

No `rustls-ring`, `ring`, `bloom`, or quinn `platform-verifier` feature is
enabled; the existing `rustls-platform-verifier` path builds the client
configuration. `quinn` unconditionally depends on `tracing`, but the library
still installs no subscriber and still has no direct `tracing` dependency.
`quinn` 0.11.12 requires Rust 1.85, below the workspace MSRV.

### Fixed limits and defaults

| Bound | Value |
| --- | --- |
| Bidirectional streams per connection | 64 |
| Unidirectional streams per connection | 64 |
| Client connections per endpoint | 4 |
| Server accepted connections | caller's `max_connections` |
| Server incoming (pre-accept) queue | 64 |
| Server per-incoming buffer | 64 KiB |
| Server total incoming buffer | 1 MiB |
| Idle timeout | 30 s default; explicit option |
| Handshake timeout | 10 s default; explicit option |
| Keep-alive | disabled by default |
| Stream receive window | 256 KiB |
| Connection receive window | 1 MiB |
| Send window | 1 MiB |
| Datagram send buffer | 256 KiB |
| Datagram receive buffer | 256 KiB |

Zero timeouts, zero stream counts, and zero datagram buffers are rejected as
configuration errors. An option that disables the idle timeout is accepted only
by an explicit caller choice; the adapter does not silently use `None`.

### Stream and datagram semantics

- `QuicStream::poll_shutdown` finishes the send half (QUIC FIN) and leaves the
  receive half readable, matching the stream half-close contract in
  `docs/architecture.md` §8.2.
- Dropping a stream resets only that stream. Dropping the last connection
  handle closes the connection and fails its streams.
- Datagrams use `quinn`'s unreliable, unordered primitive. Under send-buffer
  pressure quinn drops the oldest queued datagram; the adapter does not add an
  unbounded queue and does not fragment. A payload above the negotiated
  `max_datagram_size` is a typed error.
- ALPN is required and bounded: at most 8 entries, each 1–255 bytes. The
  client verifies the negotiated protocol against its list; an empty or
  oversized list is a configuration error.

### Cancellation and ownership

- `connect` and `accept` are ordinary futures; `select!` plus drop is the
  cancellation model. Dropping a `Connecting` aborts that attempt.
- The endpoint owns `quinn`'s driver task. `close` is idempotent; `wait_idle`
  is wrapped in the caller's shutdown grace, never awaited unbounded.
- No adapter-owned task is added beyond `quinn`'s driver. A future pool reuses
  `StreamPool` from `outbound/stream_pool.rs` in `outbound/quic.rs`; QUIC code
  is not added to `h2.rs`.

### Configuration

No config schema change in P3-2. `transport.network` remains `tcp`, `ws`, or
`h2`. TUIC and Hysteria2 add their own protocol configuration and pass endpoint
options at build time. XHTTP `h3` reuses the adapter after P3-6.

## Alternatives

1. **Compose QUIC as a `Layer`.** `Layer::wrap` receives an already-dialed
   stream, but QUIC creates the streams. It has no place for an endpoint, ALPN
   per connection, or datagram receive. Rejected, following ADR-0031.
2. **Put QUIC in `marmo/src/outbound/quic.rs` only.** Works for TUIC and
   Hysteria2 outbounds, but XHTTP `h3` and QUIC inbounds need the server half,
   and the layer table puts transports in `marmo-transport`. Rejected.
3. **Keep `quinn` default features.** Pulls `ring` beside `aws-lc-rs`,
   violating ADR-0018's one-provider rule, and enables the bloom filter the
   library does not need. Rejected.
4. **Define a public transport-neutral QUIC trait now.** There is one
   implementation, no embedder contract, and an async trait would add a second
   public vtable. ADR-0033 kept the datagram trait internal for the same
   reason. Rejected.
5. **Use `quinn`'s default buffers and receive windows.** The connection
   receive window is unbounded and the incoming queue is 65,536 entries. That
   violates the bounded-state rule. Rejected.
6. **Add `transport.network = "quic"` in P3-2.** No proxy protocol is carried
   over a bare QUIC stream; TUIC and Hysteria2 bring their own framing. A
   config variant that cannot be served would violate the validation rule.
   Rejected.
7. **Expose `quinn::Connection` and `quinn::SendStream` directly.** Leaks the
   upstream version into `marmo` and makes a future adapter swap a breaking
   change. Rejected; the wrappers are small.
8. **Use `s2n-quic`.** Already rejected in ADR-0018.

## Consequences

Positive:

- TUIC and Hysteria2 share one bounded, reviewed QUIC endpoint instead of each
  wrapping `quinn` differently.
- XHTTP `h3` can reuse the client and server endpoint shapes without a second
  connection manager.
- Datagram and stream cancellation follow the existing drop-based model.
- The `ring` provider cannot enter the dependency graph through a feature
  default.

Negative:

- `quinn` adds a large transitive dependency surface and requires a recorded
  `unsafe`/build-script review in the security audit.
- `quinn` uses `tracing` internally; the dependency becomes transitive even
  though the library installs no subscriber.
- A connection error fails every stream on that connection, as with HTTP/2.
- Per-connection buffers are fixed, so an embedder cannot tune them in P3-2.
- The adapter is unused until P3-3/P3-4 wire the first protocol.

Tests and observation:

- Loopback unit tests in `marmo-transport`: one connection with several
  concurrent bidirectional streams, independent stream close, half-close,
  unidirectional streams, datagram echo, oversized datagram rejection,
  ALPN mismatch, idle timeout, server incoming refusal, and connection close
  failing active streams.
- Cancellation tests: dropping `connect`, cancelling `accept`, closing an
  endpoint, and `wait_idle` under a short grace. No task outlives its owner.
- `cargo test --workspace --locked --all-features`, the 1.88 MSRV job,
  `clippy -D warnings`, `cargo audit`, and the license review must pass.
- No new decoder or fuzz target: QUIC framing is `quinn`'s.
- Docs updated on acceptance: `architecture.md` §4.1, §6, §8.2–§8.3, §12,
  §13, §16, `roadmap.md`, `CHANGELOG.md`, and `security/audit.md`.

Follow-up:

- P3-3 TUIC and P3-4 Hysteria2 define their protocol framing over these
  primitives and reuse `StreamPool` in `outbound/quic.rs` if they pool
  connections.
- Hysteria2's Brutal congestion controller still needs a `quinn` controller
  implementation or its own ADR; this adapter keeps the default Cubic
  controller and does not decide that question.

## Approval

- [x] Accept the recommendation (`marmo-transport` QUIC endpoint, fixed
      4/64/64/64 bounds, 256 KiB/1 MiB windows, `quinn` without default
      features, no config change).
- [ ] Accept with different fixed bounds: connections ___ , streams ___ ,
      windows ___ .
- [ ] Put QUIC in a different crate/module: ___ .
- [ ] Reject this boundary change.
