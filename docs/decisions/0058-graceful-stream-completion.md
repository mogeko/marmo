# ADR-0058: Graceful stream completion and connection retirement

- Status: Proposed
- Date: 2026-12-15
- Deciders: @mogeko
- Related: ADR-0004, ADR-0015, ADR-0016, ADR-0031, ADR-0033, ADR-0035,
  ADR-0036, ADR-0037, ADR-0043, ADR-0047, ADR-0055

## Context

CI occasionally reports `UnexpectedEof`, `early eof`, or QUIC
`Remote reset: 0x0` in tests and interop runs. Three tests currently hide
these failures with a three-attempt retry loop:

- `crates/marmo/tests/xmux.rs::large_packet_transfer`
- `crates/marmo/tests/hysteria2.rs::send_auth`
- `crates/marmo-transport/src/h3/tests.rs::hands_the_quic_connection_to_proxy`

Retries are not a fix. For an HTTP POST a retry can duplicate a sequence and
close the XHTTP session; for TCP and QUIC streams it hides a race that a real
embedder will still hit under load.

A test-case audit of the workspace found the same class of lifecycle problem
outside the three retrying tests.

| Test case / family | Current workaround or trigger | Finding |
| --- | --- | --- |
| `tests/xmux.rs::large_packet_transfer` and the H2/H3 packet-up migration cases | Retry three times on early EOF | `PacketSession::post` calls `migration_slot()` before `PostGuard::new`; `prune()` can observe `posts == 0` and close an exhausted migration slot in that window. Migration slots also use `posts` while `prune()` uses `streams.available_permits()`, which migration POSTs never reserve. |
| `tests/hysteria2.rs::send_auth` and the provider/masquerade cases (`provider_serves_failed_auth_and_skips_success`, `provider_streams_reader_body`, `provider_returns_not_found_for_errors_and_limits`, `provider_timeout_returns_not_found`, `provider_stream_body_cap_closes_stream`) | Retry three times on QUIC `Remote reset: 0x0` | The Hysteria2 authentication/masquerade response and the QUIC connection teardown share the same connection. Dropping the H3 state or closing QUIC before the response stream has finished and drained can reset the stream before the peer reads the final bytes. |
| `marmo-transport/src/h3/tests.rs::hands_the_quic_connection_to_proxy` | Retry three times on `Remote reset` | An H3 authentication request is followed by raw QUIC proxy streams on the same connection. The H3 guard, H3 driver, and QUIC connection have no shared lifetime or drain rule. |
| `marmo-transport/src/h2/tests.rs::multiplexes_streams_on_one_connection` | Server keeps every stream open and reads until client EOF "so a drop cannot reset the response before it is read" | Dropping an H2 stream without completing/reading can reset a response; connection/stream lifetime is enforced by test choreography rather than the adapter. |
| H2/H3 stream tests using `done_rx` (`h2/tests.rs` XHTTP/H2 cases, `h3/tests.rs::{xhttp_stream_one_preserves_half_close, xhttp_stream_up_echoes, xhttp_packet_up_echoes, auto_round_trip}`) | Oneshot barrier keeps the server connection/state alive until the client reads the response | `H3ServerConnection::drop` and `H2ServerConnection::drop` abort the driver immediately; `H3Stream::drop` aborts its pump task; `H2ClientConnection::drop`/`H3ClientConnection::drop` abort their driver tasks. Dropping the last owner before the peer reads final DATA causes early EOF/reset. |
| `marmo-transport/src/xhttp/session.rs` and `xhttp/tests.rs` paired/packet stream tests | Callers drop streams and connections to end sessions | `XhttpPacketClientStream::drop` and `XhttpSessionStream::drop` call `task.abort()`; normal session completion and cancellation share the same abrupt path, so in-flight download/upload bytes can be discarded. |
| `tests/tuic.rs`, `tests/hysteria2.rs` pool cases, `marmo/src/outbound/tuic.rs`, `marmo/src/outbound/hysteria2.rs` | Pool prune/remove and `Drop` call `connection.close(0, ...)` | `TuicConnection::drop` and `Hysteria2Connection::drop` close QUIC immediately. A physical connection can retire while a stream or datagram still holds bytes in flight; `SessionConnection::close` is also a no-op for H2/H3. |
| `tests/vless.rs`, `tests/vmess.rs` H2/H3/gRPC/WebSocket/XHTTP/mux cases, including `serves_multiple_*_streams_on_one_http2_connection` and `pools_*_http2_connections` | No retry, but the same close paths and large `read_exact` assertions | These suites exercise the same pool, H2, H3, XHTTP, and Mux.Cool lifetimes under concurrency. They are part of the audit scope and must stop needing scope/barrier timing after the fix. |
| `marmo-transport/src/quic/tests.rs` and `relay.rs` | Half-close, idle-timeout, endpoint-close, and grace tests | QUIC `close()` is immediate; endpoint shutdown closes the endpoint before confirming active stream drain. Relay returns a typed half-close error, but stream drop can still reset the peer. |
| `marmo-transport/src/ws/tests.rs::tcp_eof_without_a_close_frame_is_a_clean_eof` | WebSocket adapter maps TCP EOF without a Close frame to clean byte-stream EOF | This is intentional for WebSocket's lack of TCP-style half-close, but it must not become a global "all EOF is clean" rule; framing truncation must remain an error. |
| `tests/instance.rs`, `http.rs`, `sniff.rs`, `trojan.rs`, `shadowsocks*.rs`, `socks5_udp.rs`, `dns.rs`, `process.rs`, `properties.rs`, `api.rs` | No retries; ordinary loopback read/echo and shutdown checks | Audited as shared relay/connection-lifecycle users. They must remain green with the new drain rules; no new test-level sleeps or retries are allowed. |
| `tests/interop/vless.rs::vless_xhttp_packet_migration_h3_interop_with_xray_client` | Ignored; fails when forced with early EOF | Xray 26.11.9 closes its own H3 transport after migration; this is a documented reference limitation (ADR-0055), not a marmo close race. It must stay recorded as a gap/xfail, not be counted as a pass or retried. |

The audit covered retry loops, manual keep-alive barriers, `drop`/`abort`/
`close` paths, read-to-EOF assertions, and half-close tests across
`crates/marmo/tests/`, `crates/marmo-transport/src/**/tests.rs`, and the
interop harnesses. The common defect is not a timeout value: a physical
connection can be closed, or a stream task aborted, while another layer still
has an active operation that expects the connection to finish delivering
bytes.

## Decision (recommended)

Adopt an explicit **operation-lease, retire, drain, close** lifecycle across
the session pool and transport adapters, and remove retries and timing
barriers from tests.

### D1. One lease per active operation

- Every logical stream, packet-up GET/POST, datagram association, and Mux.Cool
  session holds an RAII `OperationLease` on its physical connection.
- The pool acquires the lease atomically with slot selection and returns
  `(Arc<Slot>, OperationLease)`. It never checks a counter and increments it
  in a later step.
- `Slot::posts` and the separate migration-slot stream accounting are removed
  as correctness mechanisms; one bounded permit set accounts for all active
  stream/POST operations. Existing per-connection limits remain the bounds
  (H2/H3 XHTTP 128 streams, non-XHTTP H2 16 / H3 64, pool and migration caps).
- `OperationLease::drop` is the only signal that releases the permit and wakes
  retirement/drain waiting on that slot.

### D2. Retire before close

Add explicit slot state in `marmo::connection::pool`:

- `Active`: eligible for new streams, sessions, and POSTs.
- `Retired`: not selectable for new work, but existing leases remain valid.
- `Draining`: retired with zero leases, waiting for `SessionConnection` close
  completion.
- `Closed`: removed from the pool.

`prune()` and `remove()` only move a slot to `Retired`. When the last
`OperationLease` drops, the pool moves it to `Draining`, calls
`SessionConnection::close()`, and awaits `SessionConnection::wait_closed()`
before releasing connection/migration permits. `hMaxRequestTimes`,
`hMaxReusableSecs`, and `cMaxReuseTimes` affect selection only; they never
truncate an active operation. The same rule applies to the GET of an XHTTP
packet session: it remains alive on its original connection until the session
ends, while only new POSTs migrate.

`SessionConnection` (crate-private in `connection/pool/traits.rs`) documents
and enforces this contract:

- `close(&self)` starts graceful transport shutdown; the pool calls it after
  the last lease drops on normal retirement, and it must not reset active
  streams that already hold leases.
- `abort(&self)` is the forced path used only when `shutdown_grace` expires;
  it closes the transport immediately with an explicit closed reason.
- `wait_closed(&self)` resolves after transport state is drained or after a
  forced abort.
- `SessionPoolConfig` gains an internal `shutdown_grace: Duration` sourced
  from the existing `RuntimeLimits::shutdown_grace` (default 10 seconds); it is
  not a new configuration field. The pool supervisor stops selection, waits
  for active leases to drain within that bound, then calls `abort` on the
  remaining carriers.
- Test/mock carriers may keep default methods, but real H2, H3, QUIC/TUIC,
  Hysteria2, and Mux.Cool carriers implement them explicitly.

### D3. Transport-level graceful completion

- **HTTP/2**: `H2ClientConnection` and `H2ServerConnection` stop accepting
  new streams with GOAWAY, drain accepted streams, then abort the driver only
  at the deadline. A stream holds a reference/lease to its connection; dropping
  a stream after an explicit `poll_shutdown` must not reset the peer's read
  direction. Dropping a stream without shutdown is documented as a reset of
  that stream only.
- **HTTP/3**: `H3ClientConnection` and `H3ServerConnection` stop accepting new
  requests with GOAWAY, finish response streams, drain active request
  streams, and only then drop the QUIC connection state. `H3Stream` holds an
  active lease/reference to its connection state so dropping a connection
  handle cannot abort a live stream pump. `H3ClientConnection::shutdown`/
  `wait_closed` and the server equivalents are explicit; `Drop` is best-effort
  abort, never the normal path.
- **QUIC carriers**: `TuicConnection` and `Hysteria2Connection` do not close
  their QUIC connection in `Drop` while leases exist. Inbound QUIC shutdown
  stops accepting new connections, waits the existing `shutdown_grace` for
  connection tasks and active streams to finish, then closes with an explicit
  reason. TUIC/Hysteria2 pool retirement follows D2; no immediate `close(0,
  ...)` from slot prune.
- **XHTTP session tasks**: normal close cancels the upload/download pumps and
  joins them after flushing the final stream write; `abort()` is reserved for
  shutdown-grace expiry or pool abort. Upload tasks finish the last POST and
  drain its response before releasing their lease.
- **WebSocket**: keep the existing rule that a TCP FIN without a Close frame
  is clean byte-stream EOF for the relay's half-close grace, but keep frame
  parsing errors and truncated frames as errors; do not generalize this rule
  to H2/H3/QUIC.

The existing `shutdown_grace` (default 10 seconds) bounds pool/instance drain.
The existing relay `uplink_grace`/`downlink_grace` (default 1 second) continue
to bound half-close direction grace. No new unbounded queue, timer, session
table, or task set is introduced, and no configuration field or wire format
changes.

### D4. Distinguish clean EOF from reset

At the stream boundary:

- `poll_read` returns `Ok(0)` only after a clean FIN/end-stream;
- a transport reset, aborted connection, or truncated protocol frame returns
  an error (keeping `UnexpectedEof` where the codec is incomplete and
  `ConnectionReset`/`BrokenPipe` where the carrier was aborted);
- protocol handshakes keep returning typed errors, not success on short reads.

Tests assert the expected close reason/outcome rather than accepting either
EOF or a retry.

### D5. XHTTP and reference interop

The XHTTP packet-up contract remains wire-compatible with ADR-0055: the GET
stays on the original connection, migration POSTs use bounded migration slots,
a failed POST is not retried, and the fallback path keeps its soft request
budget. The server keeps a paired packet session alive while its download or
upload half has an active lease.

The Xray 26.11.9 H3 client migration test remains an explicitly documented
reference limitation/xfail. No marmo server change can deliver a response
after the reference client closes its own QUIC connection; the test is not a
redesign target and must not be made "pass" by retrying.

### D6. Test and verification plan

- Remove the three retry loops and replace them with deterministic assertions:
  - migration-slot selection vs `prune()` is tested with barriers/fakes that
    attempt close at the exact selection window;
  - Hysteria2 failed-auth/masquerade cases assert the response is read without
    reset;
  - H3 auth-to-raw-QUIC handoff completes without a manual reconnect loop.
- Remove the `done_rx`/EOF keep-alive choreography from H2/H3 echo and
  half-close tests after the connection-lifetime leases are in place; the
  transport itself must keep the connection/state alive until streams finish.
- Add pool tests with a fake `SessionConnection` that records every `close`
  call and fails if close is called while any lease is active, including
  concurrent migration selection, retirement, fallback, and shutdown.
- Add transport tests that drop the connection handle immediately after
  shutting down the write half and still read the complete response; add
  tests for reset/truncation remaining errors, and keep the WebSocket
  clean-EOF case explicitly covered.
- Run the affected suites repeatedly under both current-thread and
  multi-thread runtimes, then the full default/minimal/all-feature suites and
  the available reference interop matrix. The interop record documents the
  Xray H3 migration gap separately.

## Alternatives

1. **Fix only the three CI retry tests.** Rejected: the test-case audit shows
   the same retire/close and stream-drop races in H2/H3, QUIC pools, XHTTP
   session tasks, and tests that currently rely on barriers instead of
   retries.
2. **Increase timeouts, add sleeps, or keep retries with backoff.** Rejected:
   it makes races less frequent, not impossible, increases CI time, and can
   duplicate non-idempotent POSTs or corrupt stream ordering.
3. **Treat every early EOF as a normal close.** Rejected: codecs must still
   distinguish truncation from clean end-of-stream; silently accepting
   truncated frames would weaken validation and security.
4. **Make the pool close every transport connection immediately and rely on
   QUIC/H3 reconnect.** Rejected: active streams/datagrams lose unread data,
   POST migration has no safe retry, and it contradicts the bounded,
   half-close-preserving stream contract.
5. **Add session resumption or a new wire-level migration protocol.** Rejected:
   it is incompatible with the reference XHTTP behavior and ADR-0055, and it
   cannot fix the reference client closing its transport.
6. **Move all connection ownership into a separate actor/supervisor process or
   crate.** Rejected: the lease/retire/drain state is small enough to live in
   the existing pool and transport adapters without adding a fifth crate or a
   new runtime boundary.

## Consequences

Positive:

- Retiring or shutting down a connection cannot cut an in-flight stream,
  POST, or datagram under load.
- CI no longer needs retries or keep-alive barriers to hide races; early EOF
  becomes a deterministic failure signal.
- H2/H3/QUIC/Mux.Cool and XHTTP share one documented lifecycle contract.
- Tests directly verify the invariant "close is not called while a lease is
  active", including migration selection and shutdown paths.

Negative / costs:

- The pool gains explicit slot states and lease accounting; `Slot.posts`,
  migration selection, and `prune`/`remove` paths must be updated together.
- `marmo-transport` H2/H3/QUIC adapters need explicit shutdown/drain support
  and stream ownership changes; this is a cross-layer refactor, not a local
  test fix.
- Shutdown can take up to the existing `shutdown_grace` before forced abort;
  tests that assume immediate close must be updated to wait for drain or
  explicitly abort.
- The reference Xray H3 client migration case remains a documented gap; it
  will continue to be reported separately from marmo regressions.

Follow-up work:

- Implement in phases: (1) pool leases/retire/close and migration-slot fix,
  (2) H2/H3 stream/connection lifetimes and graceful close, (3) QUIC/TUIC/
  Hysteria2/XHTTP task drain, (4) remove test retries/barriers and add the
  deterministic regression tests, (5) update `docs/architecture.md` §8.2,
  §8.3, §9.1, §9.2, §12.1 and the interop gap record.
- Re-run the full test suite, MSRV, clippy/rustdoc, and all available
  reference interop tests; record any remaining reference-only limitations.

## Approval

- [ ] Accept the recommendation (leases + retire/drain/close + transport
      graceful completion; remove retries and test barriers).
- [ ] Accept only the pool lease/retire fix, leaving transport adapters
      unchanged (partial).
- [ ] Choose an alternative: ...
