# ADR-0058: Graceful stream completion and connection retirement

- Status: Accepted (2026-12-15)
- Date: 2026-12-15
- Deciders: @mogeko
- Related: ADR-0004, ADR-0015, ADR-0016, ADR-0031, ADR-0033, ADR-0035,
  ADR-0036, ADR-0037, ADR-0043, ADR-0047, ADR-0055

## Context

marmo's transport-visible interfaces currently expose streams and connection
handles without a shared lifetime contract. A slot or adapter can drop a
connection, abort a driver task, or call over a stream while another layer
still believes bytes are in flight. Under CI load this surfaces as
`UnexpectedEof`, `early eof`, or QUIC `Remote reset: 0x0`.

A test-case audit across loopback tests, `marmo-transport` unit tests, and the
reference interop harnesses found these recurring patterns:

- **Pool retirement races.** `PacketSession::post` selects a migration slot
  before `PostGuard::new` increments `posts`; `prune()` can observe
  `posts == 0` and close an exhausted migration slot in that window. Migration
  slots also count `posts` while `prune()` checks `streams.available_permits()`,
  which migration POSTs never reserve. `tests/xmux.rs::large_packet_transfer`
  retries three times on the resulting early EOF.
- **Dropping a handle is treated as closing the connection.** `H2ClientConnection`,
  `H2ServerConnection`, `H3ClientConnection`, `H3ServerConnection`, and
  `H3Stream` abort driver/pump tasks in `Drop`. H2/H3 tests compensate with
  manual `done_rx` barriers or keep server streams open until the client reads
  EOF solely to prevent a response reset. `marmo-transport` tests
  `multiplexes_streams_on_one_connection`, `xhttp_stream_one_preserves_half_close`,
  `xhttp_stream_up_echoes`, `xhttp_packet_up_echoes`, and `auto_round_trip`
  exercise this workaround.
- **Normal close uses forced abort.** `XhttpPacketClientStream::drop` and
  `XhttpSessionStream::drop` call `task.abort()`. `TuicConnection::drop` and
  `Hysteria2Connection::drop` call `connection.close(0, ...)`. `SessionConnection::close`
  is a no-op for H2/H3, so pool prune/remove and connection drop can truncate
  active streams or datagrams.
- **Auth/response and connection teardown race.** Hysteria2 failed-auth and
  masquerade cases (`tests/hysteria2.rs::send_auth`) and the H3
  auth-to-raw-QUIC handoff test (`h3/tests.rs::hands_the_quic_connection_to_proxy`)
  retry on `Remote reset` because H3 state removal and QUIC connection close
  are not tied to response/stream completion.
- **Reference-only exception.** `vless_xhttp_packet_migration_h3_interop_with_xray_client`
  fails with early EOF because Xray 26.11.9 closes its own H3 transport after
  migrating POSTs (ADR-0055). No marmo server lifecycle rule can deliver bytes
  after the reference peer closes the connection.

The same interface gap affects the other VLESS/VMess, XHTTP, QUIC, Mux.Cool,
WebSocket, and relay tests: they do not all have retry loops, but they rely on
the same connection/stream close paths and read-to-EOF assertions. Fixing only
the tests that happen to flake would leave the boundary undefined for every
current and future transport adapter.

## Decision (recommended)

Define one connection-lifecycle boundary for `marmo` and `marmo-transport`:
**operation leases own liveness, connection owners control retirement, and
transport adapters own graceful completion and shutdown.** Future transports,
protocols, pools, and inbound supervisors must implement this boundary rather
than inventing local close/retry conventions.

### Roles and boundaries

Three roles share responsibility:

1. **Connection owner** — the outbound pool slot, inbound connection
   supervisor, or direct transport connection handle. It decides when the
   connection is admitted, selected, retired, and eventually closed. It owns
   admission policy and the `Active -> Retired -> Draining -> Closed` state.
2. **Operation** — one logical stream, HTTP request stream (GET or POST),
   datagram association, or Mux.Cool session. It owns exactly one **operation
   lease** on its connection for its entire lifetime and must complete or be
   aborted explicitly.
3. **Transport adapter** — H2, H3, QUIC/TUIC/Hysteria2, XHTTP, WebSocket,
   Mux.Cool, or a future adapter. It owns protocol-level graceful shutdown
   (`GOAWAY`, stream finish, QUIC close after stream drain, WebSocket Close
   frame, Mux.Cool end frames) and reports when its in-flight operations have
   actually completed.

The boundary rule is: **no layer calls transport close or aborts a task while
an operation lease is active.** Retirement only prevents new leases; draining
waits for existing leases; graceful close runs after drain; abort is a
deadline-driven escape hatch.

### D1. Operation lease contract

- Every `open_stream`, `open_packet`, `open_datagram`, `open_bi`/`open_uni`,
  or equivalent admission method acquires and returns a lease **atomically**
  with the operation. There is no check-then-increment split like
  `migration_slot()` followed by `PostGuard::new`.
- A lease is RAII. Dropping the operation releases the lease and notifies any
  waiter on the connection's drain state. A lease cannot be cloned into two
  independent owners; shared borrows must stay within the operation.
- The operation handle keeps the underlying connection state alive. Dropping
  the last *connection handle* while operations hold leases must not abort
  those operations; the connection state remains until the last lease drops.
- A retired connection rejects new lease acquisition with a typed closed/
  retired error. Existing leases remain valid.
- Lease counts are bounded by existing per-connection limits (H2/H3 stream
  budgets, QUIC stream/association caps, pool `max_streams_per_connection`,
  XHTTP session/post caps). No new unbounded wait set or counter collection is
  introduced.

### D2. Connection lifecycle and owner contract

The shared connection state machine is:

```text
Active ----> Retired ----> Draining ----> Closed
  |              |              |
  +--------------+--------------+------> Closed (forced abort)
```

- `Active`: accepts new operations/leases and is selectable by the pool.
- `Retired`: no new operations/leases; selection and admission skip the
  connection; active leases continue normally.
- `Draining`: retired and zero active leases; transport shutdown/flush is in
  progress and `wait_closed`/drain completion is awaited.
- `Closed`: transport closed and all owner resources (connection permit,
  selection entry, metrics registration) released.
- `retire()` is idempotent and never calls transport close. `prune()`/`remove()`
  and budget exhaustion (`hMaxRequestTimes`, `hMaxReusableSecs`, `cMaxReuseTimes`)
  only retire slots.
- When the last lease drops on a retired connection, the owner enters
  `Draining`, calls the transport's graceful close, and awaits completion.
  On the normal path `close` is called only after zero leases remain.
- `abort(reason)` is the only transition that may cut active leases. It is
  used when the existing `shutdown_grace` (default 10 seconds, sourced from
  `RuntimeLimits::shutdown_grace`, not a new config field) expires during pool
  or instance shutdown, or on an explicit caller cancellation. Forced abort
  closes with an explicit reason and reports a reset/closed error to active
  operations, never a clean EOF.
- `marmo::connection::pool::SlotState` and the crate-private
  `SessionConnection` trait are the owner-side expression of this contract.
  `SessionConnection` exposes `retire`, `wait_drained`/`wait_closed`, graceful
  `close`, and forced `abort`; H2, H3, QUIC/TUIC, Hysteria2, Mux.Cool, and
  future carriers implement them explicitly instead of relying on no-op
  defaults. `SessionPoolConfig` carries the internal `shutdown_grace` value.
- The inbound connection supervisor uses the same state machine: stop
  accepting connections/streams (retire), wait for active handler/stream
  leases, perform transport graceful close, then release the connection. It
  does not call QUIC `close(0, ...)` before active handler tasks are drained.

### D3. Transport adapter contract

Every transport adapter must satisfy all of the following:

- **Admission and lease tracking.** `retire()` stops accepting new streams,
  requests, datagrams, or associations. Stream/request/association types hold
  the connection state (or an explicit lease guard) until their protocol
  endpoint is finished; dropping the outer connection handle cannot abort a
  live operation.
- **Graceful close primitive.** Each adapter implements its protocol's
  graceful withdrawal before transport close:
  - **H2**: send GOAWAY, stop accepting streams, finish/drain active response
    streams, then end the driver. Do not `driver.abort()` while streams or
    connection handles hold leases. `H2Stream` keeps its connection reference;
    a completed `poll_shutdown` must not reset the peer's read direction.
  - **H3**: send GOAWAY, finish each request/response stream and its trailers/
    body, wait for active stream pumps to flush, then drop H3/QUIC state.
    `H3Stream` owns a lease on the H3 connection state; dropping
    `H3ClientConnection`/`H3ServerConnection` while streams live is illegal.
    H3 auth/raw-QUIC handoff keeps the H3 guard alive until the proxy
    connection lifetime ends (not until the auth response is merely queued).
  - **QUIC/TUIC/Hysteria2**: stop accepting new streams/associations, wait for
    active streams/datagrams to finish or flush, then close the QUIC
    connection with the application reason. `Drop` on a connection is
    best-effort abort only after leases are gone or during forced shutdown.
    Pool slot retirement must not call `connection.close(0, ...)` directly.
  - **XHTTP**: paired/packet stream pumps are joined after flushing the final
    write; `abort()` is reserved for forced shutdown/deadline expiry. The
    original packet-up GET holds a lease on its connection for the session
    lifetime; POST migration holds a lease on the selected migration slot for
    each POST and drains the POST response before releasing it.
  - **WebSocket**: send a normal Close frame and flush on `poll_shutdown`;
    keep the existing adapter-level rule that TCP FIN without a Close frame is
    clean byte-stream EOF for relay half-close grace, but keep malformed or
    truncated frames as errors. Never generalize that WebSocket exception to
    H2/H3/QUIC.
  - **Mux.Cool**: stop creating new sessions, finish/end active session frames,
    drain session tasks, then close the carrier stream.
- **Drop semantics are explicit and documented.** `Drop` without an explicit
  `shutdown`/`close` is an abort of that operation/connection, not a graceful
  close. Dropping one stream without `poll_shutdown` resets only that stream
  where the transport supports stream resets; it does not close a healthy
  multiplexed connection. Normal completion must call `poll_shutdown`/finish
  and let the transport confirm completion before connection drain finishes.
- **No task abort on normal completion.** Spawned driver/pump tasks must be
  cancelled cooperatively and joined after flush on normal retire/drain.
  `JoinHandle::abort()` is allowed only in forced abort/shutdown-grace expiry.

### D4. Public and internal interface shape

- `marmo-transport::stream` defines the lifecycle vocabulary shared by
  adapters (a `ConnectionLifecycle`-style contract or equivalent methods):
  `retire`, `wait_drained` (zero active leases and transport flush complete),
  graceful `close`, and forced `abort`. Transport connection types
  (`H2ClientConnection`, `H2ServerConnection`, `H3ClientConnection`,
  `H3ServerConnection`, and future adapters) expose these semantics instead of
  having `Drop` be their only close primitive.
- Stream/request/datagram operation types are the lease holders. The lease may
  be internal to the transport adapter, but the invariant is part of the
  public behavioral contract: an open stream keeps its connection alive and
  prevents early EOF/reset from a retired owner.
- `marmo::connection::pool` owns `SlotState`, `OperationLease`, and the
  lease-aware `SessionConnection` contract for outbound pools. Inbound
  connection supervisors in `marmo::instance::serve` and
  `marmo::inbound::*` use the same retire/drain/abort order around the same
  transport lifecycle primitives.
- XHTTP packet-up keeps ADR-0055's wire and policy: original GET stays on its
  connection, migration POSTs use bounded migration slots, failed POSTs are
  not retried, and the fallback path keeps the soft request budget. The fix is
  lifecycle ownership, not a new request protocol.

### D5. Completion and error semantics

- Clean `poll_read` EOF (`Ok(0)`) is reserved for a peer's explicit FIN/
  end-stream/close after all data has been delivered.
- Forced abort, peer reset, connection error, or dropped connection with active
  leases produces an error with the connection's close reason
  (`ConnectionReset`/`BrokenPipe`/typed transport error), not clean EOF.
- Codec decoders keep reporting `UnexpectedEof` for truncated wire input;
  transport aborts must not be conflated with a clean protocol END_STREAM.
- Tests assert the specific completion/error outcome; they must not accept
  either EOF or retryable reset as a pass.

### D6. Future adapter rules and verification

Any new transport, protocol carrier, or pool must satisfy this ADR before it
is merged:

- Its connection type implements `retire`/drain/graceful close/abort with a
  documented protocol shutdown sequence, and its stream/request/association
  types hold operation leases.
- It adds deterministic tests for: drop connection handle while a stream is
  active still delivers the complete response; retired connection rejects new
  opens; `prune`/retire cannot close a leased slot; forced abort returns a
  reset/closed error rather than clean EOF; inbound shutdown drains active
  streams before closing.
- Existing retries and keep-alive barriers are removed as the pool/adapters
  adopt the contract:
  `tests/xmux.rs::large_packet_transfer`,
  `tests/hysteria2.rs::send_auth`, and
  `h3/tests.rs::hands_the_quic_connection_to_proxy`, plus the `done_rx`/EOF
  choreography in H2/H3 echo and half-close tests.
- The Xray 26.11.9 H3 client migration case remains an explicit documented
  reference limitation/xfail, separate from marmo lifecycle regressions.
- The full default/minimal/all-feature workspace suites, MSRV, clippy/rustdoc,
  and available reference interop suites remain green after the change.

No configuration schema, wire format, CLI, or new dependency is introduced.
The existing `shutdown_grace` default (10 seconds) and relay half-close grace
defaults (1 second) bound lifecycle waits; lease counts use existing stream
budgets.

## Alternatives

1. **Pool-only reference counting (fix only `Slot.posts`/migration TOCTOU).**
   Why considered: smallest change for the CI failure. Rejected because H2/H3
   `Drop`, XHTTP task abort, QUIC connection `Drop`, inbound shutdown, and
   direct adapter users would still close connections with live streams and
   future adapters would have no contract to follow.
2. **Single connection actor/supervisor owns every stream and channel.** Why
   considered: strong single ownership of lifecycle. Rejected because it adds
   an actor/task/channel hop per stream and a new connection architecture
   across both crates; leases plus explicit transport lifecycle provide the
   same safety without changing the hot data path.
3. **Transport-only lifecycle with no owner state.** Why considered: adapters
   could track all leases themselves. Rejected because pools still need
   admission, selection, migration, and capacity policy; without explicit
   owner `retire`/`Draining` state, selection and callback lifetimes race.
4. **Retry/backoff, timeouts, or treating all EOF as clean.** Why considered:
   avoids code changes. Rejected because retries duplicate non-idempotent
   POSTs, masks races, cannot distinguish truncation from EOF, and leaves
   embedders exposed.
5. **New wire-level migration/resumption protocol.** Why considered: would
   tolerate a peer closing its transport. Rejected because it is incompatible
   with the XHTTP reference behavior and cannot fix the Xray client closing
   its own transport; ADR-0055's wire contract stays unchanged.

## Consequences

Positive:

- Current and future protocol/transport interfaces have one explicit
  ownership and close contract: leases keep operations alive, owners retire
  without interrupting work, transports drain/flush before close, and abort is
  visibly distinct from completion.
- Early EOF/reset races become deterministic invariant violations instead of
  CI flakes; tests no longer need retry loops or barrier choreography.
- Inbound and outbound paths, including pools and XHTTP migration, share the
  same lifecycle vocabulary and can be verified with fake carriers.

Negative / costs:

- This is a cross-layer interface change in `marmo-transport` and
  `marmo::connection`/`instance`/`inbound`: connection adapters need explicit
  lifecycle methods, stream types need lease ownership, and pool slot state
  needs lease-aware retirement/draining.
- Normal shutdown can take up to the existing `shutdown_grace` before forced
  abort; tests and embedders must await drain rather than assuming immediate
  drop closes the transport.
- Existing code and tests that rely on `Drop` aborting connections or
  streams must be migrated; the XHTTP Xray H3 client interop case remains a
  documented reference gap.

## Approval

- [x] Accept the recommendation (end-to-end operation leases + owner
      retire/drain/close + transport graceful completion).
- [ ] Choose an alternative: ...
