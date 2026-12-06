# ADR-0046: QUIC connection pooling

- Status: Accepted (2026-12-07)
- Date: 2026-12-07
- Deciders: @mogeko
- Related: ADR-0031, ADR-0035, ADR-0036, ADR-0037, ADR-0043, ADR-0044,
  ADR-0045

## Context

P3-3 and P3-4 implemented TUIC and Hysteria2 with one authenticated QUIC
connection per outbound node. Each connection owns its authentication state,
its UDP association or session table, its reply dispatcher, and its TUIC
heartbeat or Hysteria2 HTTP/3 guard. A dead connection fails every session on
it, and a single connection is bounded by the QUIC adapter's 64 concurrent
bidirectional and 64 concurrent unidirectional streams.

The QUIC endpoint already permits four client connections
(`MAX_QUIC_CONNECTIONS`) and enforces the 64/64 stream budget. TUIC and
Hysteria2 already keep association namespaces per connection, so pooling does
not need a new protocol encoding; it needs a bounded pool, per-connection
authentication, and a connection-aware selector.

ADR-0043 defined the connection plane and recorded P3-8 as
`SessionPool<QuicConnection>`. ADR-0044 recorded that P3-8 extends `mux.mode` to
TUIC and Hysteria2. The `SessionPool` from PR #63 now provides the bounded
carrier pool, `Wait`/`Reject` backpressure, dead-slot pruning, one retry, and a
supervisor.

Constraints that shape the answer:

- one QUIC endpoint per outbound; at most four client connections;
- 64 concurrent bidirectional and 64 concurrent unidirectional streams per
  connection (ADR-0035);
- TUIC and Hysteria2 authenticate every physical connection;
- UDP association and session IDs are scoped to their connection;
- Hysteria2 may disable UDP, which is not a dead connection;
- Hysteria2 Brutal uses an endpoint-wide rate handle;
- no unbounded queue, table, or connection set; no new dependency;
- fixed bounds remain the policy of ADR-0027 and ADR-0031 until evidence
  justifies tuning.

## Decision (recommended)

Use one `SessionPool` per TUIC and Hysteria2 outbound node.

### Carriers and dialers

- `TuicConnection` and `Hysteria2Connection` implement `SessionConnection`.
  `open_stream(Some(target))` writes the protocol's TCP request
  (`encode_connect` or `encode_tcp_request`); `open_datagram(Some(_))` returns
  the connection's UDP association, whose `send_to` carries the per-datagram
  target. The `target` passed to `open_datagram` is a hint, not a fixed binding.
- Per-connection state stays per connection: TUIC associations, commands,
  reassemblies, heartbeat, and next association id; Hysteria2 associations,
  UDP disabled flag, H3 guard, dispatcher, reassemblies, and session id.
- `Hysteria2Connection::open_datagram` returns `Ok(None)` when the server
  disabled UDP. The outbound maps `None` to `Unsupported`; the pool must not
  treat that as a dead carrier.
- `TuicDialer` and `Hysteria2Dialer` implement `SessionDialer<C>`. Every
  `dial` resolves, connects, authenticates, and returns a connection only
  after authentication succeeds. A failed authentication returns an error and
  never creates a pool slot.
- `is_closed` reports the QUIC connection state; `close` cancels the
  connection token and closes the QUIC connection; `wait_closed` waits for the
  QUIC close and lets the connection-owned tasks drain.

### Bounds

| Bound | `mode: off` | `mode: auto` or `transport` |
| --- | --- | --- |
| Physical connections | 1 | 4 |
| Sessions per connection | 64 | 64 |
| Sessions in flight | 64 | 256 |
| Backpressure | `Wait` | `Wait` |
| Selection | least-loaded (trivial) | least-loaded |

- 64 sessions per connection matches the QUIC adapter's concurrent stream
  budget and keeps one session semaphore for TCP sessions and datagram
  associations.
- The protocol's 128-entry association table remains a secondary bound, but
  the pool's 64-session cap binds first. Native TUIC UDP associations per
  connection therefore drop from 128 to 64; the total across four connections
  rises to 256.
- `Wait` is bounded by the caller's handshake deadline. A dropped open future
  releases its pool and connection permits.
- `SessionPoolConfig` gains a `Selection` value. QUIC uses
  `LeastLoaded` (choose the connection with the most free session permits;
  ties by cursor order). HTTP/2 and Mux.Cool keep the existing round-robin
  behavior.

### Pool lifecycle

- `Outbound::start` creates the existing QUIC endpoint, the protocol dialer,
  and the pool. It returns the endpoint supervisor and the pool supervisor.
- The endpoint limit (4) and the pool limit (4) agree. A pool dial that races
  the endpoint limit returns the endpoint error; it does not create a slot.
- A closed or failed carrier is pruned. `open_stream`/`open_datagram` retries
  once on a dead slot; the next open dials a replacement.
- `mode: off` uses `max_connections = 1`, so there is no second
  single-connection code path. Existing no-pool behavior is preserved, with a
  64-session rather than 128-association per-connection cap.
- Shutdown cancels the instance token, closes the pool and its connections,
  closes the endpoint, and drains tasks within the grace period.

### Configuration

Extend `mux` to TUIC and Hysteria2 outbounds without a schema revision:

- absent `mux`, or `mode: off` — one connection, current behavior;
- `mode: auto` or `mode: transport` — bounded four-connection pool;
- `mode: protocol` — rejected; these protocols have no Mux.Cool carrier;
- `udp` must be absent or `auto`; `stream`, `xudp`, and `mux` are rejected.
  TUIC keeps `udp_relay_mode`, and Hysteria2 keeps its fixed datagram carriage.
- When the object is present, `mode` defaults to `auto` as in ADR-0044. An
  explicit `off` is allowed for generated configurations.
- Schema remains revision 3: `mux` already exists in the document shape; only
  the protocol validation table changes.

`ConfigBuilder` round-trips the resolved mode through `Outbound::to_raw`, and
`resolve_quic_mux` in validation returns `Off` or `Transport` only.

### Metrics and Brutal

- Add `TuicConnectionOpened`, `TuicConnectionClosed`,
  `Hysteria2ConnectionOpened`, and `Hysteria2ConnectionClosed` counters.
  Active connections are opened minus closed. Existing stream and UDP-session
  counters remain.
- Hysteria2 authentication returns `hysteria-cc-rx` per connection. The
  endpoint's Brutal rate handle is shared, so the latest authenticated
  connection updates the rate for the endpoint. This is documented; a
  per-connection rate needs a QUIC adapter change and is not part of P3-8.

## Alternatives

1. **Keep one connection per outbound.** Preserves the status quo but leaves
   the 64-stream ceiling, makes one dead connection fail all sessions, and does
   not satisfy P3-8. Rejected.
2. **Use an unbounded pool.** A busy or hostile server could make the client
   open an unbounded number of connections. Violates the bounded-state rule.
   Rejected.
3. **Write separate TUIC and Hysteria2 pools.** Duplicates selection, retry,
   pruning, cancellation, permits, and supervisor logic that `SessionPool`
   already provides. Rejected.
4. **Open one QUIC connection per session.** Defeats QUIC multiplexing and pays
   a handshake for every relay. Rejected.
5. **Use 128 sessions per connection.** It matches the protocol association
   table but exceeds the QUIC stream budget for TCP; the pool would rely on
   `quinn` to wait for stream credit while its own permit says capacity exists.
   64 keeps the pool and adapter budgets aligned. Rejected.
6. **Add separate stream and datagram caps.** It would preserve 128 native UDP
   associations per connection, but adds a second pool dimension and another
   bound to reason about. Total capacity already rises to 256 with four
   connections. Deferred until measurements justify it. Rejected for P3-8.
7. **Expose connection and session tuning now.** ADR-0027 and ADR-0031 chose
   fixed bounds pending evidence. Rejected.
8. **Pool the inbound side too.** Inbound QUIC connections already have their
   own admission and per-connection tables; P3-8 is an outbound reuse change.
   Out of scope.
9. **Use `mode: protocol` for QUIC.** TUIC and Hysteria2 are already
   multiplexed by QUIC streams; there is no Mux.Cool carrier. Rejected.

## Consequences

Positive:

- Up to four authenticated connections per outbound and up to 256 logical
  sessions, with least-loaded selection.
- Each connection keeps its own auth, UDP namespace, dispatcher, and heartbeat,
  so association ids cannot collide across connections.
- A dead connection is pruned; new sessions fail over to a replacement.
- One pool implementation is shared with HTTP/2 and Mux.Cool.
- Connection counts become observable.

Negative:

- Up to four authentication handshakes per outbound at startup/failover.
- Per-connection association tables, reassembly tables, and dispatch tasks
  multiply by four; every one remains bounded.
- Native TUIC UDP associations per connection drop from 128 to 64. The total
  across the pool is higher, but a single very busy connection loses some
  headroom.
- Hysteria2's Brutal rate is endpoint-wide and last-auth-wins; per-connection
  rates remain future work.
- The config matrix grows: TUIC and Hysteria2 now have `mux` validation and
  tests that VLESS/VMess already had.

Tests and observation:

- Pool unit tests: least-loaded selection, ties, dead-carrier replacement,
  wait/cancellation, and fixed bounds.
- Config tests: `off`, `auto`, `transport`, `protocol` rejection, explicit
  `udp` rejection, absent object, and builder round-trip.
- TUIC loopback: concurrent TCP and UDP sessions across four connections;
  per-connection association ids; native and quic UDP; failover after one
  connection closes; pool saturation under `Wait`.
- Hysteria2 loopback: HTTP/3 auth per connection, TCP/UDP, UDP-disabled server
  returning `Unsupported` without pruning the carrier, fragmentation, and
  failover.
- Metrics: opened/closed counters and active count under concurrent sessions.
- Full workspace tests, all features, MSRV 1.88, clippy, fmt, rustdoc, audit,
  and license checks. Reference interop with sing-box and Hysteria remains
  optional and local.

Docs updated on acceptance: `docs/architecture.md` §8.3, §9.2, §12.1, §14.4;
`docs/roadmap.md` P3-8; `docs/protocols/tuic.md`; `docs/protocols/hysteria2.md`;
`README.md`; `crates/marmo/README.md`; `CHANGELOG.md`.

Rollback: revert P3-8 as a unit. Restore one connection per outbound; schema
version 3 and existing `mux` documents remain valid. `mux.mode = auto` or
`transport` on TUIC/Hysteria2 must be rejected again or ignored with a
documented fallback.

## Approval

- [x] Accept the recommendation (four-connection pool, 64 sessions per
      connection, 256 in flight, `Wait`, least-loaded, `mux.mode` extension,
      protocol-specific connection metrics).
- [ ] Accept with different fixed bounds: connections ___, sessions per
      connection ___, in flight ___.
- [ ] Accept with a separate datagram cap that preserves 128 native UDP
      associations per connection: ...
- [ ] Choose an alternative: ...
