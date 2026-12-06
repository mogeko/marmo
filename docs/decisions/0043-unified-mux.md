# ADR-0043: Connection and session model for multiplexing

- Status: Accepted (2026-12-06)
- Date: 2026-12-06
- Deciders: @mogeko
- Related: ADR-0004, ADR-0015, ADR-0016, ADR-0025, ADR-0026, ADR-0027,
  ADR-0031, ADR-0033, ADR-0035, ADR-0036, ADR-0037, ADR-0038, ADR-0039,
  ADR-0040, ADR-0041, ADR-0042. Configuration is ADR-0044.

## Context

The repository has five ways to carry many logical sessions over one physical
connection, each added when a protocol needed it:

- **Mux.Cool** is a protocol-level carrier: `marmo-proto/src/mux.rs` (codec),
  `marmo/src/mux.rs` (frame I/O), `outbound/mux.rs` (pool: 4 connections,
  128 sessions each, 16 queued frames per session, 64 write commands, 32 KiB
  pipe, 64 connection memory permits, 15 s keep-alive, 30 s idle), and
  `inbound/mux.rs` (dispatcher: 128 sessions, 16 queued frames, 64 KiB data,
  512 B metadata).
- **HTTP/2** is a transport-level carrier: `marmo-transport/src/h2.rs`
  (connection types), `outbound/stream_pool.rs` (generic `StreamPool<C>`:
  4 connections, 16 streams each, 64 in flight), `outbound/h2.rs` (factory),
  and `inbound/h2.rs` (stream budget).
- **QUIC** is a transport-level carrier: `marmo-transport/src/quic` owns the
  endpoint and streams/datagrams, but `outbound/tuic.rs` and
  `outbound/hysteria2.rs` each keep their own association table and one
  connection; `inbound/tuic.rs` and `inbound/hysteria2.rs` repeat the same
  table shape. Pooling is P3-8.
- **XHTTP** is a request-paired carrier: `marmo-transport/src/xhttp.rs` builds
  stream-one/stream-up/packet-up on H2/H3, and `outbound/h3.rs` keeps exactly
  one H3 connection with reconnect. XMUX reuse is P3-17.
- **Inbound admission** is split across `Supervisor::permits`, `streams`,
  `mux_sessions`, and `mux_memory`, with a different rule for every carrier.

The code has no named place for the question these mechanisms all answer:
*how do many logical sessions share one physical connection?* The layer table
in `docs/architecture.md` has `transport`, `protocol`, `inbound`, `outbound`,
and `routing`; mux is spread across all of them. That is why each new carrier
re-implements selection, retry, cancellation, bounds, and metrics.

The root cause is that the code collapses four different things:

1. a **physical connection** (a TCP stream, a UDP socket, a QUIC connection);
2. a **carrier** (an optional multiplexing layer over a physical connection);
3. a **protocol session** (one protocol handshake/request over a carrier
   stream, or the Mux.Cool request that establishes a carrier);
4. a **logical session** (the routed unit the relay sees: one TCP stream or
   one UDP association).

Mux.Cool sits in two rows at once: it is a protocol session that establishes a
carrier, and its carrier streams carry targets themselves. HTTP/2 and QUIC
carry target-less streams whose target lives in the per-stream protocol
request. TUIC and Hysteria2 use QUIC carrier streams whose protocol request is
part of the TUIC/Hysteria2 framing. No single `Muxer` trait can hide those
differences without losing the target-binding and datagram distinctions.

This ADR names the model and fixes where it lives. ADR-0044 defines the
configuration surface.

## Decision

### 1. Connection model

Adopt these terms in `docs/architecture.md`, the protocol notes, and code:

- **Physical connection**: a socket-level connection. Inbound physical
  connections are bounded by `limits.max_connections`; outbound pools bound
  physical connections per node.
- **Carrier**: a physical connection plus a multiplexing layer that opens
  independent **carrier streams** and optionally **carrier datagrams**.
  Carriers are either transport carriers (HTTP/2, QUIC, XHTTP) or a protocol
  carrier (Mux.Cool).
- **Carrier stream**: one independent byte stream on a carrier (an HTTP/2
  stream, a QUIC bidirectional stream, an XHTTP request pair, or a Mux.Cool
  session).
- **Protocol session**: one protocol handshake/request over a carrier stream,
  or a protocol request that establishes a protocol carrier. It either carries
  a target itself (VLESS/VMess/TUIC/Hysteria2 request) or relies on the
  carrier stream's target (Mux.Cool).
- **Logical session**: the routed unit presented to the relay: one TCP stream
  or one UDP association.
- **Pool**: a bounded set of carriers for one outbound node, plus selection,
  retry, pruning, idle close, and a supervisor.
- **Admission**: the instance-wide budgets that bound physical connections,
  logical sessions, and queued session memory.

The composition is:

```text
physical connection
  └─ transport carrier (HTTP/2, QUIC, XHTTP)      optional
       └─ carrier stream
            └─ protocol session (VLESS/VMess/...)  → logical session

physical connection (or a carrier stream)
  └─ protocol session (Mux.Cool request)          optional
       └─ protocol carrier (Mux.Cool)
            └─ carrier stream carrying its target  → logical session
```

A carrier may be nested: a Mux.Cool carrier can be dialed as an HTTP/2 carrier
stream, as ADR-0031 already permits. Nesting multiplies bounds but never stacks
two session layers over the same logical session.

### 2. Placement

The connection model adds a **connection plane**, not a new crate and not a
`Layer`:

| Concern | Crate | Owns | Must not know |
| --- | --- | --- | --- |
| Wire codecs | `marmo-proto` | Mux.Cool frames, VLESS/VMess headers, protocol framing | I/O, tokio, pools, routing, config |
| Transport carriers | `marmo-transport` | HTTP/2, QUIC, XHTTP connection types; open/accept stream and datagram primitives | pools, config, Mux.Cool, routing, `Datagram` policy |
| Connection plane | `marmo` (`mux`) | carrier contract, pool, Mux.Cool I/O, capability table, admission | routing rules, config parsing |
| Inbound/outbound | `marmo` | protocol adapters, handshakes, relay | cross-node policy |
| Routing | `marmo` | `Metadata`, rules, action selection | carrier and transport details |

Why this placement:

- `marmo-proto` stays wire-only and fuzzable; the Mux.Cool frame codec remains
  there. The Mux.Cool carrier's I/O, session table, and routing hooks need
  tokio and the `Datagram` boundary, so they live in `marmo`.
- `marmo-transport` already owns HTTP/2, QUIC, and XHTTP connection types; it
  exposes stream/datagram primitives but learns nothing about pools or Mux.Cool.
- `marmo` owns the connection plane because reuse policy, admission, and
  cancellation are composition concerns. `Instance` already owns every pool
  supervisor and the cancellation tree.
- It is not a `Layer`: a `Layer` wraps one stream per call and cannot own a
  pool or accept multiple streams. ADR-0031 reached the same conclusion for
  HTTP/2.
- It is not a fifth published crate: it needs `Datagram`, `Outbound`, and the
  instance lifecycle, so a separate crate would depend back on `marmo`.

### 3. Carrier contract and pool

Add one crate-private contract in `mux`:

```rust
trait SessionConnection: Send + Sync + 'static {
    fn open_stream(&self, target: Option<&Endpoint>)
        -> BoxFuture<'_, io::Result<BoxStream>>;

    fn open_datagram(&self, target: Option<&Endpoint>)
        -> BoxFuture<'_, io::Result<Option<BoxDatagram>>> {
        Box::pin(async { Ok(None) })
    }

    fn is_closed(&self) -> bool;
}
```

- `target: Some` is a target-carrying carrier (Mux.Cool); `target: None` is a
  transport carrier. A carrier that receives the wrong shape returns
  `InvalidInput`; this is a wiring bug, not peer input, but it stays a typed
  error rather than an assertion on the connection path.
- `SessionPool<C>` generalizes `outbound/stream_pool.rs`: slots, per-connection
  session permits, pool-wide in-flight permits, round-robin selection, one
  retry on a dead slot, pruning, optional idle close, and a supervisor. There
  is one pool implementation.
- `SessionPoolConfig` keeps the existing fixed bounds and adds a backpressure
  policy, `Wait` or `Reject`, so HTTP/2 keeps its bounded wait and Mux.Cool
  keeps its fail-fast `WouldBlock` without a second pool.
- Implementations: `MuxCoolConnection` wraps the current Mux.Cool client core;
  `H2Connection` wraps `H2ClientConnection`; `QuicConnection` and
  `XhttpConnection` follow for P3-8 and P3-17. TUIC and Hysteria2 replace their
  single connection with `SessionPool<QuicConnection>`; the per-connection
  association table stays because it encodes protocol semantics.
- `MuxCoolConnection` is a protocol carrier: it opens a session by writing a
  Mux.Cool New frame with `target`. Transport carriers ignore `target` and
  return a carrier stream on which the protocol adapter writes its request.

### 4. Data flow

TCP outbound (`MuxMode` values are defined in ADR-0044):

1. The protocol adapter asks the connection plane for a carrier stream, or
   dials a base stream when reuse is off.
2. `MuxMode::Off`: dial base, write the protocol request.
3. `MuxMode::Protocol`: `pool.open_stream(Some(target))`; the carrier writes
   the Mux.Cool New frame.
4. `MuxMode::Transport`: `pool.open_stream(None)`; the adapter writes the
   protocol request to the carrier stream.
5. The relay sees only a `BoxStream`; no per-byte branch.

UDP outbound: the adapter asks for `open_datagram` with the same mode rules.
`Mux.Cool` returns a bounded UDP session; transport carriers return `None` when
they have no datagram primitive, and the adapter falls back to a stream-based
UDP association.

TCP inbound: the listener accepts a physical connection, applies the transport
carrier, and either reads one protocol session or establishes a protocol
carrier (Mux.Cool). Each logical session is routed independently and runs the
same relay as a non-muxed connection.

### 5. Admission and lifecycle

- Physical connections keep one `permits` entry per accepted connection.
- Add one `sessions` semaphore of `max_connections` permits. Every logical
  session takes one: HTTP/2 or H3 stream, Mux.Cool session, paired XHTTP
  session, and TUIC/Hysteria2 stream or association.
- Rename `mux_memory` to `session_memory`: one per-instance budget for queued
  frames and datagrams.
- Per-carrier tables remain where they encode protocol semantics (Mux.Cool
  128 sessions per physical connection, TUIC/Hysteria2 128 associations per
  QUIC connection); they no longer define the instance-wide bound.
- `Outbound::start` keeps starting pool supervisors. Every carrier, pool,
  session, and supervisor task is owned by the instance cancellation tree.
  Shutdown closes carriers, reaps tasks, and releases permits within the grace
  period.

### 6. Architecture document impact

This is a model change, not a local refactor, so `docs/architecture.md` must be
reconciled in one pass rather than patched section by section:

| Section | Change |
| --- | --- |
| §4 Constraints | add the connection/session/admission bounds |
| §5 Runtime model | one cancellation tree for carriers, pools, sessions |
| §6 Layers | add the connection plane and its must-not-know column |
| §7 Component overview | add the connection plane between transport and protocol |
| §8.2 Streams and datagrams | add carrier streams and carrier datagrams |
| §8.3 Transport composition | separate transport carriers from protocol carriers |
| new §8.x | Multiplexing and reuse: terms, contract, pool, nesting |
| §9 Data flow | carrier selection for TCP and UDP |
| §12 Support matrix | add reuse and UDP-carriage columns |
| §14 Public API and config | ADR-0044's `mux` object, schema revision 3 (ADR-0045) |
| §16 Testing | pool, carrier, nesting, admission tests |
| §17 Observability | session-budget counters |
| §18 Security | physical, session, and memory bounds |

A full rewrite of §1–§3, §10–§11, §13, and §15 is not required; §4 gains the
new bounds and the connection-related half is rewritten as one coherent model.
If a single pass over the whole file is preferred, the section order above is
the target.

### 7. Migration

- **Phase A, connection plane (no config or wire change).** Create
  `mux::{carrier, pool, bounds}`, move `outbound/stream_pool.rs` and the
  Mux.Cool client core, implement `MuxCoolConnection` and `H2Connection`, and
  keep every existing test green.
- **Phase B, admission.** Merge `streams` and `mux_sessions` into `sessions`;
  rename `mux_memory` to `session_memory`; add counters.
- **Phase C, configuration.** Land ADR-0044; remove the `mux`/`xudp` booleans.
- **Phase D, QUIC.** Land P3-8 with `SessionPool<QuicConnection>`.
- **Phase E, XHTTP.** Land P3-17 XMUX on the same pool and capability model.

## Alternatives

1. **Keep the current per-protocol arrangement.** Least immediate churn, but
   P3-8 and P3-17 repeat selection, retry, cancellation, bounds, and metrics a
   third and fourth time; the instance bound stays split across four
   semaphores and protocol tables. Rejected.
2. **One universal `Muxer` trait that hides target binding and datagram
   support.** Mux.Cool carries the target in its frame, HTTP/2 carries it in
   the request and has no datagrams, QUIC carries it in the request and has
   datagrams, and XHTTP is request-paired. A single API would need runtime
   feature tests or a lowest-common-denominator that loses per-carrier bounds.
   The pool plus a narrow carrier contract keeps the shared machinery and the
   real differences explicit. Rejected.
3. **Make mux a `Layer`.** A `Layer` wraps one already-dialed stream and cannot
   own a pool, accept multiple streams, or survive between calls. ADR-0031
   rejected this for HTTP/2 for the same reason. Rejected.
4. **Move the connection plane into `marmo-transport`.** The pool needs
   `Datagram`, `Outbound`, and the instance cancellation tree; moving it down
   would make the transport crate depend on facade policy. `marmo-proto` must
   stay without I/O. Rejected.
5. **Create a fifth `marmo-mux` crate.** Adds packaging, versioning, and a
   dependency back on `marmo` for `Datagram` and lifecycle types. The module is
   crate-private composition, not a reusable library. Rejected.
6. **Put Mux.Cool I/O in `marmo-proto`.** The codec is wire-only and fuzzed;
   the carrier needs tokio, bounded queues, and routing hooks. Keep the codec
   in `marmo-proto` and the carrier in `marmo`. Rejected.
7. **Unify only the outbound side.** Inbound Mux.Cool, HTTP/2, QUIC, and XHTTP
   sessions would keep separate admission and lifecycle rules. The model is
   symmetric; the shared budget is needed on both sides. Rejected.
8. **Treat every carrier as target-less and move the target out of Mux.Cool.**
   Changes the Mux.Cool wire contract and breaks Xray interop. Rejected.

## Consequences

Positive:

- One named model for physical connections, carriers, sessions, and logical
  sessions; a new carrier adds a connection factory and a capability entry, not
  a new pool.
- One pool engine and one admission budget across Mux.Cool, HTTP/2, QUIC, and
  XHTTP.
- `docs/architecture.md` stops describing mux as a protocol feature and starts
  describing it as the connection plane it is.
- Wire behavior and the dependency set do not change.

Negative:

- The refactor touches VLESS, VMess, TUIC, Hysteria2, H2, H3, XHTTP, the
  supervisor, and validation; a mistake can change backpressure or shutdown.
- The `Wait`/`Reject` policy must be preserved per carrier.
- The unified session budget tightens TUIC and Hysteria2, where UDP
  associations previously consumed no instance-level session permit.
- The connection-plane wording requires a coordinated architecture rewrite;
  partial edits would leave contradictory prose.

Tests and observation:

- Pool unit tests parameterized over a mock carrier: reuse, connection and
  session caps, `Wait` versus `Reject`, dead-slot replacement, id exhaustion,
  cancellation, and supervisor drain.
- Mux.Cool tests rerun through `SessionPool<MuxCoolConnection>`: TCP, UDP,
  mixed, memory limit, and nested over HTTP/2.
- Inbound tests: one `sessions` semaphore rejects the (max_connections + 1)th
  logical session across HTTP/2, Mux.Cool, and a TUIC or Hysteria2 association.
- Integration: several SOCKS5 connections through VLESS/VMess keep one
  accepted TCP carrier; TUIC/Hysteria2 pooling keeps one QUIC connection for
  multiple streams; XHTTP XMUX reuses a bounded connection.
- Shutdown: cancelling the instance closes every carrier and reaps pool,
  session, and supervisor tasks within the grace period.
- Metrics: accepted, active, rejected, and closed counts use the shared session
  budget; no payload, credential, or SNI is recorded.

## Approval

- [x] Accept the recommendation (connection/session model, connection plane in
      `marmo`, shared pool and session budget, architecture rewrite).
- [ ] Accept but keep the connection plane in `marmo-transport`: ...
- [ ] Accept but keep per-carrier pools and only share admission: ...
- [ ] Choose an alternative: ...
