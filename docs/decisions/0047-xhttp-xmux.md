# ADR-0047: XHTTP XMUX connection reuse

- Status: Accepted (2026-12-07)
- Date: 2026-12-07
- Deciders: @mogeko
- Related: ADR-0031, ADR-0039, ADR-0040, ADR-0041, ADR-0042, ADR-0043,
  ADR-0044, ADR-0045, ADR-0046

## Context

P3-17 adds the client-side XMUX reuse policy that Xray applies to XHTTP. XMUX
is not a wire feature: the server sees ordinary XHTTP requests. It is a bounded
client policy over physical connections, concurrent requests per connection,
and connection lifetime.

Xray is the authoritative reference and already implements XMUX. The links
below are pinned to Xray-core v26.11.9, commit
[`676eaf6`](https://github.com/XTLS/Xray-core/commit/676eaf66f8f05d4d558ee7a74b4736623d3feeb9)
(2026-11-09), which is the interop reference used by
[`docs/protocols/interop.md`](../protocols/interop.md). Current `main` split
this code into `xmux.go`; the behavior is the same, but these citations stay
on the tested release.

- [`transport/internet/splithttp/mux.go`](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/transport/internet/splithttp/mux.go)
  owns selection, reuse counts, request counts, and connection age.
- [`transport/internet/splithttp/config.proto`](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/transport/internet/splithttp/config.proto)
  defines `XmuxConfig`.
- [`infra/conf/transport_method.go`](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/infra/conf/transport_method.go)
  parses the JSON object and injects defaults.
- [`transport/internet/splithttp/client.go`](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/transport/internet/splithttp/client.go)
  and [`dialer.go`](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/transport/internet/splithttp/dialer.go)
  open streams and packet-up POSTs, apply the keepalive period, and count
  requests.
- [`infra/conf/common.go`](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/infra/conf/common.go)
  defines the integer-or-`"from-to"` range parser.
- [`common/crypto/crypto.go`](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/common/crypto/crypto.go)
  defines `RandBetween` with the exclusive upper bound.
- [`common/net/net.go`](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/common/net/net.go)
  defines the 45 s H2 and 10 s H3 keepalive defaults.

The observable reference behavior is:

- `maxConcurrency`: concurrent proxy sessions per connection. Xray's
  `XmuxClient::Running` is incremented once per `Dial`, so the field limits
  sessions rather than individual HTTP requests; `0` is unlimited. When every
  connection is at the limit, a new connection is created, up to marmo's
  safety cap.
- `maxConnections`: target number of connections. Xray creates connections
  eagerly until this count is reached, then reuses or creates on demand.
- `cMaxReuseTimes`: total sessions a connection may serve before it is
  retired.
- `hMaxRequestTimes`: total HTTP requests a connection may carry. Every
  stream request and every packet-up POST counts.
- `hMaxReusableSecs`: connection age at which it stops being reusable.
- `hKeepAlivePeriod`: H2 read-idle keepalive and H3 QUIC PING interval.
  `0` uses 45 s for H2 and 10 s for H3; a negative value disables keepalive.
- Values are integers or `"from-to"` strings. The range is normalized and
  sampled with an exclusive upper bound, except when `from == to`.
- When the whole `xmux` object is zero or absent, Xray injects
  `maxConnections = 3`, `hMaxRequestTimes = 600..900`, and
  `hMaxReusableSecs = 1800..3000`.
- `maxConnections` and `maxConcurrency` with a positive upper bound together
  are rejected.

XMUX is a client-side policy, not a wire feature. Xray constructs
`XmuxManager` in `getHTTPClient`/`Dial`, the outbound dial path; the server
`hub.go` has no XMUX reference and only accepts HTTP requests and pairs
sessions. The fields choose the client's physical connections, sessions per
connection, retirement age, request budget, and keepalive. None of them is sent
to the peer. The server must bound connections and streams independently,
because a client can ignore or change its local policy at any time.

Today marmo has no XMUX:

- H2 XHTTP uses `SessionPool<H2Connection>` with fixed 4 connections, 16
  streams per connection, and 64 sessions in flight.
- H3 XHTTP uses `H3Runtime` with one connection and reconnects after failure.
- `transport` has no `xmux` field; `deny_unknown_fields` rejects any
  configuration that carries one.
- `SessionPool` supports fixed caps, round-robin or least-loaded selection,
  `Wait` or `Reject` backpressure, and dead-slot pruning. It has no eager
  fill, per-slot use count, age limit, request budget, or keepalive policy.

P3-17 is conditional on a measured reuse or CDN requirement. This ADR proposes
replacing that trigger with reference compatibility: the decider has asked for
alignment with the authoritative implementation, subject to final approval. A
local 32-session comparison against an Xray H2/H3 server becomes an interop
assertion, not a go/no-go gate.

Constraints that shape the answer:

- No unbounded connection set, queue, or table; the instance keeps one session
  budget.
- XMUX is client-side. The server receives ordinary XHTTP requests and
  enforces its own connection and stream bounds; the XMUX fields are not on the
  wire. Marmo rejects `xmux` on an inbound rather than accepting a no-op
  setting.
- H2 and H3 already own their connection types; the pool must stay
  transport-neutral.
- No new dependency.
- Schema revision stays 3: an optional `xmux` object is a backward-compatible
  addition under ADR-0045.

## Decision (recommended)

Add `transport.xmux` for XHTTP outbounds, match Xray's field names, ranges,
defaults, validation, eager fill, and keepalive behavior, and implement the
policy on the existing `SessionPool`. Use the same pool for H2 and H3 XHTTP.

### Configuration

```json
"transport": {
  "network": "xhttp",
  "path": "/xhttp",
  "xmux": {
    "maxConnections": 3,
    "cMaxReuseTimes": 64,
    "hMaxRequestTimes": "600-900",
    "hMaxReusableSecs": "1800-3000",
    "hKeepAlivePeriod": 30
  }
}
```

- The JSON keys are Xray's camelCase names. The Rust fields are snake_case and
  serialize with `serde(rename_all = "camelCase")`. This block is a
  compatibility surface; the rest of `transport` keeps marmo's naming.
- A numeric field accepts a plain integer or a `"from-to"` string, matching
  Xray's `Int32Range`. `from > to` is normalized by swapping, as in Xray. The
  canonical serialized form is an integer when `from == to`, otherwise
  `"from-to"`.
- Range sampling uses Xray's `RandBetween` semantics: exact when
  `from == to`, otherwise uniform in `[from, to)`.
- `maxConnections` and `maxConcurrency` are sampled once when the outbound
  starts. `cMaxReuseTimes`, `hMaxRequestTimes`, and `hMaxReusableSecs` are
  sampled per physical connection.
- `hKeepAlivePeriod` is a plain signed integer in seconds. `0` means the
  transport default, positive is an explicit interval, and negative disables
  keepalive.
- Negative values are rejected for every other field.
- `xmux` is accepted only on an XHTTP outbound. An inbound, or any other
  transport network, rejects it with a field error. `ConfigBuilder`
  round-trips the object.

Defaults follow Xray's "whole object is zero" rule:

| Field | Default when the whole object is zero/absent | Default in a nonzero object |
| --- | --- | --- |
| `maxConnections` | 3 | 0 (see resolution below) |
| `maxConcurrency` | 0 (XHTTP H2/H3 use 64) | 0 (XHTTP H2/H3 use 64) |
| `cMaxReuseTimes` | 0 (unlimited) | 0 (unlimited) |
| `hMaxRequestTimes` | 600..900 | 0 (unlimited) |
| `hMaxReusableSecs` | 1800..3000 | 0 (unlimited) |
| `hKeepAlivePeriod` | 0 (H2 45 s, H3 10 s) | 0 (H2 45 s, H3 10 s) |

Bounds and validation:

| Field | Bound | Notes |
| --- | --- | --- |
| `maxConnections` | 0..=16 | 0 resolves to 16 or 1, per the rule above |
| `maxConcurrency` | 0..=64 | also bounded by the transport stream budget |
| `cMaxReuseTimes` | 0..=65535 | 0 is unlimited |
| `hMaxRequestTimes` | 0..=1_000_000 | 0 is unlimited |
| `hMaxReusableSecs` | 0..=86400 | 0 is unlimited |
| `hKeepAlivePeriod` | -1..=3600 | negative disables |

- `maxConnections` and `maxConcurrency` may not both have a positive upper
  bound; this mirrors Xray and avoids ambiguous precedence.
- A resolved `maxConnections` of 0 means "no configuration target". It becomes
  16 when `maxConcurrency > 0` (the safety cap) and 1 when both are 0, which
  matches Xray's single-connection behavior for the latter case.
- Sessions in flight per XHTTP outbound are `min(max_connections *
  max_concurrency, 256)`. The 256 cap matches the QUIC and unified session
  budgets.
- Two deviations are recorded, not hidden. First, when `maxConnections` is 0
  and `maxConcurrency > 0`, Xray can grow without bound; marmo waits at the
  16-connection safety cap. Second, a packet-up session keeps its POSTs on the
  session's connection instead of migrating them mid-session; that follow-up
  is tracked as roadmap P3-19 (see below).
- Schema remains revision 3.

### Pool behavior

Extend `SessionPoolConfig` with a reuse policy and an eager-fill flag:

```rust
pub(crate) struct ReusePolicy {
    pub(crate) max_reuse_times: Option<Range>,
    pub(crate) max_requests: Option<Range>,
    pub(crate) max_reusable_secs: Option<Range>,
    pub(crate) eager_fill: bool,
    pub(crate) random_selection: bool,
}
```

- `max_connections` and `max_streams_per_connection` stay exact values sampled
  once at pool creation. Per-connection fields sample on each dial.
- Each `Slot` records its creation time, selected-session count, and sampled
  limits. `select` skips a slot when it is closed, at its reuse count, older
  than its age limit, or at its request budget.
- With `eager_fill`, a new dial is attempted before selecting an existing slot
  while the live connection count is below `max_connections`. This matches
  Xray's startup and failover behavior. With `maxConnections = 0`, the pool
  creates a connection on demand only when `maxConcurrency > 0` and every live
  slot is at that cap, up to the 16-connection safety cap. When both are 0, it
  keeps one connection and waits at the transport session budget.
- `random_selection` picks uniformly among eligible slots, matching Xray. It
  samples the OS RNG outside the slot lock and falls back to cursor order if
  the RNG is unavailable, so a session is not failed by entropy. The current
  round-robin and least-loaded modes remain for non-XHTTP carriers.
- A retiring slot is not closed while it has active sessions. It is removed
  from selection and closed by `prune` once its stream permits are all free.
  New sessions wait at the hard connection cap or use another slot.
- The hard `connections` semaphore counts every physical connection, including
  one that is draining after retirement. A draining connection can delay its
  replacement; this is the cost of the strict cap.
- `SessionConnection` gains `fn requests(&self) -> u32 { 0 }`. H2 and H3 XHTTP
  connections count every HTTP request they start: one for stream-one, two for
  stream-up (POST and GET), one download GET plus every upload POST for
  packet-up. The counter saturates instead of wrapping.
- `h_max_request_times` is checked when a session is selected. A packet-up
  session keeps its POSTs on the session's connection and may overshoot the
  budget by the POSTs of that session. Xray migrates individual POSTs to a
  new connection mid-session; that migration is deferred.

### H2 and H3 integration

- H2: `outbound::h2::pool_config` takes the resolved XMUX policy. XHTTP H2
  uses the XMUX per-connection session cap (64 when `maxConcurrency` is 0) and
  the 256 pool-wide in-flight cap. Non-XHTTP H2 keeps the fixed 4/16/64
  bounds.
- H3: replace `H3Runtime` with `SessionPool<H3Connection>`. The dialer owns one
  `QuicClientEndpoint` per outbound, resolves the server, dials QUIC, and
  performs the H3 handshake. A separate endpoint supervisor closes QUIC on
  shutdown.
- Both VLESS and VMess XHTTP outbounds use the same wiring. `dial_base` opens
  from the H3 pool directly.
- Add `keep_alive: Option<Duration>` to `H2ClientOptions` and
  `QuicClientOptions`. H2 passes it to
  `h2::client::Builder::keep_alive_interval`; QUIC passes it to
  `TransportConfig::keep_alive_interval`. TUIC, Hysteria2, and non-XHTTP H2
  pass `None`, so their behavior is unchanged.
- Request counters live in `marmo-transport::h2::H2ClientConnection` and
  `h3::H3ClientConnection`. Packet-up tasks clone the connection, so the
  counter is shared with the POST task.

### Metrics

Add `xhttp_connections_opened`, `xhttp_connections_active`, and
`xhttp_connections_closed` to `MetricsSnapshot`, with matching `MetricEvent`
variants. A successful H2 XHTTP or H3 dial increments opened; dropping the
connection wrapper increments closed. Non-XHTTP H2 is not counted. These
counters make the connection bound and reuse testable without exposing
internals.

### Out of scope

- Mid-session packet-up POST migration between physical connections. The
  connection is retired between sessions; the overshoot is documented and the
  migration is tracked as roadmap P3-19.
- `downloadSettings`, custom headers, padding obfuscation, `serverMaxHeaderBytes`,
  `h2Params`, `extra`, and HTTP/1.1 XHTTP.
- `auto` mode (P3-18) and any server-side dispatch change.
- Inbound XMUX. The server keeps its existing per-connection stream budget.
- Per-outbound connection caps above 16 or in-flight caps above 256.

## Alternatives

1. **Defer P3-17 until a throughput measurement.** The reference implementation
   already defines the behavior, and configurations that name `xmux` currently
   fail. Compatibility is the requirement; a local measurement would not make
   the missing feature less real. Rejected after the decider's direction.
2. **Keep marmo's snake_case and exact integers.** Easier to read for marmo
   users, but it makes the XMUX block a translation instead of a compatible
   surface. Rejected in favor of Xray's names and range syntax.
3. **Preserve H2 4×16 and H3 1 connection when `xmux` is absent.** Avoids a
   behavior change, but diverges from Xray's default three-connection policy.
   Rejected because the decider asked to align with the reference.
4. **Copy Xray's unbounded growth when `maxConnections` is 0.** Violates the
   bounded-state rule. Rejected; marmo waits at 16.
5. **Implement packet-up POST migration now.** It requires a cross-layer
   connection selector between the HTTP adapter and the pool. It is the right
   long-term behavior but expands P3-17 beyond the reuse policy. Deferred to
   roadmap P3-19, with the overshoot documented.
6. **Write a separate `XmuxManager` outside `SessionPool`.** Duplicates
   selection, permits, retires, pruning, cancellation, and supervisor logic.
   ADR-0043 chose one pool. Rejected.
7. **Put XMUX in the existing top-level `mux` object.** `mux` selects the
   carrier and UDP mode (ADR-0044); XMUX is per-XHTTP connection lifetime and
   does not apply to Mux.Cool, H2, or QUIC. Rejected.
8. **Keep `H3Runtime` and add a parallel XMUX path only when configured.**
   Two H3 lifecycles and two shutdown paths; the pool already handles one
   connection. Rejected.

## Consequences

Positive:

- Xray XHTTP configurations can be represented with the same field names,
  ranges, defaults, and validation.
- Marmo honors CDN per-connection concurrency limits and connection lifetime
  budgets.
- One pool and one admission budget still cover H2, H3, Mux.Cool, and QUIC.
- H3 gains connection counters and a bounded, configurable pool.
- Connection lifetime and request budgets become observable and testable.

Negative:

- The H3 path changes from a cached single connection to a pool; a regression
  there would affect all XHTTP H3 traffic.
- XHTTP defaults change even without an explicit `xmux`: three connections
  instead of H2's four or H3's one, H2's per-connection cap rises from 16 to
  64, and request, age, and keepalive defaults apply. This is intentional
  reference alignment and needs a CHANGELOG note.
- `marmo-transport` gains request counters and a keepalive option, widening its
  public configuration surface.
- A draining connection holds its connection permit, so a replacement can be
  delayed until its sessions finish.
- A packet-up session can overshoot `h_max_request_times`; full Xray parity
  needs mid-session POST migration, tracked as roadmap P3-19.
- The configuration surface grows by six fields and a validation matrix.

Tests and observation:

- Config tests: absent and empty objects, integer and `"from-to"` forms,
  reversed ranges, each field, bounds, negative keepalive, both connection
  fields, non-XHTTP rejection, inbound rejection, and builder round-trip.
- Pool unit tests: eager fill, random selection eligibility, reuse
  retirement, age retirement, request-budget retirement, active-slot draining,
  hard-cap wait, cancellation, and no extra dial at the cap.
- Loopback H2/H3 tests for stream-one, stream-up, and packet-up: concurrent
  sessions stay within `maxConnections` and `maxConcurrency`; reuse and age
  limits open the expected number of connections; keepalive is configured.
- Ignored Xray interop tests over H2 and H3 with an explicit `xmux`; TCP and
  UDP through SOCKS; connection counts checked through the snapshot.
- Shutdown closes every pooled connection and the H3 endpoint within the grace
  period.
- `cargo fmt`, `cargo test --workspace --locked`, `--all-features`, MSRV 1.88,
  clippy `-D warnings`, and the doc check.

## Approval

- [x] Accept the recommendation (Xray-compatible `transport.xmux`, reference
      defaults and ranges, `SessionPool` reuse policy, H3 pool, keepalive
      plumbing, XHTTP metrics).
- [x] Confirm that defaults follow Xray completely while every connection and
      session stays hard-capped.
- [x] Confirm that packet-up mid-session POST migration is deferred to
      roadmap P3-19.
