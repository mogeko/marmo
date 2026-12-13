# ADR-0055: XHTTP packet-up POST migration

- Status: Accepted (2026-12-13)
- Date: 2026-12-13
- Deciders: @mogeko
- Related: ADR-0031, ADR-0039, ADR-0040, ADR-0041, ADR-0042, ADR-0043, ADR-0047, ADR-0054

## Context

P3-16 added XHTTP packet-up: one download `GET /{path}/{session}` and a
sequence of upload `POST /{path}/{session}/{seq}` requests. P3-17 added XMUX
with a per-connection request budget (`hMaxRequestTimes`) and age limit
(`hMaxReusableSecs`). P3-18 made `auto` the default XHTTP mode; a client
resolves `auto` to `packet-up`.

Today a packet-up session opens the GET and every POST on the same physical
connection:

- `H2ClientConnection::open_stream_packet` opens the GET on itself and its
  upload task calls `self.send_packet_post` for each POST.
- `H3ClientConnection::open_stream_packet` does the same on one H3 connection.
- `SessionPool` checks `hMaxRequestTimes` only when it selects a connection
  for a new session. A packet-up session therefore overshoots the request
  budget by all POSTs it sends after selection.

ADR-0047 recorded this as a deliberate P3-19 follow-up:

> A packet-up session keeps its POSTs on the session's connection instead of
> migrating them mid-session; that follow-up is tracked as roadmap P3-19.

ADR-0047 also recorded the reason it was deferred: migration needs a
cross-layer connection selector between the HTTP adapter and the pool. The
HTTP adapter does not know the pool, and the pool does not know how to send one
HTTP POST.

### Xray reference behavior

The reference is Xray 26.11.9 (`v26.11.9`, commit `676eaf6`).

`transport/internet/splithttp/mux.go`:

- `getXmuxClient` removes a client from `xmuxClients` when it is closed, at
  `leftUsage == 0`, at `LeftRequests <= 0`, or past `UnreusableAt`.
- The removed client is marked `NotUsed`; `maybeClose` closes it only when
  `Running <= 0`. A packet-up GET increments `Running`, so the old connection
  remains open and draining until the GET ends.
- If the list is empty, a new client is created regardless of
  `maxConnections`. If the list is below `maxConnections`, a new client is
  created eagerly. If every client is at `maxConcurrency`, another client is
  created even when `maxConnections` is reached.
- `maxConnections` is therefore a target, not a hard physical-connection cap.

`transport/internet/splithttp/dialer.go`, packet-up loop:

```go
if dynamicXmuxClient != nil && (dynamicXmuxClient.LeftRequests.Add(-1) <= 0 ||
    (dynamicXmuxClient.UnreusableAt != time.Time{} && lastWrite.After(dynamicXmuxClient.UnreusableAt))) {
    dynamicHTTPClient, dynamicXmuxClient = getHTTPClient(ctx, dest, streamSettings)
}
```

- The GET stays on the original client. Each POST checks the request and age
  budget first; when it is exhausted, the next POST uses another eligible
  client or a new one.
- `getXmuxClient` decrements `leftUsage` (`cMaxReuseTimes`) for the selected
  client, including a migration selection. Migration therefore consumes a
  reuse count in Xray.
- A POST failure interrupts the upload pipe (`uploadPipeReader.Interrupt()`)
  and stops the upload. There is no retry.

`transport/internet/splithttp/client.go` sends each POST with
`http.Client.Do`, drains the response body, and returns an error on a non-200
response. The packet loop spawns a task per POST and waits only for the request
body to be written before starting the next POST; responses are drained by the
task.

### Stream budget

Xray's H2 server uses Go's `http.Server` with an optional `h2Params` object.
When `maxConcurrentStreams` is not set, Go's default is at least 100 (its HTTP/2
server default is 250). Xray's H2 client is a Go `http2.Transport` with
`StrictMaxConcurrentRequests` unset (false): when all connections reach the
peer's stream limit, Go opens another TCP connection instead of blocking.
`maxConcurrency` counts logical sessions through `Running`; packet-up POSTs do
not increment it.

Marmo is stricter:

- `marmo-transport::h2` advertises `MAX_STREAMS = 16` concurrent streams per
  H2 connection and sizes its accepted-stream queue at 16.
- `marmo-transport::h3` advertises 64 QUIC bidirectional streams per
  connection and sizes its accepted-stream queue at 16.
- XHTTP XMUX allows 64 logical sessions per connection when `maxConcurrency`
  is 0.
- Packet-up and stream-up use two HTTP streams per session: one GET and one
  upload POST. Sixty-four sessions therefore need 128 streams.

The current limits already oversubscribe 64 sessions. The XMUX loopback tests
stop at eight concurrent sessions, and the packet-up and stream-up transport
tests use one session; the 64-session target is not exercised. P3-19 cannot be
correct under the default XMUX target without deciding the per-connection
stream budget.

Constraints:

- No unbounded connection set, request queue, or session table.
- One `SessionPool` remains the connection-plane owner (ADR-0043).
- `marmo-transport` owns HTTP framing; `marmo` owns TLS, pooling, and reconnects.
- No new dependency.
- No wire-format change; the server already pairs POSTs by session path and
  accepts them on different connections.
- The configuration schema remains revision 3 (ADR-0045).
- `auto` resolves to packet-up, so the default XHTTP path uses this code.

## Decision (recommended)

Implement packet-up POST migration with a transport-neutral uploader callback
and a bounded migration pool. Add an XHTTP-specific stream budget so the
existing 64-session XMUX target can hold a GET and one in-flight POST per
session. Keep the server and wire format unchanged.

### D1. Packet uploader boundary

Add a public callback to `marmo-transport`:

```rust
pub trait PacketPoster: Send + Sync {
    fn post<'a>(
        &'a self,
        session_path: &'a str,
        sequence: u64,
        data: &'a [u8],
    ) -> BoxFuture<'a, io::Result<()>>;
}
```

- `H2ClientConnection::open_packet(poster)` and
  `H3ClientConnection::open_packet(poster)` generate the session ID, open the
  GET on the selected connection, and run the upload loop. Each POST calls
  `poster.post(...)` instead of a method on the same connection.
- `send_packet_post` becomes public on both client connection types so the
  pool's poster can send on any selected connection.
- Support both methods on `marmo`'s `SessionConnection` trait:
  - `open_packet(Arc<dyn PacketPoster>) -> BoxFuture<io::Result<BoxStream>>`
  - `send_packet_post(session_path, sequence, data) -> BoxFuture<io::Result<()>>`
  Defaults return `Unsupported`, so Mux.Cool, TUIC, Hysteria2, and the mock
  carriers are unaffected.
- Direct callers and tests that do not use the pool get a `LocalPoster` that
  posts on the same connection, preserving today's behavior.

### D2. Migration trigger

Before each POST, the pool's `PacketSession` checks the current connection:

- not closed;
- younger than `hMaxReusableSecs`;
- `requests() < hMaxRequestTimes` (0 or absent means unlimited).

If the current connection is eligible, the POST uses it. Otherwise the poster
selects another eligible connection, or dials a migration connection.

- `cMaxReuseTimes` is not consumed by a POST. It limits logical sessions;
  a POST is not a session. This is a deliberate deviation from Xray, whose
  `getXmuxClient` decrements `leftUsage` for migration calls.
- POST selection considers only the current connection and migration
  connections. It does not use another active session's connection; that would
  consume another session's request budget and mix its GET/POST streams.
- The sequence number is owned by the transport upload loop and continues
  across migration.
- A POST that fails is not retried. A retry would duplicate a sequence and the
  server would close the session. Migration happens before sending, not after
  an ambiguous failure.

### D3. Migration connection budget

Use a separate bounded migration pool:

- `SessionPoolConfig` gains `max_migrations`.
- `max_migrations = max_connections.min(16)` for XHTTP; `0` for non-XHTTP
  carriers.
- The `connections` semaphore still bounds session connections at
  `max_connections`. A `migrations` semaphore bounds migration connections.
- A migration slot is marked `migration`: it may carry POSTs, is not selected
  for new sessions, and does not increment session `uses`.
- A migration slot is sampled with the same `hMaxRequestTimes` and
  `hMaxReusableSecs` limits. It can serve POSTs for several sessions.
- A migration slot is closed by `prune` when it is idle and exhausted, or when
  the pool shuts down. An active POST keeps it alive.
- Total physical connections are at most
  `max_connections + max_migrations <= 32`.
- The H3 QUIC endpoint limit is raised from `max_connections` to
  `max_connections + max_migrations`.

This is stricter than Xray. Xray removes an exhausted client from its target
list and may create a replacement while the old GET drains, with no separate
bound. Marmo keeps the hard total bound and records the deviation.

### D4. Fallback when migration capacity is unavailable

If the current connection is exhausted and no migration slot and no migration
permit are available:

1. The poster continues on the current connection if it is still open.
2. Before every later POST it tries migration again.
3. If the current connection is closed, the POST fails and the upload ends.

This avoids a stall or a hard failure at the cap. The connection count and the
number of in-flight POSTs remain bounded, but `hMaxRequestTimes` remains a
soft budget on this fallback path. This is the only remaining soft request
bound; it is narrower than ADR-0047's whole-session overshoot.

### D5. XHTTP stream budget

Add a per-transport stream limit that XHTTP can raise without changing
non-XHTTP carriers:

- `H2ServerOptions` gains `max_streams: u32`, default 16. XHTTP sets 128;
  non-XHTTP H2 keeps 16. The H2 server uses it for
  `max_concurrent_streams` and the accepted-stream queue capacity.
- QUIC client and server options gain `max_streams: u32`, default 64. XHTTP
  sets 128 for `max_concurrent_bidi_streams`; TUIC and Hysteria2 keep 64.
- The H3 accepted-stream queue may stay at 16; it is a local backpressure
  queue, not the wire limit.
- 64 sessions × 2 streams = 128. A migration slot carries at most one POST
  per session and no GETs, so it stays within the same 128-stream budget.

This also corrects the pre-existing oversubscription of the 64-session XMUX
target against the 16-stream H2 server and 64-stream H3 connection. A smaller
alternative is recorded below.

### D6. Configuration, wire, and server

- No new configuration field; `hMaxRequestTimes`, `hMaxReusableSecs`, and
  `maxConnections` drive migration.
- Schema revision stays 3.
- The XHTTP server is unchanged: it already pairs GET and POST by path session
  ID and accepts POSTs on different connections.
- `auto` resolves to packet-up, so `dial_base` selects the packet pool path
  when `client_mode() == PacketUp`. Stream-up and stream-one keep the existing
  path.
- No new dependency.

### D7. Metrics

Keep the existing counters. A migration connection is counted by
`xhttp_connections_opened` and the active/closed counters, matching ADR-0047.
Do not add a migration-specific counter unless a later metrics change needs
one.

### Bounds

| Bound | Value |
| --- | --- |
| Active session connections per XHTTP outbound | `max_connections` (1-16) |
| Migration connections | `max_migrations = max_connections.min(16)` |
| Total physical connections | `max_connections + max_migrations <= 32` |
| H2 streams per XHTTP connection | 128 |
| H2 streams per non-XHTTP connection | 16 |
| QUIC/H3 streams per XHTTP connection | 128 |
| QUIC/H3 streams per non-XHTTP connection | 64 |
| POSTs in flight per packet session | 1 |
| POST body | 1,000,000 bytes |
| Packet reorder buffer | 30 POSTs / 8 MiB per session (unchanged) |
| Unpaired XHTTP session TTL | 30 seconds (unchanged) |
| XHTTP sessions per inbound | 128 (unchanged) |
| Logical sessions per outbound | existing 256 cap |

The fallback path may exceed `hMaxRequestTimes`; no other bound is relaxed.

### Placement and API

`marmo-transport`:

- add `PacketPoster`;
- add `H2ClientConnection::open_packet`, `send_packet_post`, and the same on
  `H3ClientConnection`;
- add `H2ServerOptions.max_streams`;
- add `max_streams` to the QUIC client/server options;
- re-export `PacketPoster`.

`marmo`:

- add `SessionPool::open_packet_stream`;
- add `max_migrations` to `SessionPoolConfig` and a migration semaphore;
- add `Slot.migration`, `PacketSession`, `request_ready`, and
  `select_migration`;
- implement `SessionConnection::open_packet` and `send_packet_post` for the H2
  and H3 carriers;
- choose the packet path in `dial_base` for `auto` and `packet-up`;
- raise the H3 endpoint limit to include migration connections.

Public Rust API: `PacketPoster`, `H2ClientConnection::open_packet`,
`send_packet_post`, and `H2ServerOptions.max_streams` are additive but widen
the adapter surface. `SessionConnection` is crate-private. The crates are
0.0.x; `CHANGELOG` notes the new public items.

### Tests and observation

- Pool unit: current connection eligible; request exhaustion migrates; age
  exhaustion migrates; closed connection migrates; no migration permit falls
  back; migration does not increment session uses; migration slots are not
  selected for sessions; total connections stay within the bound; prune
  releases a migration permit; shutdown closes migration slots.
- H2 and H3 loopback: a tagged server records the physical connection of each
  request; the GET stays on connection A while later POSTs arrive on
  connection B; sequence order and payload integrity hold.
- XHTTP XMUX: `maxConnections: 1`, `hMaxRequestTimes: 2`, and a multi-megabyte
  upload; `xhttp_connections_opened >= 2`; the download completes.
- Fallback: `maxConnections: 1` with concurrent migrating sessions; no
  deadlock; total connections bounded; the request budget may overshoot only on
  the fallback path.
- Stream budget: a high-concurrency packet-up/stream-up test at the 64-session
  target completes without queueing at the H2/H3 stream limit.
- VLESS and VMess, TCP/UoT/XUDP, H2/H3, auto and explicit packet-up.
- Xray 26.11.9 interop in both directions with a small `hMaxRequestTimes` and
  a large upload; record in `docs/protocols/interop.md`.
- Full workspace, all features, MSRV 1.88, clippy, rustdoc, audit, and license
  checks. No new decoder fuzz target; HTTP framing remains upstream.

Docs to reconcile after acceptance: `docs/architecture.md` §12.1, §13, §14.4,
and the decision index; ADR-0047's P3-19 note is superseded in effect but the
accepted ADR stays immutable; `docs/protocols/vless.md`,
`docs/protocols/vmess.md`, `docs/protocols/interop.md`, `docs/roadmap.md`
P3-19, `README.md`, `crates/marmo/README.md`, `CHANGELOG.md`, and
`docs/security/audit.md`.

## Alternatives

1. **Mirror Xray exactly: soft `maxConnections`, unbounded draining clients,
   no migration budget.** Xray removes exhausted clients and may create
   replacements without a hard physical cap; Go's HTTP/2 transport can add
   connections too. Marmo's bounded-state rule forbids this. Rejected.
2. **Migrate the download GET to the new connection.** The GET is a live
   response body; HTTP has no portable way to move it without a protocol
   extension, and the server pairs the session to the existing download half.
   Rejected.
3. **Close and reopen the whole session on a new connection.** The server's
   packet session is already paired to the old GET; a new GET with the same
   session ID is a duplicate. Rejected.
4. **Strict `maxConnections`, wait for a free slot, fail on timeout.** It
   preserves the request budget but can stall an upload behind a long-lived
   download. Kept as an alternative for the decider.
5. **Use any eligible active slot for a POST (Xray-like).** It consumes another
   session's request budget and mixes its GET/POST streams; the stream budget
   becomes harder to bound. Rejected; migration slots are POST-only.
6. **Add a new `maxMigrations` configuration field.** Xray has no equivalent,
   and the value can be derived from `maxConnections`. Rejected.
7. **Keep the current stream limits and cap packet-up/stream-up sessions at
   32 per connection.** It avoids the stream-limit change but halves the XMUX
   session target for the two-stream modes and diverges from Xray's field
   meaning. Kept as a smaller alternative.
8. **Count each POST against the pool's `max_streams_per_connection`
   semaphore.** It conflates logical sessions with HTTP requests and changes
   `maxConcurrency` from sessions to streams. Rejected.
9. **Retry a failed POST on another connection.** The server rejects a
   duplicate sequence and closes the session; the retry also risks sending the
   body twice. Rejected.
10. **Put the dialer callback in `marmo-transport`.** The transport has no TLS
    layers, pool, admission, or XMUX policy; it would duplicate the connection
    plane. Rejected.

## Consequences

Positive:

- A packet-up session keeps its GET on the original connection and moves
  exhausted POSTs to a fresh connection, matching the reference behavior.
- `auto`, now the default XHTTP mode, remains usable for large uploads behind
  per-connection request caps.
- The total physical connection count stays hard-bounded, unlike Xray's soft
  target.
- The H2/H3 stream budget becomes coherent with the 64-session XMUX target.
- The server, wire format, schema, and dependencies are unchanged.

Negative:

- A new public transport callback and two public `send_packet_post` methods
  widen the adapter API.
- Migration adds a second connection class, a semaphore, a slot flag, and
  selection logic to the pool.
- The fallback path keeps `hMaxRequestTimes` soft; it only narrows the
  overshoot.
- `cMaxReuseTimes` does not count POST migration, unlike Xray.
- Migration slots are POST-only and not reusable for sessions, unlike Xray's
  client list.
- Raising XHTTP stream budgets to 128 increases per-connection stream state for
  H2 and H3; non-XHTTP traffic is unchanged.
- The H3 endpoint admission limit must include migration connections.

Tests and observation:

- The unit, loopback, XMUX, stream-budget, fallback, VLESS/VMess, and Xray
  interop matrix above.
- A regression test for the 64-session stream budget; the current XMUX tests
  stop at eight sessions and the transport tests use one session.
- No new dependency and no new decoder.

## Approval

- [x] Accept the recommendation (bounded migration pool; fallback to the
      current connection; XHTTP H2/H3 stream budget 128; no config or wire
      change).
- [ ] Accept but use a strict `maxConnections` and wait for a migration slot
      (or fail) instead of the fallback.
- [ ] Accept but keep the current stream limits and cap packet-up/stream-up
      sessions at 32 per connection.
- [ ] Accept but allow POSTs on any eligible active slot, matching Xray's
      client reuse more closely.
- [ ] Choose an alternative: ...
