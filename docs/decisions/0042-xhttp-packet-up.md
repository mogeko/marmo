# ADR-0042: XHTTP packet-up over HTTP/2 and HTTP/3

- Status: Accepted (2026-12-06)
- Date: 2026-12-06
- Deciders: @mogeko
- Related: ADR-0004, ADR-0009, ADR-0016, ADR-0031, ADR-0035, ADR-0039, ADR-0040, ADR-0041

## Context

P3-15 delivered XHTTP `stream-up` over H2 and H3. P3-16 adds `packet-up`, the
last XHTTP upload mode. It is also a horizontal extension: both H2 and H3 must
work.

Xray's `packet-up` differs from `stream-up` in how upstream data is carried:

- the downstream is one long-lived `GET /{path}/{session}`;
- the upstream is a sequence of bounded `POST /{path}/{session}/{seq}`
  requests;
- the server buffers out-of-order POSTs and delivers them in sequence order;
- the client sends the next POST only after the previous body is fully sent;
- the POST response is not the proxy stream and is discarded;
- `scMaxEachPostBytes` limits one POST body;
- `scMaxBufferedPosts` limits how many POSTs may wait for a missing sequence.

P3-15's session model holds one upload half. Packet-up needs a bounded upload
queue and sequence reordering, so the stream-up table cannot be reused without
a redesign. P3-18 will add `auto` dispatch across stream-one, stream-up, and
packet-up; P3-16 must not take on that ambiguity.

The decision prevents five failures: unbounded buffering of out-of-order
POSTs; a packet-up implementation that only works over one transport; pairing
that depends on physical connection identity; accepting packet-up under the
stream-up server mode by accident; and pulling `auto` semantics into the last
explicit mode.

### Sources

- Xray discussion 4113, "XHTTP: Beyond REALITY", 2024-12-05, PACKET-UP section;
- Xray XHTTP documentation, consulted 2026-12-03;
- Xray 26.11.9 behavior for `packet-up`, sequence paths, and
  `scMaxEachPostBytes`/`scMaxBufferedPosts`.

HTTP/2, HTTP/3, QPACK, and QUIC behavior remains upstream (ADR-0009).

## Decision (recommended)

Implement `packet-up` over H2 and H3 for VLESS and VMess. Use a separate bounded
packet session table that shares the P3-15 session ID, path, TTL, and
per-inbound bounds.

### Scope

- VLESS and VMess inbounds and outbounds.
- H2 and H3, using the existing ALPN selection.
- `transport.mode = "packet-up"`.
- No `auto` in P3-16; `auto` is P3-18.
- No XMUX, `downloadSettings`, custom headers, or REALITY.
- `scMinPostsIntervalMs` is not implemented; the client sends POSTs
  sequentially without artificial delay.

### Configuration

Add `packet-up` to the XHTTP mode:

```json
"transport": {
  "network": "xhttp",
  "mode": "packet-up",
  "path": "/xhttp",
  "host": "cdn.example.com"
}
```

Rules:

- `mode` defaults to `stream-one`.
- Values are `stream-one`, `stream-up`, and `packet-up`.
- `auto` is rejected until P3-18.
- An inbound `mode = "packet-up"` accepts only packet-up. It does not accept
  stream-one or stream-up; Xray's packet-up server mode has the same behavior.
- An outbound `mode = "packet-up"` uses one GET and sequential POSTs.
- `mux: true` remains rejected.

### Wire behavior

Client:

```text
GET  /{path}/{session_id}

POST /{path}/{session_id}/{seq}
POST /{path}/{session_id}/{seq + 1}
...
```

- `session_id` uses the P3-15 rules: 1–64 printable URL-safe ASCII bytes.
- `seq` is a canonical decimal `u64`, starting at `0`; signs, empty values, and
  leading zeros other than `"0"` are rejected.
- Each POST body is at most **1,000,000 bytes**.
- The client sends the next POST only after the previous request body is fully
  sent. Response bodies are drained and discarded.
- POST requests do not use the `application/grpc` disguise. Packet-up is not a
  stream-one/stream-up request.
- GET has an empty body; its response body is the downstream stream.
- GET response headers use the same SSE/CORS/no-store shape as stream-one.
- A non-200 POST or GET response closes the logical stream.

Server:

- `GET /{path}/{session}` creates the download half.
- `POST /{path}/{session}/{seq}` creates or extends the upload queue.
- Download and upload may arrive on different H2 connections or H3 requests.
- The server answers a POST with `200` after the bounded body is accepted.
- The download GET waits up to 30 seconds for the first upload; an unpaired
  session is removed.
- Out-of-order POSTs are buffered in a `BTreeMap<u64, Vec<u8>>`.
- `expected` starts at `0`.
  - `seq == expected`: deliver immediately and drain consecutive buffered
    entries;
  - `seq > expected`: buffer it;
  - `seq < expected`: duplicate or stale, close the session.
- The queue is bounded by 30 POSTs and 8 MiB total buffered bytes. Exceeding
  either bound closes the session.
- A gap that remains until the session TTL closes the session.
- The paired stream reads in order from the upload queue and writes to the GET
  response body.
- Upload EOF does not close the downstream GET; download close removes the
  session.

### Session model

Add a packet-specific table rather than overloading the stream-up table:

- `XhttpPacketSessionTable`, per inbound, at most 128 unfinished sessions;
- `XhttpPacketSession`:
  - optional download half;
  - `expected: u64`;
  - `pending: BTreeMap<u64, Vec<u8>>`;
  - buffered POST count and byte count;
  - creation time;
- same session-ID and path helpers as ADR-0041;
- same 30-second unpaired TTL;
- table insertion/removal constant-time; reordering bounded by the two limits;
- stream-up and packet-up tables are separate and selected by the configured
  mode.

The packet table can accept the download half before the first POST and can
accept bounded out-of-order packets before the GET arrives.

### H2 adapter

- `H2Mode::Xhttp` with mode packet-up:
  - client opens GET, then starts an upload task that chunks local writes into
    sequential POSTs;
  - server driver classifies POST paths with a sequence suffix and inserts each
    bounded body into the packet table;
  - server driver classifies GET as the packet download half;
  - a completed session yields one paired `BoxStream`.
- Each POST and the GET count against the H2 stream budget.
- Existing 4-connection / 16-stream / 64-in-flight pool bounds remain.

### H3 adapter

- `H3ClientConnection` opens one GET and sequential POST requests.
- `H3ServerConnection` accepts GET and POST on the same or different QUIC
  connections and uses the packet table.
- POST bodies are read into bounded chunks before insertion.
- Each POST and the GET count against the H3 stream budget.
- The existing 64-bidirectional-stream bound remains.

### Bounds

| Bound | Value |
| --- | --- |
| Path and host | 255 bytes each |
| Session ID | 1–64 printable URL-safe ASCII bytes |
| One POST body | 1,000,000 bytes |
| Buffered POSTs per session | 30 |
| Buffered bytes per session | 8 MiB |
| Unfinished sessions per inbound | 128 |
| Unpaired session TTL | 30 seconds |
| Stream buffers | 16 KiB per direction |
| H2 streams / pool | existing 16 / 4 connections / 64 in flight |
| H3 streams / connection | existing 64 bidirectional |

No body is buffered without checking the per-POST and per-session limits. The
reorder loop is bounded by `pending.len()` and the buffered byte count.

### Metrics

- Store direct TCP/QUIC admission counters as before.
- A paired packet-up session is counted by the existing H2/H3 stream counters,
  matching the P3-15 Amendment.
- Separate packet-session counters are not added unless a later metrics change
  introduces a transport-level session hook.

## Alternatives

1. **Reuse the stream-up table by adding an upload queue.** It would make one
   table serve two different state machines and increase the regression surface
   for P3-15. Rejected; a separate table shares helpers instead.
2. **Implement packet-up on H2 only.** It contradicts the horizontal scope and
   would repeat the work for H3. Rejected.
3. **Buffer the entire upload in memory.** It would allow 30 × 1,000,000 bytes
   per session and unbounded memory across sessions. Rejected; per-session byte
   and POST limits are mandatory.
4. **Require the same physical connection for GET and POST.** H2 pooling may
   place them on different connections, and Xray pairs by path session ID.
   Rejected.
5. **Add `auto` now.** `auto` must dispatch three modes on the server and
   decide H2/H3 client defaults. It has its own conflict and ambiguity rules.
   Deferred to P3-18.
6. **Expose `scMaxEachPostBytes` as config now.** The reference default is
   enough for P3-16 interop. Add a field only if a real peer requires it.

## Consequences

Positive:

- H2 and H3 gain the final explicit XHTTP upload mode.
- The stream-up table and its tests remain unchanged.
- Sequence reordering and memory use are bounded by explicit limits.
- The path/session contract remains shared with stream-up and Xray.

Negative:

- Packet-up uses many HTTP requests per logical proxy connection.
- Out-of-order packets can hold up to 8 MiB per session and 128 sessions per
  inbound in the worst case; the table and TTL are the safety boundary.
- The client must drain each POST response and serialize POST bodies.
- `scMinPostsIntervalMs` is not implemented, so traffic shape differs from
  Xray's default client pacing.
- `auto` configurations still require an explicit mode until P3-18.

Tests and observation:

- Config: packet-up accepted; auto rejected; packet-up on non-xhttp rejected.
- H2/H3 transport: in-order, out-of-order, duplicate seq, gap timeout,
  oversized POST, 30-POST limit, 8 MiB limit, GET-before-POST, POST-before-GET,
  concurrent sessions, half-close.
- `marmo` integration: VLESS TCP/UoT/XUDP and VMess TCP/UDP over H2 and H3.
- Xray 26.11.9 interop in both directions over H2 and H3, with VLESS TCP/XUDP
  and VMess TCP.
- Sequence/path parser unit and property tests. No new decoder fuzz target is
  needed; request framing remains h2/h3 upstream.
- Full workspace, MSRV 1.88, clippy, docs, audit, and license checks.

Follow-up:

- **P3-18** XHTTP `auto`: client `auto` resolution and server dispatch across
  stream-one, stream-up, and packet-up over H2 and H3.
- **P3-17** XHTTP XMUX: connection reuse policy.
- `scMinPostsIntervalMs`, configurable `scMaxEachPostBytes`, `downloadSettings`,
  and custom headers remain out of scope.

## Approval

- [x] Accept the recommendation (packet-up over H2 and H3; separate bounded
      packet table; 1,000,000-byte POSTs; 30 posts / 8 MiB; no auto).
- [ ] Reuse the stream-up table with an upload queue.
- [ ] Implement H2 only and defer H3.
- [ ] Include `auto` in P3-16 instead of P3-18.
- [ ] Reject the transport.
