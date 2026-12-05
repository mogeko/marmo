# ADR-0041: XHTTP stream-up over HTTP/2 and HTTP/3

- Status: Accepted (2026-12-06)
- Date: 2026-12-06
- Deciders: @mogeko
- Related: ADR-0004, ADR-0009, ADR-0016, ADR-0031, ADR-0035, ADR-0039, ADR-0040

## Context

P3-6 delivered XHTTP `stream-one` over HTTP/2 and P3-14 delivered the same mode
over QUIC/HTTP/3. P3-15 adds `stream-up`. P3-15 and P3-16 are horizontal
extensions: both must work over H2 and H3, not H2 only.

Xray's `stream-up` separates the two directions:

- the client opens one streaming upload `POST /{path}/{session}`;
- the client opens one streaming download `GET /{path}/{session}`;
- the server correlates the two requests by the session identifier in the path;
- the upload POST response carries periodic padding so CDNs do not cut an idle
  request;
- the download GET response body is the downstream byte stream.

The current H2 and H3 adapters expose one logical `BoxStream` per request or
per stream-one pair. They do not have a session table, a pairing timeout, or a
keep-alive writer. Adding them only to the protocol handlers would duplicate H2
and H3 logic and would make P3-16 harder, because packet-up needs the same
session, path, and keep-alive machinery with multiple upload POSTs.

The decision prevents four failures: an H2-only implementation that cannot
interoperate with H3 peers; an unbounded table of half-open upload/download
requests; pairing by TCP or QUIC connection identity instead of the Xray path
contract; and a P3-16 redesign caused by a session model that can only hold one
upload.

### Sources

- Xray discussion 4113, "XHTTP: Beyond REALITY", 2024-12-05, stream-up section;
- Xray XHTTP documentation, consulted 2026-12-03;
- Xray 26.11.9 behavior for stream-up, session path placement, and
  `scStreamUpServerSecs`.

The HTTP/2, HTTP/3, QPACK, and QUIC behavior is provided by the existing
dependencies; no reference code is copied (ADR-0009).

## Decision (recommended)

Implement `stream-up` over both H2 and H3 for VLESS and VMess. Use one shared
session model in `marmo-transport` and separate transport adapters for H2 and
H3.

### Scope

- VLESS and VMess inbounds and outbounds.
- H2 and H3, selected by the existing TLS/ALPN rules from ADR-0039 and
  ADR-0040.
- `transport.mode = "stream-up"`; `stream-one` remains the default.
- `auto` and `packet-up` are rejected in P3-15. Packet-up is P3-16.
- No new dependencies, no `hyper`, no second HTTP stack.
- XMUX and multi-connection pooling remain P3-17.

### Configuration

Add `mode` to the XHTTP transport object:

```json
"transport": {
  "network": "xhttp",
  "mode": "stream-up",
  "path": "/xhttp",
  "host": "cdn.example.com"
}
```

Rules:

- `mode` defaults to `stream-one`.
- `mode` is valid only for `network = "xhttp"`.
- Values are `stream-one` and `stream-up`.
- `auto` and `packet-up` are rejected with an explicit error.
- An inbound `mode = "stream-up"` accepts both `stream-one` and `stream-up`,
  matching Xray's server behavior.
- An inbound `mode = "stream-one"` accepts only `stream-one`.
- An outbound `mode` selects the client wire shape; it does not change the
  server's accepted set.
- `mux: true` remains rejected.

### Wire behavior

Client:

```text
POST /{path}/{session_id}
content-type: application/grpc
referer: https://{host}{path}?x_padding={padding}

GET /{path}/{session_id}
referer: https://{host}{path}?x_padding={padding}
```

- `session_id` is a random URL-safe string, 1–64 ASCII bytes. The client
  generates a new ID per logical proxy connection.
- The POST body is the upstream byte stream.
- The POST response is only a keep-alive carrier; the client drains and
  discards it.
- The GET has an empty request body; its response body is the downstream byte
  stream.
- Both requests must return `200`.
- Both requests carry the same `x_padding` rules as ADR-0039.
- The GET response carries the same SSE/CORS/no-store headers as stream-one.
- The POST response carries `400`/`409`/`503` for invalid, duplicate, or
  over-capacity sessions.

Server:

- Parse the configured path prefix and one session segment.
- Validate the session ID before inserting it into the table.
- The first half creates a session; the second half pairs with it.
- Upload and download may arrive on different physical H2 connections.
  Pairing is by session ID, not by connection identity.
- An upload POST gets `200` immediately, then a keep-alive task writes
  100–1000 bytes every 20–80 seconds until the upload ends.
- A download GET gets `200` and the SSE/CORS headers immediately.
- Upload EOF closes only the upstream half; the downstream GET may continue.
- Download close removes the session and drops the upload half.
- An unpaired session expires after 30 seconds.
- Duplicate session IDs are rejected with `409`; a full table with `503`;
  malformed IDs with `400`.

### Session model

Add `XhttpSessionTable` in `marmo-transport/src/xhttp.rs`:

- per inbound, bounded to 128 unfinished sessions;
- keyed by session ID;
- each session holds at most one download half and a bounded upload queue;
- P3-15 uses one upload half; the queue shape is present so P3-16 can add
  multiple POSTs without redesigning the table;
- pairing and expiry are driven by the transport accept loops, not a global
  timer per session;
- dropping a paired stream removes the session;
- table insertion and removal are constant-time.

The table is shared by the H2 and H3 inbound adapters for one inbound. Two
different inbounds do not share sessions.

### H2 adapter

- `H2Mode::Xhttp` gains `stream-up` handling.
- The client opens the upload POST and download GET on the existing
  `H2ClientConnection`/`H2Pool`. They may land on different physical
  connections.
- The server driver accepts both methods, validates them, inserts the half into
  the session table, and emits one paired `BoxStream` per completed session.
- The paired stream reads the upload request body and writes the download
  response body.
- Each request counts against the existing H2 stream budget; the pool bounds
  are unchanged.

### H3 adapter

- `H3ClientConnection` gains upload and download request openers, or one
  opener with an `XhttpMode`.
- `H3ServerConnection` accepts both POST and GET and uses the same session
  table.
- The two requests normally share one QUIC connection, but pairing still uses
  the path session ID.
- Each H3 request counts against the stream budget; the QUIC 64-stream bound
  is unchanged.
- Keep-alive writes to the POST response body, not the GET body.

### Bounds

| Bound | Value |
| --- | --- |
| Path and host | 255 bytes each |
| Session ID | 1–64 printable URL-safe ASCII bytes |
| Unfinished sessions per inbound | 128 |
| Unpaired session TTL | 30 seconds |
| Keep-alive interval | 20–80 seconds |
| Keep-alive padding | 100–1000 bytes |
| Stream buffers | 16 KiB per direction |
| H2 streams / pool | existing 16 / 4 connections / 64 in flight |
| H3 streams / connection | existing 64 bidirectional |

Every loop is bounded by a request lifetime, the session TTL, a stream
budget, or the caller's buffer. No upload or download body is buffered in
full.

### Metrics

- Add XHTTP session accepted/closed/rejected/timeout counters.
- Each H2/H3 request still counts in the existing H3/H2 stream counters.
- A session timeout is a session counter, not a connection rejection.

## Alternatives

1. **Implement H2 only in P3-15.** Simpler, but contradicts the horizontal
   scope and would make P3-16 repeat the H3 work. Rejected.
2. **Add a separate P3-18 for H3 stream-up.** Rejected: it delays a capability
   that shares the same session and pairing design.
3. **Pair by physical connection instead of session ID.** H2 pooling may place
   POST and GET on different connections, and Xray pairs by path ID. Rejected.
4. **Keep sessions forever and rely on connection close.** A half-open POST or
   GET would leak memory and stream permits. Rejected.
5. **Support `auto` now.** `auto` means packet-up on some H3 paths, which is
   P3-16. Rejected for P3-15.
6. **Implement packet-up and stream-up together.** Packet-up adds sequence and
   reorder buffering and has a separate interop matrix. Deferred to P3-16.

## Consequences

Positive:

- One session model serves H2 and H3 and can be extended to packet-up.
- Pairing by path ID matches Xray and tolerates pooled H2 connections.
- Bounded tables, TTLs, and keep-alives prevent half-open resource growth.
- H2 and H3 stream-one remain unchanged as the default mode.

Negative:

- Stream-up uses two HTTP requests per logical proxy connection.
- H2 and H3 clients must drain the POST response body; otherwise flow control
  can stall uploads.
- A 30-second unpaired session occupies a table slot and stream permit.
- The keep-alive schedule is fixed at reference defaults; embedders cannot
  tune it in P3-15.
- H3 stream-up adds request pairing to the H3 server driver, which is more
  complex than stream-one.

Tests and observation:

- Config: mode validation, non-xhttp rejection, `auto`/`packet-up` rejection.
- H2/H3 transport: POST + GET pairing, half-close, large payload, concurrent
  sessions, duplicate ID, missing half timeout, table full, keep-alive.
- `marmo` integration: VLESS TCP/UoT/XUDP and VMess TCP/UDP over H2 and H3.
- Xray 26.11.9 interop in both directions over H2 and H3, with VLESS TCP/XUDP
  and VMess TCP.
- Session path parser unit tests and property tests. No new decoder fuzz
  target is needed; request framing remains h2/h3 upstream.
- Full workspace, MSRV 1.88, clippy, docs, audit, and license checks.

Follow-up:

- **P3-16** XHTTP packet-up over H2 and H3: multiple sequenced POSTs, bounded
  reorder buffer, and `scMaxEachPostBytes`.
- **P3-17** XHTTP XMUX: connection reuse policy for H2 and H3.
- `downloadSettings`, custom headers, and REALITY remain out of scope.

## Approval

- [x] Accept the recommendation (stream-up over H2 and H3; session table;
      mode field; keep-alive defaults; P3-16 reuses the session model).
- [ ] Implement H2 only and defer H3 to a separate item.
- [ ] Pair by physical connection instead of session ID.
- [ ] Support `auto` or packet-up in P3-15.
- [ ] Reject the transport.

## Amendment (2026-12-06): session metrics

Implementation counts a paired stream-up session through the existing H2/H3
stream counters. Separate XHTTP session counters were not added because the
session table lives in `marmo-transport` and has no metrics dependency. Unpaired
halves and table timeouts are not exposed as separate counters. Revisit this
with P3-16 if session-level rejection and timeout metrics are required.

## Amendment (2026-12-06): auto mode scope

`auto` is tracked separately as P3-18, after packet-up (P3-16). The P3-15
decision and its explicit `stream-one`/`stream-up` modes are unchanged.
