# ADR-0039: XHTTP stream-one transport over HTTP/2

- Status: Accepted (2026-12-03)
- Date: 2026-12-03
- Deciders: @mogeko
- Related: ADR-0004, ADR-0009, ADR-0016, ADR-0022, ADR-0031, ADR-0038

## Context

P3-6 adds the XHTTP transport. Current Xray releases removed their HTTP/2
transport in favour of XHTTP, so XHTTP is the compatibility transport for
current Xray peers. Xray's XHTTP has several modes:

- `stream-one`: one HTTP request whose request and response bodies carry the
  two directions of the proxy stream;
- `stream-up`: one streaming upload request plus a separate streaming download
  request;
- `packet-up`: many bounded upload POST requests plus one download request;
- independent `h3` and `h2` carriage, and the client-side XMUX reuse policy.

The protocol notes currently defer all of XHTTP to roadmap P3-6 and require an
ADR before implementation ([`docs/protocols/vless.md`](../protocols/vless.md)).
The roadmap gate only requires an XHTTP ADR and stream-one interop.

`marmo-transport` already owns HTTP/2 framing, HPACK, flow control, bounded
multiplexing, and the `BoxStream` boundary. `marmo` owns the outbound `H2Pool`,
the inbound stream budget, and TLS termination. Adding a second HTTP stack or
a separate XHTTP connection type would duplicate that machinery and create a
second set of limits and failure modes.

The decision prevents three concrete failures: claiming XHTTP compatibility
while only marmo-to-marmo works; buffering a whole POST body instead of
streaming it; and pulling `stream-up`, `packet-up`, and `h3` into P3-6 before
their interop and listener designs are settled.

### Sources

Clean-room behavior notes were taken from:

- Xray discussion 4113, "XHTTP: Beyond REALITY", 2024-12-05, including the
  `stream-one` request shape, `Referer` padding, and response headers;
- the Xray XHTTP documentation page, consulted 2026-12-03;
- Xray 26.11.9 behavior for padding validation, path normalization, and
  `stream-one` carriage.

Only published behavior was inspected; no GPL code, patch, or fixture is
copied into this repository (ADR-0009).

## Decision (recommended)

Implement XHTTP `stream-one` over TLS and HTTP/2 on the existing `h2` adapter.
Do not add a second HTTP implementation, an HTTP/1.1 XHTTP path, or a new
connection or pool type in P3-6.

### Scope

- VLESS and VMess inbounds and outbounds.
- `transport.network = "xhttp"` means `stream-one`; P3-6 adds no `mode`
  field. An Xray configuration that sets `mode` must remove it.
- TLS is required in both directions. ALPN is `h2`.
- The HTTP/2 connection, stream budget, and outbound pool from ADR-0031 are
  reused unchanged.
- `mux: true` is rejected. Xray does not accept Mux.Cool over XHTTP, and a
  marmo-only mux path would be silently non-interoperable.
- XMUX policy, `downloadSettings`, per-request headers, `noSSEHeader`,
  `noGRPCHeader`, and arbitrary `extra` settings are out of scope.
- h3, `stream-up`, and `packet-up` are separate roadmap follow-ups (P3-14,
  P3-15, P3-16) and are not Phase 3 gate items.

### Configuration

Add `xhttp` to `StreamNetwork` and reuse `path` and `host`:

```json
"transport": {
  "network": "xhttp",
  "path": "/xhttp",
  "host": "cdn.example.com"
}
```

Rules:

- `path` defaults to `/`, is at most 255 bytes, starts with `/`, and contains
  no control characters or `#`. A query string is preserved on the client and
  ignored when matching on the server.
- A `stream-one` request path is normalized to end with `/`. The server accepts
  the configured path with or without that trailing slash.
- `host` is the HTTP/2 `:authority`, with the same fallback as h2: explicit
  `host`, then `tls.sni`, then the server domain, then the formatted IP.
- `service_name`, `compression`, `subprotocols`, and `origins` are rejected.
- The inbound requires TLS; an explicit `tls.alpn` must contain `h2`.
- The outbound requires TLS; an explicit `tls.alpn` must contain `h2`, and
  `tls.required_alpn` must be `h2`.
- P3-6 keeps ADR-0016's rule that the inbound enforces `path` but not `host`.
  Host checking on the inbound is a separate change; the client still sends the
  configured authority.

### Wire behavior

Client request:

```text
POST https://{host}{normalized_path}
content-type: application/grpc
referer: https://{host}{path_without_query}?x_padding={padding}
```

- `padding` is 100 to 1000 ASCII `X` bytes, chosen randomly per request. It is
  a fingerprint measure, not a security boundary.
- The `Referer` query is replaced by `x_padding`; any configured query remains
  on the request URI, but not in the `Referer`.
- The response must be `200`. A non-200 status fails the stream.

Server response:

```text
:status: 200
content-type: text/event-stream
cache-control: no-store
x-accel-buffering: no
access-control-allow-origin: *
access-control-allow-methods: GET, POST
x-padding: {padding}
```

- The server accepts only `POST`, the normalized path, a `content-type`
  beginning with `application/grpc`, and a non-empty `x_padding` in
  `Referer` first, then the request URI query.
- The request padding length is bounded to 1 to 2048 bytes; the response
  padding is 100 to 1000 bytes.
- Invalid method, path, content type, or padding is answered with `400`. One
  rejected stream does not close the HTTP/2 connection.
- A request write half-close sends `END_STREAM` on the request body. The server
  may continue writing the response; a server write half-close sends
  `END_STREAM` on the response body.
- The bodies are the raw proxy byte stream. `content-type: application/grpc`
  is a disguise only: there is no gRPC message framing, `Hunk` payload, or
  trailer processing.

### Modules and interfaces

Add `marmo-transport/src/xhttp.rs`:

- `XhttpOptions` holds the normalized path and optional query.
- `XhttpError` is the typed path and padding error enum.
- Helpers normalize the path, build the request headers, validate the request,
  build the response headers, and generate padding.

Extend the HTTP/2 adapter:

- `H2Mode` gains `Xhttp(XhttpOptions)`.
- `H2ClientConnection::open_stream` sends the XHTTP request in that mode.
- `H2Server` and `H2ServerConnection` validate XHTTP requests in that mode.
- The returned value is still `BoxStream`; VLESS and VMess handlers do not
  change. No `XhttpStream` wrapper is needed because XHTTP adds no framing.

The `marmo` config builder maps `StreamNetwork::Xhttp` to the same H2 client
and server options used by the h2 transport, with `H2Mode::Xhttp`.

### Bounds

| Bound | Value |
| --- | --- |
| Path and host | 255 bytes each |
| Request padding accepted | 1–2048 bytes |
| Response padding sent | 100–1000 bytes |
| HTTP/2 frame / header list / streams | existing 16 KiB / 8 KiB / 16 |
| Outbound pool | existing 4 connections / 16 streams / 64 in flight |

Both bodies are streamed into the caller's buffer. No request or response body
is buffered in full, and every loop is bounded by the HTTP/2 frame or the
caller's buffer. The path and padding parsers have no recursion.

## Alternatives

1. **Add HTTP/1.1 XHTTP first.** Xray's HTTP/1.1 path requires packet-up for
   useful compatibility, not stream-one. It would need a client HTTP/1.1
   implementation or `hyper`, plus request queuing and retry. Rejected for
   P3-6.
2. **Implement h3 in P3-6.** This needs a duplex HTTP/3 request adapter and a
   VLESS inbound that binds a QUIC endpoint in addition to, or instead of, its
   TCP listener. The current `h3` adapter only performs one request/response.
   Deferred to P3-14.
3. **Implement stream-up and packet-up in P3-6.** They add session identifiers,
   upload queues, sequence reordering, keep-alives, and a second interop
   matrix. The Phase 3 gate does not require them. Deferred to P3-15 and
   P3-16.
4. **Add `mode` now.** A selector with one value adds config surface without a
   behavior. Add it with the second mode in a later ADR, or map only what that
   ADR defines.
5. **Use `hyper`, `tonic`, or a separate HTTP client.** It duplicates HTTP/2
   framing, HPACK, pooling, and limits. Rejected.
6. **Copy Xray's `extra`, XMUX, and header settings.** This would import a
   second configuration schema and features the library does not need for the
   gate. Rejected.

## Consequences

Positive:

- VLESS and VMess gain the current Xray compatibility transport without a
  second HTTP stack or a new HTTP dependency.
- The outbound pool, inbound stream budget, cancellation, and metrics are
  shared with h2 and gRPC.
- `stream-one` is the simplest XHTTP mode and has no session table, no upload
  queue, and no reorder buffer.
- Interop can be tested with the existing H2 loopback and Xray harness shape.

Negative:

- Only `stream-one` lands in P3-6. A peer configured for `stream-up` or
  `packet-up` cannot connect; a peer behind a CDN that requires packet-up also
  cannot connect until P3-16.
- Only H2 lands in P3-6. A peer using H3 must wait for P3-14.
- No `mode` field means an Xray config with `"mode": "auto"` or
  `"mode": "stream-one"` must be edited before use.
- Padding is fixed at the reference default ranges. A peer with a custom
  `xPaddingBytes` range outside 1–2048 is rejected.
- Inbound host checking remains absent, matching ADR-0016 but differing from
  Xray when a server sets `host`.
- XMUX and header customization remain absent, so reuse and fingerprint
  behavior are less configurable than Xray.

Tests and observation:

- Config validation: xhttp requires TLS and `h2`; ws-only fields, `service_name`,
  and `mode` are rejected; `mux: true` is rejected.
- Unit tests: path normalization, query handling, padding generation and
  bounds, request rejection, response headers.
- HTTP/2 loopback: stream-one echo, concurrent streams, half-close in both
  directions, a payload crossing many frames, wrong method/path/content type,
  missing and oversized padding, and one bad stream leaving the connection
  usable.
- `marmo` integration: VLESS TCP, UoT, and XUDP; VMess TCP and UDP; large
  payloads; concurrent proxied connections.
- Reference interop against self-hosted Xray 26.11.9 in both directions for
  VLESS TCP, VLESS XUDP, and VMess TCP, with `mode: "stream-one"` on the Xray
  client.
- XHTTP reuses the upstream HTTP/2 parser, so it adds no decoder fuzz target;
  path and padding boundaries are covered by unit and property tests.

Follow-up:

- **P3-14** XHTTP h3 stream-one: duplex HTTP/3 streams, ALPN `h3`, and the
  VLESS inbound QUIC listener decision. Scheduled in the Phase 3 follow-up
  window after P3-6, not a gate item.
- **P3-15** XHTTP stream-up: separate upload and download requests, session
  correlation, bounded upload handling, and reference interop. Conditional on
  a real peer or embedder requirement.
- **P3-16** XHTTP packet-up: bounded POST framing with session and sequence
  identifiers. Conditional on a real peer, CDN, or embedder requirement; it
  may remain post-1.0.
- XMUX, `downloadSettings`, custom headers, and REALITY are not planned by
  this ADR.

## Approval

- [x] Accept the recommendation (H2 stream-one only; no `mode` field; padding
      as specified; h3/stream-up/packet-up as P3-14..P3-16).
- [ ] Include h3 in P3-6 instead of deferring it to P3-14.
- [ ] Include stream-up or packet-up in P3-6 instead of deferring them.
- [ ] Use a separate HTTP client or `hyper` instead of the H2 adapter.
- [ ] Reject the transport.

## Amendment (2026-12-06)

The phrases "pre-1.0" and "post-1.0" in this record are shorthand for the
period before and after the first stability commitment. They do not define
`1.0` as that milestone: its release number is not fixed and may be `0.1.0`,
`1.0`, or another number. See ADR-0045.
