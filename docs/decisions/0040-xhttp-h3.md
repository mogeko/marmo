# ADR-0040: XHTTP stream-one over HTTP/3

- Status: Accepted (2026-12-03)
- Date: 2026-12-03
- Deciders: @mogeko
- Related: ADR-0004, ADR-0009, ADR-0016, ADR-0031, ADR-0035, ADR-0037, ADR-0039

## Context

P3-6 delivered XHTTP `stream-one` over TLS + HTTP/2. The current Xray
compatibility path also allows XHTTP over QUIC/HTTP/3. Roadmap P3-14 adds that
H3 path for VLESS and VMess.

The existing `marmo-transport::h3` adapter is intentionally narrow: it sends or
serves one HTTP/3 request for Hysteria2 authentication, drains the response
body, and keeps the `h3` connection state alive through a guard. It is not a
duplex stream adapter. XHTTP `stream-one` needs both directions on one request
body/response body pair, while one QUIC connection carries many request
streams.

The QUIC endpoint, TLS, ALPN, connection limits, stream limits, and cancellation
are already implemented in `marmo-transport::quic` (ADR-0035). The H2 XHTTP
server and client already share path normalization, padding, request headers,
and response headers (ADR-0039). P3-14 should reuse both, not create a second
QUIC stack or a second XHTTP metadata implementation.

The decision prevents four failures: a second HTTP/3 implementation with its
own limits; a TCP and UDP listener that silently races on one address; a
one-request H3 adapter that cannot carry a proxy stream; and unbounded
per-connection stream or buffer growth.

### Sources

XHTTP behavior was taken from the public Xray description and the P3-6
implementation notes:

- Xray discussion 4113, "XHTTP: Beyond REALITY", 2024-12-05;
- the Xray XHTTP documentation page, consulted 2026-12-03;
- Xray 26.11.9 behavior for `stream-one`, ALPN selection, and padding.

The HTTP/3 wire format, QPACK, and QUIC state machines are provided by the
existing `h3`, `h3-quinn`, and `quinn` dependencies; this ADR does not fork
them. No reference code or fixture is copied (ADR-0009).

## Decision (recommended)

Implement XHTTP `stream-one` over HTTP/3 for VLESS and VMess on the existing
QUIC endpoint and h3 dependencies. Keep the H2 path unchanged.

### Scope

- VLESS and VMess inbounds and outbounds.
- `transport.network = "xhttp"` plus TLS ALPN `h3`.
- `stream-one` only: one HTTP/3 request carries the proxy byte stream in both
  directions.
- Reuse the P3-6 path, host, padding, `application/grpc` request disguise, and
  SSE/CORS response headers.
- Reuse the QUIC endpoint, connection limits, stream limits, idle timeout, and
  cancellation from ADR-0035.
- No `mode` field; no `stream-up`, `packet-up`, XMUX, `downloadSettings`, or
  custom headers in P3-14.

### ALPN selection

- An explicit inbound `tls.alpn` of exactly `["h3"]` selects the QUIC/H3
  inbound.
- An absent inbound `tls.alpn`, or a list without `h3`, keeps the existing H2
  TCP inbound. `["h2"]` remains H2.
- A mixed list containing both `h2` and `h3` is rejected for XHTTP in P3-14.
  One inbound binds one transport; dual TCP/UDP binding is a separate design.
- An outbound must set `tls.alpn = ["h3"]` and
  `tls.required_alpn = "h3"`. A mixed `["h2", "h3"]` list is rejected for the
  same reason.
- The QUIC endpoint advertises only `h3`; ALPN verification remains in the
  QUIC adapter.

### Inbound

- The H3 inbound is a UDP-only QUIC listener. `BoundListener::Quic` and
  `BoundAddr.network = Udp` are reused.
- TLS terminates inside the QUIC endpoint; do not add a `TlsServer` layer to
  the H3 stream path.
- One accepted QUIC connection consumes one `max_connections` permit.
- Each accepted H3 request stream consumes the existing per-stream budget
  (`try_acquire_stream`). QUIC already bounds concurrent bidirectional streams
  to 64.
- Add `InboundKind::Vless`/`Vmess` H3 metadata rather than a new protocol
  handler. The existing `handle_stream` path receives the same `BoxStream`.
- Add a shared `inbound/h3.rs` accept loop analogous to `inbound/h2.rs`:
  accept request streams, validate XHTTP metadata, apply the stream budget,
  and dispatch to the protocol handler.

### Outbound

- One `QuicClientEndpoint` per H3 outbound, bound at instance start.
- P3-14 keeps one H3 connection per outbound and reconnects after failure. A
  proxy connection opens one H3 request stream on that connection.
- No H2-style four-connection pool and no XMUX fields in P3-14. Connection
  reuse policy is P3-17.
- The endpoint is closed during instance shutdown; the runtime task follows
  the existing TUIC/Hysteria2 supervision pattern.
- The outbound continues to expose `BoxStream`; VLESS/VMess handlers do not
  change.

### Wire behavior

The request and response rules are the P3-6 rules:

```text
POST https://{host}{normalized_path}
content-type: application/grpc
referer: https://{host}{path_without_query}?x_padding={padding}
```

- `path` is normalized to end with `/`; the server accepts it with or without
  the trailing slash. A query is sent by the client and ignored by the server.
- Request padding is 1–2048 bytes accepted; generated padding is 100–1000
  bytes.
- The server validates `POST`, the normalized path, a content-type beginning
  with `application/grpc`, and a bounded `x_padding` from `Referer` first,
  then the request URI.
- The response is `200` with `text/event-stream`, `cache-control: no-store`,
  `x-accel-buffering: no`, `access-control-allow-origin: *`,
  `access-control-allow-methods: GET, POST`, and `x-padding`.
- Invalid method, path, content type, or padding is `400` for that request
  stream; other streams on the QUIC connection remain usable.
- There is no gRPC message framing, `Hunk` payload, or trailer processing.
  `content-type: application/grpc` is a disguise only.
- A client write half-close finishes the H3 request body. The server may still
  write the response; a server half-close finishes the response body.

### Modules and interfaces

Extend `marmo-transport/src/xhttp.rs` with protocol-neutral helpers:

- `validate_request(&Request<B>, &XhttpOptions)`.
- Request URI/referer construction.
- Response header construction.
- Padding generation and validation.

Extend `marmo-transport/src/h3.rs` without changing the Hysteria2 API:

- `H3Client` and `H3ClientConnection` wrap a `QuicConnection` and
  `h3::client` sender.
- `H3Server` and `H3ServerConnection` wrap an `h3::server` connection and
  accept request streams.
- `H3Stream` bridges an h3 request stream to `AsyncRead + AsyncWrite` with
  bounded writes and half-close.
- `H3Error` gains typed XHTTP and stream errors.

Add `marmo/src/inbound/h3.rs` and `marmo/src/outbound/h3.rs` for the instance
wiring. The existing `h3::request` and `h3::serve` functions stay for
Hysteria2.

### Bounds

| Bound | Value |
| --- | --- |
| Path and host | 255 bytes each |
| Request padding accepted | 1–2048 bytes |
| Response padding sent | 100–1000 bytes |
| H3 write chunk | 16 KiB |
| Pending write buffer | 16 KiB |
| QUIC bidi streams per connection | existing 64 |
| QUIC connection per H3 outbound | 1 |
| QUIC endpoint connection cap | existing 4 client / inbound limit |
| H2/H3 request headers | h3/QPACK defaults, bounded by the h3 crate |

Both bodies are streamed into the caller's buffer. No request or response body
is buffered in full. Every loop is bounded by an h3 data chunk, a QUIC stream
limit, or the caller's buffer.

### Limits and metrics

- One QUIC connection counts against `max_connections`.
- Each H3 request stream counts against the stream budget.
- Add H3 stream accepted/closed/rejected counters rather than reusing the H2
  counters. Existing byte, timeout, and task-panic counters remain shared.
- A rejected request stream does not close the QUIC connection; a QUIC
  connection error fails every stream on that connection.

## Alternatives

1. **Bind TCP H2 and UDP H3 on the same address.** This needs a dual-listener
   lifecycle, two ALPN paths, and a shared shutdown policy. It is useful but not
   required for P3-14. Rejected for this item; a separate ADR can add it.
2. **Accept mixed ALPN and choose at accept time.** A mixed inbound would
   silently ignore one transport and make configuration ambiguous. Rejected.
3. **Reuse the existing one-shot H3 adapter.** It discards the response body
   and cannot expose a duplex stream. It would also couple Hysteria2 auth and
   XHTTP framing. Rejected.
4. **Add a second HTTP/3 client or `hyper`.** The `h3` stack is already in the
   tree for Hysteria2. A second implementation duplicates QPACK, flow control,
   and limits. Rejected.
5. **Add XMUX and multi-connection pooling now.** It needs a new reuse policy,
   bounded connection counts, lifetime timers, and a larger interop matrix.
   Recorded as P3-17. Rejected for P3-14.
6. **Implement stream-up or packet-up now.** They are P3-15 and P3-16 and do
   not change the H3 carriage decision. Rejected for P3-14.

## Consequences

Positive:

- VLESS and VMess gain the H3 path without a second QUIC or HTTP/3 stack.
- The H2 XHTTP path, padding rules, and response shape stay unchanged.
- The QUIC endpoint already provides bounded streams, datagrams, ALPN, and
  cancellation.
- H3 multiplexing gives many proxy streams per physical connection without
  adding an XMUX policy.

Negative:

- An H3 inbound is UDP-only. A deployment that wants both H2 and H3 needs two
  inbounds or a future dual-listener design.
- Mixed `h2`/`h3` ALPN lists are rejected, so an Xray configuration that
  advertises both must be split.
- The outbound baseline is one QUIC connection; it does not match Xray's
  XMUX reuse policy until P3-17.
- H3 is sensitive to UDP blocking and middlebox behavior; some networks that
  work with H2 will fail with H3.
- The h3 crate's request-stream API is less mature than `h2`; the adapter and
  interop tests must cover half-close and cancellation explicitly.

Tests and observation:

- Config: h3 accepted only with exact ALPN; mixed lists rejected; H2 behavior
  unchanged; `mux: true` remains rejected.
- H3 adapter: echo, half-close, concurrent streams, large payload, missing and
  oversized padding, wrong method/path/content type, ALPN mismatch, connection
  close, cancellation.
- `marmo` integration: VLESS TCP, UoT, and XUDP; VMess TCP and UDP; concurrent
  proxied connections; large payloads.
- Reference interop against self-hosted Xray 26.11.9 in both directions for
  VLESS TCP, VLESS XUDP, and VMess TCP, with ALPN `h3` and
  `mode: "stream-one"`.
- H3 framing is upstream, so no new decoder fuzz target is needed; path and
  padding boundaries remain covered by unit and property tests.
- Full workspace, MSRV 1.88, clippy, docs, audit, and license review.

Follow-up:

- **P3-17** XHTTP XMUX: bounded `maxConcurrency`, `maxConnections`,
  `cMaxReuseTimes`, `hMaxRequestTimes`, `hMaxReusableSecs`, and
  `hKeepAlivePeriod`, integrated with H2 and H3 outbound connection managers.
  Conditional on a measured reuse or CDN requirement; not a Phase 3 gate item.
- P3-15/P3-16 remain the stream-up and packet-up modes.
- `downloadSettings`, custom headers, and REALITY remain out of scope.

## Approval

- [x] Accept the recommendation (H3 stream-one, exact ALPN `h3`, UDP-only
      inbound, one connection per outbound, XMUX deferred to P3-17).
- [ ] Add dual TCP/UDP binding for XHTTP in P3-14.
- [ ] Allow mixed `h2`/`h3` ALPN in P3-14.
- [ ] Add XMUX or multi-connection pooling in P3-14.
- [ ] Reject the transport.
