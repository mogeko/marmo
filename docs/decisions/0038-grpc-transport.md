# ADR-0038: gRPC transport over HTTP/2

- Status: Accepted (2026-12-02)
- Date: 2026-12-02
- Deciders: @mogeko
- Related: ADR-0004, ADR-0009, ADR-0016, ADR-0018, ADR-0022, ADR-0031

## Context

P3-5 adds the gRPC transport used by VLESS and VMess. Reference
implementations carry it as an HTTP/2 bidirectional stream:

- the client opens `POST /{serviceName}/Tun` with
  `content-type: application/grpc` and `te: trailers`;
- each direction is a sequence of gRPC messages, each with a one-byte
  compression flag, a four-byte big-endian length, and the payload;
- the server answers `200` with `content-type: application/grpc` and ends the
  stream with trailers containing `grpc-status`.

Xray also has a `TunMulti` method selected by `multiMode: true`, which carries
many proxied connections over one gRPC stream. The default is gun mode
(`Tun`), one proxied connection per HTTP/2 stream.

`marmo-transport` already owns HTTP/2 framing, HPACK, flow control, bounded
multiplexing, and trailers; `marmo` owns the `H2Pool` and stream budget used by
VLESS/VMess. Adding a complete gRPC RPC framework would duplicate that stack
and bring protobuf, code generation, and a service/codec layer that this
library does not need: the transport is an opaque byte stream.

The decision prevents two concrete failures: claiming gRPC interop while only
marmo-to-marmo works, and pulling in a second HTTP/2 implementation with its
own limits and dependency surface.

## Decision (recommended)

Implement gRPC as an in-tree framing layer on the existing `h2` adapter. Do not
add `tonic`, `prost`, or another gRPC stack.

### Scope

- VLESS and VMess over gRPC, gun mode only.
- `POST /{serviceName}/Tun`; an empty `serviceName` becomes `/Tun`.
- TLS is required; ALPN is `h2`.
- HTTP/2 connection multiplexing and outbound pooling are reused from
  ADR-0031.
- `TunMulti` / `multiMode` is deferred to roadmap **P3-13**, scheduled after
  the P3-5 gun-mode baseline and reference interop are recorded. It is not a
  Phase 3 gate item, and Phase 4 does not depend on it.
- h2c (plaintext HTTP/2), gRPC compression, custom metadata, protobuf service
  definitions, health checking, and keepalive options are out of scope.

### Configuration

Add `grpc` to `StreamNetwork` (`transport.network`) and an optional
`service_name` to the transport object:

```json
"transport": {
  "network": "grpc",
  "service_name": "mygrpc",
  "host": "cdn.example.com"
}
```

Rules:

- `service_name` defaults to the empty string. The request path is
  `/{service_name}/Tun`, or `/Tun` when empty.
- `service_name` is at most 255 bytes, at most 8 segments of at most 64 bytes,
  with ASCII unreserved characters (`A-Za-z0-9-._~`) and `/` separators. Empty
  segments, `.`/`..`, control characters, and percent-encoding are rejected.
- `path` must remain the default `/` in gRPC mode. The method path is derived
  from `service_name`; a configured `path` is rejected instead of silently
  ignored.
- `host` is the HTTP/2 `:authority`, with the same fallback as h2: explicit
  `host`, then `tls.sni`, then the server domain, then the formatted IP.
- `compression`, `subprotocols`, and `origins` are rejected.
- The inbound and outbound both require TLS. An explicit `tls.alpn` must
  contain `h2`; an explicit `tls.required_alpn` must be `h2`.

### Wire behavior

Client request:

```text
:method: POST
:path: /{service_name}/Tun
:authority: <transport host>
content-type: application/grpc
te: trailers
```

Server response:

```text
:status: 200
content-type: application/grpc
```

- The server validates method `POST`, the exact method path, and a
  `content-type` beginning with `application/grpc`. It does not require `te`.
- Each message frame is `compressed flag u8 | length u32 big-endian | payload`.
  Only compressed flag `0` is accepted.
- The server sends `grpc-status: 0` trailers on a clean half-close. The client
  rejects a non-zero status. A missing `grpc-status` is treated as success so a
  trailer-stripping intermediary does not turn a clean tunnel into an error.
- A client write half-close sends an empty DATA frame with `END_STREAM`. The
  server can still write after reading EOF. A server write half-close sends
  trailers with `END_STREAM`.

### Modules and interfaces

Add `marmo-transport/src/grpc.rs`:

- `GrpcOptions` holds the service name.
- `GrpcError` is the typed error enum.
- `GrpcStream` wraps a `BoxStream` and implements `AsyncRead` and `AsyncWrite`.
- `GrpcRole` is `Client` or `Server`; the client validates response trailers,
  the server emits them.

Extend the HTTP/2 adapter instead of creating a second connection type:

- `H2Mode` is `Tunnel` or `Grpc(GrpcOptions)`.
- `H2ClientOptions` and `H2ServerOptions` gain a mode. `H2ClientConnection`
  opens the gRPC request; `H2Server` validates it.
- `H2Stream` gains a shutdown mode: ordinary DATA close, or gRPC trailers on
  the server side. On read EOF it polls trailers before reporting EOF when the
  mode expects them.
- `H2ClientConnection::open_stream` and the inbound accept path still return
  `BoxStream`, now carrying the gRPC framing. VLESS and VMess handlers do not
  change.
- The outbound `H2Pool` (four connections, 16 streams each, 64 in flight) and
  the inbound stream budget are reused unchanged.

### Bounds

| Bound | Value |
| --- | --- |
| gRPC message | 4 MiB |
| Write chunk | 16 KiB |
| Pending write buffer | 16 KiB |
| Service name | 255 bytes, 8 segments, 64 bytes each |
| HTTP/2 frame / header list / streams | existing 16 KiB / 8 KiB / 16 |
| Outbound pool | existing 4 connections / 16 streams / 64 in flight |

Reads stream a payload into the caller's buffer; the full message is never
allocated. A declared length above 4 MiB is rejected before reading the
payload. The frame parser has no recursion and every loop is bounded by the
message length or the caller's buffer.

## Alternatives

1. **Use `tonic`.** It provides a full client/server RPC stack, but this
   transport is one opaque bidirectional byte stream. It would add `prost`,
   `tower`, code generation, and a service/codec layer, and duplicate the HTTP/2
   behavior already owned by `h2`. Rejected.
2. **Add a separate gRPC connection and pool type.** Cleaner naming, but
   duplicates the h2 handshake, stream budget, pool slots, and inbound accept
   loop. A mode on the existing adapter is smaller and keeps one path. Rejected.
3. **Use `path` as the full method path instead of `service_name`.** Workable
   and would avoid a schema field, but less compatible with the reference
   `serviceName` setting and easier to confuse with the h2 tunnel path. The
   `service_name` field is explicit and validates one path segment set.
   Rejected.
4. **Implement `TunMulti` now.** It needs its own hunk multiplexing, stream
   identifiers, and a second interop matrix. Gun mode is the reference default
   and is enough for the P3-5 exit criteria. Deferred to P3-13.
5. **Support h2c.** Plaintext HTTP/2 would add another deployment mode and
   conflict with the h2 transport's TLS requirement. Rejected for P3-5.
6. **Per-protocol gRPC dial functions.** Multiplies protocol/transport
   combinations and bypasses ADR-0004. Rejected.

## Consequences

Positive:

- VLESS and VMess gain gRPC without changing their handlers, mux path, or UDP
  framing.
- No new dependency and no second HTTP/2 implementation.
- The outbound pool, inbound stream budget, cancellation, and metrics are
  shared with h2.
- Gun mode matches the reference default, so common Xray/V2Ray configurations
  interoperate.

Negative:

- `H2ClientOptions` and `H2ServerOptions` gain a public field. This is a
  breaking change for external struct literals in the 0.0.x series.
- Only gun mode lands in P3-5; a peer configured with `multiMode: true` cannot
  connect until P3-13.
- Messages larger than 4 MiB are rejected. This matches common gRPC receive
  defaults but is a documented ceiling.
- Missing `grpc-status` is accepted. A broken peer can end the stream without
  an explicit success signal; the tunnel remains data-integrity protected by
  TLS and HTTP/2.
- Half-close and trailers are subtle. A peer that treats client `END_STREAM`
  as a full close may lose the reply; the interop matrix must measure this
  rather than assume it.

Tests and observation:

- Frame parser/encoder: split and coalesced headers, zero-length messages,
  truncated headers and payloads, length above 4 MiB, compressed flag set.
- Trailers: `grpc-status: 0`, non-zero status, missing trailers, malformed
  status.
- HTTP/2 loopback: gRPC echo, concurrent streams, wrong method/path/content
  type, one reset stream leaving the connection usable, half-close in both
  directions.
- `marmo` integration: VLESS TCP, UoT, XUDP, and `mux: true` over gRPC; VMess
  TCP, UDP, and `mux: true` over gRPC; a payload large enough to cross many
  gRPC messages.
- Config validation: missing TLS, ALPN without `h2`, non-default `path`,
  invalid service name, and ws-only fields on gRPC.
- Reference interop against self-hosted Xray/V2Ray in both directions, with
  empty and non-empty `serviceName`.
- Fuzz the gRPC frame decoder, or record why a property test is sufficient.
- Full workspace, MSRV 1.88, clippy, docs, audit, copyleft, and license review.

Follow-up:

- **P3-13** gRPC multi-mode: `multiMode: true`, `TunMulti`, bounded hunk
  framing, stream identifiers, and Xray interop. It follows the P3-5 baseline
  and reference interop, but is not a Phase 3 gate item.
- h2c, gRPC compression, custom metadata, and keepalive settings only if an
  embedder requirement or reference interop gap makes them necessary.

## Amendment (2026-12-02): reference Hunk payload and lazy response head

Implementation against Xray 26.11.9 found two wire details that the original
decision did not name:

- The gRPC service carries protobuf `Hunk { bytes data = 1; }` messages, not a
  raw payload. The bytes inside each gRPC message are
  `0x0a | varint length | data`. Only field 1 is accepted; a message with
  trailing or unknown fields is rejected. `MultiHunk` (repeated `data`) belongs
  to P3-13.
- gRPC servers send response headers lazily. The client returns the stream
  before the response head and validates `200` and `content-type` on the first
  read; awaiting the head before returning deadlocks the request direction.

These are clarifications of the same decision, not new scope. The 4 MiB cap
still applies to the gRPC message, and the `Hunk` data length must fit inside
it.

## Approval

- [x] Accept the recommendation (in-tree framing over `h2`, no `tonic`,
      `service_name`, TLS + `h2`, gun mode, P3-13 `TunMulti` follow-up).
- [ ] Use `path` as the full method path instead of `service_name`.
- [ ] Require `TunMulti` in P3-5 instead of deferring it.
- [ ] Use `tonic` despite the extra dependency surface.
- [ ] Reject the transport.
