# ADR-0053: gRPC multi-mode framing (TunMulti)

- Status: Accepted (2026-12-13)
- Date: 2026-12-13
- Deciders: @mogeko
- Related: ADR-0004, ADR-0016, ADR-0031, ADR-0038, ADR-0043, ADR-0045

## Context

P3-13 is the gRPC `TunMulti` follow-up deferred by ADR-0038. The current
roadmap and ADR-0038 describe it as carrying many proxied connections over one
gRPC stream and require "stream identifiers". That description does not match
the reference implementation.

Xray 26.11.9 (`v26.11.9`, commit `676eaf6`) defines two bidirectional
streaming methods in
[`stream.proto`](https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/grpc/encoding/stream.proto):

```protobuf
message Hunk {
  bytes data = 1;
}

message MultiHunk {
  repeated bytes data = 1;
}

service GRPCService {
  rpc Tun (stream Hunk) returns (stream Hunk);
  rpc TunMulti (stream MultiHunk) returns (stream MultiHunk);
}
```

The client selects the method in
[`dial.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/grpc/dial.go):
`multi_mode` chooses `TunMultiCustomName` and `NewMultiHunkConn`; otherwise it
chooses `TunCustomName` and `NewHunkConn`. Both wrap exactly one gRPC stream as
one `net.Conn`.

[`multiconn.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/grpc/encoding/multiconn.go)
shows what "multi" actually means: `WriteMultiBuffer` appends every buffer in
one `buf.MultiBuffer` to `MultiHunk.Data`, and `ReadMultiBuffer` flattens the
entries back into a byte stream. There is no stream identifier, no per-stream
table, and no multiplexing. `MultiHunk` is a batch encoding for one logical
connection; `Tun` and `TunMulti` remain one connection per gRPC stream.

A loopback probe against the installed Xray 26.11.9 with a 100 KB VLESS stream
observed:

| Mode | Request path | gRPC messages | Entries per message |
| --- | --- | --- | --- |
| gun | `POST /svc/Tun` | 14 | 1 |
| multi | `POST /svc/TunMulti` | 5 | 1, 1, 2, 4, 6 |

The entries were 8 KiB buffers. This confirms that multi mode batches writes
and does not multiplex connections.

The current adapter only implements gun mode:

- `GrpcOptions` carries only the service name and always derives `/Tun`.
- `GrpcStream` accepts exactly one protobuf field 1 and rejects trailing bytes
  as `Protocol("trailing bytes after the hunk data field")`.
- The HTTP/2 server validates only `GrpcOptions::method_path()`, so a
  `/TunMulti` request is rejected with `400`.
- `StreamTransport` has `service_name` but no `multi_mode`.

ADR-0043's connection model already covers this case. gRPC, including multi
mode, is a transport carrier: one HTTP/2 stream carries one logical session,
and reuse stays in `SessionPool<H2Connection>`. P3-13 must not add a protocol
carrier, a second pool, or a per-stream session table.

Constraints: no new dependency, the 4 MiB gRPC message cap applies, untrusted
bytes must stay bounded and allocation-free on the packet path, and Xray labels
`multiMode` as BETA. The configuration schema is revision 3 (ADR-0045).

## Decision (recommended)

Implement Xray-compatible `TunMulti` as a second gRPC framing mode inside the
existing HTTP/2 transport. Do not implement a new multiplexing layer.

### Client and server behavior

- Outbound `transport.multi_mode: true` selects `POST /{service}/TunMulti`
  with `MultiHunk`. The default `false` keeps `POST /{service}/Tun` with
  `Hunk`. An empty service name keeps `/Tun` and `/TunMulti`.
- The inbound accepts both `/{service}/Tun` and `/{service}/TunMulti` on the
  same HTTP/2 connection, matching
  [`hub.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/grpc/hub.go),
  which registers both methods. The request path selects the parser.
- An inbound `multi_mode` value is accepted but ignored; Xray documents
  `multiMode` as an outbound option and always accepts both methods.
- Method, path, `content-type`, TLS + `h2`, trailers, half-close, and the 4 MiB
  message cap are unchanged from ADR-0038.

### `MultiHunk` encoding

- `MultiHunk` is `repeated bytes data = 1`. Each entry is a separate
  length-delimited field 1; entries are concatenated in order into the same
  byte stream. There is no stream identifier and no entry framing beyond the
  protobuf field.
- An empty message and zero-length entries are skipped. They do not close the
  stream and do not produce a zero-byte read loop.
- Unknown fields and trailing non-field bytes are rejected, matching gun mode's
  strict validation. A future Xray field requires a new ADR or an explicit
  amendment rather than silent acceptance.
- The writer emits one `data` entry per gRPC message in the first
  implementation. Xray accepts this form. Batched writes are a performance
  optimization, not an interop requirement, and are out of scope for P3-13.

### Bounds

- Keep `MAX_MESSAGE_SIZE = 4 MiB` per gRPC message.
- Add `MAX_HUNKS_PER_MESSAGE = 1024`. A message with more entries returns a
  typed `GrpcError` before the parser continues.
- Each entry length must fit the remaining message bytes; no entry is read past
  the declared message. The decoder remains streaming and never allocates the
  whole message.
- The `MultiHunk` state machine adds one counter per message and no per-stream
  table.

### Placement and API

- `marmo-transport` owns the framing:
  - add `HunkMode { Gun, Multi }`;
  - `GrpcOptions` gains `with_multi`/`multi()` and derives `/Tun` or
    `/TunMulti`;
  - `GrpcStream` takes the mode and allows repeated field 1 only in `Multi`;
  - `H2Server` matches both method paths and records the mode in the accepted
    request so the stream is wrapped with the right parser.
- `marmo` owns configuration:
  - add `StreamTransport.multi_mode: bool`, default `false`;
  - validation allows it only for `grpc`, rejects `true` for tcp/ws/h2/xhttp,
    and passes it to `GrpcOptions` inbound and outbound;
  - `SessionPool<H2Connection>`, `MuxCapability`, `mux.mode`, admission, and
    metrics do not change.
- Public Rust API: adding `GrpcOptions::with_multi` and a non-exhaustive
  `GrpcError` variant is additive. `GrpcStream::new` stays crate-private. No
  public struct field is added to `H2ClientOptions` or `H2ServerOptions`.

### Configuration

```json
{
  "transport": {
    "network": "grpc",
    "service_name": "svc",
    "multi_mode": true
  }
}
```

- `multi_mode` defaults to `false`; omitted documents keep gun mode.
- `true` is valid only for `grpc`.
- The schema revision stays `3`: the field is optional and has a compatible
  default, following the precedent of `service_name` in ADR-0038.
- `multi_mode` is independent of `mux.mode`. `mux.mode = "protocol"` may still
  nest Mux.Cool over one gRPC stream; the `MultiHunk` batching applies to that
  stream's bytes.

## Alternatives

1. **Implement the roadmap's stream-ID multiplexer.** Rejected: Xray has no
   such wire format, so the result would not interoperate, and it would require
   a new protocol and stream table with no reference peer.
2. **Model `TunMulti` as a protocol carrier.** Rejected: one gRPC stream still
   carries one logical session, so there is nothing to pool or select. Adding
   `SessionConnection`, a pool, or a session table would duplicate Mux.Cool and
   contradict ADR-0043.
3. **Implement only the client or only the server side.** Rejected: drop-in
   compatibility requires both directions, and Xray users can enable either
   side.
4. **Accept `Hunk` and `MultiHunk` interchangeably on both paths.** Rejected:
   the path is the framing signal in the reference implementation; accepting
   both hides misconfiguration and weakens validation.
5. **Bump the schema revision to 4.** Rejected: the field is optional with a
   compatible default; ADR-0038 added `service_name` without a revision bump.
6. **Implement batched writes in P3-13.** Deferred: one entry per message is
   wire-compatible, and marmo's relay currently issues single-buffer writes.
   Batch writes only after a measured need and a separate decision.
7. **Skip unknown protobuf fields in multi mode.** Rejected for consistency
   with gun mode. If Xray extends `MultiHunk`, revisit this explicitly.

## Consequences

Positive:

- Xray `multiMode` clients and servers interoperate in both directions, closing
  P3-13 at the wire level.
- No new pool, carrier, session table, or admission rule; the change stays
  inside `marmo-transport` framing and `marmo` configuration.
- The parser remains bounded and streaming; one counter bounds entry count.
- Gun mode is untouched and its existing tests remain the regression baseline.

Negative:

- Outbound `multi_mode` does not batch marmo's own writes, so it may not
  deliver Xray's performance benefit. It exists for compatibility and for
  interop with a peer that selects `TunMulti`.
- Xray marks `multiMode` as BETA; cross-version compatibility is not guaranteed
  and the interop matrix pins 26.11.9.
- The inbound accepts two method paths, slightly widening the request surface.
- Strict rejection of unknown fields could require a future relief if Xray
  extends `MultiHunk`.
- `GrpcError` gains a variant; downstream exhaustive matches outside the crate
  are already prevented by `#[non_exhaustive]`.

Tests and observation:

- Unit: one entry, several entries, empty message, zero-length entry, truncated
  length, length beyond the message, more than `MAX_HUNKS_PER_MESSAGE`,
  unknown field, and gun mode rejecting a multi-entry message.
- Property tests: arbitrary payloads round-trip in both modes; arbitrary input
  does not panic.
- HTTP/2 loopback: both paths, wrong path/method/content type, one bad stream
  leaving the connection usable, trailers, half-close.
- Interop with Xray 26.11.9: marmo inbound + Xray client `multiMode: true`, and
  marmo outbound `multi_mode: true` + Xray server; VLESS and VMess; a 100 KB
  payload that crosses several `MultiHunk` messages; Mux.Cool over gRPC multi;
  one UDP/UoT path.
- Config: default false, grpc true accepted, other networks rejected, inbound
  value ignored without changing behavior.
- Fuzz or property coverage for the extended decoder, recorded in the security
  audit.
- Docs: reconcile `docs/architecture.md` §8.3 and §12, `docs/protocols/vless.md`,
  `docs/protocols/vmess.md`, `docs/protocols/interop.md`, the roadmap P3-13
  entry, and `docs/security/audit.md` after acceptance.

## Approval

- [x] Accept the recommendation (Xray-compatible `TunMulti` framing, both paths
      accepted, `multi_mode` outbound only, schema revision 3).
- [ ] Accept but bump the schema revision to 4.
- [ ] Accept but reject `multi_mode` on inbounds instead of ignoring it.
- [ ] Accept but implement batched writes in P3-13.
- [ ] Choose an alternative: ...
