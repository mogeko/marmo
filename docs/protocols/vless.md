# VLESS

Source: the VLESS protocol as documented by XTLS/Xray-core and V2Fly
(<https://xtls.github.io/en/config/protocols/vless.html>,
<https://github.com/v2fly/v2ray-core/blob/master/common/protocol/headers.go>),
retrieved 2026-11-19. TLS record details come from RFC 8446. The Rust tree
uses `rustls` for both TLS roles, `ws-net` for WebSocket, and `h2` for HTTP/2
and gRPC framing (ADR-0018, ADR-0021, ADR-0038).

## Implemented

- VLESS outbound and inbound; TCP command `1`, simple UDP command `2`, and
  Xray-compatible XUDP command `3`.
- Outbound transport is TCP, optional TLS 1.3, WebSocket, HTTP/2, or gRPC,
  selected by `transport.network` (ADR-0016, ADR-0038). Inbound transport is
  mandatory TLS 1.3, optionally wrapped by WebSocket, HTTP/2, or gRPC; the
  accepted stream is wrapped before the VLESS header is parsed.
- WebSocket transport uses `path` and `host`, and optionally
  `permessage-deflate` (`compression`) and subprotocols (`subprotocols`).
  HTTP/2 uses a `PUT` stream with `:authority` from `host` and `:path` from
  `path`, and requires ALPN `h2` (defaulted when `tls.alpn` is absent). The
  client sends no `content-type`; the server accepts `PUT` and `POST` and
  ignores the header (ADR-0022). One HTTP/2 connection carries many VLESS
  streams in both directions (ADR-0031): the inbound serves every accepted
  stream, and the outbound pools up to four connections with 64 streams each.
- gRPC uses `POST /{service_name}/Tun` (or `/Tun` when the name is empty) with
  `content-type: application/grpc` and `te: trailers`. Each gRPC message has
  the standard five-byte header and a protobuf `Hunk { bytes data = 1; }`
  payload; the response ends with `grpc-status` trailers. It requires ALPN
  `h2`. An outbound with `transport.multi_mode: true` uses
  `POST /{service_name}/TunMulti` and `MultiHunk { repeated bytes data = 1; }`;
  entries are concatenated into the same byte stream, so this is a batching
  mode for one logical session, not a multiplexer. The inbound accepts both
  methods and selects the parser from the path (ADR-0038, ADR-0053).
- Inbound UUID authentication uses a constant-time comparison, then routes and
  connects to the selected outbound. The empty response header is sent only
  after the outbound connection is established.
- TLS credentials are inline PEM in the configuration (schema version 3):
  inbound `tls.certificate`, `tls.private_key`, and `tls.client_ca`; outbound
  `tls.client_certificate` and `tls.client_private_key`. The leaf certificate
  must match the key. The library never reads credential files (ADR-0023).
- Strict config validation:
  - outbound `server` is required and must be `host:port`;
  - `uuid` is required and accepts `8-4-4-4-12` or 32 hex digits;
  - outbound `tls` is optional; `tls.sni` is required for an IP `server` when
    verification is enabled;
  - inbound `tls.certificate` and `tls.private_key` are required, must be
    non-empty PEM, and are rejected when they look like a file path;
  - outbound `mux` is an optional object with `mode` (`off`, `auto`,
    `protocol`, `transport`) and `udp` (`auto`, `stream`, `xudp`, `mux`).
    An absent object is off; `udp: "xudp"` is VLESS-only; protocol mux and
    xudp cannot be combined;
  - inbound/outbound TLS `handshake_timeout_s` defaults to 10 and must be
    positive;
  - `uuid` and `tls` are rejected on other outbound/inbound protocols;
  - `transport.network` is `tcp`, `ws`, `h2`, or `grpc`; `ws`/`h2`/`grpc`
    reject an invalid path/host, `compression`/`subprotocols` are WS-only, and
    `h2`/`grpc` require TLS with an ALPN list containing `h2`; a configured WS
    ALPN list must contain `http/1.1`. `grpc` requires `path` to remain `/`,
    validates `service_name` as an ASCII path prefix, and accepts
    `multi_mode` (default `false`); `multi_mode` is rejected on every other
    transport.
  - The inbound enforces the configured path but not the configured `host`;
    host checking is outbound-only for now.
- Request header: version `0`, 16-byte UUID, zero addon length, command `1`
  (TCP) or `2` (UDP), big-endian port, address type (`1` IPv4, `2` domain,
  `3` IPv6), address. Command `3` (Mux/XUDP) omits the address on the wire and
  is represented internally as `v1.mux.cool:666`.
- Response header is read lazily: version `0`, addon length, addons. The
  response payload is passed through unchanged.
- Simple UDP uses one fixed destination per stream and
  `[2B length BE][payload]` frames. The outbound sends one request with the
  destination and rejects a different `send_to` destination; the inbound
  creates one outbound `PacketConn` for the request destination and writes
  replies with the same framing.
- The inbound terminates full Mux.Cool: command `3` with the synthetic
  `v1.mux.cool` target carries New/Keep/End/KeepAlive frames for TCP and UDP,
  with multiple session ids and XUDP session `0`. The dispatcher is shared with
  the VMess inbound (ADR-0026).
- The outbound can opt into XUDP with `"udp": "xudp"` inside the `mux` object;
  `xudp` is a single-target subset of Mux.Cool. With `"mode": "protocol"` the
  outbound carries TCP and UDP sessions over a bounded pool of up to four
  physical connections (ADR-0027, ADR-0044); protocol mux and XUDP cannot be
  combined.
- The outbound defaults to simple UoT, which is more interoperable with
  non-Xray servers.
- Zero-length UDP frames are skipped on receive and dropped on send, matching
  the base Xray behavior.
- Request header is written once with `write_all` before any payload.
- TLS:
  - SNI and hostname verification use `tls.sni`, or the server domain name when
    `sni` is absent. The client verifies with the platform verifier.
  - `tls.insecure = true` skips certificate and hostname verification. It is
    accepted only for a literal loopback IP address; validation rejects it for any
    other server.
  - Config secrets are redacted from `Debug` and zeroized on drop.
  - `close_notify` handling belongs to `rustls`; the old
    `allow_truncation_attacks` knob is not exposed in the Rust schema.
- The TLS adapters implement the `AsyncRead + AsyncWrite` stream boundary and
  preserve the underlying endpoints. Both roles live in `marmo-transport`.

### XUDP framing

XUDP is a Mux.Cool subset carried after the VLESS request header:

```text
[2B metadata length][metadata][2B data length][data]
```

Metadata begins with the 2-byte session ID (XUDP uses `0`), a status byte, and
an option byte. New frames (`status=1`) carry a UDP network byte, big-endian
port, address type/address, and an 8-byte GlobalID; Keep frames (`status=2`)
may carry a per-packet address or no destination. The data flag is option bit
`1`. Replies use Keep frames with no destination. This implementation ignores
GlobalID/cone NAT and binds the stream to the first New frame's target.

### Config example

```json
{
  "inbounds": [
    {
      "tag": "vless-in",
      "protocol": "vless",
      "listen": "0.0.0.0:443",
      "uuid": "00112233-4455-6677-8899-aabbccddeeff",
      "tls": {
        "certificate": "server-cert.pem",
        "private_key": "server-key.pem"
      },
      "transport": { "network": "ws", "path": "/vless" }
    }
  ],
  "outbounds": [
    {
      "tag": "proxy",
      "protocol": "vless",
      "server": "example.com:443",
      "uuid": "00112233-4455-6677-8899-aabbccddeeff",
      "tls": { "sni": "cdn.example.com" },
      "transport": { "network": "ws", "path": "/vless", "host": "cdn.example.com" },
      "mux": { "mode": "protocol" }
    }
  ],
  "route": { "final": "proxy" }
}
```

Without a `tls` object the outbound sends VLESS over plain TCP; this is useful
for loopback tests and for deployments that terminate TLS in front of the proxy.
The inbound always requires TLS; plaintext VLESS inbound is not supported.
`"mux": { "mode": "protocol" }` multiplexes TCP and UDP sessions over one
bounded outbound pool; `"mux": { "mode": "off", "udp": "xudp" }` is the older
single-target UDP subset and cannot be combined with protocol mux.

## Limits and known gaps

- Simple UDP and XUDP both support one fixed destination per stream. XUDP
  GlobalID/cone NAT is not implemented; per-packet destination changes are
  rejected. A SOCKS5 UDP association that switches targets will have later
  datagrams rejected by the VLESS outbound.
- XUDP outbound is opt-in (`"udp": "xudp"`); the default remains simple UoT
  for broader interoperability. XUDP uses a synthetic `v1.mux.cool:666`
  request. It is rejected over XHTTP, where only simple UoT is available.
- UDP replies carry no source address; the client reports the bound target (or
  its resolved IP) as the source.
- Empty UDP datagrams are dropped/skipped, so peers cannot rely on preserving
  zero-length datagrams.
- The inbound requires TLS and has no fallback to another protocol on the same
  listener. TLS credentials are loaded at `Instance.init`; there is no hot
  reload.
- TLS handshakes are bounded by `handshake_timeout_s` (default 10 seconds) in
  both directions. A timed-out handshake is canceled and the connection is
  closed.
- No request addons are generated; response addons are skipped. No
  `flow`/XTLS Vision.
- WebSocket/HTTP/2/gRPC/XHTTP are configured only through the VLESS
  `transport` object; there are no arbitrary WS headers, early-data (`?ed=`),
  heartbeat, h2c, gRPC compression, custom metadata, or HTTP/2 WebSocket
  options. gRPC supports gun and `multi_mode` (`TunMulti`/`MultiHunk`)
  framing under ADR-0053. XHTTP supports `auto`, `stream-one`, `stream-up`,
  and `packet-up` over H2 and H3; XMUX is implemented under ADR-0047.
- HTTP/2 transport pooling (non-XHTTP) is fixed at four connections, 64
  streams per connection, and 256 streams in flight. XHTTP H2 uses the XMUX
  policy instead. There is no idle-close timer; a
  connection error fails every stream on that connection, and the next dial
  replaces it. Connection-level flow control can still cause head-of-line
  stalls across streams.
- Without protocol mux the outbound still reuses HTTP/2 and XHTTP
  connections; over TCP/WS it keeps one stream per connection and one
  association per UDP target. `udp: "xudp"` is the single-target UDP subset.
- No custom CA file or pinning is exposed by the root config; verification uses
  the platform bundle. `tls.insecure` is restricted to literal loopback IP addresses.
- TLS state, including read/write keys and `KeyUpdate`, is owned by `rustls`.
- No anti-probing or replay behavior beyond what TLS provides.

## XHTTP

XHTTP (formerly SplitHTTP) is Xray's HTTP-carried transport. Current Xray
releases removed their HTTP/2 transport in favour of XHTTP, so XHTTP is the
compatibility transport for current Xray peers. P3-6 implements `stream-one`
over TLS + HTTP/2 under ADR-0039; P3-14 implements `stream-one` over QUIC/H3
under ADR-0040. `stream-up` is P3-15 under ADR-0041 and `packet-up`
is P3-16 under ADR-0042, both over H2 and H3. `auto` is implemented under
ADR-0054: clients resolve it to `packet-up`, and servers accept all three
modes. XMUX is implemented under ADR-0047, and packet-up POST migration is
implemented under ADR-0055. P3-19 is complete and is not a Phase 3 gate item.

Implemented scope:

- `transport.network = "xhttp"` with `path` and `host`, over TLS.
- ALPN `h2` uses the HTTP/2 path; ALPN exactly `["h3"]` uses the UDP-only QUIC
  path. Mixed `h2`/`h3` lists are rejected.
- `transport.mode` selects `auto` (default), `stream-one`, `stream-up`, or
  `packet-up`. `auto` sends `packet-up` from clients and accepts all three
  modes on servers; an omitted mode means `auto`.
- `transport.xmux` is the outbound-only Xray-compatible reuse policy. It
  accepts `maxConnections`, `maxConcurrency`, `cMaxReuseTimes`,
  `hMaxRequestTimes`, `hMaxReusableSecs`, and `hKeepAlivePeriod` as integers or
  `"from-to"` strings. Missing or all-zero XMUX follows Xray's defaults (three
  connections, 600..900 requests, 1800..3000 seconds, 45/10-second keepalive).
  Marmo caps the policy at 16 connections and 256 sessions; an inbound rejects
  the field. Packet-up POSTs migrate to a bounded migration connection when the
  request or age budget is exhausted (ADR-0055).
- `stream-one`: one HTTP request/response whose bodies carry the VLESS byte
  stream. `stream-up`: an upload `POST /path/{session}` and download
  `GET /path/{session}` paired by session ID. `packet-up`: one download
  `GET /path/{session}` and sequential upload
  `POST /path/{session}/{seq}` requests. An inbound configured for stream-up
  also accepts stream-one; packet-up accepts only packet-up. An `auto` inbound
  accepts all three and claims one upload kind per session ID; a download may
  arrive before the upload and a kind conflict closes the session. A packet-up
  session keeps its GET on the original connection and moves POSTs to a
  migration connection after the request budget or age limit; the total is
  bounded by `maxConnections + maxMigrations`.
- The server bounds unfinished sessions to 128 per inbound, expires unpaired
  sessions after 30 seconds, and writes POST keep-alive padding every 20–80
  seconds. An `auto` inbound uses one table for the total bound, not 128 per
  kind. Packet-up buffers at most 30 POSTs and 8 MiB per session and rejects
  duplicate or oversized sequences.
- The client sends `content-type: application/grpc` on upload POST and a
  `Referer` with an `x_padding` value; the server validates both and answers
  with the SSE/CORS response headers plus `x-padding`. See ADR-0039,
  ADR-0040, ADR-0041, and ADR-0042 for the exact ranges.
- `path` is normalized to end with `/`; the server accepts the configured path
  with or without that trailing slash. A query is sent by the client and
  ignored when matching on the server.
- Request padding is bounded to 1–2048 bytes; generated padding is 100–1000
  bytes. No request or response body is buffered in full.
- Do not select protocol mux over XHTTP; Xray does not accept Mux.Cool over
  XHTTP, and configuration rejects `mode: "protocol"` and `udp: "xudp"` there.
- H3 uses the bounded `SessionPool`; XMUX (ADR-0047) defaults to three
  connections and caps the policy at 16, with 64 sessions per connection.
  `auto` follows the same H2/H3 resolution (ADR-0054).
- No h2c, `downloadSettings`, or custom headers. Packet-up POST migration is
  implemented under ADR-0055.
- Clean-room from the public Xray XHTTP description. Sources: Xray discussion
  4113 (2024-12-05), the Xray XHTTP documentation page, and Xray 26.11.9
  behavior. Reference results are in [`interop.md`](interop.md).

## Tests

- Unit: UUID parsing, request-header encoding for IPv4/domain/IPv6, tiny-buffer
  rejection.
- Integration: SOCKS5 CONNECT -> VLESS over plain TCP -> mock VLESS server ->
  echoed payload, with the mock server validating UUID, command, port, and
  address.
- Integration: a TLS VLESS outbound against a listener that closes immediately;
  the handshake failure is reported as a SOCKS5 failure reply.
- Integration: client and server TLS handshakes against peers that never send
  TLS records, asserting `TimedOut` with a short test timeout.
- Integration: TLS client -> VLESS inbound over `rustls` -> direct TCP echo,
  including inline PEM credentials and response-header order.
- Integration: SOCKS5 UDP ASSOCIATE -> VLESS UDP outbound (simple and XUDP) ->
  TLS -> VLESS UDP inbound (command `2` and XUDP command `3`) -> direct UDP
  echo.
- Integration: raw VLESS Mux connection carrying a TCP session and a UDP
  session on one physical stream, with End frames.
- Integration: four VLESS streams on one HTTP/2 connection; the inbound reports
  one accepted TCP connection and four accepted streams.
- Integration: the HTTP/2 stream budget rejects a second stream when
  `max_connections` is one, without closing the TCP connection.
- Integration: four SOCKS5 clients through a VLESS HTTP/2 outbound share one
  accepted TCP connection at the HTTP/2 peer.
- Integration: `"mux": { "mode": "protocol" }` over HTTP/2 keeps one accepted
  TCP connection while the mux pool opens its physical streams.
- Reference interop: an Xray 26.11.9 client with mux enabled against the VLESS
  inbound (TCP and UDP, TLS with a pinned test certificate), and the VLESS
  outbound with protocol mux against an Xray VLESS inbound (TCP and UDP).
- Unit: XUDP New/Keep frame roundtrip and address encoding.
- Local interop with Xray-core 26.11.9: TCP in both directions; UDP/XUDP in
  both directions.
- Local-only interop: the TLS adapter and VLESS-over-TLS request/response were
  checked against a Python/OpenSSL TLS echo and VLESS mock. The harness is not
  committed.
- Golden VLESS request/Mux/UoT fixtures live in
  `crates/marmo-proto/tests/fixtures/vless/`; synthetic VLESS inputs live in
  `fuzz/corpus/vless/`. Differential results are in
  [`interop.md`](interop.md).
- Fuzz targets: `vless` for request/UoT framing and `vmess` for chunk and
  Mux.Cool metadata; the bounded corpus smoke runs in the `Fuzz` workflow. See
  `docs/security/audit.md`.
- Reference interop: TCP/WS/H2 and UDP/XUDP were checked locally against
  Xray-core and V2Ray; the ignored harnesses are
  `crates/marmo/tests/interop/vless.rs` (Xray) and
  `crates/marmo/tests/interop/v2ray.rs` (V2Ray HTTP/2).
- Standalone example: `crates/marmo/examples/vless.rs` runs a TLS server over
  TCP, WebSocket, or HTTP/2 and a SOCKS5 client with simple UoT, XUDP, or
  `mux` pooling.
