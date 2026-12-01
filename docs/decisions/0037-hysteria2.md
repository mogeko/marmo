# ADR-0037: Hysteria2 inbound and outbound

- Status: Accepted (2026-12-01)
- Date: 2026-12-01
- Deciders: @mogeko
- Related: ADR-0004, ADR-0009, ADR-0015, ADR-0018, ADR-0035, ADR-0036

## Context

P3-1 through P3-3 delivered the bounded QUIC endpoint, the TUIC v5 protocol,
and a UDP-only QUIC listener. P3-4 adds Hysteria2.

The Hysteria2 specification is
[`HyNetworks/hysteria/PROTOCOL.md`](https://github.com/HyNetworks/hysteria/blob/master/PROTOCOL.md)
("Hysteria 2.0.0", internally called protocol v4). It is built on QUIC with the
unreliable datagram extension and has three properties that differ from TUIC:

1. **HTTP/3 authentication.** The client sends an HTTP/3 `POST /auth` request
   with `Hysteria-Auth`, `Hysteria-CC-RX`, and `Hysteria-Padding`; the server
   answers `233 HyOK`, `Hysteria-UDP`, `Hysteria-CC-RX`, and padding. The
   server must look like an HTTP/3 web server to unauthenticated probes.
2. **TCP request/response.** A TCP relay opens one bidirectional stream and
   sends `[varint 0x401][varint address length][address string][varint padding
   length][padding]`; the server answers with an OK/Error `TCPResponse`.
3. **Datagram UDP.** UDP uses QUIC datagrams with a 32-bit session ID, packet
   ID, fragment count/id, address string, and payload. There is no protocol
   close frame; sessions expire by inactivity.

The protocol also defines Brutal congestion control, based on a configured
bandwidth rather than loss, and an optional Salamander packet obfuscation
layer. The current `marmo-transport` QUIC adapter exposes CUBIC, NewReno, and
BBR through `quinn`, but no HTTP/3 and no Brutal controller. `quinn` 0.11 has
no connection-level congestion-controller replacement after the handshake, so
the Hysteria `Hysteria-CC-RX` exchange only affects a controller that reads a
shared rate.

## Decision (recommended)

Implement Hysteria2 core protocol in P3-4. Keep optional extensions explicit.

### Scope

- Hysteria2 only; Hysteria1 is not planned.
- TCP and UDP relay.
- HTTP/3 authentication with an inline static-string masquerade and a 404
  fallback for unauthenticated requests. File and reverse-proxy masquerade,
  ACLs, sniffing, and port hopping are embedder or later work, not P3-4.
- Salamander obfuscation, multi-user authentication, exact quic-go Brutal
  pacing parity, and an injected masquerade provider are follow-ups (P3-9
  through P3-12).
- No Hysteria2 client bandwidth auto-tuning beyond the protocol headers.

### HTTP/3 authentication

Add a small HTTP/3 adapter in `marmo-transport/src/h3.rs` using `h3` 0.0.8 and
`h3-quinn` 0.0.10 (both MIT, hyperium). It exposes only the handshake shape
Hysteria needs:

- client: one `POST https://hysteria/auth` request with the Hysteria headers,
  read the response head, then release the HTTP/3 driver while keeping the
  underlying `quinn::Connection`;
- server: accept one request, validate it, send `233 HyOK`; on failure send
  the configured static masquerade response (default `404`), then release the
  HTTP/3 driver and hand the same QUIC connection to the proxy.

The handoff is the main technical risk. A bounded spike must prove that
dropping the `h3` connection object does not close the QUIC connection and that
subsequent client-initiated bidirectional streams are visible to the proxy
accept loop. If it cannot be proven, the alternative is a small HTTP/3
auth-only implementation, recorded in a superseding ADR before implementation.

ALPN is `h3`. The adapter bounds field-section size, reads only the configured
auth path, and rejects duplicate or oversized headers.

### Configuration

One auth credential per inbound in P3-4; multi-user is P3-11.

Inbound:

```json
{
  "tag": "hy2-in",
  "protocol": "hysteria2",
  "listen": "0.0.0.0:443",
  "password": "…",
  "congestion": "bbr",
  "udp": true,
  "masquerade": {
    "type": "string",
    "content": "hello world",
    "status_code": 200,
    "headers": { "content-type": "text/plain" }
  },
  "tls": {
    "certificate": "…",
    "private_key": "…",
    "alpn": ["h3"]
  }
}
```

Outbound:

```json
{
  "tag": "hy2-out",
  "protocol": "hysteria2",
  "server": "proxy.example:443",
  "password": "…",
  "congestion": "bbr",
  "bandwidth": { "up_bps": 0, "down_bps": 0 },
  "tls": { "sni": "proxy.example", "alpn": ["h3"] }
}
```

Rules:

- `tls` is required; `tls.alpn` defaults to `["h3"]` and may contain at most
  8 names.
- `password` is the Hysteria auth string, held as `SecretString`. It is sent
  only in the HTTP/3 `Hysteria-Auth` header over TLS.
- `congestion` is `bbr` (default), `cubic`, `new_reno`, or `brutal`.
  `brutal` requires a positive `bandwidth` rate.
- `bandwidth.up_bps` and `bandwidth.down_bps` are bytes per second; `0` means
  unknown/unlimited as defined by the protocol. The client sends `down_bps` as
  `Hysteria-CC-RX`; the server advertises `up_bps` (or `auto`/`0`).
- `udp` defaults to `true`; disabling it makes the server answer UDP=false and
  silently discard UDP messages.
- `masquerade` is optional and applies to non-authenticated HTTP/3 requests.
  P3-4 accepts only `type: "string"`: inline `content` (maximum 64 KiB),
  `status_code` (100–599), and up to 16 `headers` (name at most 64 bytes,
  value at most 1024 bytes). When absent, the response is `404`. `file` and
  `proxy` are rejected; the injected provider is P3-12.
- No `transport` object: Hysteria2 is not a `Layer` composition.
- No `zero_rtt` field; 0-RTT remains disabled.

### TCP relay

- Client: open a bidirectional stream, encode `0x401` as a QUIC varint, the
  target address as UTF-8 `host:port`, and bounded random padding. Read the
  `TCPResponse` status; only status `0x00` returns a relay stream.
- Server: read the request under the handshake deadline, route the target,
  dial it, send `0x00` and padding, then relay with the normal half-close and
  idle deadlines.
- Address and padding are bounded: address `<= 259` bytes, padding
  `<= 1024` bytes, response message `<= 1024` bytes.

### UDP relay

Datagram:

```text
Session ID u32 | Packet ID u16 | Fragment ID u8 | Fragment Count u8 |
Address length varint | Address string | Payload
```

- Session IDs are allocated per client connection; the server table is capped
  at 128 sessions.
- Fragment count is capped at 64; reassembly is capped at 64 KiB, 64 incomplete
  packets per connection, and a 5 s timeout. Non-fragmented packets use count
  `1`.
- The first packet for a session selects the outbound tag; later packets that
  select another tag are dropped. Address parsing uses the same endpoint and
  domain canonicalization as other protocols.
- An authenticated `Action::Direct` session uses the same bounded full-cone
  direct socket as TUIC; routed outbounds keep their own source filtering.
- `udp: false` discards UDP after authentication.
- Server sessions expire on the instance idle timeout and have no explicit
  close frame.

### Congestion and Brutal

Use the existing `QuicCongestion` selector for BBR, CUBIC, and NewReno.

Add a fixed-rate controller in `marmo-transport/src/quic/brutal.rs`:

- a shared `Arc<AtomicU64>` rate in bytes per second;
- `Controller::window` computes `rate * SRTT`, clamped to at least one MTU and
  a fixed maximum;
- loss events do not reduce the window;
- `QuicConnection` keeps the shared rate handle and exposes
  `set_bandwidth(rate_bps)` for the post-auth `Hysteria-CC-RX` update.

`quinn` uses the controller window for its own pacer, so this approximates
Brutal's fixed-rate behavior but does not reproduce quic-go's separate pacer
and loss-compensation algorithm byte-for-byte. Exact pacing parity is P3-9.

If the client or server sends a bandwidth of `0`/`auto`, fall back to the
configured BBR/CUBIC/NewReno controller instead of Brutal.

### Listener and connection lifecycle

- Hysteria2 is a UDP-only QUIC inbound and reuses the `BoundListener::Quic`
  path from ADR-0036. `BoundAddr.network` is `Udp`.
- One QUIC connection counts against `max_connections`; each TCP stream and
  UDP session is additionally bounded.
- A connection is not a proxy connection until HTTP/3 authentication succeeds.
  Pre-auth streams and datagrams are refused or dropped; no relay task is
  started.
- The HTTP/3 auth exchange runs under `tls.handshake_timeout_s`; the auth path
  is `/auth`. A failed auth or any other HTTP/3 request receives the static
  masquerade response, or `404` when none is configured.
- After authentication the HTTP/3 driver is released; the proxy accept loop
  owns the QUIC connection.
- Shutdown closes the endpoint, cancels connection tasks, and waits a bounded
  grace.

### Client lifecycle

- One QUIC connection per outbound node, as in TUIC P3-3; connection pooling is
  P3-8 and applies to both protocols.
- HTTP/3 auth is performed once per connection. A dead connection is replaced
  on the next TCP or UDP operation; one retry is allowed.
- `connect` opens the TCP stream and returns the relay only after `TCPResponse`
  status OK.
- `connect_datagram` allocates a session ID and returns a `Datagram`
  implementation backed by the connection's UDP dispatcher.
- There is no heartbeat command; QUIC idle timeout and the instance idle limits
  govern liveness.

### Bounds and metrics

| Bound | Value |
| --- | --- |
| TCP address / padding | 259 / 1024 bytes |
| TCP response message / padding | 1024 / 1024 bytes |
| UDP sessions per connection | 128 |
| UDP fragments per packet | 64 |
| Reassembled UDP payload | 64 KiB |
| Incomplete reassemblies | 64 |
| Reassembly timeout | 5 s |
| Queued UDP packets per session | 16 |
| Logical stream budget | 64 bidirectional streams per connection, instance budget |

Add Hysteria2 stream and UDP-session counters analogous to TUIC. Physical
connection counters reuse the existing events.

## Alternatives

1. **Use the Hysteria Go/Rust implementation as a dependency.** Rejected:
   clean-room policy, CGO/Go runtime, and the library would no longer own the
   protocol.
2. **Skip HTTP/3 and use a private QUIC auth frame.** Rejected: reference
   clients would not interoperate and the server would not look like HTTP/3.
3. **Implement full HTTP/3 masquerade inside the library.** Rejected: file
   serving, reverse proxying, and site policy belong to the embedder. A static
   inline string plus a 404 default is protocol-compliant; file/proxy content
   is the injected provider in P3-12.
4. **Use only BBR/CUBIC and defer Brutal entirely.** Viable, but Hysteria2's
   bandwidth policy is part of the roadmap exit criteria. A fixed-rate
   controller gives a useful Brutal-compatible path; exact parity is P3-9.
5. **Implement Salamander now.** Optional; it adds a packet-obfuscation layer
   around the UDP socket and its own interop matrix. Deferred to P3-10.
6. **Multi-user auth now.** Deferred to P3-11; one credential matches the
   existing library configuration model.
7. **Port hopping, ACLs, sniffing, file/proxy masquerade content now.**
   Rejected for P3-4; these are deployment features, not the core relay
   protocol. Static string masquerade remains in P3-4 because it needs no I/O.

## Consequences

Positive:

- Hysteria2 TCP/UDP interoperates with the reference server and clients.
- HTTP/3 auth is isolated in `marmo-transport`; protocol code stays in
  `marmo-proto` and `marmo`.
- The UDP-only listener and full-cone policy are reused from TUIC, not
  duplicated.
- Brutal has a documented, bounded approximation instead of silent BBR
  substitution.

Negative:

- `h3` and `h3-quinn` add an HTTP/3 dependency and a handoff risk.
- The Brutal controller is not byte-identical to quic-go until P3-9.
- Salamander, multi-user, and deployment features are absent from P3-4.
- Static-string masquerade is still easy to fingerprint compared to a real
  site; file and reverse-proxy content need the injected provider (P3-12).

Tests and observation:

- HTTP/3 auth success, wrong auth (configured static response and 404
  default), oversized masquerade content/headers, and the handoff spike.
- TCP echo, half-close, domain target, error status.
- UDP native, fragmented datagrams, 128-session cap, idle expiry, full-cone
  reply.
- Congestion selection and Brutal rate update; `Hysteria-CC-RX` 0/auto/positive.
- Reference interop against self-hosted Hysteria2 in both directions.
- Fuzz the TCPRequest/TCPResponse/UDP message decoders.
- Full workspace, MSRV 1.88, clippy, docs, audit, copyleft, and license review.

Follow-up:

- **P3-9** Hysteria2 Brutal pacing parity: reproduce quic-go's window
  multiplier, pacer, and loss compensation, or document why the approximation
  is sufficient.
- **P3-10** Salamander obfuscation: BLAKE2b-256 key/salt packet wrapper and
  interop.
- **P3-11** Hysteria2 multi-user authentication: bounded user table, auth IDs,
  secret zeroization, tests.
- **P3-12** Hysteria2 injected masquerade provider: an embedder-supplied
  response source for file/reverse-proxy content, with bounded headers/body,
  no library filesystem I/O, and an explicit SSRF policy for proxies.
- Port hopping, ACLs, and sniffing are out of scope; an embedder can provide
  them around the library.

## Approval

- [x] Accept the recommendation (HTTP/3 auth via `h3`, TCP/UDP core, BBR/CUBIC/
      NewReno, bounded fixed-rate Brutal approximation, one user, static-string
      masquerade with 404 default, no file/proxy masquerade, no Salamander or
      port hopping, P3-9 through P3-12 follow-ups).
- [ ] Accept with BBR/CUBIC only and move Brutal to P3-9.
- [ ] Require Salamander in P3-4.
- [ ] Reject this protocol scope.
