# Hysteria2

- Source: [`HyNetworks/hysteria/PROTOCOL.md`](https://github.com/HyNetworks/hysteria/blob/master/PROTOCOL.md),
  Hysteria 2.0.0 / protocol v4, consulted 2026-12-01.
- Transport: QUIC (RFC 9000) with the unreliable datagram extension.
- Scope: Hysteria2 only. Hysteria1, port hopping, ACLs, and sniffing are out of
  scope. Salamander is P3-10 (ADR-0051); an in-library file/reverse-proxy
  masquerade remains out of scope for P3-4.

## Authentication

The client sends one HTTP/3 request after the QUIC/TLS handshake:

```text
:method POST
:path /auth
:host hysteria
Hysteria-Auth: <credential>
Hysteria-CC-RX: <bytes per second>
Hysteria-Padding: <opaque>
```

A successful server response is:

```text
:status 233 HyOK
Hysteria-UDP: true|false
Hysteria-CC-RX: <uint|auto>
Hysteria-Padding: <opaque>
```

The password is compared in constant time. A failed authentication receives
the configured static-string masquerade response, or `404` when none is
configured. The HTTP/3 state is kept alive while the same QUIC connection
carries proxy traffic.

## Multi-user

A Hysteria2 inbound accepts either one opaque `password` or a `users` array of
at most 1024 entries:

```json
{
  "users": [
    { "id": "alice", "password": "…" },
    { "id": "bob", "password": "…" }
  ]
}
```

- The two forms are mutually exclusive; supplying both or neither is a
  validation error.
- Multi-user clients send `id:password` in `Hysteria-Auth`. The server splits
  at the first `:`, so passwords may contain further colons.
- IDs are non-empty ASCII, cannot contain `:`, and are matched ASCII
  case-insensitively. Duplicate IDs after case folding are rejected.
- An unknown ID, a wrong password, or a missing colon takes the same
  masquerade path; only a successful match returns `233 HyOK`.
- The table is an immutable build-time snapshot. marmo does not manage,
  persist, reload, or expose per-user state; the embedder materializes the
  array and rebuilds the instance to change it (ADR-0049).
- The inbound stores the raw shared secret because the auth string carries the
  password; a password verifier is not implemented. At-rest protection remains
  the embedder's responsibility.

For a `userpass` server, an outbound sets its opaque `password` field to
`id:password`; there is no separate outbound user field.

## TCP

A TCP relay uses one bidirectional QUIC stream:

```text
varint 0x401 | varint address length | address | varint padding length | padding
```

`address` is UTF-8 `host:port`. The server replies with:

```text
status u8 | varint message length | message | varint padding length | padding
```

Status `0x00` means OK and is followed by relayed bytes; `0x01` is an error.
Address and padding are bounded at 512 and 1024 bytes; messages at 1024 bytes.

## UDP

UDP packets travel in QUIC datagrams:

```text
Session ID u32 | Packet ID u16 | Fragment ID u8 | Fragment Count u8 |
Address length varint | Address string | Payload
```

- Session IDs are client-chosen and scoped to one QUIC connection.
- Fragment count is 1–64; all fragments share a Packet ID.
- The server uses one session socket per Session ID; replies carry the source
  address and use the same session ID.
- No explicit close frame exists; sessions expire by idle timeout.
- An authenticated direct session uses a bounded full-cone socket; routed
  outbounds retain their own source filtering.

## Congestion

The client sends its receive rate in `Hysteria-CC-RX`; the server may return
its own receive rate, `0`, or `auto`. The special values follow the protocol:

- client sends `0`: the server uses BBR instead of Brutal;
- server returns `0`: no receive limit; the client uses its own `up_bps`;
- server returns `auto`: the client uses BBR.

marmo supports BBR, CUBIC, NewReno, and Brutal. The Brutal controller uses
`window = rate × (SRTT + min(ACK delay, SRTT)) / ackRate`, with five
one-second ack/loss slots, a 50-sample minimum, and an ack-rate floor of `0.8`.
`rate == 0` selects BBR. The window floor is two MTUs because `quinn` blocks a
full packet when `in_flight + bytes >= window`. This matches the reference
throughput envelope, not its token-bucket shape; exact pacer parity waits for
an upstream `quinn` hook (ADR-0050). The rate handle is endpoint-wide
(ADR-0046).

## Salamander

P3-10 adds the optional Salamander UDP wrapper (ADR-0051). It is disabled by
default; enabling it requires the same pre-shared key on both peers:

```json
"obfs": {
  "type": "salamander",
  "password": "…"
}
```

Each QUIC UDP datagram is sent as:

```text
[8-byte random salt][payload XOR BLAKE2b-256(PSK || salt)]
```

The key is 32 bytes and repeats over the payload. Packets of 8 bytes or fewer
are invalid and are dropped. The password is 4–1024 raw bytes and is zeroized
on drop. This is obfuscation, not encryption or authentication: TLS remains
the confidentiality and identity boundary, and a wrong PSK simply fails the
QUIC handshake.

Salamander adds 8 bytes per datagram. marmo advertises a 1464-byte QUIC UDP
payload and accepts a 1472-byte wire datagram; `quinn` GSO/GRO is disabled in
P3-10, matching Hysteria's single-datagram obfuscation path. Bounded
segment-aware batching is the conditional P3-20 follow-up.

## Bounds

| Bound | Value |
| --- | --- |
| Address string | 512 bytes |
| TCP padding | 1024 bytes |
| TCP response message | 1024 bytes |
| UDP sessions | 128 per connection |
| UDP fragments | 64 |
| Reassembled UDP payload | 65,535 bytes |
| Incomplete reassemblies | 64 per connection |
| Reassembly timeout | 5 s |
| Queued UDP packets | 16 per session |
| TCP streams | 64 per connection plus the instance budget |

## Outbound pooling

A Hysteria2 outbound uses one `SessionPool<Arc<Hysteria2Connection>>`
(ADR-0046). `mux.mode = "off"` keeps one authenticated connection; `auto` or
`transport` allows up to four. Each connection performs HTTP/3 authentication
and owns its UDP session namespace, H3 guard, and dispatcher. Selection is
least-loaded; the pool allows 64 sessions per connection and 256 in flight. A
server that disables UDP returns `Unsupported` without discarding the
authenticated carrier.

## Masquerade

P3-4 supports an inline static response:

```json
"masquerade": {
  "type": "string",
  "content": "hello",
  "status_code": 200,
  "headers": { "content-type": "text/plain" }
}
```

Content is at most 64 KiB, status is 100–599, and headers are bounded (16
entries, name ≤64 bytes, value ≤1024 bytes). No file or upstream proxy is
accessed by the library. P3-12 adds an injected provider for embedder-owned
content.

## Interop

Loopback tests cover HTTP/3 auth success and failure, static masquerade, TCP,
UDP, fragmentation, multi-user credentials (two users on one listener,
case-insensitive IDs, cross-credential rejection, unknown IDs, and passwords
containing `:`), and config validation. Reference interop is recorded in
[`interop.md`](interop.md); the ignored harness is
`crates/marmo/tests/interop/hysteria2.rs` and is not a CI job.
