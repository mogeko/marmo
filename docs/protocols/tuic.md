# TUIC v5

- Source: [`tuic-protocol/tuic/SPEC.md`](https://github.com/tuic-protocol/tuic/blob/master/SPEC.md),
  protocol version `0x05`, consulted 2026-11-29.
- Scope: TUIC v5 only. v4 and v6 are out of scope (ADR-0036).
- Transport: QUIC with TLS 1.3 and ALPN; `h3` is the default when the
  configuration omits `tls.alpn`.

## Commands

All multi-byte integers are big-endian. Every command starts with a version
byte and a command byte.

| Type | Command | Carriage |
| --- | --- | --- |
| `0x00` | `Authenticate` | QUIC unidirectional stream |
| `0x01` | `Connect` | QUIC bidirectional stream |
| `0x02` | `Packet` | QUIC datagram (`native`) or unidirectional stream (`quic`) |
| `0x03` | `Dissociate` | QUIC unidirectional stream |
| `0x04` | `Heartbeat` | QUIC datagram |

The server never sends a protocol-level success response. An invalid command,
an unreachable target, or a bad fragment is handled by closing the affected
stream or the connection; there is no TUIC error frame.

## Authentication

`Authenticate` carries a 16-byte UUID and a 32-byte token:

```text
05 00 | UUID[16] | TOKEN[32]
```

The token is the TLS exporter output with the UUID bytes as the label and the
raw password as the context:

```text
TOKEN = TLS-Exporter(label = UUID[16], context = password)
```

The server looks up the credential by UUID, derives the expected token, and
compares it in constant time. An unknown UUID, a mismatch, or a missing
`Authenticate` within `auth_timeout_s` closes the whole QUIC connection. The
password never crosses the wire.

A relay task that arrives before authentication is held; it must not be
processed until the token verifies. marmo retains at most 8 pre-auth
unidirectional streams and relies on QUIC flow-control buffers for
pre-auth datagrams.

## Multi-user

A TUIC inbound accepts either the legacy single `uuid` + `password` pair or a
`users` array of at most 1024 entries:

```json
{
  "users": [
    { "uuid": "…", "password": "…" },
    { "uuid": "…", "password": "…" }
  ]
}
```

- Supplying both forms, or neither, is a validation error. Each entry requires
  a valid UUID and a non-empty password; duplicate UUIDs are rejected.
- The server looks up the UUID in a preallocated map, derives the exporter
  token with that credential's password, and compares the token in constant
  time. Unknown UUIDs and mismatches close the connection.
- The table is an immutable build-time snapshot. marmo does not manage,
  persist, reload, or expose per-user state; the embedder materializes the
  array and rebuilds the instance to change it (ADR-0048).
- Passwords must be raw shared secrets because they are the exporter context;
  they cannot be stored hashed. They are zeroized on drop and never logged.

## TCP

`Connect` is sent on a new bidirectional stream:

```text
05 01 | ADDR
```

`ADDR` is the target. Bytes after the header are application payload and must
not be discarded. There is no response; the client starts sending immediately.

## UDP

`Packet`:

```text
05 02 | ASSOC_ID[2] | PKT_ID[2] | FRAG_TOTAL[1] | FRAG_ID[1] | SIZE[2] | ADDR | PAYLOAD
```

- `ASSOC_ID` is chosen by the client and scopes one UDP association to the
  connection.
- All fragments of one datagram use the same `PKT_ID`.
- `FRAG_TOTAL` is 1–64 in marmo; `FRAG_ID` is in `0..FRAG_TOTAL`.
- `SIZE` is the payload length of this fragment.
- The first fragment carries the destination/source in `ADDR`; later fragments
  use type `0xff` (`None`).
- `Dissociate` carries only `ASSOC_ID` and releases the association.

The client chooses `udp_relay_mode`:

- `native`: `Packet` travels in QUIC datagrams; lossy, no retransmission;
- `quic`: `Packet` travels on one unidirectional stream; reliable delivery.

The server mirrors the mode of the first accepted packet for that association.
The first packet also selects the outbound tag; later packets that route to a
different tag are dropped.

### Full Cone

The server allocates one UDP socket per association and accepts replies from
any source. marmo implements this only for an authenticated `Action::Direct`
association, using a bounded any-source direct socket; routed outbounds keep
their own source policy. The destination fan-out set remains bounded at 128,
and the association table is bounded per connection.

## Addresses

| Type | Meaning | Encoding |
| --- | --- | --- |
| `0xff` | None | no address or port; continuation fragments |
| `0x00` | Domain | 1-byte length, UTF-8 domain, 2-byte port |
| `0x01` | IPv4 | 4 bytes, 2-byte port |
| `0x02` | IPv6 | 16 bytes, 2-byte port |

Domains are canonicalized by `marmo-net::Endpoint` in the same way as other
proxy codecs.

## Bounds

| Bound | Value |
| --- | --- |
| Address | 259 bytes |
| `Connect` header | 261 bytes |
| `Packet` header | 269 bytes |
| Fragments per datagram | 64 |
| Reassembled UDP payload | 65,535 bytes |
| Incomplete reassemblies | 64 per connection |
| Reassembly timeout | 5 s |
| UDP associations | 128 per connection |
| Queued requests/replies per association | 16 |
| Pre-auth unidirectional streams | 8 |
| TUIC TCP streams | 64 per QUIC connection, plus the instance stream budget |

Malformed lengths, unknown address types, duplicate fragments, `SIZE`
mismatches, and over-limit fragments are dropped without panicking. A fragment
that cannot be reassembled is discarded after the timeout.

## Probes and errors

A TUIC server gives no response to an unauthenticated probe. A client that does
not send `Authenticate` is closed after `auth_timeout_s` (default 3 s). A wrong
token or unknown UUID closes the connection; the client sees the QUIC close
rather than a protocol error.

## Outbound pooling

A TUIC outbound uses one `SessionPool<Arc<TuicConnection>>` (ADR-0046):
`mux.mode = "off"` keeps one authenticated connection; `auto` or `transport`
allows up to four. Each connection authenticates independently and owns its
own UDP association namespace, heartbeat, and reply dispatcher. Selection is
least-loaded; the pool allows 64 sessions per connection and 256 in flight.
`udp_relay_mode` still selects native or quic UDP carriage.

## Interop

Loopback tests cover TCP, native UDP, quic-mode UDP, fragmentation, full-cone
replies, bad credentials, authentication timeout, and multi-user credentials
(two users on one listener, cross-credential rejection, and unknown UUIDs).
Reference interop is recorded in [`interop.md`](interop.md); the ignored
harness is `crates/marmo/tests/interop/tuic.rs` and is not a CI job.
