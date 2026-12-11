# ADR-0051: Hysteria2 Salamander obfuscation

- Status: Proposed
- Date: 2026-12-11
- Deciders: @mogeko
- Related: ADR-0009, ADR-0018, ADR-0035, ADR-0037, ADR-0045, ADR-0046,
  ADR-0050

## Context

P3-10 is the Salamander follow-up from ADR-0037. Salamander wraps every
Hysteria2 QUIC UDP datagram:

```text
[8-byte random salt][payload XOR BLAKE2b-256(PSK || salt)]
```

The PSK is the raw password and must be at least 4 bytes. The 32-byte key
repeats over the payload. A packet of 8 bytes or fewer is invalid and is
dropped. The reference is Hysteria `app/v2.14.0`
(`extras/obfs/salamander.go`, `extras/obfs/conn.go`) and the "Salamander"
section of `PROTOCOL.md` at the same tag.

This is obfuscation, not encryption or authentication. TLS still provides
confidentiality and identity; a wrong PSK only makes QUIC packets unparseable.
The layer must not become a plaintext fallback or a new authentication oracle.

`marmo-transport` currently creates endpoints with `Endpoint::client` and
`Endpoint::server`, which own the UDP socket and expose no packet hook. The
public `quinn` 0.11.19 API provides the necessary boundary:

- `Runtime::wrap_udp_socket`;
- `Endpoint::new_with_abstract_socket`;
- `AsyncUdpSocket` with `try_send`, `poll_recv`, `create_io_poller`,
  `max_transmit_segments`, and `max_receive_segments`.

Salamander adds 8 bytes outside the QUIC packet. The default
`EndpointConfig::max_udp_payload_size` is 1472, and `quinn` sizes its receive
buffers from that value. The QUIC-visible payload must become 1464 while the
socket may still receive a 1472-byte wire datagram. A wrapper that passes the
QUIC-sized buffer directly to the socket would truncate valid packets.

## Decision (recommended)

Add an optional Salamander layer at the QUIC endpoint boundary, controlled by
an optional Hysteria2 `obfs` object. P3-10 ships single-segment operation;
P3-20 is the scheduled bounded GSO/GRO follow-up described below.

### Configuration

Use a flat object consistent with the existing `masquerade` shape and sing-box:

```json
"obfs": {
  "type": "salamander",
  "password": "…"
}
```

- `obfs` applies only to Hysteria2 inbounds and outbounds; other protocols
  reject it;
- omitting `obfs` means plain QUIC;
- `type` accepts only `salamander`;
- `password` is 4–1024 bytes, treated as raw bytes, held as `SecretString` and
  zeroized on drop;
- the schema revision remains `3`: the field is optional and old `version: 3`
  documents remain valid.

The typed `Inbound::Hysteria2` and `Outbound::Hysteria2` variants gain
`obfs: Option<Obfs>`, and `QuicClientOptions` / `QuicServerOptions` gain
`obfs: Option<ObfsOptions<'_>>`. These are breaking Rust API changes in the
pre-stability line and are recorded in `CHANGELOG`.

### Transport boundary

Add `marmo-transport/src/quic/obfs.rs` with:

- `Salamander`: PSK state and BLAKE2b-256 seal/open operations;
- `ObfsSocket`: an `AsyncUdpSocket` wrapper around the runtime socket.

`QuicClientOptions` / `QuicServerOptions` carry:

```rust
#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum ObfsOptions<'a> {
    Salamander { password: &'a [u8] },
}
```

`Debug` redacts the password. `Endpoint::bind` copies the PSK into
`Zeroizing<Vec<u8>>`; no reference outlives the call.

When `obfs` is present, build the endpoint with:

- a UDP socket bound by `std::net::UdpSocket` (server) or `socket2` (client, to
  preserve the dual-stack behavior of `Endpoint::client`);
- `Runtime::wrap_udp_socket`;
- `Arc<ObfsSocket>`;
- `Endpoint::new_with_abstract_socket` with
  `EndpointConfig::max_udp_payload_size(1464)`.

When `obfs` is absent, keep the existing `Endpoint::client` / `Endpoint::server`
paths.

### Packet path

`Salamander`:

- `seal` generates an 8-byte salt with `getrandom`, computes
  `BLAKE2b-256(PSK || salt)`, writes the salt, and XORs the payload;
- `open` rejects packets of 8 bytes or fewer, computes the same key, and XORs;
- keys and the PSK are zeroized; no PSK or salt is logged;
- failures return a typed/IO error or `None`; no panic and no plaintext
  fallback.

`ObfsSocket`:

- `try_send` requires `segment_size == None`; GSO is disabled by returning
  `max_transmit_segments() == 1`. A multi-segment transmit is rejected rather
  than silently mis-encrypted.
- `poll_recv` uses a fixed 65535-byte internal receive buffer, calls the inner
  socket, deobfuscates each datagram (including a possible GRO stride), and
  copies the result into the caller's buffer. A result larger than the caller's
  buffer is dropped.
- `max_receive_segments() == 1`; `create_io_poller`, `local_addr`, and
  `may_fragment` delegate to the inner socket.
- The buffers are fixed per endpoint; the packet path does not allocate.
- `Debug` prints only `"salamander"`.

The obfuscated wire maximum is 1472 bytes; the QUIC-visible maximum is 1464.
The default MTU-discovery upper bound (1452) plus the salt remains below 1472.

### Bounds

| Bound | Value |
| --- | --- |
| PSK | 4–1024 bytes |
| salt | 8 bytes |
| key | BLAKE2b-256, 32 bytes |
| wire datagram | 9–65535 bytes |
| send buffer | 65535 bytes per endpoint |
| receive buffer | 65535 bytes per endpoint |
| QUIC max UDP payload with obfs | 1464 bytes |

### GSO/GRO phasing

P3-10 deliberately runs single-segment:

- `max_transmit_segments = 1`, `max_receive_segments = 1`;
- `segment_size = Some(_)` is rejected;
- all packets take the scalar BLAKE2b/XOR path.

**P3-20** is the scheduled bounded follow-up, immediately after P3-10 merges
and before P3-12. It will:

- delegate segment caps to the inner socket, capped at 64;
- obfuscate each segment with an independent salt and send one GSO batch with
  `segment_size + 8`;
- compact a GRO batch using `stride` and the last short segment;
- use one inner `try_send` per batch, so `WouldBlock` cannot produce a partial
  send;
- target at least 95% of plain-QUIC throughput on Linux loopback with no
  interop or MTU regression.

P3-20 is not a Phase 3 gate item and Phase 4 does not depend on it. If P3-10
already meets the 95% target on the target platforms, P3-20 can be closed with
recorded benchmark evidence instead of implemented.

### Tests and observation

- Known-answer vector for `BLAKE2b-256(PSK || salt)` and XOR;
- 1000-packet random roundtrip;
- wrong PSK, short packet, empty packet, exact 8/9-byte boundaries;
- `ObfsSocket` send/receive, `WouldBlock`, rejected GSO, GRO stride;
- QUIC loopback with obfs on both sides: streams and datagrams;
- plain client to obfs server fails the handshake, with no plaintext fallback;
- configuration: short/oversized password, unknown type, `obfs` on a
  non-Hysteria2 protocol, `from_json`/`to_raw` roundtrip;
- reference interop against Hysteria 2.14.0 in both directions, including TCP,
  UDP, and fragmented UDP;
- arbitrary-input property test or fuzz target for the deobfuscator;
- full workspace, MSRV 1.88, fmt, clippy, docs, audit, and license checks.

Docs updated on acceptance: `docs/decisions/README.md`,
`docs/protocols/hysteria2.md`, `docs/architecture.md`,
`docs/security/audit.md`, `docs/roadmap.md`, `CHANGELOG.md`.

## Alternatives

1. **Obfuscate Hysteria2 TCP/UDP messages above QUIC.** Salamander wraps the
   QUIC UDP shell, not the proxy payload; this would not look like Hysteria2
   and would not interoperate. Rejected.
2. **Fork `quinn` or `quinn-udp`.** The public `AsyncUdpSocket` boundary is
   sufficient and a fork has the same crates.io and maintenance problems as
   ADR-0050. Rejected.
3. **Wrap only `std::net::UdpSocket::send_to`/`recv_from`.** `quinn` needs an
   async socket and poller; the wrapper would still implement
   `AsyncUdpSocket`. Rejected as no simplification.
4. **Application-level obfuscation of QUIC streams/datagrams.** Does not change
   the QUIC fingerprint and is not Salamander-compatible. Rejected.
5. **Implement GSO/GRO batching in P3-10.** More complex send retry semantics
   and partial-send handling; P3-10 ships scalar operation and P3-20 restores
   bounded batching. Rejected for P3-10.
6. **Support `gecko` or `plain`.** `gecko` has a different framing and needs its
   own ADR; `plain` is the absence of `obfs`. Rejected.
7. **Use a nested `salamander.password` config shape.** Closer to Hysteria's
   YAML, but inconsistent with marmo's flat `masquerade` shape and sing-box's
   JSON. Rejected.

## Consequences

Positive:

- Hysteria2 can interoperate with Salamander-enabled reference peers.
- The obfuscation stays in `marmo-transport`; `marmo-proto` codecs stay I/O-free.
- No fork, no new task, no unbounded queue, and no packet-path allocation.
- MTU accounting is explicit: 1464 QUIC payload plus 8-byte salt.

Negative:

- GSO/GRO are disabled for obfuscated endpoints in P3-10; P3-20 restores bounded
  batching shortly after P3-10.
- Each obfuscated endpoint holds two 64 KiB buffers.
- The PSK format has a 1024-byte upper bound that Hysteria does not impose.
- The typed configuration and QUIC option structs gain breaking fields.
- Salamander is not encryption; it only changes the UDP appearance.
- A wrong PSK is indistinguishable from a broken handshake; this is intended.

Follow-up:

- **P3-20** Hysteria2 Salamander GSO/GRO batching: bounded segment-aware
  send/receive, 64-segment cap, one inner send per batch, compacted GRO. It
  follows P3-10, is not a Phase 3 gate item, and is estimated at 1–2 days.
- Measure per-packet `getrandom` cost; if it dominates, replace the salt source
  with a seeded CSPRNG while preserving uniqueness.
- Add `gecko` only with a separate protocol ADR.

## Approval

- [ ] Accept the recommendation (flat `obfs` config, `AsyncUdpSocket` wrapper,
      1464/1472 MTU split, single-segment P3-10 plus scheduled P3-20, no fork).
- [ ] Accept but use Hysteria's nested `salamander.password` shape.
- [ ] Accept but bump the schema revision to 4.
- [ ] Accept but fold segment-aware GSO/GRO into P3-10 (P3-20 folded in).
- [ ] Reject this scope.
