# ADR-0051: Hysteria2 Salamander obfuscation

- Status: Accepted (2026-12-11)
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
P3-20 is the conditional, decision-gated GSO/GRO follow-up described below.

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

### GSO/GRO phasing and reference alignment

P3-10 deliberately runs single-segment:

- `max_transmit_segments = 1`, `max_receive_segments = 1`;
- `segment_size = Some(_)` is rejected;
- all packets take the scalar BLAKE2b/XOR path.

This is not only a risk reduction; it also matches the reference. Hysteria's
[`obfsPacketConnUDP`](https://github.com/HyNetworks/hysteria/blob/app/v2.14.0/extras/obfs/conn.go)
implements `SyscallConn`, `SetReadBuffer`, and `SetWriteBuffer`, but not
`ReadMsgUDP`/`WriteMsgUDP`. quic-go's
[`wrapConn`](https://github.com/HyNetworks/quic-go/blob/2895f039137a/sys_conn.go)
therefore falls back to `basicConn`, whose capabilities have GSO disabled and
whose `WritePacket` panics if a GSO size is supplied. Hysteria+Salamander is a
single-datagram path.

**P3-20** is therefore a *conditional* optimization, not an automatic
follow-up. Its implementation decision happens at the P3-10 exit review using
all of these inputs:

1. **Correctness gate.** P3-10 must pass the Hysteria 2.14.0 Salamander
   interop matrix in both directions before any batching work starts.
2. **Reference alignment.** Compare P3-10 against Hysteria 2.14.0 with
   Salamander, not only against plain QUIC. Matching the reference's
   single-datagram behavior is acceptable; exceeding it is optional.
3. **Performance matrix.** Measure on each supported platform with GSO/GRO:
   plain QUIC, P3-10 Salamander, and Hysteria 2.14.0 Salamander. Record
   throughput, packet rate, CPU, and MTU.
4. **Material gap.** Treat a gap as material only when P3-10 is more than 10%
   below the reference or below 90% of plain QUIC on a platform with usable
   GSO/GRO, and a bounded segment-aware implementation is projected to recover
   at least 5%.
5. **Complexity and risk.** Segment-aware must preserve the wire format, MTU
   1464/1472 split, `Brutal`/CC accounting, cancellation, and bounded buffers.
   The 64-segment cap and one-`try_send`-per-batch rule are mandatory.

If the decision is **go**, P3-20 starts after P3-10 merges and before P3-12,
with the scope originally planned: per-segment salt/XOR, one GSO send with an
adjusted `segment_size`, compacted GRO using `stride`, and a 64-segment cap.
If the decision is **no-go**, record the measurements and close P3-20 as
"reference-aligned; no material gap" rather than leaving it open. If the gap is
limited to a platform where GSO/GRO is unavailable or the complexity exceeds
the measured benefit, defer it to the performance backlog with the data.

P3-20 is not a Phase 3 gate item and Phase 4 does not depend on it.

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
   and partial-send handling; P3-10 ships scalar operation and P3-20 evaluates
   bounded batching against the decision gate. Rejected for P3-10.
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

- GSO/GRO are disabled for obfuscated endpoints in P3-10, matching the
  reference implementation; P3-20 is conditional and only restores bounded
  batching if the decision gate finds a material gap.
- Each obfuscated endpoint holds two 64 KiB buffers.
- The PSK format has a 1024-byte upper bound that Hysteria does not impose.
- The typed configuration and QUIC option structs gain breaking fields.
- Salamander is not encryption; it only changes the UDP appearance.
- A wrong PSK is indistinguishable from a broken handshake; this is intended.

Follow-up:

- **P3-20** Hysteria2 Salamander GSO/GRO batching: conditional decision at
  the P3-10 exit review, using reference alignment, per-platform performance,
  complexity, and risk. If approved, it is bounded segment-aware send/receive
  with a 64-segment cap, one inner send per batch, and compacted GRO; if not,
  record the evidence and close it. It is not a Phase 3 gate item and is
  estimated at 1–2 days when approved.
- Measure per-packet `getrandom` cost; if it dominates, replace the salt source
  with a seeded CSPRNG while preserving uniqueness.
- Add `gecko` only with a separate protocol ADR.

## Approval

- [x] Accept the recommendation (flat `obfs` config, `AsyncUdpSocket` wrapper,
      1464/1472 MTU split, single-segment P3-10 plus conditional P3-20, no fork).
- [ ] Accept but use Hysteria's nested `salamander.password` shape.
- [ ] Accept but bump the schema revision to 4.
- [ ] Accept but fold segment-aware GSO/GRO into P3-10 (P3-20 folded in).
- [ ] Reject this scope.

## Amendment (2026-12-11)

P3-10 passed Hysteria 2.14.0 Salamander interop in both directions. The
initial loopback benchmark (64 MiB TCP download, macOS arm64, median of three)
measured 62.2 MiB/s plain and 28.0 MiB/s Salamander for marmo-to-marmo, versus
138.7 MiB/s plain and 124.3 MiB/s Salamander for Hysteria-to-Hysteria. The
P3-20 decision gate is therefore met: P3-10 is more than 10% below the
reference and below 90% of plain QUIC. P3-20 should establish whether bounded
GSO/GRO batching narrows the gap; the benchmark is recorded in
[`docs/protocols/interop.md`](../../protocols/interop.md).

## Amendment 2 (2026-12-11)

The first benchmark in Amendment 1 was built with Cargo's debug profile and is
superseded; BLAKE2b and the surrounding packet path are not representative
without optimization. The release-build measurement (64 MiB TCP download,
macOS arm64, median of three) is:

| Path | Plain (MiB/s) | Salamander (MiB/s) | Ratio |
| --- | ---: | ---: | ---: |
| marmo -> marmo | 194.6 | 159.6 | 82% |
| marmo -> Hysteria 2.14.0 | 175.2 | 144.0 | 82% |
| Hysteria 2.14.0 -> marmo | 177.8 | 143.4 | 81% |
| Hysteria 2.14.0 -> Hysteria 2.14.0 | 144.9 | 124.2 | 86% |

P3-10 is about 18% below plain QUIC but above the Hysteria Salamander
reference. The reference-alignment part of the P3-20 gate passes; P3-20 remains
a candidate only if bounded GSO/GRO batching can recover at least 5% of the
remaining plain-path gap. The decision remains at the P3-10 exit review, with
the release benchmark as the input.

## Amendment 3 (2026-12-11)

The P3-20 candidate is implemented on `feat/p3-20-salamander-batching`:
`ObfsSocket` now batches sends up to the inner socket's segment cap (hard
capped at 64), obfuscates each segment with an independent salt, and handles a
GRO batch on receive. The release benchmark on macOS is unchanged (about
159 MiB/s for marmo-to-marmo Salamander) because `quinn-udp` enables GSO only
on Linux and Windows; macOS cannot exercise the optimization. The P3-20 exit
criterion remains Linux loopback validation, not a macOS result. P3-20 is not
closed yet.

## Amendment 4 (2026-12-11)

The P3-20 candidate was also benchmarked in a Linux arm64 Docker container
(`rust:1-trixie`, Hysteria 2.14.0 linux-arm64), where `quinn-udp` enables GSO
and GRO. The marmo-to-marmo result is 444.9 MiB/s with Salamander versus
724.0 MiB/s plain and 327.4 MiB/s for the P3-10 single-segment baseline. The
candidate therefore improves Salamander throughput by about 36% and is about
86% faster than the Hysteria Salamander reference (238.7 MiB/s) in the same
topology.

The original P3-20 target of at least 95% of plain QUIC is not reachable:
per-packet BLAKE2b is mandatory, and the reference itself reaches only 58% of
plain on this path. P3-20 remains open pending a decision on whether to replace
that target with "material improvement over P3-10 while staying above the
reference" or to pursue a separate hash/backend optimization.

## Amendment 5 (2026-12-11)

P3-20 is accepted and closed with revised acceptance criteria. The original
"at least 95% of plain QUIC" target is withdrawn: per-packet BLAKE2b is
mandatory, and the Hysteria reference itself reaches only 58% of plain on the
Linux benchmark path.

The closed P3-20 scope is:

- bounded segment-aware GSO/GRO sends with independent salts per segment;
- buffered salts to avoid a `getrandom` syscall per packet;
- a 64-segment cap and fixed 64 KiB-class buffers;
- receive-side GRO compaction;
- no wire-format, MTU 1464/1472, or reference-interop regression.

Measured acceptance on Linux arm64 Docker (`rust:1-trixie`, Hysteria 2.14.0):

- marmo Salamander: 444.9 MiB/s;
- P3-10 single-segment baseline: 327.4 MiB/s (+36%);
- Hysteria Salamander reference: 238.7 MiB/s (marmo ~86% faster).

P3-20 is not a Phase 3 gate item and Phase 4 does not depend on it.
