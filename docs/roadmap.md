# Roadmap

- Status: current release `0.0.4`.
- Source: ADR-0002 (scope and phases), re-expressed for the Rust tree by
  ADR-0017 through ADR-0023.
- This document is the dependency-ordered work list. ADRs remain the decision
  record; `docs/architecture.md` remains the design.

## Phase summary

| Phase | Goal | Status |
| --- | --- | --- |
| 0 | Decisions, workspace, CI, baseline | Complete |
| 1 | Minimal usable proxy | Complete |
| 2 | Full protocol/transport set, routing depth, selectors, DNS | Complete |
| 3 | QUIC, TUIC, Hysteria2, gRPC, XHTTP | Complete |
| 4 | TUN/transparent, platform hardening, production-readiness review | Not started |

Phase 2 is closed; Phase 3 is the only remaining implementation phase before
platform hardening and audit. The original Phase 3 "in-tree QUIC" clause is
superseded by ADR-0018: the Rust tree uses `quinn` rather than writing a QUIC
stack.

## Phase 0 — decisions and baseline

**Status: complete.** No remaining work.

| ID | Item | Status | Depends on | Exit criteria |
| --- | --- | --- | --- | --- |
| P0-1 | Scope, license, runtime, dependencies, workspace decisions | Done | — | ADR-0017..ADR-0023 accepted |
| P0-2 | Four-crate workspace and MSRV | Done | P0-1 | `cargo test --workspace --locked` on Linux/macOS/Windows |
| P0-3 | CI: fmt, clippy, tests, MSRV, audit, copyleft | Done | P0-2 | All jobs green on `master` |
| P0-4 | Fuzz harness and corpus baseline | Done | P0-2 | `cargo +nightly fuzz build` and decoder smoke pass |
| P0-5 | Docs, ADR index, protocol notes | Done | P0-1 | `docs/architecture.md`, `docs/decisions/`, `docs/protocols/` current |

## Phase 1 — minimal usable proxy

**Status: complete.** No remaining work.

| ID | Item | Status | Depends on | Exit criteria |
| --- | --- | --- | --- | --- |
| P1-1 | `Endpoint`, CIDR, `Network`, config, limits | Done | P0 | Unit tests and strict config validation |
| P1-2 | TCP/UDP engine, relay, cancellation, admission control | Done | P1-1 | Loopback relay, deadline, limit tests |
| P1-3 | SOCKS5 CONNECT + UDP ASSOCIATE inbound | Done | P1-2 | TCP/UDP loopback and interop |
| P1-4 | HTTP CONNECT + forward inbound; HTTP CONNECT outbound | Done | P1-2 | Loopback tests and interop |
| P1-5 | Shadowsocks 2022 TCP/UDP | Done | P1-1, P1-2 | Vectors, loopback, `shadowsocks-rust` interop |
| P1-6 | Direct outbound and rule routing | Done | P1-2 | Domain/suffix/CIDR/port/network tests |
| P1-7 | Metrics counters and redaction | Done | P1-2 | Snapshot and sink tests |

## Phase 2 — full protocol/transport set and routing depth

**Status: complete.** Core protocol transports, TLS, selectors, health, limits,
rule sets, process identity, DNS, root-level HTTP/2 pooling, and fixture parity
are complete.

### Completed

| ID | Item | Status | Depends on | Exit criteria |
| --- | --- | --- | --- | --- |
| P2-1 | VLESS inbound/outbound: TCP, simple UoT, XUDP, inbound Mux.Cool | Done | P1 | TCP/UDP/XUDP/mux tests and reference interop |
| P2-2 | Trojan inbound/outbound: TCP, UDP, routed fallback | Done | P1 | Loopback TCP/UDP and fallback tests |
| P2-3 | TLS 1.3: ALPN, mTLS, platform verifier | Done | P1 | `rustls` tests and TLS interop |
| P2-4 | WebSocket and HTTP/2 transports | Done | P1 | WS/H2 loopback, interop, VLESS over both |
| P2-5 | Selectors and health probes | Done | P1-6 | Five strategies, EWMA, TCP probes, unit tests |
| P2-6 | Connection limits and deadlines | Done | P1-2 | Absolute handshake, shared idle, half-close tests; Mux sessions use the handshake deadline and a separate session budget |
| P2-7 | VMess AEAD inbound/outbound: TCP, direct UDP, Mux.Cool | Done | P2-3, P2-4 | Vectors, loopback, Xray interop, fuzz |
| P2-8 | Sniffing: TLS SNI, HTTP Host, HTTP/2 `:authority` | Done | P1-4, P2-1, P2-3 | Buffered replay, routing on sniffed domain, tests |
| P2-9 | Injected domain/IP sets: GEOIP/GEOSITE, keyword, port ranges, inbound | Done | P1-6, P2-8 | `DomainSet`/`IpSet` injection, bounded refs, hot-swappable data, routing tests (ADR-0028) |
| P2-10 | Process rules via injected resolver (`process_name`/`process_path`) | Done | P1-6 | Resolver injection, bounded cache/timeout, fail-open, tests (ADR-0029) |
| P2-11 | DNS cache + DoH/DoT resolver | Done | P1-1 | TTL cache, bounded entries, DoH policy, fallback tests (ADR-0030) |
| P2-12 | Root-level HTTP/2 multiplexing and pooling | Done | P2-4 | Multiple streams per connection, 4/16/64 pool bounds, inbound stream budget, tests (ADR-0031) |
| P2-13 | Fixture parity for all codecs | Done | P1-5, P2-1..P2-4 | Golden fixtures per codec, Mux fuzz target in the CI smoke, provenance, differential interop records |
| P2-14 | Client-side Mux.Cool pooling (VMess/VLESS) | Done | P2-1, P2-7 | Pool bounds, TCP/UDP/mixed, Xray interop |
| P2-15 | Unified connection plane and mux/UDP configuration | Done | P2-12, P2-14 | `SessionPool`; shared session budget; `mux` object; schema revision 3 (ADR-0043, ADR-0044, ADR-0045) |

**Phase 2 gate:** every item is complete. VMess landed under ADR-0025, DNS
under ADR-0030, root HTTP/2 multiplexing/pooling under ADR-0031, and the
connection plane and `mux` configuration under ADR-0043/ADR-0044.

## Phase 3 — QUIC, TUIC, Hysteria2, gRPC, XHTTP

**Status: complete.** P3-1 through P3-20 are complete. P3-19 was the remaining
XHTTP follow-up and is not a gate item.

| ID | Item | Status | Depends on | Exit criteria | Estimate |
| --- | --- | --- | --- | --- | --- |
| P3-1 | Datagram/QUIC endpoint boundary | Done | P1-2 | `Datagram`/endpoint abstraction, bounded queues, cancellation tests (ADR-0033, ADR-0035) | 1–2 d |
| P3-2 | QUIC transport adapter (`quinn`) | Done | P3-1 | Stream and datagram adapters, ALPN, idle/close, loopback tests (ADR-0035) | 2–3 d |
| P3-3 | TUIC inbound/outbound | Done | P3-2 | Auth, stream/datagram relay, congestion config, reference interop (ADR-0036) | 4–6 d |
| P3-4 | Hysteria2 inbound/outbound | Done | P3-2 | HTTP/3 auth, TLS-over-QUIC, TCP/UDP relay, bounded Brutal policy, reference interop (ADR-0037) | 6–8 d |
| P3-5 | gRPC transport | Done | P2-4 | H2 framing without `tonic`, `application/grpc`, `Hunk` payloads, trailers, gun mode, VLESS/VMess interop (ADR-0038) | 1–2 d |
| P3-6 | XHTTP stream-one transport | Done | P2-4 | `transport.network = "xhttp"`, stream-one over TLS + h2, reference interop, bounded bodies (ADR-0039) | 3–4 d |
| P3-7 | TUIC multi-user inbound | Done | P3-3 | Bounded credential table (1024), duplicate-UUID rejection, per-user secret zeroization, constant-time token checks, multi-user auth tests (ADR-0048) | 1 d |
| P3-8 | QUIC connection pooling | Done | P3-2, P3-3 | Four connections per outbound, 64 sessions per connection, least-loaded selection, per-connection auth and UDP association namespaces, reconnect/failover, connection counters (ADR-0046) | 2–3 d |
| P3-9 | Hysteria2 Brutal pacing parity | Done | P3-4 | ACK-delay-compensated 1×–2× BDP window, ackRate loss compensation, BBR fallback, CC-RX selection, and a recorded pacer approximation (ADR-0050) | 2–3 d |
| P3-10 | Hysteria2 Salamander obfuscation | Done | P3-4 | BLAKE2b-256 key/salt packet wrapper, 1464/1472 MTU split, bounded buffers, reference interop, single-segment GSO/GRO (ADR-0051) | 3–4 d |
| P3-11 | Hysteria2 multi-user authentication | Done | P3-4 | Bounded user table (1024), ASCII case-insensitive auth IDs, duplicate rejection, secret zeroization, multi-user and reference tests (ADR-0049) | 1 d |
| P3-12 | Hysteria2 injected masquerade provider | Done | P3-4 | Embedder-supplied file/proxy response source, bounded inline/streamed body, sanitized request, no library filesystem I/O, explicit proxy SSRF policy (ADR-0052) | 3–4 d |
| P3-13 | gRPC multi-mode (`TunMulti`) | Done | P3-5 | `transport.multi_mode`, `MultiHunk` batch framing, both `/Tun` and `/TunMulti` accepted, bounded entry count, Xray 26.11.9 interop (ADR-0053) | 2 d |
| P3-14 | XHTTP `h3` stream-one | Done | P3-6, P3-2 | QUIC endpoint reuse, exact `h3` ALPN, UDP-only inbound, VLESS/VMess interop, bounded bodies (ADR-0040) | 2–3 d |
| P3-15 | XHTTP stream-up | Done | P3-6, P3-14 | H2 and H3 upload POST + download GET, path session IDs, bounded session table/TTL, keep-alives, Xray interop (ADR-0041) | 5–6 d |
| P3-16 | XHTTP packet-up | Done | P3-6, P3-14 | H2 and H3 sequential POST framing with session and sequence, bounded reorder buffer, `scMaxEachPostBytes`, CDN interop; auto is P3-18 (ADR-0042) | 5–6 d |
| P3-17 | XHTTP XMUX connection reuse | Done | P3-6; P3-14 for h3 | Xray-compatible `transport.xmux` defaults and ranges, bounded `maxConcurrency`, `maxConnections`, `cMaxReuseTimes`, `hMaxRequestTimes`, `hMaxReusableSecs`, `hKeepAlivePeriod`; H2/H3 outbound integration; no unbounded connections; Xray interop; packet-up migration is P3-19 (ADR-0047) | 4–6 d |
| P3-18 | XHTTP `auto` mode | Done | P3-15, P3-16 | Client `auto` resolves to packet-up; server dispatches stream-one, stream-up, and packet-up over H2/H3; one upload kind per session; omitted mode defaults to auto; Xray interop (ADR-0054) | 3–5 d |
| P3-19 | XHTTP packet-up POST migration | Done | P3-16, P3-17 | Packet-up POSTs migrate to a bounded migration connection when `hMaxRequestTimes` or `hMaxReusableSecs` is exhausted; GET stays on the original connection; total connections bounded; Xray interop (ADR-0055) | 5–7 d |
| P3-20 | Hysteria2 Salamander GSO/GRO batching | Done | P3-10 | Bounded segment-aware sends, buffered salts, 64-segment cap, GRO compaction, no MTU/interop regression; Linux benchmark +36% over P3-10 single-segment (444.9 vs 327.4 MiB/s) and above Hysteria 2.14.0 Salamander (238.7 MiB/s). The former ≥95%-of-plain target is withdrawn because per-packet BLAKE2b is mandatory (ADR-0051) | 1–2 d |

XHTTP is newer than ADR-0002: current Xray releases removed HTTP/2 in favour
of XHTTP, so it is the compatibility transport to add after the H2 work. P3-6
delivered `stream-one` over TLS + h2 under ADR-0039 and is the only XHTTP gate
item. It reuses the existing H2 manager and pool.

`h3` is P3-14: it follows P3-6, is implemented, reuses the QUIC endpoint as a
UDP-only listener, and is not required by the Phase 3 gate. `stream-up` (P3-15)
and `packet-up` (P3-16) are implemented over both H2 and H3. `auto` (P3-18) is
closed under ADR-0054: clients resolve it to `packet-up`; servers dispatch all
three modes with one kind per session and a single bounded session table. P3-17
is closed: `transport.xmux` provides bounded connection-reuse policy for H2 and
H3, aligned with Xray's field names, ranges, defaults, and keepalive behavior
(ADR-0047), with every connection and session hard-capped. P3-19 is closed
under ADR-0055: packet-up POSTs move to a bounded migration connection while
the GET stays on the original connection, and the XHTTP H2/H3 stream budget is
128. Phase 4 does not depend on P3-17 or P3-19. `downloadSettings`, custom
headers, and other Xray `extra` settings remain out of scope until a separate
measured need.

TUIC v5 is the current protocol version; v4 is the obsolete, incompatible
generation and is not planned (a new ADR and an embedder requirement would be
needed). P3-7 extends the P3-3 baseline with a bounded multi-user credential
table (ADR-0048) and is not a Phase 3 gate item.

Hysteria2 core lands in P3-4 under ADR-0037, including an inline static-string
masquerade with a 404 default. Multi-user authentication is closed under
ADR-0049. Brutal parity is closed under ADR-0050 with an ACK-delay-compensated
1×–2× BDP window, ackRate loss compensation, BBR fallback, and corrected
CC-RX selection; the exact `quinn` pacer shape remains an upstream follow-up.
Salamander obfuscation is closed under ADR-0051 (P3-10) with a 1464/1472-byte
MTU split and single-segment P3-10 operation. P3-12 is closed under ADR-0052
with an injected provider for embedder-owned file/reverse-proxy content,
bounded inline and streamed bodies, sanitized requests, and no library
filesystem or upstream HTTP I/O. P3-20 is closed with bounded GSO/GRO batching
and buffered salts. Port hopping, ACLs, and sniffing are deployment features
outside the library.

gRPC landed in P3-5 under ADR-0038 with gun mode
(`POST /{serviceName}/Tun`), protobuf `Hunk` payloads, and Xray interop in both
directions for VLESS and VMess. P3-13 is closed under ADR-0053:
`transport.multi_mode` selects `POST /{serviceName}/TunMulti` and
`MultiHunk { repeated bytes data = 1; }`. The inbound accepts both methods;
multi mode batches buffers within one logical session and adds no stream IDs
or second multiplexer. Xray 26.11.9 passes in both directions for VLESS and
VMess, including Mux.Cool over the multi stream.

**Phase 3 gate:** QUIC adapter bounded and cancellable; TUIC and Hysteria2
interop against self-hosted reference implementations; gRPC gun and multi
framing/trailer tests; XHTTP ADR and H2
stream-one interop, plus P3-14 h3, P3-15 stream-up, P3-16 packet-up, P3-17
XMUX, P3-18 auto, and P3-19 migration, are complete; fuzz/decoder coverage
where a new codec exists; docs updated.

Open question: whether `quinn` will expose a controller-provided pacing rate;
if so, ADR-0050 can be superseded with the reference 2× BDP window and an exact
pacer.

## Phase 4 — TUN, platforms, production readiness

**Status: not started.** Windows is already a CI target; this phase is about
packet-level ingress, platform behavior, HTTP/1 framing hardening, and the
production-readiness review; an external audit is optional under the current
pre-stability policy.

| ID | Item | Status | Depends on | Exit criteria | Estimate |
| --- | --- | --- | --- | --- | --- |
| P4-1 | TUN inbound | Planned | P1-2, P2-9 | Bounded packet queues, Linux/macOS loopback, no stream reshaping | 5–8 d |
| P4-2 | Transparent proxying (`iptables`/TPROXY) | Planned | P4-1 | Linux-only, documented privileges, routing tests | 3–5 d |
| P4-3 | Platform hardening | Planned | P2-10, P4-1 | Windows/macOS/Linux behavior documented and tested | 2–3 d |
| P4-4 | Production-readiness review | Planned | P2, P3, P4-1 | Close critical/high findings; external audit only if required for the project's stability commitment or an embedder | — |
| P4-5 | Production-readiness claim | Planned | P4-4 | Review findings closed; no open critical/high risks | — |
| P4-6 | HTTP/1 message framing and safe pipelining | Planned | P1-4, ADR-0034 | Content-Length/chunked/trailers, per-request routing, bounding and smuggling tests, fuzz | 2–4 d |

## Dependency graph

```text
P0 decisions/workspace/CI
  |
  v
P1 core (net, config, relay, limits)
  |-- P1 SOCKS5/HTTP/SS2022/direct/routing --> P4-6 HTTP/1 framing
  |
  +--> P2-1 VLESS --+
  +--> P2-2 Trojan --+
  +--> P2-7 VMess --+--> P2-14 client mux
  +--> P2-3 TLS -----+--> P2-4 WS/H2 --+--> P2-12 H2 pooling
  |                                    +--> P3-5 gRPC --> P3-13 gRPC TunMulti (done)
  |                                    +--> P3-6 XHTTP stream-one
  |                                           |--> P3-14 XHTTP h3 --> P3-17 XHTTP XMUX (ADR-0047) --> P3-19 packet-up POST migration (done)
  |                                           |         |--> P3-15 XHTTP stream-up --> P3-18 XHTTP auto (done)
  |                                           +--> P3-16 XHTTP packet-up --> P3-18 XHTTP auto (done)
  +--> P2-5 selectors/health
  +--> P1-6 routing --+--> P2-9 rule sets --> P4-1 TUN
                      +--> P2-10 process rules
  +--> P2-8 sniffing
  +--> P2-11 DNS resolver
  |
  +--> P3-1 datagram/QUIC boundary --> P3-2 QUIC --> P3-3 TUIC --> P3-7 TUIC multi-user
                                                   --> P3-4 Hysteria2 --> P3-9 Brutal parity
                                                                     --> P3-10 Salamander --> P3-20 Salamander batching
                                                                     --> P3-11 Hysteria2 multi-user
                                                                     --> P3-12 masquerade provider
                              P3-2 + P3-3 ---------> P3-8 QUIC pooling
  |
  +--> P4-1 TUN --> P4-2 transparent --> P4-3 platform hardening (also needs P2-10)
  |
  +--> P4-4 production-readiness review --> P4-5 readiness claim
```

## Critical path

1. P3-1 is closed: ADR-0033 defines the datagram boundary and ADR-0035 the
   QUIC endpoint boundary.
2. P3-2 is closed: `marmo-transport::quic` provides bounded stream and datagram
   adapters. P3-3 TUIC and P3-4 Hysteria2 are closed.
3. P3-5, P3-6, P3-14, P3-15, and P3-16 are closed: gRPC ships gun mode over
   the H2 manager, XHTTP `stream-one` ships over H2 and H3, `stream-up` ships
   over both transports with session pairing, and `packet-up` ships with bounded
   reorder buffering. P3-17 is closed: XMUX follows Xray's field names, ranges,
   defaults, and keepalive with hard connection and session caps (ADR-0047).
   `auto` is closed under ADR-0054: clients resolve it to `packet-up`, servers
   accept all three modes, omitted `mode` defaults to `auto`, and the server
   keeps one upload kind and one bounded session table per inbound. P3-19 is
   closed under ADR-0055: packet-up POSTs migrate to a bounded connection pool
   while the GET stays on the original connection. P3-13 is closed under
   ADR-0053: `multi_mode` selects `TunMulti`/`MultiHunk` batching without
   changing connection or session reuse.
4. P3-7 is closed: it adds a bounded multi-user credential table to the TUIC
   inbound without changing the wire format (ADR-0048). P3-8 adds bounded QUIC
   connection pooling to TUIC and Hysteria2 (ADR-0046).
5. P3-11 is closed: the Hysteria2 inbound accepts a bounded multi-user
   credential table without changing the wire format (ADR-0049). P3-9 is
   closed under ADR-0050: the Brutal window follows ACK delay, loss
   compensation and CC-RX selection are correct, and `rate == 0` falls back to
   BBR. P3-10 is closed under ADR-0051 with Salamander obfuscation; P3-12 is
   closed under ADR-0052 with an injected masquerade provider. P3-20 is closed
   with bounded Salamander GSO/GRO batching; Linux validation showed +36% over
   the P3-10 single-segment baseline and above the Hysteria reference. It is
   not a gate item.
6. Phase 4 TUN/transparent depends on routing and platform work; production-readiness review
   is last; an external audit is optional under the current pre-stability policy.

## Future backlog

These are documented capabilities that are not part of the Phase 0-4 exit
criteria. They are tracked here so they do not disappear from the docs.

| ID | Item | Status | Notes |
| --- | --- | --- | --- |
| P5-1 | SOCKS5 outbound | Planned | architecture §2 marks it later work |
| P5-2 | `http_head` health checks, jitter, exponential backoff | Planned | selection/health follow-up |
| P5-3 | Config reload (`ArcSwap`) | Planned | architecture §5 |
| P5-4 | `tracing` spans, structured logs, and complete metrics | Done | ADR-0060; `docs/observability.md`; optional default-on `tracing` in `marmo`/`marmo-transport`; scenario-based `MetricEvent`; `marmo_transport::observe` port |
| P5-5 | XUDP per-packet targets, GlobalID/cone NAT | Deferred | one fixed destination per stream today |
| P5-6 | Shadowsocks 2022 ChaCha20, anti-probing, non-direct UDP, padding policies | Deferred | direct-only UDP today |
| P5-7 | TLS resumption/0-RTT/ECH/OCSP/CRL | Deferred | depends on `rustls` capability |
| P5-8 | Trojan-Go WebSocket/Mux/XTLS | Deferred | not part of standard Trojan |
| P5-9 | WS early data/heartbeat; VLESS `flow`/XTLS Vision | Deferred | compatibility extensions |
| P5-10 | Windows-specific process matching in the embedder resolver | Planned | with P2-10, best-effort |
| P5-12 | VMess authenticated-length option | Deferred | only if a reference client enables Opt A |

## Release packaging order

All four crates take their version from `[workspace.package]`, and path
dependencies pin that version exactly (`=0.0.4`). Bump the workspace version
once, then publish in dependency order, because a crate must be visible in the
crates.io index before anything that depends on it.

| Step | Crate | Depends on |
| --- | --- | --- |
| 1 | `marmo-net` | nothing |
| 2 | `marmo-proto` | `marmo-net` |
| 3 | `marmo-transport` | upstream crates only |
| 4 | `marmo` | the three crates above |

## Out of scope

- Snell (deferred; no official specification).
- WireGuard (L3 VPN, not a stream proxy).
- TLS MITM, fake-IP, subscription formats, GUI, HTTP caching, userspace TCP/IP.
- VMess legacy CFB is not planned.
- TUIC v4/v6 compatibility is not planned; v5 is the current published
  specification. Revisit only with an embedder requirement and a new ADR.
- TUIC 0-RTT and the sing-box `udp_over_stream` extension are not planned for
  P3-3; 0-RTT needs a replay-risk decision, and `udp_over_stream` is a non-TUIC
  extension.
- Hysteria2 port hopping, ACLs, and sniffing are deployment features outside
  the embeddable library; P3-4 provides the core relay, and P3-12 adds static
  and injected file/proxy masquerade.

## Tracking

- Update the status column in the same change that closes an item.
- A Phase 2/3 item is not done without its tests, interop/fuzz evidence, and
  docs.
- New capabilities that change scope need an ADR before implementation.
