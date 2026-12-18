# Architecture Decision Records

One file per decision. ADRs are immutable once accepted: change a decision by
superseding it with a new ADR, never by editing history. A decider-requested
clarification may be appended as an explicit `## Amendment` section with the
date.

## Process

1. Copy `0000-template.md` (or run `.agents/skills/adr/scripts/new-adr.sh <slug>`).
2. Set `Status: Proposed`, name the options, and state a recommendation.
3. Add a row to the index below and link the ADR from
   [`docs/architecture.md`](../architecture.md) when it affects the design.
4. The user decides. Proposed is not approved: do not implement it.
5. On approval, set `Status: Accepted`, keep the chosen option, and reconcile
   `docs/architecture.md`. On rejection, set `Status: Rejected` and record why.

Statuses: `Proposed` → `Accepted` | `Rejected` | `Superseded by ADR-NNNN`.
ADR-0001 through ADR-0016 are retained as historical records from the initial
implementation. Their bodies are unchanged; the current Rust decisions are
ADR-0017 onward.

## Index

| ADR | Topic | Status | Outcome |
| --- | --- | --- | --- |
| [0001](0001-io-runtime.md) | I/O and concurrency runtime | Historical; superseded by ADR-0017 | initial runtime |
| [0002](0002-scope-and-phasing.md) | Scope and delivery phases | Historical; carried over | Snell deferred; WireGuard abandoned |
| [0003](0003-core-abstractions.md) | Core interfaces and dispatch | Historical; superseded by ADR-0017 | initial vtable interfaces |
| [0004](0004-transport-composition.md) | Transport composition | Accepted; in-tree clause superseded | nested dialers |
| [0005](0005-routing-engine.md) | Routing engine | Accepted; rule-set delivery superseded by ADR-0028 | first-match rules |
| [0006](0006-outbound-selection.md) | Outbound selection | Accepted | five strategies; probes opt-in |
| [0007](0007-tls-quic-dependencies.md) | TLS, QUIC, crypto dependencies | Historical; superseded by ADR-0018 | initial in-tree policy |
| [0008](0008-api-and-config.md) | Public API, config, errors | Accepted; re-expressed in Rust; amended (2026-12-06) | lifecycle facade; strict JSON |
| [0009](0009-licensing-and-interop.md) | Licensing and interop hygiene | License half superseded by ADR-0020 | clean-room rule remains |
| [0010](0010-tls-module-package.md) | TLS module package | Historical; superseded by ADR-0019 | initial TLS package |
| [0011](0011-trojan-inbound-fallback.md) | Trojan inbound fallback | Accepted | optional routed fallback |
| [0012](0012-tls-alpn.md) | TLS ALPN negotiation | Accepted; implementation replaced | ALPN, mTLS, KeyUpdate |
| [0013](0013-http2-package.md) | HTTP/2 transport package | Historical; superseded by ADR-0019 | initial H2 package |
| [0014](0014-websocket-package.md) | WebSocket transport package | Historical; superseded by ADR-0019 | initial WS package |
| [0015](0015-connection-limits-and-timeouts.md) | Connection limits and timeouts | Accepted | global limits and deadlines |
| [0016](0016-protocol-transport-wiring.md) | Protocol transport wiring | Accepted; H2 method superseded by ADR-0022; H2 one-stream clause superseded by ADR-0031 | VLESS transport object |
| [0017](0017-language-and-runtime.md) | Language, runtime, and interface model | Accepted; amended (2026-11-21, 2026-12-06) | Rust + tokio |
| [0018](0018-dependencies-and-crypto.md) | Dependencies and crypto backend | Accepted; amended (2026-12-06) | `rustls` + `aws-lc-rs`; `cargo-deny` license gate |
| [0019](0019-workspace-and-packaging.md) | Workspace layout and packaging | Accepted; fifth crate superseded by ADR-0024; amended (2026-12-06) | four published crates |
| [0020](0020-license.md) | License change | Accepted; amended (2026-12-06) | MIT OR Apache-2.0; `cargo-deny` allowlist |
| [0021](0021-websocket-backend.md) | WebSocket backend and permessage-deflate | Accepted; amended (2026-11-25) | `ws-net` + tokio pump; opt-in origin allowlist |
| [0022](0022-vless-http2-method.md) | VLESS HTTP/2 transport method | Accepted | `PUT` client, no content type |
| [0023](0023-tls-credentials-inline.md) | TLS credentials as inline configuration | Accepted | inline PEM; schema v2 |
| [0024](0024-drop-testkit.md) | Drop the unused testkit crate | Accepted (2026-11-21) | four published crates |
| [0025](0025-vmess-aead.md) | VMess AEAD, UDP, and Mux.Cool | Accepted (2026-11-22); amended (2026-12-06) | AEAD inbound/outbound; Mux.Cool inbound; `shake` for SHAKE128 |
| [0026](0026-vless-mux.md) | VLESS inbound Mux.Cool | Accepted (2026-11-22) | shared Mux.Cool dispatcher |
| [0027](0027-client-mux.md) | Client-side Mux.Cool outbound | Accepted (2026-11-22); config superseded by ADR-0044 | shared pool; `mux.mode = "protocol"` |
| [0028](0028-rule-sets.md) | Injected rule sets | Accepted (2026-11-22) | `DomainSet`/`IpSet`; no library format |
| [0029](0029-process-identity.md) | Process identity injection | Accepted (2026-11-22) | injected resolver; no OS lookup in the library |
| [0030](0030-dns-resolver.md) | DNS cache and DoH/DoT resolver | Accepted (2026-11-22); amended (2026-12-06) | `dns` feature; built-in + injected resolver; MSRV 1.88; hickory 0.26.4 |
| [0031](0031-root-http2-multiplexing.md) | Root-level HTTP/2 multiplexing and pooling | Accepted (2026-11-23) | root H2 managers; fixed 4/16/64 outbound bounds; inbound stream budget |
| [0032](0032-validated-config-api.md) | Validated configuration and runtime limits | Accepted (2026-11-24); amended (2026-12-06) | opaque `Config`; `ConfigBuilder`; typed schema; `Limits`/`RuntimeLimits` split |
| [0033](0033-datagram-boundary.md) | Datagram boundary for UDP outbounds | Accepted (2026-11-24) | `Datagram`/`BoxDatagram`; `DatagramError::NoReply`; remove `UdpOutbound` |
| [0034](0034-http1-single-request-policy.md) | HTTP/1 single-request forwarding policy | Accepted (2026-11-24) | one routed head; opaque remainder now; full framing as P4-6 |
| [0035](0035-quic-endpoint-boundary.md) | QUIC endpoint boundary and `quinn` adapter | Accepted (2026-11-29) | root endpoint + fixed bounds; no config change in P3-2 |
| [0036](0036-tuic-v5.md) | TUIC v5 inbound and outbound | Accepted (2026-11-29) | v5 only; UDP-only listener; native/quic UDP; full-cone direct |
| [0037](0037-hysteria2.md) | Hysteria2 inbound and outbound | Accepted (2026-12-01) | HTTP/3 auth; TCP/UDP; static string masquerade; Brutal approximation; P3-9..P3-12 follow-ups |
| [0038](0038-grpc-transport.md) | gRPC transport over HTTP/2 | Accepted (2026-12-02) | in-tree framing; gun mode; TLS + h2; P3-13 TunMulti follow-up (closed by ADR-0053) |
| [0039](0039-xhttp-stream-one.md) | XHTTP stream-one transport over HTTP/2 | Accepted (2026-12-03); amended (2026-12-06) | H2 stream-one; TLS + h2; padding; P3-14 h3, P3-15 stream-up, P3-16 packet-up follow-ups |
| [0040](0040-xhttp-h3.md) | XHTTP stream-one over HTTP/3 | Accepted (2026-12-03) | H3 stream-one; exact `h3` ALPN; UDP-only inbound; single outbound connection; P3-17 XMUX follow-up |
| [0041](0041-xhttp-stream-up.md) | XHTTP stream-up over HTTP/2 and HTTP/3 | Accepted (2026-12-06) | Two requests per session; path session ID; bounded session table; keep-alive; P3-16 reuses the model |
| [0042](0042-xhttp-packet-up.md) | XHTTP packet-up over HTTP/2 and HTTP/3 | Accepted (2026-12-06) | Sequential POSTs; bounded reorder buffer; separate packet table; auto closed by ADR-0054 |
| [0043](0043-unified-mux.md) | Connection and session model for multiplexing | Accepted (2026-12-06) | connection plane; carrier contract; one pool and session budget; architecture rewrite |
| [0044](0044-mux-config.md) | Mux and UDP configuration | Accepted (2026-12-06) | two-axis `mux` object; `xudp` becomes UDP carriage; no booleans; schema 3 |
| [0045](0045-schema-versioning.md) | Schema revision policy | Accepted (2026-12-06) | single monotonic revision; 3 now; one accepted revision; freeze at the stability milestone |
| [0046](0046-quic-pooling.md) | QUIC connection pooling | Accepted (2026-12-07) | four-connection pool; 64 sessions per connection; least-loaded; `mux.mode` for TUIC/Hysteria2 |
| [0047](0047-xhttp-xmux.md) | XHTTP XMUX connection reuse | Accepted (2026-12-07) | Xray-compatible `transport.xmux`; reference defaults/ranges; bounded reuse policy on `SessionPool`; H2/H3 integration; packet-up migration closed by ADR-0055 |
| [0048](0048-tuic-multi-user.md) | TUIC v5 multi-user inbound | Accepted (2026-12-10) | bounded credential table (1024); schema 3; no user-management API |
| [0049](0049-hysteria2-multi-user.md) | Hysteria2 multi-user authentication | Accepted (2026-12-11) | shared `users` array; ASCII case-insensitive IDs; 1024 entries; schema 3; no verifier storage |
| [0050](0050-hysteria2-brutal-parity.md) | Hysteria2 Brutal pacing parity within `quinn` 0.11 | Accepted (2026-12-11) | ACK-delay-compensated 1×–2× BDP window; ackRate loss compensation; BBR fallback; CC-RX selection; no fork |
| [0051](0051-hysteria2-salamander.md) | Hysteria2 Salamander obfuscation | Accepted (2026-12-11) | flat `obfs`; `AsyncUdpSocket` wrapper; 1464/1472 MTU; single-segment P3-10; P3-20 bounded GSO/GRO batching closed |
| [0052](0052-hysteria2-masquerade-provider.md) | Hysteria2 injected masquerade provider | Accepted (2026-12-12) | per-inbound provider; async H3; `Bytes`/`Reader` bodies; configurable stream caps; embedder-owned file/proxy and SSRF policy |
| [0053](0053-grpc-multi-mode.md) | gRPC multi-mode framing (`TunMulti`) | Accepted (2026-12-13) | `MultiHunk` batch framing; both `/Tun` and `/TunMulti` accepted; `transport.multi_mode`; no new pool or stream IDs |
| [0054](0054-xhttp-auto.md) | XHTTP `auto` mode and server dispatch | Accepted (2026-12-13) | Client `auto` = packet-up; server accepts all three modes; omitted `mode` = `auto`; schema 3 |
| [0055](0055-xhttp-packet-migration.md) | XHTTP packet-up POST migration | Accepted (2026-12-13) | `PacketPoster` boundary; bounded migration pool; fallback to current connection; XHTTP H2/H3 stream budget 128; schema 3 |
| [0056](0056-module-concept-paths.md) | Module concept paths and facades | Accepted (2026-12-14) | concept tree with thin facades; dependency direction; public concept paths only; no compatibility shims; no new crate |
| [0057](0057-capability-features.md) | Capability features for optional transports | Accepted (2026-12-14) | additive `tls`/`ws`/`http2`/`quic`/`http3` gates; default transports; DNS still opt-in; no backend selection |
| [0058](0058-graceful-stream-completion.md) | Graceful stream completion and connection retirement | Accepted (2026-12-15) | lifecycle boundary for current/future transports: operation leases, owner retire/drain/close, graceful adapter shutdown |
| [0059](0059-resource-limits-baseline.md) | Resource limits baseline and accounting | Accepted (2026-12-15); amended (2026-12-15) | reference-compatible per-protocol profiles; opt-in `session-memory` atomic byte budget; XHTTP/reassembly charging; UDP expiry; per-protocol QUIC windows/streams/idle; outbound budgets 1024/2048; masquerade defaults retained; Hysteria2 2048/4096/2048; H2/XHTTP/SS UDP caps widened |

| [0060](0060-observability-tracing-metric-events.md) | Observability: tracing feature and metric event contract | Accepted (2026-12-19) | separate tracing and metrics surfaces; optional default-on `tracing` in `marmo` and `marmo-transport`; internal no-op facade; scenario-based `MetricEvent` and `marmo_transport::observe` port; documented span/event directory |

ADR-0001, 0003, 0007, 0010, 0013, and 0014 are superseded. ADR-0009 is
superseded only in its license half; its clean-room protocol rule remains in
force. ADR-0002, 0005, 0006, 0008, 0011, 0012, 0015, and 0016 carry over; their
current Rust expression is in `docs/architecture.md`.
