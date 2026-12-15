# Changelog

All notable changes to marmo are recorded here. The project has not declared
API stability; APIs and behavior may change between minor releases.

## Unreleased

- Implement ADR-0059 resource limits baseline and accounting:
  - Add the opt-in `session-memory` feature (default off; included in `full`)
    gating an instance-wide `limits.session_memory_bytes` (default 64 MiB)
    byte budget for dynamic payloads across XHTTP packet-up, Mux.Cool,
    TUIC/Hysteria2 reassembly, UDP association queues, VLESS/VMess/Trojan UDP
    queues, and outbound paths. `ByteBudget` uses an `AtomicUsize` CAS counter
    with allocation-free RAII `BufferLease`s (no semaphore permits). Without
    the feature, the configured field is validated but unenforced and
    structural per-session/per-queue limits remain active.
  - Add instance-wide `limits.max_outbound_connections` (default 1024) and
    `limits.max_outbound_sessions` (default 2048) covering pooled and
    non-pooled outbound physical/logical operations and health probes.
  - Raise reference compatibility bounds: Hysteria2 codec
    2048/4096/2048 bytes; per-protocol QUIC profiles (XHTTP H3 128 streams
    2/4/4 MiB 300 s; TUIC/Hysteria2 1024 streams 8/20/20 MiB 1 MiB datagrams
    30 s); H2 streams 256 and pool 4×64; XHTTP session table 1024 and
    packet-up byte cap 32 MiB; Shadowsocks UDP table 512.
  - Add UDP session admission/expiry: Shadowsocks UDP sessions consume the
    shared logical-session budget, TUIC/Hysteria2 inbound associations expire
    by activity, and `idle_timeout_s=0` still leaves a 300 s table safety TTL
    with the 60 s SIP022 floor; reassembly checks the incomplete cap before
    allocation.
  - Keep masquerade defaults (64 MiB streamed body, 64 in flight) and
    WebSocket limits unchanged; record nominal WebSocket memory in the limits
    ledger. Add budget-rejection metrics to `MetricsSnapshot`.
- Implement ADR-0058 connection lifecycle and graceful stream completion:
  - Add RAII operation leases to the session pool, explicit `SlotState`
    (`Active`/`Retired`/`Draining`/`Closed`) and a lease-aware
    `SessionConnection` (`retire`, graceful `close`, forced `abort`,
    `wait_closed`), with `shutdown_grace` sourced from `RuntimeLimits`.
  - Add `marmo_transport::stream::ConnectionLifecycle` and lifecycle tracking
    for H2, H3, QUIC, TUIC, Hysteria2, XHTTP, and inbound connection
    supervisors. H2/H3 stop admission with GOAWAY and drain streams before
    close; H3/XHTTP stream tasks finish cooperatively; H2 streams drain pending
    response data after shutdown; XHTTP packet uploads wait for final POST
    completion on shutdown; inbound Hysteria2/TUIC shutdown drains handlers
    before closing QUIC; QUIC connections keep their endpoint alive while
    active.
  - Fix the packet-up migration slot selection/prune race, remove the three
    early-EOF retry loops and the H2/H3 test keep-alive barriers, and add
    deterministic lease/retire/drain/shutdown tests.
  - Harden shutdown and Mux.Cool cancellation: the pool retires slots
    dynamically during shutdown so late-dialing slots cannot escape cleanup;
    a cancelled Mux.Cool TCP open removes its pre-inserted session and task;
    a remote Mux.Cool END drains buffered downlink frames instead of aborting
    the session task.
  - Treat a peer `STOP_SENDING` on the HTTP/3 request upload half as non-fatal
    so server teardown after the response cannot race the client's final
    request frame; add a deterministic H3 regression test.

- Hard public API cutover (ADR-0056, Phase 3): remove the crate-root re-export
  surface. Public paths are now `marmo::{config, instance, routing, provider,
  metrics, protocol, net, dns}`, `marmo_proto::{id, address}`, and
  `marmo_transport::{stream, relay}` plus the adapter modules `tls`, `ws`,
  `h2`, `h3`, `grpc`, `quic`, and `xhttp`. `Uuid` moved from
  `marmo_proto::vless` to `marmo_proto::id`; shared address codecs moved to
  `marmo_proto::address::{xray, socks}`; masquerade, process, and rule-set
  contracts moved under `marmo::provider`. There are no compatibility aliases.

- Fix Windows binding of a `:0` TCP/UDP pair: retry when the OS reports the
  chosen port as `PermissionDenied` (an excluded or reserved range) as well as
  `AddrInUse`.

- Add capability features for optional transports (ADR-0057). `marmo-transport`
  gains additive `tls`, `ws`, `http2`, `quic` (implies `tls`), `http3`
  (implies `quic`), and `full` features and defaults to `full`; optional
  upstream dependencies (`rustls`, `tokio-rustls`, `ws-net`, `h2`, `h3`,
  `quinn`, and related crates) are gated behind them. `marmo` exposes the same
  transport features plus `dns` and `full`, defaults to
  `["tls", "ws", "http2", "quic", "http3"]`, and forwards transport features
  to `marmo-transport`. `config::compile::capability` is the single
  path-aware validation gate for disabled capabilities while the configuration
  model stays always compiled; minimal builds reject TLS, WebSocket, HTTP/2,
  HTTP/3, QUIC, and DNS configuration with errors naming the missing feature.
  CI now runs default, minimal, and all-feature tests on all platforms,
  single-feature compile checks and minimal clippy/docs on Linux, and minimal
  MSRV tests. Examples and integration tests that require a capability declare
  `required-features`.

- Start the structural refactor under ADR-0056: module concept paths and thin
  facades, a hard public-API cut with no compatibility shims, and one-pass
  configuration compilation.

- Add XHTTP packet-up POST migration (ADR-0055, P3-19): a packet-up session
  keeps its download GET on the original connection and moves POSTs to a
  bounded migration connection when `hMaxRequestTimes` or `hMaxReusableSecs`
  is exhausted. The migration pool is capped at
  `maxConnections + maxMigrations <= 32`; XHTTP H2/H3 stream budgets rise to
  128 for the 64-session XMUX target. The no-slot fallback keeps the request
  budget soft. XMUX interop passed for marmo outbounds over H2/H3 and for an
  Xray H2 client; Xray 26.11.9's H3 client closes migration connections and is
  recorded as a reference limitation.

- Add XHTTP auto mode (ADR-0054, P3-18): `transport.mode` accepts `auto` and
  now defaults to it. Clients resolve `auto` to `packet-up`; inbounds accept
  `stream-one`, `stream-up`, and `packet-up`, park a download until the first
  upload claims the kind, keep one upload kind per session ID, and bound
  unfinished sessions at 128 per inbound. Configs that relied on the implicit
  `stream-one` default must now set `"mode": "stream-one"` explicitly. Auto
  interop against Xray 26.11.9 passed for VLESS and VMess over H2 and H3 in
  both directions.

- Fix XHTTP packet-up session retention: a paired session is released when its
  download stream ends, so one inbound no longer rejects new sessions after
  128 lifetime packet-up sessions.

- Add Xray-compatible gRPC multi-mode (ADR-0053, P3-13):
  `transport.multi_mode` selects `POST /{service}/TunMulti` and
  `MultiHunk { repeated bytes data = 1; }` on outbounds. Inbounds accept both
  `/Tun` and `/TunMulti` and select the parser from the path. Entries are
  concatenated into the same byte stream, so multi mode batches buffers within
  one logical session; it adds no stream IDs, second multiplexer, pool, or
  admission rule. The decoder caps each message at 1024 entries and keeps the
  4 MiB message limit. Reference interop against Xray 26.11.9 passed for
  VLESS and VMess in both directions, including Mux.Cool over the multi
  stream.

- Add a Hysteria2 injected masquerade provider (ADR-0052, P3-12):
  `masquerade.type = "provider"` hands unauthenticated HTTP/3 probes to an
  embedder-supplied `MasqueradeProvider` registered by inbound tag. The provider
  returns bounded headers and either an inline `Bytes` body or a streamed
  `AsyncRead`; the library never opens files or performs outbound HTTP.
  Requests carry only the origin-form path, sanitized headers, and the QUIC
  peer address. Defaults are 1 MiB inline, 64 MiB streamed (4 GiB hard maximum),
  5 s provider call timeout, 30 s idle and 10 min total body deadlines, and 64
  in-flight calls; `MasqueradeLimits` configures them. `H3Reply` now carries
  `H3Body::{Bytes, Reader}` and `h3::serve_with` accepts an async handler and
  body limits. **Breaking:** `MasqueradeKind` gains `Provider`, and `H3Reply`
  and `h3::serve_with` change shape.

- Add bounded segment-aware GSO/GRO batching to the Hysteria2 Salamander
  wrapper (P3-20): sends carry independent salts per segment, one inner GSO
  batch, a 64-segment cap, buffered salts, and receive-side GRO compaction.
  Linux Docker benchmark: 444.9 MiB/s versus 327.4 MiB/s for the single-segment
  P3-10 baseline (+36%) and 238.7 MiB/s for the Hysteria reference. The
  95%-of-plain target was withdrawn because per-packet BLAKE2b is mandatory;
  macOS is unchanged because `quinn-udp` GSO is Linux/Windows only.
- Add Hysteria2 Salamander obfuscation (ADR-0051, P3-10): an optional `obfs`
  object with `type: "salamander"` and a 4–1024-byte pre-shared key wraps every
  QUIC UDP datagram as `[8-byte salt][BLAKE2b-256(PSK || salt) XOR payload]`.
  The QUIC-visible payload is reduced to 1464 bytes, the endpoint keeps bounded
  64 KiB send/receive buffers, and GSO/GRO is single-segment in P3-10. The
  typed Hysteria2 inbound/outbound variants and `Quic*Options` gain breaking
  `obfs` fields; JSON remains backward compatible with schema revision 3.
  Reference interop against Hysteria 2.14.0 passed for Salamander TCP and UDP
  in both directions. Bounded GSO/GRO batching is closed under P3-20.
- Add Hysteria2 Brutal pacing parity (ADR-0050): the controller now uses an
  ACK-delay-compensated 1×–2× BDP window, five-slot ackRate loss compensation,
  and a BBR fallback when the rate is `0`. `Hysteria-CC-RX` selection follows
  the protocol: client `auto` selects BBR, server `0` lets the client use its
  own `up_bps`, and a positive server rate is capped by the client's `up_bps`.
  The inbound answers `hysteria-cc-rx: 0` instead of `auto`. The `quinn` pacer
  token-bucket shape remains approximate; exact pacer parity waits for an
  upstream hook. The rate handle remains endpoint-wide (ADR-0046), so a
  multi-client inbound shares the most recent positive rate. Reference interop
  against Hysteria 2.14.0 passed for Brutal TCP/UDP, the `auto` fallback, and
  the existing BBR/multi-user/pool cases.
- Add Hysteria2 multi-user authentication (ADR-0049): a Hysteria2 inbound
  accepts either the existing opaque `password` or a bounded `users` array of
  up to 1024 `{id, password}` entries. Multi-user clients send `id:password`;
  IDs are ASCII case-insensitive, duplicates are rejected, passwords zeroize on
  drop, and failed authentication keeps the masquerade path. **Breaking:**
  `Inbound::Hysteria2` now carries `auth: Hysteria2Auth` instead of
  `password`; JSON input remains backward compatible. Reference interop
  against Hysteria 2.14.0 passed for two users in both directions.
- Add TUIC multi-user inbound credentials (ADR-0048): a TUIC inbound accepts
  either the legacy `uuid` + `password` pair or a `users` array of up to 1024
  entries. Duplicate UUIDs are rejected, secrets zeroize on drop, and
  authentication looks up the credential by UUID before the constant-time
  exporter token check. **Breaking:** `Inbound::Tuic` now carries
  `users: Vec<TuicUser>` instead of `uuid`/`password`; JSON input remains
  backward compatible. Reference interop against sing-box 1.14.7 passed for
  two users in both directions.
- Add XHTTP XMUX connection reuse (ADR-0047): `transport.xmux` follows Xray's
  field names, integer/`"from-to"` ranges, defaults, and H2/H3 keepalive, with
  a 16-connection and 256-session safety cap. H3 now uses the shared
  `SessionPool`; XHTTP connection counters are exposed in `MetricsSnapshot`.
  Packet-up mid-session POST migration is tracked as P3-19.
- Add bounded QUIC connection pooling for TUIC and Hysteria2 outbounds
  (ADR-0046): `mux.mode = "auto"` or `"transport"` enables up to four
  authenticated connections per outbound with least-loaded selection,
  per-connection authentication and UDP namespaces, and connection counters.
- **Breaking:** schema version 3 replaces the outbound `mux` and `xudp`
  booleans with the `mux` object from ADR-0044. `mux.mode = "protocol"` is the
  Mux.Cool pool, `mux.mode = "transport"` selects the HTTP/2 pool, and
  `mux.udp = "xudp"` replaces the old `xudp` flag. Version 2 documents are
  rejected with a migration hint.
- Unify outbound pools behind `SessionPool` and inbound admission behind one
  session budget (ADR-0043).
- Replace the license deny-list with `cargo deny check licenses` and
  `.deny.toml`, enforcing the ADR-0020 allowlist over the all-features crate
  graph. `cargo-audit` remains the advisory scanner.
- Unify the RustCrypto dependencies on the `digest` 0.11 generation:
  `sha2` 0.11, `hmac` 0.13, `md-5` 0.11, and `shake` 0.1 for SHAKE128.
  `sha3` 0.10 is removed, so `block-buffer`, `crypto-common`, and
  `cpufeatures` no longer appear in two generations.
- Enable the `zeroize` feature on the digest, AEAD, and BLAKE3 crates, and
  disable the unused `alloc`/`getrandom` defaults of `aes-gcm`. The protocol
  crate no longer pulls `getrandom` through `aes-gcm`.
- Update `hickory-resolver` to 0.26.4, `rustls` to 0.23.48, and `base64` to
  0.23 with the safe non-SIMD feature set. Move `quinn-proto` into workspace
  dependencies so it stays aligned with `quinn`.
- Add authenticated-input fuzz targets for SS2022 TCP/UDP and VMess. The new
  `ss2022_tcp_auth`, `ss2022_udp_auth`, and `vmess_auth` targets seal arbitrary
  fuzz plaintext with fixed keys, reaching post-auth address, padding, length,
  and chunk parsing instead of stopping at AEAD authentication.
- Add in-tree, ignored interop harnesses for TUIC (sing-box), Hysteria2
  (Hysteria), Shadowsocks 2022 (shadowsocks-rust), Trojan (Xray and
  trojan-gfw), VLESS HTTP/2 (V2Ray), and HTTP/1 plus SOCKS5 (curl). The
  reference binaries and their configs remain uncommitted, and the harnesses
  stay outside CI. A shared `tests/support` module covers temporary configs,
  process lifetime, readiness, echo servers, and SOCKS5 TCP/UDP helpers.
- Add Hysteria2 inbound and outbound over QUIC (ADR-0037): HTTP/3
  authentication, TCP request/response streams, QUIC-datagram UDP with bounded
  fragmentation/reassembly, static-string masquerade with a 404 default,
  constant-time credentials, and a bounded Brutal-compatible fixed-rate
  controller. Reference interop against self-hosted Hysteria 2.14.0 passed for
  TCP and UDP in both directions. Salamander, multi-user auth, exact Brutal
  parity, and an injected masquerade provider are follow-ups (P3-9..P3-12).
- Add TUIC v5 inbound and outbound over QUIC (ADR-0036): TLS-exporter
  authentication, TCP relays, native and quic-mode UDP, fragmentation and
  bounded reassembly, full-cone direct replies, heartbeats, and CUBIC/NewReno/BBR
  congestion control. TUIC is a UDP-only listener; `tls.alpn` defaults to `h3`.
  Reference interop against self-hosted sing-box 1.14.6 passed for TCP and both
  UDP modes in both directions.
- Add a bounded QUIC endpoint, stream, and datagram adapter in
  `marmo-transport` on `quinn` 0.11 (ADR-0035). Default features are disabled
  so `aws-lc-rs` remains the only crypto provider; the adapter sets fixed
  stream, window, datagram, idle, handshake, and incoming-queue bounds instead
  of inheriting `quinn` defaults. TLS configuration reuses the existing
  `rustls` build path, and the client verifies the negotiated ALPN protocol.
- Close the P3-1/P3-2 roadmap items. TUIC and Hysteria2 remain future work;
  `quinn` adds a transitive `tracing` dependency, but the library still
  installs no subscriber and records no payloads.
- Add QUIC loopback tests for concurrent streams, unidirectional streams,
  half-close, datagram echo and oversize rejection, ALPN mismatch, idle
  timeout, connection refusal, and endpoint close.

## 0.0.4 - 2026-11-25

- Second internal security audit hardening: fixed a remote UTF-8 suffix-slice
  panic, a WebSocket backpressure write-amplification path, an unbounded DNS
  and process cache FIFO, Mux.Cool UDP routing bypass, H2 `JoinSet` retention
  and outbound dial storms, and several protocol/encoding bounds.
- IDNA canonicalization now covers `Endpoint` domains and exact/suffix rules;
  post-IDNA output is restricted to host characters, empty labels, leading
  dots, and over-long labels are rejected, and rule values are validated
  instead of silently becoming dead rules.
- SS2022 and VMess replay filters reject new entries when full instead of
  evicting active entries; SS2022 response salts and UDP server session IDs
  must differ from the client side. VMess empty chunks are authenticated.
- WebSocket adds an opt-in `transport.origins` allowlist (ADR-0021 amendment),
  h2 inbound enforces ALPN, and h2/wss report negotiated ALPN through
  `AcceptedStream`. SOCKS5 CONNECT no longer exports BND.ADDR, and
  `tls.insecure` accepts only literal loopback IPs.
- Security-assurance policy: external independent audit is an accepted risk
  for the 0.x line, and the 24-hour fuzz soak is replaced by the short bounded
  CI fuzz smoke.
- Security hardening from the earlier internal audit: Shadowsocks 2022 UDP
  timestamps are validated in both directions, TCP request salts are rejected
  for 60 seconds, and SS UDP sessions last at least 60 seconds.
- Direct UDP replies are filtered against a bounded set of destinations the
  association actually contacted, closing a wildcard-socket injection path.
  UDP outbounds now share an internal `Datagram` boundary (ADR-0033); replies
  from unknown sources report non-fatal `DatagramError::NoReply` instead of
  closing the association.
- Inbound Mux.Cool sessions now take a per-instance session permit, run under
  the handshake deadline, and count downlink traffic against the physical idle
  timer.
- Domain names drop a trailing DNS root dot before routing; exact and suffix
  matching are ASCII-case-insensitive.
- HTTP forward requests strip fields nominated by `Connection:`, keep framing
  headers, and treat every byte after the single parsed head as an opaque body
  or tunnel; pipelining is an explicit non-goal until P4-6 (ADR-0034).
- `Config` is now validated by construction (ADR-0032): the serde document is
  private, `Config::from_json` and `ConfigBuilder` share one validation pass,
  and read-only accessors replace public fields. `Inbound` and `Outbound` are
  protocol-tagged enums carrying parsed endpoints, UUIDs, and zeroizing
  `SecretString` credentials. The JSON `Limits` type is separate from the
  runtime `RuntimeLimits`, and the `ConfigLimits` alias is removed. `Config`
  is input-only: JSON parsing and the builder are the supported constructors.
- Shadowsocks request/response state has redacted `Debug` output and zeroizes
  retained subkeys; VMess body ciphers keep a zeroized raw-key copy.
- The fuzz smoke job now runs the Mux.Cool target; the docs/CI matrix covers
  handshake deadlines and a multi-thread runtime.
- Added an opt-in DNS subsystem behind the non-default `dns` feature
  (ADR-0030): bounded TTL cache, UDP/TCP/DoT/DoH upstreams, two-tier fallback,
  a total lookup deadline, an in-flight limit, and a public `DnsResolver`
  override. Direct TCP/UDP and proxy-server dials use it; routing-time IP
  rules still see literal addresses only.
- MSRV is now Rust 1.88, raised for `hickory-resolver` 0.26.3. The dependency
  is optional and compiled only with `dns`.
- DNS query/cache-hit/fallback/failure metrics and a redacted config `Debug`.
- Injected domain and IP sets through `DomainSet`/`IpSet`, plus
  `domain_keyword`, `port_range`, `inbound`, `domain_set`, and `geoip`
  matchers; the library never reads rule-set files or requests data at runtime
  (ADR-0028).
- Injected process identity through `ProcessResolver`, `process_name` and
  `process_path` matchers, a bounded cache, lookup timeout, in-flight limit,
  and fail-open unknown handling (ADR-0029).
- Domain names are canonicalized to ASCII/punycode with IDNA at parse time;
  exact/suffix rules use the same form and routing comparisons are
  case-insensitive.
- `aho-corasick` is a new `marmo` dependency for inline keyword matching.
- VMess AEAD inbound and outbound: TCP, direct UDP, inbound Mux.Cool
  termination, AES-128-GCM and ChaCha20-Poly1305, bounded auth-ID replay
  filter, and TLS/WebSocket/HTTP2 transports (ADR-0025).
- `marmo-proto` adds the `vmess` and `mux` codecs and a `vmess` fuzz target.
- VLESS inbound terminates full Mux.Cool for TCP and UDP sessions, sharing the
  VMess dispatcher (ADR-0026). The VLESS outbound keeps UoT/XUDP.
- Client-side Mux.Cool pooling for VMess and VLESS with `"mux": true`:
  bounded connection/session tables, TCP and UDP, per-datagram UDP targets,
  keep-alive, and idle close (ADR-0027).
- Removed the duplicate `xudp` codecs and fuzz target; the `xudp: true` mode
  now uses the shared Mux.Cool codec (ADR-0027).
- Root-level HTTP/2 multiplexing and pooling (ADR-0031): VLESS and VMess
  inbounds serve every stream on one connection under a separate stream budget,
  and their outbounds reuse up to four connections with 16 streams each and 64
  streams in flight. New `h2_streams_*` metrics cover accepted, active,
  rejected, and closed streams.
- `marmo-transport` no longer implements `Layer` for `H2Client` and
  `H2Server`; `Instance` uses `H2ClientConnection` and `H2ServerConnection`
  instead. The one-shot `connect`/`accept` methods remain, and `LayerError::H2`
  is removed.
- Fixture parity for every codec: golden wire images under
  `crates/marmo-proto/tests/fixtures/`, a dedicated Mux.Cool fuzz target,
  corpus provenance in `fuzz/corpus/README.md`, HTTP/SOCKS5 protocol notes, and
  a differential interop matrix in `docs/protocols/interop.md`. Phase 2 is
  complete; P2-13 is closed.

## 0.0.3 - 2026-11-21

- Rust workspace: `marmo`, `marmo-proto`, `marmo-net`, and `marmo-transport`
  (ADR-0019, ADR-0024).
- Inbounds: SOCKS5 TCP/UDP, HTTP CONNECT/forward, Shadowsocks 2022 TCP/UDP,
  Trojan TCP/UDP with routed fallback, and VLESS TCP/UoT/XUDP over TLS, WS,
  and HTTP/2.
- Outbounds: direct, HTTP CONNECT, Shadowsocks 2022, Trojan, VLESS, and
  selectors (manual, round-robin, random, fallback, least-latency) with
  optional TCP health probes.
- TLS 1.3 through `rustls` with ALPN, mTLS, and the platform verifier;
  WebSocket through `ws-net`; HTTP/2 through `h2` (ADR-0018, ADR-0021).
- Global limits and timeouts, shared idle and absolute handshake deadlines,
  and connection/byte/timeout/UDP-session/health metrics with an optional
  `MetricsSink`.
- Strict JSON schema version 2; TLS credentials are inline PEM (ADR-0023).
- Decoder fuzz targets: SS2022 TCP/UDP, SOCKS5, Trojan, VLESS, XUDP, and HTTP.

## 0.0.2 - 2026-11-19

### Added

- Outbound selectors: manual, round-robin, random, fallback, and
  least-latency, with optional active TCP health probes and passive latency
  samples.
- VLESS outbound and inbound over TLS: UUID authentication, TCP, simple UoT,
  and Xray-compatible XUDP.
- TLS 1.3 server and client with ALPN, mTLS, ECDSA credentials, bounded
  handshakes, and transport-aware defaults.
- HTTP/2 and WebSocket transports, including compression, subprotocols,
  multiplexing, trailers, and bounded frames.
- Trojan inbound/outbound over TLS with TCP, UDP ASSOCIATE, and optional
  routed fallback.
- Standalone Shadowsocks 2022, Trojan, and VLESS examples.
- Local interop against Xray and trojan-gfw for TCP and UDP.

### Changed

- Global limits: 1024 TCP connections, 10 s handshake, 300 s idle, 1 s
  half-close grace; UDP remains outside `max_connections`.
- TLS, HTTP/2, and WebSocket were hardened and bounded; TLS 1.2-only peers are
  rejected by the TLS 1.3 client.
- Per-connection protocol failures are debug-level so they cannot flood
  embedder logs.
- License changed to MIT OR Apache-2.0 for the next release (ADR-0020).

### Fixed

- Relay writes use a mutable stack copy instead of mutating read-only slice
  descriptors.
- HTTP/2 and WebSocket handshake timers can no longer abort a live connection
  after a successful handshake.
- WebSocket close, ping, continuation, and compressed-frame handling follow
  RFC 6455/7692 more strictly.

## 0.0.1 - 2026-11-19

- Initial MVP: strict JSON config, `Instance` lifecycle, TCP/UDP relay,
  SOCKS5 CONNECT and UDP ASSOCIATE, HTTP CONNECT and forward proxying,
  Shadowsocks 2022 TCP/UDP, direct outbound, rule-based routing, and metrics.

## Known limitations

- QUIC/TUIC/Hysteria2, gRPC/XHTTP, DNS cache/DoH, sniffing, rule sets,
  process rules, `http_head` health checks, jitter, and exponential backoff are
  not implemented.
- The VMess authenticated-length option is not implemented; legacy VMess CFB
  is not planned. Client-side Mux.Cool pooling is available with `mux: true`.
- The library is not production-ready and has not had an external audit.
