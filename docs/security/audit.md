# Security audit

- Status: current Rust implementation, internally audited. No external
  independent audit is planned for the 0.x line; that is an accepted risk
  (§3.1, §4). The release must not claim independent security assurance.
- Scope: threat model, implemented controls, open obligations, accepted
  security-assurance decisions, and the remaining release checks.
- Related: ADR-0009 (clean-room), ADR-0018 (dependencies and crypto),
  ADR-0020 (license), ADR-0028 (injected rule sets), ADR-0029 (process
  identity injection), ADR-0030 (DNS resolver), ADR-0035 (QUIC endpoint),
  ADR-0036 (TUIC v5), ADR-0037 (Hysteria2).
- Resource limits ledger: [limits.md](limits.md) records the normative bounds,
  aggregate formulas, enforcement points, and lifecycle rules.

## 1. Threat model

Assets: client credentials (VLESS UUID, Shadowsocks PSK, Trojan password
hash), TLS private keys and session secrets, routing policy, and process
availability.

Adversaries:

1. An unauthenticated network peer that can send arbitrary bytes to an inbound
   listener, including slow or truncated handshakes.
2. An authenticated but malicious proxy client that sends hostile framing after
   authentication.
3. A malicious or compromised upstream TLS server, proxy peer, or DNS resolver.
4. A malicious configuration file is treated as trusted input from the
   embedder; parsing is still bounded so a huge file cannot allocate without
   limit.

Out of scope: a compromised embedder process, OS/kernel bugs, physical access,
side-channel and micro-architectural attacks, traffic analysis, and protocols
not implemented in this revision (Hysteria1 and other protocols absent from the
support matrix).

## 2. Implemented controls

- **Transport parsers are upstream.** TLS is `rustls`; HTTP/2 is `h2`;
  WebSocket is `ws-net`; QUIC is `quinn`. The library owns configuration and
  adapters, not the protocol state machines.
- **Bounded input.** Config is capped at 4 MiB. HTTP heads, protocol headers,
  UDP packets, WebSocket messages, and HTTP/2 frames have fixed bounds checked
  before allocation or copying. gRPC gun mode validates `POST`, the service
  path, `application/grpc`, a 4 MiB message cap, the protobuf `Hunk` field, and
  `grpc-status` trailers; multi mode additionally bounds each `MultiHunk` to
  1024 data entries, rejects unknown fields and trailing bytes, and concatenates
  entries into the same stream (ADR-0053). XHTTP stream-one validates `POST`, the normalized
  path, `application/grpc`, and a bounded `x_padding` value; XHTTP stream-up
  adds path session IDs, a 1024-entry per-inbound session table, a 30-second
  unpaired TTL, and bounded keep-alive padding. XHTTP packet-up adds
  canonical sequence IDs, a 1,000,000-byte POST limit, and 30-post / 32 MiB
  per-session reorder bounds charged to the shared opt-in byte budget when
  `session-memory` is enabled. XHTTP auto uses one bounded table per inbound
  (1024 sessions total), claims one upload kind per session, parks a download
  until the first upload, and applies the same 30-second unpaired TTL and
  packet reorder bounds. Packet-up POST migration keeps the GET on the original
  connection, moves exhausted POSTs to a migration pool bounded by
  `maxConnections + maxMigrations <= 32`, and falls back to the current
  connection (soft request budget) only when no migration slot is available.
  XHTTP H2 stream budget is 256 and H3 profile is 128 so 64 sessions can hold a GET and one
  in-flight POST each. Request and response bodies remain streamed over H2 or
  the QUIC/H3 adapter.
- **Cancellation.** Every connection owns a child token; spawned tasks are
  owned by a `JoinSet`, a `TaskTracker`, or an explicitly held abort handle. A
  dropped handshake does not leave an authenticated session reachable. Process
  resolver calls run on `spawn_blocking`; a lookup timeout detaches the
  blocking call and relies on the provider's own bound.
- **Limits.** `max_connections`, handshake deadline, idle deadline, and
  half-close grace are enforced by the instance (ADR-0015); see
  [limits.md](limits.md) for the normative ledger and aggregate formulas.
  Multiplexed HTTP/2
  adds fixed bounds: one connection serves at most 256 streams, the outbound
  pool holds four connections and 256 streams in flight, and inbound streams
  have a separate `max_connections` budget so a single TCP connection cannot
  bypass the connection cap without bound (ADR-0031). Mux.Cool has its own
  per-instance logical-session budget in addition to the 128-session physical
  cap. When the opt-in `session-memory` Cargo feature is enabled (default off),
  dynamic payload buffers share the configurable `limits.session_memory_bytes`
  atomic CAS byte budget (default 64 MiB); without it the field is accepted
  but unenforced and the per-session/per-queue structural bounds listed in
  `limits.md` remain the memory ceiling. Separate
  `limits.max_outbound_connections` / `max_outbound_sessions` budgets bound
  outbound fan-out across nodes and are always enabled (ADR-0059 and its
  2026-12-15 Amendment).
- **XHTTP XMUX.** XMUX is client-side only. The XHTTP outbound caps physical
  connections at 16 and in-flight sessions at 256; per-connection retirement
  uses bounded reuse, request, and age limits. Packet-up POST migration adds a
  separate migration pool capped by the same XMUX policy; the fallback path
  keeps the request budget soft. H2 keepalive uses byte-level
  read-idle activity and a 15-second PONG timeout that closes the connection;
  H3 keepalive uses periodic QUIC PINGs.
  The server does not consume XMUX fields: an inbound rejects them, and the
  server's own connection and stream budgets remain authoritative. Packet-up
  POSTs migrate to a bounded migration pool after `hMaxRequestTimes` or
  `hMaxReusableSecs`; only the no-slot fallback can exceed the request budget
  (ADR-0055).
- **QUIC.** The adapter uses `quinn` 0.11 with default features disabled and
  `aws-lc-rs` only; `ring` is not enabled. TLS 1.3, certificate verification,
  client auth, and ALPN reuse the `rustls` path. ALPN is required and
  verified, datagrams are capped at the negotiated size and never fragmented,
  and per-connection state uses per-protocol profiles: XHTTP H3 has 128
  streams, 2/4/4 MiB windows, 256 KiB datagram buffers, and 300 s idle; TUIC
  and Hysteria2 have 1024 streams, 8/20/20 MiB windows, 1 MiB datagram
  buffers, and 30 s idle (ADR-0059). A server endpoint bounds
  accepted connections, its incoming queue to 64 entries, and total handshake
  buffering to 1 MiB. The adapter adds no task beyond `quinn`'s driver.
- **TUIC v5.** Authentication uses the TLS exporter with the UUID label and
  password context. The inbound credential table is bounded at 1024 entries,
  duplicate UUIDs are rejected, the UUID is looked up in a preallocated map,
  and the 32-byte token is compared in constant time; the whole QUIC connection
  closes on a mismatch or a 1–60 s authentication timeout. Relay tasks are
  gated on authentication. Each password is a raw exporter context and cannot
  be hashed; it is a `SecretString`, never logged, and zeroized on drop. The
  table is an immutable build-time snapshot owned by the embedder. The codec
  bounds addresses, commands, fragments (64), reassembled payloads (65,535
  bytes), incomplete reassemblies (64), associations (128 per connection), and
  queued packets (16 per association). Inbound associations expire on their
  activity-based idle period (300 s fallback when relay idle is disabled).
  Native UDP uses QUIC datagrams;
  quic-mode UDP uses bounded unidirectional streams. The authenticated direct
  full-cone path accepts replies from any source by design; routed outbounds
  retain source filtering.
- **Hysteria2.** Authentication is one HTTP/3 request with a constant-time
  credential comparison; no proxy stream or datagram is accepted before it.
  The inbound accepts one opaque password or a bounded table of at most 1024
  `{id, password}` entries keyed by ASCII-lowercased ID; duplicate IDs are
  rejected, secrets zeroize on drop, and unknown IDs, wrong passwords, and
  malformed `id:password` values all take the same masquerade path. IDs are
  identifiers, not secrets; the password comparison is constant-time. The
  table is an immutable build-time snapshot, and the library stores raw shared
  secrets because the auth string carries the password; a verifier or external
  auth backend is not implemented (ADR-0049). The adapter bounds HTTP/3 fields
  and the static masquerade content/headers. TCP addresses/padding/messages
  (2048/4096/2048 bytes) and UDP fragments/sessions are bounded; authenticated direct sessions use
  the same full-cone policy as TUIC. No library filesystem or reverse-proxy I/O
  is performed.
- **TUIC/Hysteria2 outbound pools (ADR-0046).** Each outbound holds at most
  four authenticated QUIC connections, each with a 64-session permit budget
  and a 256 in-flight pool budget. Authentication and UDP association/session
  namespaces are per connection; selection is least-loaded. A dead carrier is
  pruned; a server with UDP disabled returns `Unsupported` without dropping
  the carrier. Connection opened/active/closed counters are exposed.
- **QUIC dependency review (2026-11-29).** `quinn` 0.11.12,
  `quinn-proto` 0.11.19, and `quinn-udp` 0.5.16 are MIT OR Apache-2.0;
  `h3` 0.0.8 and `h3-quinn` 0.0.10 are MIT. They
  contain `unsafe` and build scripts; the review is limited to the adapter
  boundary and the fixed limits above. `quinn` also depends on `tracing`
  unconditionally. `marmo` and `marmo-transport` now have an optional,
  default-enabled `tracing` feature (ADR-0060) routed through internal
  no-op-capable facades, but the library still installs no subscriber and emits
  no payload, credential, SNI, query name, address, or peer identity. `ring` may appear in `Cargo.lock` as an
  optional `quinn-proto` dependency; the enabled graph must not contain it, so
  `cargo tree -i ring` must stay empty.
- **Observability (ADR-0060).** Tracing diagnostic events and metric events are
  separate surfaces. The library installs no subscriber and never enables
  `tracing/log`; fields are limited to configuration tags, closed
  classification enums, counts, durations, and bounded pool/session sizes. No
  payload, password, PSK, token, UUID, key, SNI, DNS query name, raw address,
  destination host/IP, user ID, or credential-table key is emitted. Tags are
  documented as public metadata; cardinality is bounded by configuration and
  never derived from peer traffic. `MetricsSink` and
  `marmo_transport::observe` implementations are trusted embedder code that
  must not block or panic; the library adds no metric queue or new runtime
  resource limit.
- **Secrets.** Credential-bearing public types (passwords, UUIDs,
  certificates, keys, and Shadowsocks request/response state) have redacted
  `Debug`; owned derived keys are zeroized, and UUID/password comparisons are
  constant time. No payload, credential, or SNI is logged by the library.
- **Configuration.** Strict JSON schema version 2; unknown and duplicate fields
  are errors. TLS credentials are inline PEM; file paths are rejected
  (ADR-0023). `tls.insecure` is accepted only for a literal loopback IP
  address; a name such as `localhost` is resolved later and is rejected.
  Message domains are canonicalized to ASCII/punycode with IDNA before routing
  and resolution.
- **Dependency surface.** `Cargo.lock` is committed and CI uses `--locked`;
  CI enforces the ADR-0020 license allowlist with `cargo deny check licenses`
  and runs `cargo-audit` when dependencies change.
- **Fuzzing.** Every decoder in `marmo-proto`, including HTTP/1 and Mux.Cool
  metadata, has a fuzz target. Wire-format fixtures cover the encoder-backed
  codecs; the Mux.Cool frame reader is covered by unit tests rather than a
  separate target. Corpus provenance is recorded in
  `fuzz/corpus/README.md`; CI runs a short bounded smoke for every target on
  relevant pull requests and on manual dispatch. The raw SS2022 and VMess
  targets still feed ciphertext, so mutations there mostly stop at the AEAD
  open. The `ss2022_tcp_auth`, `ss2022_udp_auth`, and `vmess_auth` targets
  instead seal arbitrary fuzz plaintext with fixed keys and timestamps, so the
  post-auth address, padding, length, and chunk parsers are exercised. VMess
  malformed authenticated header bytes remain covered by unit tests rather than
  by a public encoder path. A 24-hour soak is no longer a release gate.
- **VMess AEAD.** Only the AEAD header is accepted; legacy MD5/CFB and body
  None/Zero are rejected. Auth IDs are verified by AES decryption, CRC32, and a
  120-second window, then inserted into a bounded 4,096-entry replay filter.
  The 16-bit chunk counter is capped at 65,536 per direction to prevent GCM
  nonce reuse. MD5 appears only where the protocol mandates it: CmdKey
  derivation and the ChaCha20-Poly1305 key expansion. Both replay filters
  reject new entries when full instead of evicting an active entry.
- **Mux.Cool.** The VMess and VLESS inbounds share one dispatcher bounded to 128
  sessions per physical connection, a 16-frame queue per session, 64 KiB
  frames, 512-byte metadata, the instance idle timeout, a per-instance
  logical-session permit, and (when `session-memory` is enabled) the shared
  `session_memory_bytes` byte budget.
  Sessions own one task and are aborted with the physical connection; a session
  dial has the standard handshake deadline. Downlink writes notify the physical
  connection's activity deadline. A session that cannot acquire frame memory is
  closed rather than blocking other connections.
- **Mux.Cool outbound.** The client pool is bounded to four physical
  connections, 128 sessions per connection, 16 queued frames per session, and
  dynamic frame payloads charged to the shared `session_memory_bytes` budget
  when `session-memory` is enabled.
  TCP downlink applies backpressure; UDP drops
  under queue pressure. Session ids are never reused, and all pool tasks are
  tracked and cancelled with the instance.
- **Direct UDP replies.** Direct sockets are wildcard-bound for multi-target
  associations, so the outbound and the Shadowsocks UDP server keep a bounded
  set of destinations they have sent to and drop replies from unknown source
  addresses. IP source spoofing within an allowed destination remains a
  residual risk.
- **DNS.** The optional resolver uses explicit IP endpoints and never reads
  `resolv.conf` or `hosts`. DoT/DoH verify against the platform trust store or
  an explicit inline CA; there is no `insecure` switch. Answers are capped at
  16 addresses, the cache is bounded, each lookup has a total deadline and an
  in-flight limit, and query names are never logged. Plaintext fallback is an
  explicit configuration choice; there is no implicit system fallback. The
  DNS wire decoder and transports are hickory's, not ours.
- **Injected routing providers.** `DomainSet`, `IpSet`, `ProcessResolver`, and
  `DnsResolver` are trusted embedder code. The library bounds tag count,
  process and DNS cache size, lookup timeout, and in-flight resolver calls;
  provider data bounds and storage integrity are outside the library. Process
  identity is best-effort, is not a security boundary, and is never logged. A
  provider error is a non-match or lookup failure, not a panic path; a provider
  panic is a contract violation.

## 3. Open obligations

| Area | Obligation |
| --- | --- |
| Fuzzing | Keep the short bounded CI smoke for every decoder target and maintain the committed corpus. |
| Interop | Keep reference-server interop outside CI and record results in `docs/protocols/`. |
| TLS | Re-check `rustls` verification, TLS 1.3 floor, ALPN, and mTLS on dependency upgrades. |
| QUIC | Review `quinn` on upgrades; keep default features off, `ring` out of the graph, ALPN verified, and every window/buffer/queue bounded. |
| TUIC | Keep authentication constant-time and connection-gated; audit fragment/association bounds; document the authenticated full-cone direct exception; keep reference interop current. |
| Hysteria2 | Review `h3`/`h3-quinn`, `quinn-proto`, and `blake2` on upgrades; keep HTTP/3 field/masquerade bounds, auth-gated relay, fragmentation bounds, Salamander PSK/MTU/buffer bounds, and reference interop current. |
| XHTTP XMUX | Keep `transport.xmux` outbound-only, enforce the 16-connection and 256-session caps, and re-check Xray defaults and retirement behavior when the reference changes. Packet-up POST migration is bounded by `maxConnections + maxMigrations`; only the no-slot fallback keeps the request budget soft (ADR-0055). |
| HTTP/1 | Keep the request/forward/CONNECT parser fuzzed and bounded as it evolves. |
| Cancellation | Audit every `select!` branch and keep drop-mid-await tests for protocol state machines. |
| Resource bounds | Re-check every queue, table, cache, and buffer on new features; keep the ledger in [limits.md](limits.md) reconciled with code and tests; no unbounded per-peer state. |
| Injected providers | Audit each `DomainSet`/`IpSet`/`ProcessResolver` implementation for the declared contract: in-memory, non-blocking, allocation-free, bounded, and panic-free. |
| Process identity | Treat process matching as policy convenience, not authorization; do not log names or paths. |
| DNS | Review the `hickory-resolver` dependency on upgrades; keep the cache, deadline, and in-flight bounds; verify that no query name reaches logs or metrics. |
| Secrets | Keep redaction and zeroization tests for every new credential-bearing type. |
| Supply chain | Review new build scripts, proc macros, and `unsafe`; keep the lockfile and audit gate current. |

### 3.1 Accepted security-assurance decision (2026-11-25)

- **External independent audit: not required for the current 0.x line.** The
  cost is accepted as a residual risk. Revisit before a production-readiness
  claim, a regulated deployment, or an embedder contract that requires
  independent assurance. Until then, documentation and release notes must say
  "internal audit only, no external audit".
- **Fuzzing: CI short runs instead of a 24-hour soak.** Every decoder target
  runs the bounded CI smoke (`-runs=1000 -max_len=4096 -timeout=25`) on relevant
  pull requests and manual dispatch. A long soak is optional local work, not a
  release gate.
- These decisions do not reduce the other obligations: dependency audit,
  license allowlist check, interop records, cancellation review, resource-bound
  review, and secret-handling tests remain required.

## 4. Residual risks

- No external independent audit of the Rust tree exists. This is an accepted
  risk for the 0.x line, not evidence of absence of unknown defects; see §3.1.
- `rustls`, `h2`, `ws-net`, `quinn`, `tokio`, and `aws-lc-rs` are external
  trust anchors; their advisories are covered by Dependabot and `cargo-audit`.
  A QUIC connection close fails every stream on it, and QUIC datagrams are
  unreliable and may be dropped under send-buffer pressure by design.
- An authenticated TUIC direct association accepts UDP replies from any source
  (TUIC Full Cone). An off-path sender that learns the association's UDP port
  can inject a packet into that client association. This is the intended
  protocol behavior, bounded by the authenticated association and target caps;
  routed outbounds do not use this exception. Hysteria2 uses the same policy.
- Hysteria2 masquerade is embedder-defined and can still be fingerprinted;
  the injected provider (ADR-0052) is trusted code and must define its own
  file, redirect, DNS-rebinding, private-address, metadata-address, and
  upstream-allowlist policy. The library passes only an origin-form path,
  sanitized headers, and the QUIC peer address, and it performs no filesystem
  or upstream HTTP I/O.
- Hysteria2 Brutal uses an ACK-delay-compensated 1×–2× BDP window and ackRate
  loss compensation, but `quinn`'s pacer shape remains approximate. The rate
  handle is endpoint-wide, so an inbound with several clients shares the most
  recent positive rate (ADR-0050).
- Hysteria2 Salamander is obfuscation, not encryption or authentication. The
  PSK is 4–1024 raw bytes; a wrong key only fails the QUIC handshake. It adds
  8 bytes per datagram and uses fixed 64 KiB endpoint buffers. P3-10 is
  single-segment; P3-20 adds bounded GSO/GRO batching, and macOS does not
  exercise GSO because `quinn-udp` enables it only on Linux/Windows
  (ADR-0051).
- TUIC multi-user credentials are a build-time snapshot; adding or revoking a
  user requires rebuilding the `Instance`. The library cannot hash the shared
  secret because the TLS exporter needs the raw password, so the embedder must
  source and store it. The 1024-entry table is a library safety bound, not a
  protocol limit (ADR-0048).
- Hysteria2 multi-user credentials are also a build-time snapshot and store
  raw shared secrets; revoking a user requires rebuilding the `Instance`. A
  password verifier is technically possible because the auth string carries
  the password, but it is not implemented in P3-11 and remains a separate
  credential-storage decision (ADR-0049).
- Side channels were not measured.
- Direct UDP paths reject replies from destinations they have not sent to, but
  an attacker able to spoof an allowed source IP/port can still inject a reply.
  This is a property of unauthenticated UDP, not something the library can
  fully prevent.
- `ip_cidr` and `geoip` match literal destination IPs only. A domain
  destination is resolved after routing, so CIDR rules are not an egress
  firewall: a domain that resolves into a blocked range can bypass them. An
  unauthenticated SOCKS5/HTTP listener with a direct final route is an open
  proxy/SSRF surface by configuration.
- The `aws-lc-rs` provider requires a C toolchain; a platform that cannot build
  it needs an ADR, not a silent backend switch.
- The library is a proxy: a configuration mistake can expose a listener or
  disable verification for a loopback test target. Validation narrows the
  latter but does not make arbitrary configuration safe.
- A deliberately configured plaintext DNS upstream exposes query names to the
  path between the library and that upstream. An embedder that enables
  trace-level `hickory-resolver` logging may also expose names outside the
  library's own logging policy.

## 5. Audit plan

1. Re-run the config, HTTP/1, codec, and cancellation regression tests on the
   release candidate.
2. Run the short bounded CI fuzz smoke for every decoder target with the
   committed corpus; a longer local run is optional.
3. Re-run reference interop for SOCKS5, HTTP, Shadowsocks 2022, Trojan, VLESS
   TCP/UoT/XUDP/WS/H2.
4. Review the `rustls` configuration: verification, TLS 1.3 floor, ALPN, mTLS,
   platform verifier, and the loopback-only `insecure` path.
5. Review the QUIC adapter boundary: `quinn` feature graph, ALPN, idle and
   handshake deadlines, stream and datagram bounds, and incoming-queue limits.
6. Review TUIC authentication, the bounded multi-user credential table,
   gated relay tasks, fragment/association bounds, and the authenticated
   full-cone direct exception; rerun sing-box interop.
7. Review Hysteria2 HTTP/3 auth/handoff, the bounded multi-user table and
   case-insensitive ID lookup, static and injected-masquerade bounds, provider
   sanitization and SSRF ownership, UDP session/fragment bounds, Brutal policy,
   and Salamander PSK/MTU/buffer bounds; rerun Hysteria reference interop with
   and without obfs.
8. Review the DNS resolver: explicit upstreams, TLS trust, cache bounds,
   deadline, fallback policy, and the absence of query names in logs.
9. Run `cargo audit` and `cargo deny --locked check licenses`; record the
   dependency tree and provider version.
10. Confirm the release text says "internal audit only; no external audit" and
   record any new accepted risk in §3.1.
