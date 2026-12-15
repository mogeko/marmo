# ADR-0059: Resource limits baseline and accounting

- Status: Accepted (2026-12-15)
- Date: 2026-12-15
- Deciders: @mogeko
- Related: ADR-0015, ADR-0021, ADR-0027, ADR-0029, ADR-0030, ADR-0031,
  ADR-0035, ADR-0036, ADR-0037, ADR-0038, ADR-0039, ADR-0040, ADR-0041,
  ADR-0042, ADR-0043, ADR-0046, ADR-0047, ADR-0049, ADR-0051, ADR-0052,
  ADR-0055, ADR-0058

## Context

The draft normative ledger in [`docs/security/limits.md`](../security/limits.md)
records the bounds the library is expected to enforce. The first review of
that ledger found two kinds of issues:

1. **Accounting and lifecycle gaps.** `session_memory` was a fixed count of
   1,024 max-size frames and only inbound Mux.Cool consumed it. XHTTP
   packet-up, TUIC/Hysteria2 reassembly, UDP association queues, and other
   dynamic payloads were not charged to one instance byte ceiling. TUIC and
   Hysteria2 inbound UDP associations had no idle reaper, Shadowsocks 2022 UDP
   sessions did not consume the shared logical-session permit, and
   `idle_timeout_s = 0` made Shadowsocks UDP table entries immortal. Outbound
   pools had per-node caps but no instance-wide outbound budget.
2. **Several proposed or existing bounds were narrower than the reference
   implementations.** Compatibility with the reference implementations is a
   high-priority requirement: marmo may be *wider* than a reference bound, but
   must not be *narrower* where the reference defines a default or accepted
   range. The first draft proposed tightening some bounds unnecessarily:

   | Area | Reference behavior | First draft | Problem |
   | --- | --- | --- | --- |
   | Hysteria2 codec | `MaxAddressLength = 2048`, `MaxPaddingLength = 4096`, `MaxMessageLength = 2048` (Hysteria v2.14 / Go protocol) | address `259`, padding `1024`, message `1024` | Valid reference traffic can carry larger padding/message/address values; lowering would break compatibility |
   | Masquerade body | Reference `file`/`proxy` masquerade has no 8 MiB cap; stream is memory-bounded | default `8 MiB`, 32 in flight | Real masquerade pages/assets exceed 8 MiB; truncation also makes the listener easier to fingerprint |
   | XHTTP H3 idle/keepalive | Xray `connIdleTimeout = 300 s`, H3 keepalive default `10 s`; `hKeepAlivePeriod` accepts non-negative values | cap H3 keepalive at `10 s` | Rejects reference-accepted configurations and breaks idle behavior |
   | QUIC flow control | Hysteria defaults 8 MiB stream / 20 MiB connection and `maxIncomingStreams = 1024`; quic-go/sing-box defaults are MiB-scale; Xray XHTTP H3 defaults ~2 MiB / 3 MiB | 256 KiB stream, 1 MiB connection/send, 64 streams | Caps Hysteria2/TUIC/XHTTP H3 throughput to tens of Mbps on realistic RTTs and rejects high-concurrency clients |
   | Shadowsocks UDP | shadowsocks-rust `udp_timeout = 300 s`, example `udp_max_associations = 512` (default unlimited); SIP022 requires >= 60 s | 128 sessions/listener | Conservative but narrower than the reference example; should be widened where safe |
   | TUIC heartbeat / max streams | sing-box/mihomo heartbeat default 10 s, `MaxIncomingStreams` effectively unbounded; Hysteria reference 1024 | 64 streams, proposed heartbeat cap 10 s | Stream cap is far below reference concurrency; do not reject heartbeat values accepted by reference |

   Reference values checked for this ADR:

   - **Xray-core 26.11.9**: XHTTP `scMaxEachPostBytes = 1,000,000`,
     `scMaxBufferedPosts = 30`; XHTTP/H3 `connIdleTimeout = 300 s`; H3
     keepalive default `10 s`, H2 default `45 s`; HTTP/2/Go server default
     concurrent streams ~250; H3 default incoming streams around 100.
   - **Hysteria 2.14.0**: `maxIdleTimeout = 30 s`, `keepAlivePeriod = 10 s`,
     `maxIncomingStreams = 1024`, stream receive window `8 MiB`, connection
     receive window `20 MiB`; `MaxAddressLength = 2048`,
     `MaxPaddingLength = 4096`, `MaxMessageLength = 2048`,
     `MaxUDPSize = 4096`; masquerade `file`/`proxy` serves normal file/proxy
     responses without a low body cap.
   - **sing-box 1.14 / mihomo**: TUIC heartbeat default `10 s`, auth timeout
     default `3 s`, server incoming stream limit effectively unbounded.
     sing-box/quic-go stream/connection receive windows are MiB-scale (2 MiB
     initial stream, ~6 MiB stream / ~15 MiB connection commonly).
   - **shadowsocks-rust 1.25**: `udp_timeout = 300 s` default; example
     `udp_max_associations = 512`; SIP022 says each UDP relay session must be
     remembered for at least 60 seconds.

The rest of the accepted bounds are sound and stay: connection/session
admission, handshake/idle/half-close deadlines, Mux.Cool 128/16 queue sizes,
HTTP/1 8 KiB head/64 headers, gRPC 4 MiB message/1024 hunks, TLS/ALPN/cert
bounds, XHTTP packet-up 1,000,000 B POST and 30 buffered posts, DNS/process/
masquerade concurrency/timeout caps, and quinn server handshake buffers.
ADR-0058 remains the lifecycle contract; this ADR refines limits, accounting,
and per-protocol profiles. Accepted ADRs are immutable; on acceptance this ADR
amends the limits in ADR-0015, ADR-0031, ADR-0035, ADR-0036, ADR-0037,
ADR-0041, ADR-0042, ADR-0043, ADR-0046, ADR-0047, ADR-0052, and ADR-0055.

## Decision (recommended)

Adopt the compatibility rule below, make resource accounting byte-based and
configurable, and use protocol-specific profiles instead of one universal
conservative window. The normative ledger in
[`docs/security/limits.md`](../security/limits.md) is the single index of the
resulting values and formulas; this ADR records the reasons and decisions.
Proposed values are normative baseline, not instructions to implement before
approval.

### D0. Reference-compatibility rule

For every protocol or transport bound where a reference implementation defines
a default, valid range, or explicit ceiling:

- marmo must be **at least as permissive** as the reference. A wider bound is
  allowed (and is preferable when it stays bounded); a narrower bound is a
  compatibility bug unless it is a library-internal safety ceiling for
  otherwise unbounded input, explicitly recorded in the ledger.
- Where the reference accepts an unlimited/very large value, marmo keeps a
  finite safety ceiling, but that ceiling must be at least the reference's
  documented practical default/example and must not reject normal reference
  traffic. Examples: TUIC stream count 1,024 (reference unbounded),
  Shadowsocks UDP table 512 (reference example 512, default unlimited),
  WebSocket message 1 MiB (reference has no fixed cap; proxy traffic is
  chunked well below 1 MiB and the nominal memory is recorded).
- Protocol wire maxima that are fixed by a codec (Hysteria2 2048/4096/2048,
  XHTTP 1,000,000 B POST, H2 16 KiB frame, etc.) must match or exceed the
  reference constants. Do not lower them for memory reasons; use the byte
  budget and admission limits instead.
- Prefer per-protocol limits (QUIC profile, stream caps, UDP table, session
  table) over one global value that forces the most restrictive peer to
  dictate every protocol.

### D1. Byte-based session-memory budget

Every bound belongs to one of two accounting classes:

- **Class A — fixed admission-bound state.** Fixed-size per-connection,
  per-session, or per-stream structs, inline arrays, and upstream transport
  windows are bounded by `max_connections`, logical-session permits, stream
  limits, and pool limits. The ledger records their nominal per-object weight
  and aggregate formula. Examples: HTTP/2 and HTTP/3 framing buffers, relay
  copy buffers, fixed UDP receive buffers, WebSocket adapter buffers, and QUIC
  flow-control windows.
- **Class B — dynamically sized payload bytes.** Library-owned payload buffers
  whose size depends on peer input or queued payload must reserve bytes from
  one per-instance byte budget before allocation or enqueue: queued frame
  payloads, XHTTP reorder/queue/read buffers, fragmented UDP reassembly parts,
  and association request/reply payload queues.

Replace `SESSION_MEMORY_PERMITS = 1024` with a configurable per-instance byte
budget:

```text
limits.session_memory_bytes: default 64 MiB (67,108,864), range 4 MiB..=1 GiB
```

- The budget is fixed at instance build time and shared across inbound and
  outbound transports/protocols. It is an optional backward-compatible `limits`
  field; schema revision stays 3 under ADR-0045.
- Internal reserve API is byte-denominated:
  `try_reserve(capacity_bytes) -> Option<BufferLease>`. The lease is RAII, records
  exact reserved bytes, and moves with the buffer when ownership transfers
  between a pending map, channel, and reader. Advancing a `Vec` reserves the
  capacity delta; no buffer is double-charged when transferred nor uncharged
  while still live.
- Charge `Vec::capacity()` (or equivalent allocated payload capacity), not only
  `len()`. Structural metadata stays bounded by fixed counts.
- Budget exhaustion rejects, drops, or closes only the offending unit (drop a
  datagram, reject a frame/session, close affected session). It must not block
  an unrelated physical connection or let another path allocate first and
  charge later.
- The ledger records every Class B consumer and reservation/release point. The
  shared budget is a single memory ceiling; per-inbound fairness is not added
  in this ADR (documented tradeoff, matching the shared `max_connections`
  model). Operators running busy multi-protocol servers can raise
  `session_memory_bytes`.
- Opaque allocations inside upstream crates (`quinn`, `h2`, `ws-net`, `h3`)
  stay Class A with documented nominal ceiling; they are not charged byte-for-
  byte, but their admission limits and nominal weights are part of the ledger.

### D2. XHTTP packet-up and dynamic buffers

Keep the reference-compatible packet-up limits:

- one POST `<= 1,000,000` bytes (matches Xray default);
- per-session buffered POSTs `<= 30` (matches Xray `scMaxBufferedPosts`);
- per-session buffered bytes `<= 32 MiB` (at least the reference's
  30 × 1 MB worst case; combined pending/queued payload is charged to the
  global byte budget);
- unpaired session TTL `30 s`.

Raise the per-inbound XHTTP session table from `128` to `1,024` entries (the
instance logical-session budget still caps total sessions at
`max_connections`); table entries are small and the dynamic payload budget
bounds bytes. All pending POST payload capacities, mpsc-queued payloads, and
in-flight POST assembly/read buffers are Class B and draw from
`limits.session_memory_bytes`.

The H2/H3 client packet uploader must not allocate a fixed 1 MB buffer per
session at open. Grow lazily or reuse a smaller scratch buffer while reserving
growing capacity; release or transfer the lease with each POST. The H2 server
packet-body reader must reserve as the body grows and transfer the reservation
into the session table when insertion succeeds, so a detached per-POST task
cannot hold an unaccounted 1 MB body. TUIC/Hysteria2 reassembly stores fragment
payload capacities under the same budget, including temporary concatenation
scratch, and releases on completion, timeout, or rejection.

Fixed per-session UDP receive/scratch buffers (e.g. Shadowsocks/SOCKS5 65 KiB
buffers) are Class A; the ledger records their nominal weight under the
session/connection caps.

### D3. UDP session admission, expiry, and Shadowsocks table width

- **Shadowsocks 2022 UDP sessions consume the shared logical-session budget.**
  A new session acquires one `LIM-SESSION-01` permit before insertion and
  releases it when reaped or dropped. The per-listener table cap is raised
  from `128` to `512` (not narrower than shadowsocks-rust's example
  `udp_max_associations = 512`; still a finite safety ceiling where the
  reference default is unlimited). A full table or exhausted instance session
  budget drops the new session without evicting active ones.
- **TUIC and Hysteria2 inbound UDP associations have an activity-based idle
  timer.** Every valid datagram in either direction updates last-activity.
  After the effective idle period the entry is removed, socket and session
  permit are released, and the task ends. TUIC sends a best-effort
  `Dissociate`; Hysteria2 drops the entry.
- **`idle_timeout_s = 0` disables relay idle closing, but not UDP table safety
  expiry.** Table-backed UDP sessions use
  `effective_idle = limits.idle_timeout.unwrap_or(300 s)` (matching
  shadowsocks-rust's 300 s default). Shadowsocks 2022 clamps that to at least
  60 seconds for the SIP022 replay/NAT window. Thus `0` still leaves a bounded
  300-second safety TTL for UDP table entries while relay stream idle handling
  behaves as ADR-0015 specifies.
- Reassembly checks happen before allocating a new entry: when the incomplete
  table is at `MAX_INCOMPLETE = 64`, a new incomplete packet is rejected before
  its `parts` vector is allocated, not inserted and then removed.

### D4. Per-protocol QUIC profiles

Replace the single universal QUIC `TransportConfig` with per-protocol profiles
that are at least as permissive as the reference defaults. All profiles keep
the fixed server handshake buffers (`incoming=64`, 64 KiB/handshake, 1 MiB
total), explicit ALPN validation, and `max_connections` admission.

| Option | XHTTP H3 | TUIC | Hysteria2 |
| --- | --- | --- | --- |
| Bidi + uni streams | `128` each (>= Xray default ~100; ADR-0055 stream budget) | `1,024` each (safety ceiling; reference unbounded) | `1,024` each (Hysteria default `maxIncomingStreams = 1024`) |
| Stream receive window | `2 MiB` (Xray default scale) | `8 MiB` (>= sing-box/quic-go defaults) | `8 MiB` (Hysteria default) |
| Connection receive window | `4 MiB` (>= Xray ~3 MiB) | `20 MiB` (>= sing-box/quic-go ~15 MiB) | `20 MiB` (Hysteria default) |
| Send window | `4 MiB` | `20 MiB` | `20 MiB` |
| Datagram send/receive buffer | `256 KiB` each (H3 does not rely on datagrams) | `1 MiB` each | `1 MiB` each |
| Idle timeout | `300 s` (Xray `connIdleTimeout`) | `30 s` (reference common idle) | `30 s` (Hysteria default) |
| Client endpoint connections | `max_connections + max_migrations <= 32` | `4` per node (`off` pool uses 1) | `4` per node (`off` pool uses 1) |

- These values intentionally exceed the reference where the reference has a
  fixed default/example; a narrower value is not permitted by D0. The nominal
  memory formula and `max_connections` tradeoff are recorded in the ledger. If
  an embedder needs smaller windows on a memory-constrained device, that is a
  later configuration decision, not a silent narrower default.
- Keep existing validation ranges for application keepalives so reference-
  accepted configurations still parse: TUIC `heartbeat_s` remains `0..=3600`
  (0 disables, default 10), and XHTTP `hKeepAlivePeriod` remains `-1..=3600`
  (0 -> 45 s H2 / 10 s H3, negative disables). Do not clamp them to 10 s.
  Document that an application keepalive longer than the peer's QUIC idle
  timeout is closed by idle on both marmo and reference peers; that is a
  transport fact, not a validation error. The 3× guidance remains documented
  for defaults: default 10 s keepalive vs 30 s idle for TUIC/Hysteria2 and
  default 10 s keepalive vs 300 s idle for XHTTP H3.
- QUIC flow-control windows now differ by protocol; `QuicClientOptions` and
  `QuicServerOptions` carry a `QuicProfile`-style set of window/stream values
  instead of the universal constants. Datagrams remain unreliable and
  unfragmented at this layer.

### D5. Instance-wide outbound budgets

Add two optional `limits` fields, independent of inbound admission so a single
proxy session is not double-counted and nested carriers do not starve inbound
permits:

| Field | Default | Range | Scope |
| --- | --- | --- | --- |
| `limits.max_outbound_connections` | `1024` | `0..=65_535`; `0` rejects all outbound dials | Instance-wide outbound physical connections: pooled carrier slots, migration slots, and non-pooled base dials (direct, HTTP CONNECT, Shadowsocks, Trojan, protocol QUIC connections) |
| `limits.max_outbound_sessions` | `2048` | `0..=65_535`; `0` rejects all outbound logical sessions | Instance-wide outbound logical streams, datagrams, and packet-up sessions across pooled and non-pooled outbounds |

- `max_outbound_sessions` defaults to `2,048` (2× default `max_connections`)
  so nested carrier streams, XHTTP pools/migrations, and health probes do not
  self-throttle at the default inbound cap.
- Every outbound physical connection acquires one instance outbound-connection
  permit for its lifetime. Pool slots acquire it in addition to the pool's
  per-node connection permit and hold it through retirement and drain until the
  slot is closed, matching ADR-0047. A non-pooled base dial holds its permit
  with the dialed connection/socket until it closes.
- Every outbound logical stream, datagram, or packet-up session acquires one
  outbound-session permit and releases it when its handle drops. Packet POSTs
  and migration leases are operations on an existing logical session and do not
  acquire another permit. A Mux.Cool carrier stream over a lower pool counts as
  that lower pool's logical session; nested protocol sessions count once at
  each carrier layer.
- When an instance budget is exhausted, pooled carriers apply existing
  backpressure: `Wait` pools wait under the caller's handshake deadline;
  `Reject` pools and non-pooled dials return `WouldBlock`. Health probes call
  the node's `connect` path, so pooled probes consume the same budgets; each
  selector probes nodes sequentially (at most one probe per selector in
  flight).
- Optional additions; defaults preserve existing behavior while imposing the
  new ceiling; schema revision stays 3.

### D6. Keep masquerade defaults compatible

Do not lower `DEFAULT_MASQUERADE_STREAM` (`64 MiB`) or
`MasqueradeLimits::max_in_flight` (`64`). Hysteria's `file`/`proxy`
masquerade serves realistic sites/assets without an 8 MiB cap; lowering the
default would truncate normal responses and make the listener easier to
fingerprint. The body is streamed with a fixed 16 KiB buffer, bounded by the
4 GiB hard maximum, `call_timeout`, `body_idle_timeout`, and
`body_total_timeout`; embedders needing smaller budgets set
`MasqueradeLimits` explicitly. `DEFAULT_MASQUERADE_INLINE` stays `1 MiB`;
static inline content stays `64 KiB`.

### D7. Hysteria2 codec bounds match the reference

Raise the Hysteria2 codec bounds to the reference constants rather than
lowering them to 259 bytes:

```text
MAX_ADDRESS_LEN = 2048   // Hysteria v2.14 MaxAddressLength
MAX_PADDING     = 4096   // Hysteria v2.14 MaxPaddingLength
MAX_MESSAGE     = 2048   // Hysteria v2.14 MaxMessageLength
MAX_UDP_PAYLOAD = 65535  // >= reference MaxUDPSize 4096 and UDP maximum
```

Apply to TCP request/response and UDP message encoders/decoders in
`marmo-proto::hysteria2`; update `docs/protocols/hysteria2.md` and the recorded
bounds when accepted. Keep `MAX_FRAGMENTS = 64`, reassembly payload 65,535 B,
64 incomplete/5 s, users 1024 (library safety table), Salamander PSK
4..=1024 B.

### D8. Per-protocol transport and session caps

Apply the same reference-compatibility rule to the remaining protocol caps:

- **HTTP/2**: raise the non-XHTTP server `max_streams` from `16` to `256`
  (at least Go/V2Ray's ~250 default); raise the non-XHTTP outbound pool from
  `4 connections × 16 streams = 64 in-flight` to `4 connections × 64 streams
  = 256 in-flight`; raise XHTTP H2 stream budget from `128` to `256` (supports
  128 sessions × GET+POST and stays at/above reference H2 defaults). Keep
  16 KiB frame, 8 KiB header list, keepalive defaults 45 s/10 s.
- **XHTTP**: session table per inbound becomes `1,024` (from 128); keep
  128-session XMUX target, 64 concurrency, 256 in-flight, 16 connections,
  `max_migrations <= 16`, total <= 32, 1,000,000 B POST, 30 posts/32 MiB
  reorder, 30 s TTL, path/session/padding bounds. Dynamic payload is governed
  by `limits.session_memory_bytes`.
- **Shadowsocks UDP**: per-listener table becomes `512` (from 128), with the
  global logical-session budget and byte budget still applying; fixed
  per-session 2 × 65 KiB scratch is recorded as nominal Class A weight.
- **WebSocket**: keep `1 MiB` message / `1 MiB` output / `64 KiB` frame
  (accepted ADR-0021, proxy data is chunked well below the message cap);
  record the real nominal per-connection weight from ws-net plus adapter
  retention (up to ~2–3 MiB in worst retained state), not just the message
  cap. No lowering of the message cap.
- **Mux.Cool / VLESS / VMess / Trojan / HTTP / SOCKS5**: keep the accepted
  per-session/session-table/parser bounds; Mux.Cool 128 concurrent sessions
  matches Xray's concurrency cap, `65535` non-reused session IDs is wider than
  the reference reuse budget. Record fixed per-session pipe/read buffers
  (`~64 KiB`) as nominal Class A weight.
- **XHTTP H2/H3**, **TUIC**, and **Hysteria2** stream/table caps are listed in
  the per-protocol ledger; where the reference is unbounded, the finite
  ceiling is explicitly marked as a library safety bound and must be at least
  the documented practical reference default.

### D9. Ledger governance

`docs/security/limits.md` is the normative baseline for values, formulas,
enforcement symbols, over-limit behavior, lifecycle, and reference
compatibility notes. When this ADR is accepted:

- update affected ledger rows and remove resolved open questions;
- keep accepted ADR bodies immutable and record amendments in the ADR index;
- reject a change that adds a bound/buffer without a ledger row and a
  reconciliation test;
- add metrics for session-memory rejection, outbound budget rejection, and
  QUIC stream/flow-control limit hits.

## Alternatives

1. **Keep the universal tiny QUIC profile.** Bounded and simple, but caps
   Hysteria2/TUIC throughput and concurrency far below the protocols'
   reference defaults, violating the compatibility rule. Rejected.
2. **Make every limit equal to the reference implementation's maximum.** Some
   references are effectively unbounded (TUIC streams, Shadowsocks UDP
   associations, WebSocket messages) and cannot be copied literally;
   `streams × stream_window` worst-case memory is also a real risk. Use
   reference-compatible per-protocol values plus finite safety ceilings with
   the reasons recorded.
3. **Lower Hysteria2 codec bounds to 259/1024/1024 to reduce parser surface.**
   Rejected: narrower than the reference constants and rejects valid traffic.
   Parser memory is already bounded by the reference-equivalent constants;
   canonical `Endpoint` parsing still enforces 253-byte domains.
4. **Lower masquerade default to 8 MiB / 32.** Rejected: not reference-
   compatible for realistic pages/assets; streaming already bounds memory.
5. **Keep H3 keepalive clamped to 10 s and QUIC idle at 30 s.** Rejected:
   Xray H3 uses 300 s idle and accepts longer keepalive values; clamping
   rejects reference configs. Use protocol-specific idle and preserve ranges.
6. **Use one fixed 64 MiB session-memory budget with no configuration.**
   Rejected as the only option: kept as default, but embedders need to scale
   memory with workload; make it configurable while retaining the default.
7. **Charge every fixed buffer/upstream window byte-for-byte.** Not practical
   for `quinn`/`h2`/`ws-net` internals; use Class A nominal weights and
   admission caps, and charge Class B dynamic payload bytes.
8. **Add per-inbound memory quotas now.** Better isolation, but multiplies
   configuration/validation and can reserve unused memory or throttle a single
   busy inbound; defer until measurements justify it, document the shared
   ceiling and keep the setting configurable.

## Consequences

Positive:

- Every bound is either at least as permissive as its reference default/cap or
  explicitly documented as a bounded safety ceiling for otherwise unbounded
  input.
- Dynamic payload memory has one configurable instance ceiling; XHTTP,
  reassembly, UDP queues, and outbound payloads are accounted instead of
  relying on the product of unrelated caps.
- Protocol-specific QUIC profiles restore Hysteria2/TUIC/XHTTP H3 throughput
  and concurrency compatibility while keeping finite bounds.
- UDP tables are admitted/expired consistently, including the
  `idle_timeout_s = 0` case.
- Outbound fan-out has independent instance budgets, and masquerade keeps
  realistic reference-compatible defaults.

Negative:

- Larger QUIC windows/stream counts increase the nominal worst-case memory per
  connection and depend on the embedder's `max_connections` and
  `session_memory_bytes`; the ledger must make the formula visible. Pre-auth
  QUIC handshake buffers remain bounded separately.
- XHTTP single-session 32 MiB cap is wider than the reference's 30 × 1 MB
  worst case; a single fully buffered session can consume half of the default
  64 MiB shared budget, so busy deployments may raise
  `limits.session_memory_bytes`.
- Raising H2/XHTTP/Shadowsocks table/stream caps increases per-connection state
  and test matrix; 512 Shadowsocks UDP sessions per listener imply ~64 MiB of
  fixed scratch if fully populated, documented as Class A nominal weight.
- Shared `session_memory_bytes` still has cross-protocol contention; no
  per-inbound fairness quota in this ADR.
- More per-protocol profiles mean more constructor parameters and tests; keep
  them in one `QuicProfile` table so values cannot drift per call site.
- New optional `limits` fields expand schema by `session_memory_bytes`,
  `max_outbound_connections`, and `max_outbound_sessions`; schema revision
  stays 3.

Tests and observation:

- Reference-compatibility tests: Hysteria2 address/padding/message at the
  2048/4096/2048 boundaries; XHTTP POST at 1,000,000 and 30 buffered posts;
  TUIC heartbeat values up to 3600 still parse; H3 keepalive values up to
  3600 still parse; masquerade defaults 64 MiB/64; XHTTP session table 1024;
  H2 stream cap 256 and pool 4×64=256; Shadowsocks UDP 512.
- QUIC profile tests: XHTTP H3 2/4/4 MiB windows + 128 streams + 300 s idle;
  TUIC/Hysteria2 8/20/20 MiB windows + 1024 streams + 30 s idle; large payload
  throughput over high-latency simulated path exceeds previous 256 KiB/1 MiB
  window envelope; datagram buffers 1 MiB for TUIC/Hysteria2.
- Byte-budget tests: configurable `session_memory_bytes` default/range;
  exact reservation/release; pending-to-channel-to-reader transfer no double
  charge; growth delta; drop/cancel release; per-instance rejection does not
  block unrelated sessions; XHTTP/reassembly/UDP queue/outbound payload
  charging; metrics on denial.
- UDP lifecycle tests: Shadowsocks session permit acquire/release, 512 table
  cap, `idle_timeout_s = 0` 300 s safety TTL, 60 s SIP022 floor; TUIC/Hysteria2
  association idle reset both directions, expiry releases socket/permit/task;
  reassembly 64-entry pre-allocation rejection and timeout release budget.
- Outbound budgets: defaults 1024 connections/2048 sessions, multi-node cap,
  drain slot holds permit until close, non-pooled base dial accounting, nested
  carrier/session accounting, Wait/Reject behavior, sequential health probes.
- Masquerade: defaults remain 64 MiB stream/64 in flight; explicit limits
  still validate up to 4 GiB and 1..=1024.
- Ledger reconciliation: every row has target, formula, symbol, over-limit
  behavior, lifecycle, and reference-compatibility note; proposed values are
  marked as such until this ADR is accepted.

Docs updated on acceptance: `docs/security/limits.md`, `docs/protocols/hysteria2.md`,
`docs/security/audit.md`, `docs/architecture.md` (§4, §9.1, §14.4),
`CHANGELOG.md`, and the ADR index amendment notes.

## Approval

- [x] Accept the recommendation (reference-compatibility rule; configurable
      byte budget; D2/D3 accounting and UDP lifecycle; per-protocol QUIC
      profiles; outbound budgets 1024/2048; masquerade defaults retained;
      Hysteria2 codec 2048/4096/2048; H2/XHTTP/Shadowsocks caps widened;
      WebSocket nominal weight recorded).
- [ ] Accept with different defaults: `session_memory_bytes = ____`,
      `max_outbound_connections = ____`, `max_outbound_sessions = ____`,
      QUIC profile windows/streams = ____.
- [ ] Accept only a subset: ...
- [ ] Choose an alternative: ...
- [ ] Reject; keep the accepted per-object limits unchanged.

## Amendment (2026-12-15)

Direct implementation request by @mogeko. This supersedes D1's mandatory
byte-budget behavior and implementation notes; D2-D9 remain in force.

1. **Atomic byte budget.** `ByteBudget` is implemented as a per-instance
   `AtomicUsize` byte counter updated with a CAS loop and released by an RAII
   `BufferLease` on drop. It no longer uses `tokio::sync::Semaphore` byte
   permits or a per-lease permit vector; reservations and growth remain
   non-blocking, exact, and bounded by the configured capacity, and denial
   counters/`MetricsSnapshot` counters remain. Outbound budgets in D5 stay
   unconditional semaphore admission budgets: they gate connection/session
   setup rather than payload memory and are unchanged by this amendment.
2. **Opt-in `session-memory` feature.** `marmo-transport` defines
   `session-memory = []`; `marmo` forwards it as
   `session-memory = ["marmo-transport/session-memory"]`. The feature is off
   in both crates' default feature sets and included in `full`. Without the
   feature:
   - no instance-wide byte budget is enforced; `ByteBudget::try_reserve` and
     `try_grow` always admit reservations, `ByteBudget::denials` and
     `MetricsSnapshot::session_memory_rejections` stay zero;
   - `BufferLease` still tracks its local byte count so per-session structural
     bounds (for example XHTTP's 30-post / 32 MiB reorder limit) remain in
     force; Class A nominal weights and all per-item/per-session caps are
     unchanged;
   - `limits.session_memory_bytes` remains parsed and validated in its
     `4 MiB..=1 GiB` range for schema and configuration forward compatibility,
     but has no runtime effect;
   - the public `ByteBudget`/`BufferLease` API keeps the same shape in both
     builds so callers and transport adapters do not need feature-dependent
     signatures.
   With the feature enabled, D1/D2 accounting, the default `64 MiB` budget,
   and rejection behavior apply unchanged. This feature gates an optional
   accounting subsystem under the capability-feature model of ADR-0057; it
   does not select a backend or transport implementation.
3. The normative ledger (`docs/security/limits.md`), architecture, README,
   crate docs, and tests distinguish the always-on structural bounds from the
   opt-in byte budget. The JSON schema remains revision 3.
