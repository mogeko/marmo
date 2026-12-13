# ADR-0054: XHTTP auto mode and server dispatch

- Status: Accepted (2026-12-13)
- Date: 2026-12-13
- Deciders: @mogeko
- Related: ADR-0009, ADR-0039, ADR-0040, ADR-0041, ADR-0042, ADR-0043, ADR-0045, ADR-0047

## Context

P3-15 delivered XHTTP `stream-up` (ADR-0041) and P3-16 delivered `packet-up`
(ADR-0042), both over H2 and H3. `auto` was deferred to P3-18 because it has to
resolve the client's mode and dispatch three server modes without weakening the
explicit modes. The roadmap marks P3-18 as conditional: it is required only for
drop-in `auto` compatibility with Xray.

Today `stream-one`, `stream-up`, and `packet-up` are explicit, and an omitted
`transport.mode` means `stream-one` (`crates/marmo/src/config/schema.rs`,
`crates/marmo/src/instance/context.rs`). That is not drop-in compatible with
stock Xray clients. Xray defaults to `auto`, and its client resolves `auto` to
`packet-up` in the common case, so a Marmo inbound with an omitted mode rejects
a stock Xray client before the proxy protocol is reached.

The reference behavior is pinned to Xray 26.11.9 (`v26.11.9`, commit
`676eaf6`).

Client resolution in
[`dialer.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/splithttp/dialer.go#L332-L341):

```go
mode := transportConfiguration.Mode
if mode == "" || mode == "auto" {
    mode = "packet-up"
    if realityConfig != nil {
        mode = "stream-one"
        if transportConfiguration.DownloadSettings != nil {
            mode = "stream-up"
        }
    }
}
```

Marmo does not implement REALITY or `downloadSettings`, and P3-18 does not add
them. Therefore client `auto` resolves to `packet-up` on both H2 and H3. The
older statement that TLS H2 selects `stream-up` is not the behavior of the
pinned release.

Server dispatch in
[`hub.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/splithttp/hub.go):

- a request without a session ID is accepted when the mode is unset, `auto`,
  `stream-one`, or `stream-up`;
- an upload without a sequence is accepted when the mode is unset, `auto`, or
  `stream-up`;
- an upload with a sequence is accepted when the mode is unset, `auto`, or
  `packet-up`.

So `auto` accepts all three modes, an explicit mode accepts itself, and
`stream-up` is the exception that also accepts `stream-one`. Marmo already has
the `stream-up` + `stream-one` behavior as an implicit fallback, but it is not
stated in an ADR and has no direct regression test.

The existing session models are separate: a stream-up table pairs one upload
and one download half, and a packet-up table reorders bounded POSTs for a
download GET. A download GET is identical in both modes, so `auto` cannot
decide its kind until the first upload arrives. This ambiguity is the reason
`auto` was not folded into P3-16.

Constraints: no wire-format change; no new dependency; the schema stays strict
JSON at revision 3 (ADR-0045); every table, queue, and loop remains bounded;
`marmo-transport` stays free of configuration policy; and P3-19 packet-up POST
migration remains a separate item.

P3-18 also exposes an existing defect that must be fixed for `auto` to be
correct: `XhttpPacketTable` keeps a paired entry in its map forever
(`crates/marmo-transport/src/xhttp.rs`). After 128 lifetime packet-up sessions
on one inbound, new sessions are rejected. This is a bug fix, not part of this
decision, and may land separately before the `auto` implementation.

## Decision (recommended)

Implement Xray-compatible XHTTP `auto` for VLESS and VMess over H2 and H3. The
client resolves `auto` to `packet-up`; the server accepts all three modes and
pairs sessions by kind. No new wire messages, stream IDs, or HTTP methods are
added.

### Configuration and default

- Add `auto` to `transport.mode`. Accepted values are `auto`, `stream-one`,
  `stream-up`, and `packet-up`.
- An omitted `mode` means `auto`, matching Xray. This changes the behavior of
  documents that omit `mode`; `CHANGELOG` records it as a behavior change.
- The schema revision stays `3`: `mode` remains an optional field and the
  document shape does not change. ADR-0045 governs shape compatibility; a
  changed default is documented, not revisioned.
- `mode` remains xhttp-only. h2, ws, grpc, and tcp reject it as before.
- `mux.mode = "protocol"` and `udp = "xudp"` remain rejected over XHTTP.
  `transport.xmux` remains outbound-only (ADR-0047).
- `XhttpOptions::new` and the transport `XhttpMode` programmatic default stay
  `stream-one`; the `auto` default is a configuration-layer policy. The
  low-level constructor never becomes implicitly `packet-up`.

### Client behavior

- `auto` resolves to `packet-up` for both H2 and H3.
- `stream-one`, `stream-up`, and `packet-up` keep their current behavior.
- Resolution lives in one place, `XhttpOptions::client_mode()`, and the H2 and
  H3 client drivers call it. The config builder passes `auto` through instead
  of duplicating the mapping.
- If REALITY or `downloadSettings` is added later, it must supersede this ADR
  with a new resolution rule. P3-18 does not add either feature.

### Server dispatch

- `auto` accepts `stream-one`, `stream-up`, and `packet-up`.
- `stream-one` accepts only `stream-one`.
- `stream-up` accepts `stream-up` and `stream-one`; this preserves today's
  behavior and makes it explicit.
- `packet-up` accepts only `packet-up`.
- The request shape is classified once for H2 and H3:
  - `POST {path}` with the XHTTP content type and padding is `stream-one`;
  - `POST {path}/{session}` is a stream-up upload;
  - `POST {path}/{session}/{seq}` is a packet-up upload;
  - `GET {path}/{session}` is a download half shared by stream-up and
    packet-up.
- Method, content type, padding, path normalization, session-ID syntax, and
  sequence syntax keep the ADR-0039/0041/0042 validation rules. A path with
  extra segments is rejected.
- `auto` does not select a mode by inspecting headers or by a client hint. The
  request path is the only mode signal, matching Xray.

### Session model for `auto`

Use one bounded `XhttpAutoTable` per inbound rather than a kind registry in
front of the two explicit tables. One lock keeps the kind claim, download, and
upload atomic and avoids double-counting the session bound.

- A session ID has one upload kind, claimed by the first upload:
  `stream-up` or `packet-up`.
- A download half is kind-neutral. It may arrive before the first upload and
  is parked until an upload claims the kind; if no upload arrives within the
  unpaired TTL, the session is removed.
- A stream-up pairing returns the paired stream and removes the entry, as the
  explicit table does.
- A packet-up entry is retained after pairing because later POSTs must reach
  the same stream. It is removed when the paired download stream ends. This
  also fixes the lifetime-retention defect described above in the explicit
  packet table.
- A second upload of the same kind is a duplicate and closes the session. An
  upload of the other kind is a kind conflict and closes the session,
  discarding the download and buffered data. No half-paired session remains
  reachable.
- A duplicate or stale sequence and a sequence gap keep the ADR-0042 rules:
  duplicate or stale closes the session; a gap is bounded by the queue and
  the TTL.
- After a session is paired and its entry is removed, a late request that
  reuses the same ID starts a new unpaired session. It cannot reach the
  closed stream and is removed by the TTL. No tombstone table is added.
- Reuse the packet reorder state (`expected`, `pending`, buffered bytes, data
  channel) as a shared helper instead of copying it. The explicit stream-up
  and packet-up tables and their tests stay in place.
- Do not reject `auto` when only one mode is configured on the peer. A peer
  configured for a strict mode rejects the mismatched request; that is the
  peer's choice, not a local configuration error.

### Bounds

| Bound | Value |
| --- | --- |
| Path and host | 255 bytes each |
| Session ID | 1-64 printable URL-safe ASCII bytes |
| One POST body | 1,000,000 bytes |
| Buffered POSTs per packet session | 30 |
| Buffered bytes per packet session | 8 MiB |
| Unfinished `auto` sessions per inbound | 128 total, not 128 per kind |
| Unpaired session TTL | 30 seconds |
| Stream buffers | 16 KiB per direction |
| H2 streams / pool | existing 16 / 4 connections / 64 in flight |
| H3 streams / connection | existing 64 bidirectional |
| Logical sessions | existing shared `SessionPool` budget |

The `auto` table enforces the single 128-session bound. Packet queue limits are
applied per session exactly as in ADR-0042. No body is buffered without
checking the per-POST, per-session, and table bounds. The reorder loop is
bounded by `pending.len()` and the buffered byte count.

### Placement and API

- `marmo-transport`:
  - add `XhttpMode::Auto` and `XhttpOptions::client_mode()`;
  - add mode predicates for `stream-one`, `stream-up`, and `packet-up`;
  - add a shared request classifier used by the H2 and H3 server drivers;
  - add `XhttpAutoTable` and the shared packet reorder state;
  - add an `auto` table field to `H2ServerOptions` and `H3ServerOptions`; the
    existing explicit tables stay unchanged.
- `marmo`:
  - add `auto` to the config enum and default it when `mode` is omitted;
  - pass the mode through the inbound and outbound builders;
  - allocate exactly one table per configured mode, including the auto table;
  - keep `mux`, XMUX, admission, and metrics wiring unchanged.
- Public Rust API: adding `XhttpMode::Auto` is a breaking addition for
  downstream exhaustive matches. The crates are pre-1.0; `CHANGELOG` calls it
  out. No new public trait or configuration object is introduced.

### Metrics

- Keep the existing H2/H3 stream and connection counters. A paired auto
  session counts as the streams it uses, matching the P3-15 and P3-16
  amendments.
- Do not add per-kind session counters. They would need a transport metrics
  hook that does not exist.

## Alternatives

1. **Keep `stream-one` as the omitted-mode default and require explicit
   `auto`.** It preserves existing Marmo behavior but is not drop-in: stock
   Xray configs omit `mode`, so their clients still fail against a Marmo
   inbound. Rejected because drop-in compatibility is the premise of P3-18.
2. **Resolve client `auto` to `stream-up` for TLS H2.** This follows an older
   Xray discussion, not the pinned 26.11.9 dialer. It would send a different
   mode than the reference client and would not exercise the same CDN path.
   Rejected.
3. **Resolve client `auto` to `stream-one`.** It has the lowest request count
   but the weakest CDN compatibility and does not match Xray. Rejected.
4. **Keep two explicit tables and add a kind registry in front.** The registry
   would need a second lock, a pending-download store, and a shared counter to
   avoid counting one session twice. The race between claim, insert, and
   pairing is avoidable only by making the three structures one lock. Rejected.
5. **Merge all three server modes into one table.** It would rewrite the
   P3-15 and P3-16 state machines and enlarge their regression surface.
   Rejected; `auto` gets its own table and reuses the packet reorder state.
6. **Accept a mixed kind for one session ID.** The download half would have to
   be duplicated or split between two queues, and the wire format has no
   signal for which upload the peer intends. Rejected; the first upload claims
   the kind and a conflict closes the session.
7. **Add REALITY and `downloadSettings` in P3-18 so `auto` matches every Xray
   branch.** Both are separate capabilities with their own configuration and
   trust decisions. Out of scope; a later ADR can extend `auto`.
8. **Bump the schema revision to 4 because the default changes.** The
   document shape is unchanged and ADR-0045 defines revision as shape. A
   behavior note in `CHANGELOG` is the right signal. Rejected.

## Consequences

Positive:

- Stock Xray configs work in both directions without editing `mode`, which is
  the drop-in property P3-18 exists for.
- One request classifier replaces two divergent H2/H3 dispatch paths, so the
  three explicit modes and `auto` share validation.
- The kind claim, download, and upload are bounded by one table and one lock;
  no cross-table double counting or race is possible.
- Explicit modes keep their strict behavior, and the implicit `stream-up` +
  `stream-one` rule becomes an explicit, tested contract.
- No new wire format, dependency, pool, or admission rule.

Negative:

- Omitting `mode` now selects `auto`. Existing Marmo configs that relied on
  `stream-one` must set it explicitly. Every existing XHTTP test and example
  that omits `mode` must be audited so stream-one coverage is not lost.
- Client `auto` sends packet-up: more HTTP requests and more per-POST overhead
  than stream-up or stream-one. This matches Xray and favours CDN
  compatibility over throughput.
- `auto` holds a kind-neutral download up to the 30-second unpaired TTL when
  the upload never arrives.
- A mixed-kind session is closed. Xray does not define this case; Marmo is
  deliberately stricter.
- Adding `XhttpMode::Auto` breaks downstream exhaustive matches. The crates
  are 0.0.x and no stability promise is in force.
- `auto` is not full Xray `auto` under REALITY or `downloadSettings`; those
  deployments must wait for a superseding ADR.
- P3-18 depends on fixing the packet table's paired-session retention.
- `transport.xmux` request migration for packet-up is still P3-19.

Tests and observation:

- Config: `auto` accepted for xhttp inbound and outbound on H2 and H3; omitted
  `mode` resolves to `auto`; `auto` rejected on h2, ws, grpc, and tcp;
  `mux.mode = "protocol"` and `udp = "xudp"` still rejected; inbound `xmux`
  still rejected.
- Transport unit: `client_mode()` resolves `auto` to `packet-up`; the
  classifier returns the four request kinds and rejects malformed paths,
  methods, content types, padding, and sequences; each mode predicate matches
  the table above.
- H2 and H3 loopback: `auto` accepts stream-one, stream-up, and packet-up;
  download before upload and upload before download for both paired modes;
  out-of-order, duplicate sequence, gap timeout, duplicate half, kind
  conflict, 128-session bound, and TTL expiry; dropping a paired stream
  removes its entry.
- Explicit-mode regression: stream-one rejects session paths; stream-up
  accepts stream-one and stream-up but rejects packet-up; packet-up accepts
  only packet-up.
- Packet retention regression: 129 sequential packet-up sessions on one
  inbound all succeed and the table returns to its bounded size.
- `marmo` integration: VLESS TCP, UoT, and XUDP, and VMess TCP and UDP, with
  inbound `auto` and outbound `auto`, over H2 and H3.
- Interop with Xray 26.11.9 in both directions: client `auto` (and omitted
  mode) to a Marmo inbound, and a Marmo `auto` outbound to an Xray server;
  VLESS TCP/XUDP and VMess TCP; H2 and H3. Recorded in
  `docs/protocols/interop.md`.
- No new decoder fuzz target is needed; request framing remains h2/h3
  upstream. Path and sequence parsers keep their unit and property tests.
- Full workspace, all features, MSRV 1.88, clippy, rustdoc, audit, and license
  checks.

Docs to reconcile after acceptance: `docs/architecture.md` §12 and §12.1,
`docs/protocols/vless.md`, `docs/protocols/vmess.md`,
`docs/protocols/interop.md`, `docs/roadmap.md` P3-18 and the Phase 3 gate,
`README.md`, `crates/marmo/README.md`, and `CHANGELOG.md`.

## Approval

- [x] Accept the recommendation (client `auto` = packet-up; server `auto`
      dispatches all three; omitted `mode` = `auto`; schema revision 3).
- [ ] Accept but keep `stream-one` as the omitted-mode default and require
      explicit `auto`.
- [ ] Accept but resolve client `auto` to `stream-up` for TLS H2.
- [ ] Accept but merge all server modes into one session table.
- [ ] Choose an alternative: ...
