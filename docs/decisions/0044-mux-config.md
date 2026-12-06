# ADR-0044: Mux and UDP configuration

- Status: Accepted (2026-12-06)
- Date: 2026-12-06
- Deciders: @mogeko
- Related: ADR-0016, ADR-0027, ADR-0031, ADR-0032, ADR-0043, ADR-0045

## Context

ADR-0043 defines the connection plane: a carrier multiplexes physical
connections into logical sessions, and a pool bounds reuse. This ADR defines
how an embedder selects those behaviors.

The current configuration has two independent-looking booleans:

- `mux: bool` on VLESS and VMess outbounds, default `false`;
- `xudp: bool` on VLESS outbounds, default `false`;
- `mux` and `xudp` are mutually exclusive, and `mux` is rejected over XHTTP.

They actually describe two different axes:

1. **Connection reuse**: how many logical sessions share a carrier, and which
   carrier is chosen (Mux.Cool, HTTP/2, QUIC, XHTTP, or none).
2. **UDP carriage**: how one UDP association is framed (simple UDP-over-stream,
   XUDP's single-target Mux.Cool subset, full Mux.Cool UDP sessions with
   per-datagram targets, or a protocol-native datagram path).

`xudp` is not a reuse mode. It is a Mux.Cool subset: session `0`, UDP, one
fixed target, an eight-byte GlobalID. It exists because a server may support
XUDP without supporting full Mux.Cool. `mux: true` subsumes UDP only because
Mux.Cool carries TCP and UDP over the same carrier. The mutual exclusion is
therefore an artifact of two booleans sharing one wire format, not a
fundamental conflict.

The booleans also cannot express useful policies: Mux.Cool for TCP while
keeping simple UoT for UDP, or transport reuse for TCP while using XUDP for
UDP. Validation infers meaning from the protocol name instead of a capability.

## Decision (recommended)

Replace both booleans with one `mux` object with two axes:

```json
"mux": {
  "mode": "off" | "auto" | "protocol" | "transport",
  "udp": "auto" | "stream" | "xudp" | "mux"
}
```

An absent `mux` means `{ "mode": "off" }`; there is no separate `enabled` flag.
When the object is present, `mode` defaults to `"auto"` and `udp` defaults to
`"auto"`.

### `mode`: connection reuse

- `off`: no carrier; dial one physical connection per logical session.
- `auto`: resolve to the first *implemented* compatible carrier: a transport
  carrier already selected by `transport.network` (HTTP/2 including gRPC over
  H2 today; XHTTP when P3-17 lands; QUIC for TUIC/Hysteria2 when P3-8 lands),
  otherwise a protocol carrier (Mux.Cool) when the protocol supports it,
  otherwise `off`. An explicit `udp` constrains the resolution: `mux` requires
  `protocol`, and `xudp` excludes `protocol`. An unimplemented carrier is
  skipped, not turned into an error: `auto` over XHTTP is `off` until P3-17.
- `protocol`: force Mux.Cool.
- `transport`: force a transport carrier; reject when the selected transport
  does not multiplex or does not pool yet.

### `udp`: UDP carriage

- `auto`: `mux` when the resolved mode is `protocol`, otherwise `stream`.
- `stream`: one fixed-target association per stream: VLESS command `2`, VMess
  command `2`, or the protocol's native fixed-target UDP path.
- `xudp`: VLESS's single-target Mux.Cool subset (command `3`, session `0`,
  GlobalID). It requires no protocol carrier and is VLESS-only.
- `mux`: full Mux.Cool UDP sessions with per-datagram targets. It requires
  `mode: "protocol"`.

### Compatibility matrix

| Resolved `mode` | `udp: auto` | `udp: stream` | `udp: xudp` | `udp: mux` |
| --- | --- | --- | --- | --- |
| `off` | `stream` | yes | VLESS only | reject |
| `transport` | `stream` | yes | VLESS only | reject |
| `protocol` | `mux` | yes | reject | yes |

- `xudp` and `protocol` cannot combine: both want to own Mux.Cool framing, and
  a node uses one protocol carrier. `mode: "auto"` with `udp: "xudp"` resolves
  to `off` (or `transport` when available), never `protocol`. Symmetrically,
  `mode: "auto"` with `udp: "mux"` resolves to `protocol` and rejects when the
  protocol has no Mux.Cool carrier.
- `mux` with `off` or `transport` is rejected: full Mux.Cool UDP would add a
  second, nested protocol carrier after the node explicitly declined one.
- `stream` is valid with every mode. It is the escape hatch for "mux TCP but
  keep UDP simple".
- `xudp` is VLESS-only. VMess has no XUDP and rejects it.
- `protocol` and `udp: "mux"` are Mux.Cool-capable protocols only (VLESS and
  VMess today).
- The `mux` object is accepted only on outbounds with at least one carrier
  (VLESS and VMess today). Other protocols reject it, including
  `mode: "off"`, matching the schema's rule that inapplicable fields are
  errors.
- `transport` requires a multiplexing transport. Plain TCP and WebSocket
  reject it; use `auto` or `protocol`. HTTP/2 and gRPC over H2 pool today.
  XHTTP pooling is P3-17 and QUIC pooling is P3-8; until then, `transport` over
  those paths is rejected with a "not implemented" error rather than silently
  behaving like `off`.
- `protocol` over XHTTP is rejected: Xray does not accept Mux.Cool over XHTTP.
  `udp: "xudp"` over XHTTP is rejected for the same reason, because XUDP is a
  Mux.Cool subset.
- TUIC and Hysteria2 already multiplex over QUIC. Their reuse is implicit;
  P3-8 extends `mode` to control connection pooling. Their existing
  `udp_relay_mode` remains the UDP carriage option, and `mux.udp` is not
  accepted on them.

### Schema and migration

- Schema revision becomes `3` under ADR-0045. A version `2` document is
  rejected with a message naming the `mux` and `xudp` change.
- Remove `mux: bool` and `xudp: bool` from the raw and typed outbounds. There is
  no compatibility parser and no deprecation window. The crates are published
  at `0.x` (currently `0.0.4`) and the project has not declared stability;
  breaking changes are allowed until that declaration. ADR-0045 defines how
  schema revisions track this period.
- Update every example, test, README, protocol note, and `CHANGELOG` in the
  same change.
- Bounds remain fixed as ADR-0027 and ADR-0031 decided; this ADR adds no
  tuning knobs.

### Examples

VLESS over TCP, full Mux.Cool for TCP and UDP:

```json
"mux": { "mode": "protocol" }
```

VLESS over H2, transport reuse for TCP, simple UoT for UDP:

```json
"mux": { "mode": "transport", "udp": "stream" }
```

VLESS over TCP, XUDP without full mux:

```json
"mux": { "mode": "off", "udp": "xudp" }
```

VMess over TCP, Mux.Cool for TCP, direct UDP:

```json
"mux": { "mode": "protocol", "udp": "stream" }
```

VLESS over WebSocket, `auto` falls back to Mux.Cool because WebSocket has no
carrier:

```json
"mux": { "mode": "auto" }
```

## Alternatives

1. **Keep `mux: bool` and `xudp: bool`.** Smallest diff, but it keeps two
   booleans that describe different axes, keeps the artificial mutual
   exclusion, and cannot express "mux TCP, simple UDP". Rejected.
2. **`mux` as a string plus `xudp` as a bool.** Removes the boolean reuse knob
   but leaves `xudp` as a peer of `mux`, so the relationship stays implicit.
   Rejected.
3. **One enum with `xudp` as a value** (`"mux": "xudp"`). Conflates reuse with
   UDP carriage; it cannot express `protocol` for TCP and `xudp` for UDP.
   Rejected.
4. **A generic `udp` field for every protocol.** TUIC's `udp_relay_mode`,
   Shadowsocks/Trojan associations, and Hysteria2 datagrams have different
   semantics; a universal enum would be a lowest common denominator and scope
   creep. Keep `udp` inside `mux` and apply it only where a node has more than
   one UDP carriage. Rejected.
5. **`enabled` + `mode` + `udp`.** `mode: "off"` already disables reuse;
   `enabled` would be redundant state that can disagree with `mode`. Rejected.
6. **Keep schema version `2` and change the fields in place.** The same version
   number would mean two different `mux` shapes depending on the release, and
   an old `"mux": true` would fail with a field-type error instead of a version
   error. ADR-0023 already uses the version field to make a breaking syntax
   change explicit. Rejected.
7. **Use `major.minor` (`2.1`).** It adds a second component and a major/minor
   policy, and classifies PEM and mux differently even though both are
   field-level breaking changes. Rejected.
8. **Keep a legacy parser and deprecate in a later release.** The project has
   not declared API stability; a dual parser and a deprecation matrix are
   exactly the historical baggage this change avoids. Rejected.

## Consequences

Positive:

- One `mux` object expresses both reuse and UDP carriage; `xudp` becomes
  `"udp": "xudp"` and stops being an alternative to mux.
- "Mux.Cool TCP, simple UoT UDP" and "transport TCP, XUDP UDP" become
  expressible policies.
- Validation is capability-driven: protocol name, transport, and mode are
  checked against a table instead of ad hoc booleans.
- Default behavior is unchanged: absent `mux` is off, and `stream` is the
  default UDP carriage.

Negative:

- Breaking config change: all version 2 documents and every example move to
  version 3; `"mux": true`, `"mux": false`, and `"xudp": true` fail at parse
  time.
- The `mux` object has four `mode` values and four `udp` values, so the
  validation matrix grows; it must be table-tested.
- `mode: "auto"` is a resolver with precedence rules; an embedder that wants a
  specific carrier must name it.
- TUIC/Hysteria2 pooling still has no config control until P3-8; the `mux`
  object is accepted only on VLESS/VMess in this change.

Tests and observation:

- Config matrix tests: every protocol × `mode` × `udp` × transport
  combination, including the rejections (`xudp` on VMess, `protocol` over
  XHTTP, `transport` over TCP/WS, `mux` with `off`/`transport`).
- Resolution tests: `auto` over TCP/WS resolves to `protocol` when available;
  over H2 resolves to `transport`; `auto` with `udp: "xudp"` resolves to `off`
  or `transport`, never `protocol`; `auto` with `udp: "mux"` resolves to
  `protocol` or rejects when the protocol has no Mux.Cool carrier.
- Integration: `"mux": { "mode": "protocol" }` keeps one accepted TCP carrier
  for several SOCKS5 connections; `"udp": "xudp"` uses session `0` with a
  fixed target; `"udp": "stream"` keeps simple UoT.
- Schema tests: version `2` is rejected and `3` accepted; `"3"` is a type
  error; `"mux": true` and `"xudp": true` are rejected with a path-aware
  error.
- Interop: Xray 26.11.9 VLESS/VMess with mux enabled in both directions; XUDP
  session `0`; simple UoT against a peer without mux.

Docs updated on acceptance: `docs/architecture.md` §14 and the connection-plane
sections from ADR-0043, `docs/protocols/vless.md`, `docs/protocols/vmess.md`,
`docs/protocols/tuic.md`, `docs/protocols/hysteria2.md`, every example and
test config, `README.md`, `crates/marmo/README.md`, and `CHANGELOG.md`.

## Approval

- [x] Accept the recommendation (two-axis `mux` object, `mode` and `udp`, no
      `mux`/`xudp` booleans, schema revision 3 under ADR-0045).
- [ ] Accept but use `mode` and `udp` as two sibling fields instead of one
      object: ...
- [ ] Accept but keep schema version 2 and change the fields in place: ...
- [ ] Accept but use `major.minor` (`2.1`) instead of a single revision: ...
- [ ] Choose an alternative: ...

## Amendment (2026-12-06)

HTTP/2 and gRPC are multiplexed transports, not optional carriers.
`mode: "off"` disables protocol Mux.Cool but still uses the H2 transport pool,
because the H2 connection is the transport. `mode: "transport"` makes that
reuse explicit and is what `auto` resolves to over H2/gRPC. XHTTP and QUIC
pooling remain P3-17/P3-8.
