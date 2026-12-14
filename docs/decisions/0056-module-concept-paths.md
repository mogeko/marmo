# ADR-0056: Module concept paths and facades

- Status: Accepted (2026-12-14)
- Date: 2026-12-13
- Deciders: @mogeko
- Related: ADR-0008, ADR-0017, ADR-0019, ADR-0032, ADR-0043

## Context

The implementation has outgrown its module tree. The current tree is about
46,800 lines of crate source (about 38,000 excluding inline tests) across four
crates, with 24 implementation files over 500 lines and 8 over 1,000 lines.
Some of that length is unavoidable codec work, but a large part is mixed
responsibility:

- `marmo/src/instance/context.rs` (1,149 lines) contains the runtime context,
  TUIC/Hysteria2 authentication state, inbound compilation and TLS setup,
  outbound compilation and TLS setup, and transport-stack assembly.
- `marmo/src/instance/build.rs` contains a 435-line `build` method and a
  182-line `bind` method.
- `marmo-transport/src/h2.rs` (2,633 lines) mixes the HTTP/2 client and server,
  the stream bridge, keepalive, gRPC wrapping, XHTTP request modes, and tests.
- `marmo-proto/src/shadowsocks.rs` (1,656 lines) mixes key derivation, AEAD,
  address encoding, UDP packets, TCP headers, chunk framing, and a replay
  window.

The more serious problem is that several concepts have no named home, so
imports take whatever deep path exists:

- `config` imports `mux::capability` and `validate::resolve_mux`; the
  connection plane is above configuration, not below it.
- `mux::pool` reads `config::XmuxPolicy` and resolves pool policy itself.
- `mux::cool` and `outbound::datagram` depend on each other.
- `shadowsocks/udp` reaches into `direct::Dialer`, and inbound handlers reach
  into `outbound::datagram::DirectDatagram`.
- `marmo-proto`'s `mux`, `vmess`, and `tuic` modules import `vless` for a UUID
  or address codec.
- `marmo-transport`'s `h2`, `h3`, and `xhttp` modules all own parts of XHTTP.

A new protocol or transport can always find the shortest path by importing a
sibling implementation file. Nothing in the design records the intended
direction, so the drift returns after every refactor.

The public surface has the same issue. `marmo` exposes `dns`, `masquerade`,
`process`, and `ruleset` as modules, but everything else through a flat crate
root of roughly forty names. `marmo-proto` keeps `Uuid` in `vless` even though
VMess and TUIC use it. `marmo-transport` keeps the stream contract, the layer
trait, and relay types at the root.

The project is `0.0.4` and has never promised API stability. This is a
structural reset, not a migration: old flat paths do not need a compatibility
layer.

## Decision (recommended)

Adopt a **concept tree with thin facades** in each crate, keep the four-crate
workspace, and make the concept path the only public path.

### 1. Facade rule

`lib.rs` and every `mod.rs` are facades. They contain documentation, `mod`
declarations, and `pub use` re-exports. They do not contain `fn`, `impl`,
`struct`, `enum`, or `trait` definitions, except for a small reviewed
allowlist during migration. Implementation lives in named files under the
concept directory.

This applies to `marmo`, `marmo-proto`, `marmo-transport`, and `marmo-net`.
A module that is one single responsibility may stay a single file, for example
`marmo-proto/src/trojan.rs`; the rule is about mixing responsibilities, not
line count.

### 2. Concept trees

`marmo`:

```text
config/        document (private serde), schema, model, compile
routing/       metadata, action, rule, compile
provider/      ruleset, process, masquerade, DNS resolver (injected sources)
session/       Connected, Datagram, BoxDatagram, DatagramError
runtime/       Context, Supervisor, Deadline, RuntimeLimits, Dialer, process cache
wire/          async protocol stream adapters for VLESS/VMess/Trojan/Hysteria2/SS2022
connection/    carrier contract, pool, Mux.Cool (renamed from mux)
inbound/       accept loops, protocol handshakes, sniffing, H2/H3 stream acceptors
outbound/      direct, protocol dialers, selectors, carrier adapters
instance/      lifecycle, build/bind, serve loops, wiring from config
dns/           feature-gated resolver
metrics/       counters, events, snapshot, sink
```

`marmo-proto`:

```text
id.rs          Uuid
address/       xray dialect (VLESS/VMess/Mux), socks dialect (SOCKS/SS/Trojan)
<protocol>/    one codec per protocol; shadowsocks, vmess, and sniff split internally
```

`marmo-transport`:

```text
stream.rs      AsyncStream, BoxStream, BoxFuture, AcceptedStream, Layer, LayerError
relay.rs       relay and relay counters
options.rs     pure option DTOs and validation shared with config
tls/ ws/ h2/ h3/ grpc/ quic/ xhttp/
```

`marmo-net` keeps `cidr`, `endpoint`, and `network` as its three concepts.

### 3. Dependency direction

The following edges are forbidden. These rules are normative here and are
mirrored in `docs/architecture.md`; they are enforced by review, not by an
auxiliary script.

- `config/**` -> `connection/**`, `inbound/**`, `outbound/**`, `instance/**`
- `connection/**` -> `outbound/**`, `inbound/**`
- `wire/**` -> `outbound/**`, `inbound/**`
- `config/**` -> `mux::capability` or `validate::resolve_mux` (the capability
  type moves to a neutral module, and mux policy resolution moves to wiring)
- `marmo-proto/**` -> tokio, `std::net`, `std::fs`, `marmo-transport`, `marmo`
- `marmo-net/**` -> tokio, `marmo-proto`, `marmo-transport`, `marmo`
- `marmo-transport/**` -> `marmo`, `marmo-proto`, `marmo-net`

Cross-concept code imports through the concept facade, not an implementation
file. For example, `crate::session::datagram::BoxDatagram` is allowed;
`crate::outbound::datagram` from `connection` is not.

### 4. Public paths

The public API is the concept tree. `lib.rs` declares the public modules and
does not re-export the whole crate root. There are no deprecated aliases and
no compatibility shims.

- `marmo::config` — `Config`, `ConfigBuilder`, `ConfigError`, schema types,
  `SecretString`
- `marmo::instance` — `Instance`, `InstanceBuilder`, `BoundInstance`,
  `BoundAddr`, `InstanceHandle`, `RuntimeLimits`, `BuildError`, `BindError`,
  `ServeError`
- `marmo::routing` — `Router`, `Metadata`, `Action`, `OutboundId`,
  `RejectReason`, `RoutingError`
- `marmo::provider` — `DomainSet`, `IpSet`, `RuleSets`, `RuleSetError`,
  `ProcessInfo`, `ProcessRequest`, `ProcessResolver`, `MasqueradeProvider`,
  `MasqueradeRequest`, `MasqueradeResponse`, `MasqueradeBody`,
  `MasqueradeLimits`, `DnsResolver` (with `dns`)
- `marmo::metrics` — `MetricsSnapshot`, `MetricEvent`, `MetricsSink`
- `marmo::protocol` — `Uuid`, `SsMethod`
- `marmo::net` — `Endpoint`, `Cidr`, `Network` (facade over `marmo-net`)
- `marmo::dns` — resolver types (with `dns`)

`marmo-proto` exposes `marmo_proto::id`, `marmo_proto::address`, and one module
per codec. `marmo-transport` exposes `marmo_transport::stream`,
`marmo_transport::relay`, and one module per transport.

### 5. Parameter objects

Public functions take at most four parameters, excluding `self`. Internal
adapters take at most six. Stable argument bundles become named structs:

- `marmo-proto::shadowsocks`: methods on `Key` plus
  `ClientRequestParams`/`ServerResponseParams`; `UdpPacket::encode`.
- `marmo-proto::sniff`: `SniffPolicy`.
- `marmo-transport`: `PacketPost`; `RelayOptions::counters` instead of a
  fifth argument to `relay`.
- `marmo`: `InboundEnv` plus per-protocol acceptor structs; `DialRequest` for
  outbound UDP; `QuicSettings` for QUIC option bundles.

Parameter objects do not add a trait or dynamic dispatch on the hot path.
Signatures are changed directly; no old-signature wrappers are kept.

### 6. No new crate

The four-crate split stays. `marmo` continues to own the connection plane and
the composition root. Optional capability is expressed with features
(ADR-0057), not with new packages.

## Alternatives

1. **Split files by line count and stop there.** Improves navigation but keeps
   the deep import paths and cycles; the next feature recreates them. Rejected.
2. **Add a `marmo-connection` crate.** The plane needs transport, proto,
   routing metadata, metrics, and the cancellation tree, and only `marmo`
   wires it. Version and re-export churn without a real isolation boundary;
   ADR-0043 already places it in `marmo`. Rejected.
3. **Split `marmo-transport` into `stream`/`http`/`quic` crates.** More
   compilation units, but `h3` and `xhttp` cross the proposed boundaries and
   every consumer needs at least two crates. Features give the build-size
   benefit without changing the workspace. Rejected.
4. **Keep the root flat surface and add deprecation shims.** This is exactly
   the compatibility baggage the project does not need at `0.0.x`; it doubles
   the documented paths and delays the cleanup. Rejected.
5. **Keep the status quo and rely on review.** Without a named concept tree,
   review has no rule to point at; this is how the current cycles appeared.
   Rejected.

## Consequences

Positive:

- New protocols have an obvious home: codec in `marmo-proto`, stream adapter
  in `wire`, handshake in `inbound`/`outbound`, configuration in `config`.
- Configuration stops depending on the connection plane; the connection plane
  stops depending on outbound datagram internals.
- The public API has one path per concept; there are no aliases to keep in
  sync.
- Parameter counts become reviewable, and `clippy.toml` can enforce the
  internal limit after the cleanup.

Negative:

- This is a hard public API cut. Every embedder and every example/test that
  used a root path or an old module path must be updated once.
- The refactor is broad and must be split into many PRs; there is a merge
  window.
- The import rules are review-enforced; a future contributor can still violate
  them, and a reviewer must catch it. The ADR and architecture document must
  stay explicit enough to make that practical.

Follow-up work and tests:

- Add the concept table and dependency rules to `docs/architecture.md` §6 and
  §8.1, and add a review-checklist item to `AGENTS.md`.
- Update `CHANGELOG.md` with the hard API break.
- Update examples, integration tests, and README snippets to the concept
  paths; the workspace must compile without any old-path shim.
- `cargo test`, clippy, fmt, and the docs build stay green at every phase.
- The config error parity table is required before `ConfigBuilder`'s raw round
  trip is removed.

## Approval

- [x] Accept the recommendation (concept tree, facade rule, hard public API
      cut, no new crate, no compatibility shims).
- [ ] Choose an alternative: ...
