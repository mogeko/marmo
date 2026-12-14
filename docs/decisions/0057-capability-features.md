# ADR-0057: Capability features for optional transports

- Status: Accepted (2026-12-14)
- Date: 2026-12-13
- Deciders: @mogeko
- Related: ADR-0018, ADR-0019, ADR-0030, ADR-0032

## Context

`marmo` currently has one feature, `dns`, which is off by default. Every
transport and protocol is always compiled:

- `marmo-transport` always depends on `rustls`, `tokio-rustls`,
  `rustls-platform-verifier`, `h2`, `h3`, `h3-quinn`, `quinn`, `quinn-proto`,
  and `ws-net`.
- An embedder that only needs a SOCKS5, HTTP, Shadowsocks, or plain TCP VLESS
  listener still links the HTTP/2, HTTP/3, QUIC, WebSocket, and TLS stacks.

ADR-0019 says “No Cargo feature selects a backend or a transport
implementation. Features are limited to test/bench support.” ADR-0018 says
“do not add a feature flag that selects a backend.” Those rules exist to
prevent two behavior surfaces behind a flag, such as `rustls` versus
`native-tls`, or an in-tree HTTP/2 versus `h2`. They do not answer whether an
optional capability may be **disabled**.

The repository already uses the capability pattern for DNS: without the `dns`
feature, the `dns` configuration block is rejected at validation with a
path-aware error that names the feature. This ADR generalizes that pattern.

## Decision (recommended)

Add **additive capability features**. A feature either includes a capability
and its dependencies or omits it. No feature selects between two
implementations, and no enabled feature changes the behavior of another.

This supersedes the feature clause of ADR-0019 and the “do not add a feature
flag” clause of ADR-0018 **only** for capability gating. Both rules against
selecting a backend or a second transport implementation remain in force.

### Feature set

`marmo-transport`:

| Feature | Enables | Implies |
| --- | --- | --- |
| `tls` | `rustls`, `tokio-rustls`, client/server TLS adapters | — |
| `ws` | `ws-net`, WebSocket adapters | — |
| `http2` | `h2`, HTTP/2 adapters, gRPC framing, XHTTP over H2 | — |
| `quic` | `quinn`, `quinn-proto`, QUIC endpoint/stream/datagram, Brutal, Salamander | `tls` |
| `http3` | `h3`, `h3-quinn`, HTTP/3 adapters, XHTTP over H3 | `quic` |
| `full` | all of the above | all |

`marmo-transport` defaults to `full`.

`marmo`:

| Feature | Enables | Implies |
| --- | --- | --- |
| `tls` | TLS-terminating inbounds/outbounds, TLS layer | — |
| `ws` | WebSocket transports | — |
| `http2` | H2 transport, gRPC, XHTTP over H2, H2 pool | — |
| `quic` | TUIC, QUIC carrier | `tls` |
| `http3` | Hysteria2, H3 transport, XHTTP over H3 | `quic` |
| `dns` | bounded resolver, DoH/DoT | — (opt-in) |
| `full` | all of the above, including `dns` | all |

`marmo` defaults to `["tls", "ws", "http2", "quic", "http3"]`. The
default is the normal proxy surface, so a typical embedder does not have to
select transports; DNS remains an explicit opt-in for its additional
dependency and configuration block. `full` is for docs.rs, CI, and embedders
that want one switch. Each transport-named `marmo` feature forwards to the
same-name feature on `marmo-transport`.

The project has no API-stability promise. Feature selection is a compile-time
capability choice, not a compatibility layer for old builds.

`marmo-proto` gets no per-protocol features in this decision. The crypto
dependencies overlap heavily across Shadowsocks and VMess, every codec needs a
fuzz target, and conditional public modules would add a large `cfg` surface for
little build-time benefit. A separate ADR can add protocol features if a
measured need appears.

### Validation behavior

The configuration model is always compiled, including variants for protocols
whose transport is disabled. A minimal build must parse a document and explain
what is missing, not fail with an unknown enum variant.

`config::compile::capability` is the single gate. It rejects a document that
requires a disabled capability with the existing path-aware
`ConfigError::Validate`, whose message names the feature:

```text
inbounds[0].tls: TLS support is not compiled in; enable the `tls` feature
```

The ordering is the same as the existing `dns` check: version, limits, process,
DNS, inbounds, outbounds, route. Runtime adapters are gated with `#[cfg]`;
public configuration enums are not.

### Defaults and feature interaction

- `marmo`'s default is the full transport surface
  (`tls`, `ws`, `http2`, `quic`, `http3`); `dns` remains opt-in.
- Disabling a feature is opt-in (`default-features = false`) or a deliberate
  feature selection.
- No public item changes shape based on a feature except the already
  feature-gated `dns` module. Capability errors are runtime configuration
  errors, not compile errors.
- The JSON schema stays revision 3.

### Testing

CI separates runtime tests from `cfg` compilation:

- Full test suite (`cargo test --workspace`): default,
  `--no-default-features`, and `--all-features`. These run on Linux, macOS,
  and Windows.
- Single-feature compile checks, Linux only:
  `cargo check -p marmo --all-targets --no-default-features --features <f>`
  for `dns`, `tls`, `ws`, `http2`, `quic`, and `http3`. These are not test
  runs; they prove each capability boundary compiles.
- Clippy: default and `--all-features`; minimal on Linux only.
- MSRV: minimal and `--all-features` tests.
- Docs: `--all-features` on Linux; a minimal docs build on Linux.

Why not run the full suite per feature: most integration tests are already
gated by `required-features` or `#[cfg]`, so a single-feature run mostly
repeats the same tests with a smaller binary. The missing signal is whether
that `cfg` combination compiles, and `cargo check` provides it without
building and running the test harness.

`quic`/`http3` overlap through declared implications, but their single-feature
states are still distinct: `quic` compiles without `h3`, and `http3` compiles
without `h2`. A pairwise feature powerset is not required because the features
are independent capability axes with declared implications; shared modules use
`any(http2, http3)` rather than additive cross-feature behavior.

## Alternatives

1. **Always compile everything (status quo).** No `cfg` surface and no matrix,
   but a SOCKS5-only embedder keeps `rustls`, `h2`, `h3`, `quinn`, and
   `ws-net`. Rejected.
2. **Default-minimal features.** Gives the smallest default build, but makes
   the common proxy surface an explicit feature-selection exercise and
   produces a surprising default for embedders who expect the full transport
   set. Rejected; minimal is the deliberate `default-features = false` opt-out.
3. **Per-protocol features (`vless`, `vmess`, `tuic`, ...).** A combinatorial
   matrix, conditional public enum variants, and little dependency saving
   because Shadowsocks and VMess already pull most crypto crates. Rejected for
   this decision; possible later with measurements.
4. **Feature flags that select a backend (`ring` vs `aws-lc-rs`,
   `native-tls` vs `rustls`).** Two behavior surfaces and an untested matrix;
   ADR-0018 rejects this, and this ADR does not change that. Rejected.
5. **Separate crates per capability (`marmo-http`, `marmo-quic`).** See
   ADR-0056: more packages, version lockstep, and cross-cutting adapters.
   Rejected.

## Consequences

Positive:

- A minimal embedder can remove the TLS, HTTP/2, HTTP/3, QUIC, and WebSocket
  dependency trees and their code.
- The DNS gate becomes the template for every optional capability, so
  configuration errors are consistent.
- Feature names describe capability, not implementation, and remain additive.

Negative:

- The `cfg` matrix is real test and documentation work.
- A configuration can be valid in one build and rejected in another; the error
  must name the missing feature, and the docs must show the matrix.
- Conditional modules can hide dead-code or doc warnings in the default build;
  CI must build minimal and full.
- `docs.rs` must use `features = ["full"]`; a minimal build's docs are not the
  default public docs.
- A downstream crate that enables `marmo` without default features must enable
  the transports it uses; this is a visible migration cost.

Follow-up work:

- Add `cargo tree` and build-time baselines before implementing the features.
- Update `README.md`, `marmo/src/lib.rs`, and `docs/architecture.md` with the
  feature table.
- Add `required-features` to examples and integration tests that use a gated
  transport.
- Re-run the fuzz build with the protocol crates unchanged.

## Approval

- [x] Accept the recommendation (capability features, default transports,
      DNS still opt-in, no per-protocol features).
- [ ] Choose an alternative: ...
