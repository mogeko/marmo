# AGENTS.md

marmo is an embeddable Rust library for TCP/UDP proxying: L4/L7 inbounds,
multiple proxy protocols, rule-based routing, and latency-aware outbound
selection.

## Design gate

- Read `docs/architecture.md`, `docs/roadmap.md`, and `docs/decisions/` before
  changing a boundary.
  A `Proposed` ADR is not approved: do not implement it.
- Accepted ADRs are immutable; supersede them with a new ADR instead of editing
  history.
- Keep `docs/architecture.md`, the ADR index, and this file in sync.
- `Instance` is the composition root; do not add a CLI, daemon, application
  layer, or process-level signal handling.

## Repo state

- The workspace is `crates/` with four published crates: `marmo`,
  `marmo-proto`, `marmo-net`, and `marmo-transport`.
- The Rust implementation is the only implementation. The release line is
  `master`; unreleased changes may land on short-lived topic branches.
- Config schema is version 3; TLS credentials are inline PEM (ADR-0023);
  outbound reuse uses the `mux` object (ADR-0044, ADR-0045) and
  `transport.xmux` for XHTTP (ADR-0047).
- Runnable examples live in `crates/marmo/examples/`; fuzz targets in `fuzz/`.
- `docs/protocols/` records wire formats and interop; `docs/security/audit.md`
  records the threat model and open obligations.

## Facade and import rules

- `lib.rs` and every `mod.rs` are facades: documentation, `mod` declarations,
  and re-exports; behavior belongs in implementation files. Existing facades
  that still carry behavior are a reviewed allowlist and must not grow.
- Cross-concept code imports through the concept facade, not a sibling
  implementation file.
- Forbidden edges (ADR-0056): `config` must not import `connection`, `inbound`,
  `outbound`, or `instance`; `connection` uses `runtime`, `session`, and
  `metrics` and must not import `outbound` or `inbound`; `wire` uses `runtime`,
  `session`, and `metrics` and must not import `outbound` or `inbound`;
  `inbound` and `outbound` use `runtime`, `session`, `wire`, `connection`,
  `provider`, and `metrics`; `marmo-proto` and `marmo-net` perform no I/O and
  do not depend on tokio, `marmo-transport`, or `marmo`; `marmo-transport`
  depends only on upstream crates.
- Public paths are the concept facades only: `marmo::{config, instance,
  routing, provider, metrics, protocol, net, dns}`, `marmo_proto::{id,
  address}` plus one module per codec, and `marmo_transport::{stream, relay,
  observe}` plus capability-gated adapter modules. Do not add crate-root compatibility
  re-exports.

## Toolchain

- Edition 2024, MSRV 1.88. Raise it only with a commit message naming the
  dependency that forced the change.
- tokio is the runtime. The library never creates or shuts down a runtime; the
  builder uses `Handle::try_current()` and may be given an explicit handle.
- `marmo-proto` and `marmo` are `#![forbid(unsafe_code)]`.
  `marmo-transport` denies unsafe by default; an unsafe block needs a written
  justification and a safety comment.
- No feature selects a backend or alternative implementation. Capability
  features (`tls`, `ws`, `http2`, `quic`, `http3`, `dns`, `session-memory`,
  `tracing`) gate optional subsystems; transports and `tracing` are on by
  default, and DNS and `session-memory` are opt-in (ADR-0057, ADR-0059
  Amendment, ADR-0060).

## Style

- Safety first, then performance, then developer experience. Prefer explicit,
  boring code; fix known flaws instead of leaving debt.
- Untrusted bytes never cause a panic, undefined behavior, an unbounded read,
  or unbounded allocation. Return typed errors.
- Assertions prove programmer invariants; input validation uses errors.
  `assert` is removed in release builds; never rely on it for security.
- Functions should stay under 70 lines and lines under 100 columns; `cargo
  fmt` decides layout. Use four-space indentation.
- Files `snake_case.rs`; a module with submodules uses `module/mod.rs`, while
  a single-file module stays `module.rs`. Types `CamelCase`; functions,
  variables, and fields `snake_case`. Avoid abbreviations except common I/O
  and protocol terms.
- Public items need documentation. Errors are `thiserror` enums,
  `#[non_exhaustive]`; `anyhow` stays in examples and tests.
- No recursion on untrusted input. Bound every loop, queue, buffer, cache, and
  session table at initialization.
- Use fixed-width wire types and explicit endian conversion. Never pointer-cast
  network data; check before `as` casts.
- Zeroize secrets with `zeroize`; compare passwords, tokens, and tags in
  constant time. Never log payloads, credentials, UUIDs, keys, or SNI.
- Every bug fix adds a regression test; every decoder has a fuzz target.
- Codecs and routing stay free of I/O and tokio. TLS, HTTP/2, and WebSocket are
  upstream crates behind `marmo-transport` adapters; do not fork them.

## Commands

```sh
cargo test --workspace --locked
cargo test --workspace --locked --no-default-features
cargo test --workspace --locked --all-features
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --locked --all-features -- -D warnings
cargo clippy --workspace --all-targets --locked --no-default-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-default-features --no-deps --locked
cargo +1.88.0 test --workspace --locked --no-default-features
cargo +1.88.0 test --workspace --locked --all-features
cargo audit
cargo deny --locked check licenses
cargo +nightly fuzz build

for feature in dns session-memory tracing tls ws http2 quic http3; do
  cargo check -p marmo --all-targets --locked --no-default-features --features "$feature"
done
cargo check -p marmo-transport --all-targets --locked --no-default-features --features tracing
```

Transports are enabled by default and `dns` is opt-in. Run the minimal suite
with `--no-default-features`, the full feature suite with `--all-features` (or
`full`), and single-capability compile checks with
`--no-default-features --features <f>`.

Run one test with `cargo test -p marmo --test <name>` or
`cargo test -p marmo-proto <filter>`. Loopback tests use port 0; never use
live third-party servers in tests.

CI runs formatting, default/all clippy, and default/minimal/all-feature tests
on Linux, macOS, and Windows. Linux also runs the single-feature compile checks
and minimal clippy; the MSRV job runs minimal and all-feature tests, and the
docs job builds all features and minimal docs. The license allowlist check and
`cargo audit` run in the `Dependencies` workflow; the PR-only fuzz smoke runs
all decoder targets.

## Review checklist

- Bounds on every loop, queue, buffer, and session table; every new or changed
  limit is recorded in `docs/security/limits.md` with scope, aggregate formula,
  enforcement point, over-limit behavior, and lifecycle.
- No allocation or panic on the packet path.
- Input validation uses errors; invariants use assertions.
- Endianness and casts explicit; secrets zeroized and constant-time compared.
- Imports follow the concept direction in ADR-0056 and the §6.1 table;
  cross-concept code goes through the facade, not a sibling implementation.
- Public functions take at most four parameters unless a parameter object is
  used; internal adapters take at most six.
- Cancellation leaves no half-authenticated session reachable.
- `cargo fmt`, `cargo test`, and `cargo clippy -D warnings` are clean.
