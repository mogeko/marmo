# Rust workspace

Four crates, one dependency direction, additive capability features only.

| Crate | Purpose | Published |
| --- | --- | --- |
| `marmo` | `Instance`, config, routing, inbounds, outbounds, metrics, public API | yes |
| `marmo-proto` | HTTP/1, SOCKS5, SS2022, Trojan, TUIC v5, Hysteria2, VLESS, VMess, Mux.Cool, sniff codecs; no I/O, no tokio | yes |
| `marmo-net` | `Endpoint`, CIDR, `Network`; no protocols | yes |
| `marmo-transport` | stream traits, capability-gated TLS/WS/H2/gRPC/H3/QUIC/XHTTP adapters, relay | yes |

Dependency direction: `marmo` → all; `marmo-proto` → `marmo-net` (address
parsing only); `marmo-net` → nothing. `marmo-transport` depends only on
upstream crates.

Every crate carries its own `README.md`, declared as `readme` in its manifest,
so the crates.io page documents that crate instead of the whole workspace. Keep
the crate README in step with its public API; cross-crate links must be absolute
URLs because crates.io renders only the package tarball.

## Commands

```sh
cargo test --workspace --locked
cargo test --workspace --locked --no-default-features
cargo test --workspace --locked --all-features
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps --locked
cargo audit
cargo deny --locked check licenses
```

CI runs formatting, default/all clippy, and default/minimal/all-feature tests on
Linux, macOS, and Windows. Linux also runs single-feature compile checks and
minimal clippy; the MSRV job tests minimal and all features, and the Linux docs
job builds all features and minimal docs. The license allowlist check and
`cargo audit` run in a separate `Dependencies` workflow, only when a manifest or
`Cargo.lock` changes; Dependabot alerts cover advisories for unchanged
dependencies. `cargo-fuzz` runs on nightly only. Pushing a `vX.Y.Z` tag runs the
`Release` workflow.

## Rules

- Edition 2024, MSRV 1.88 in `Cargo.toml`. CI tests 1.88.0 and the current
  stable; raise the MSRV only with a commit message that names the dependency
  that forced it.
- `marmo-proto` and `marmo` are `#![forbid(unsafe_code)]`. `marmo-transport`
  denies unsafe by default; any block needs a written justification and a
  safety comment.
- Capability features are additive gates (ADR-0057): `tls`, `ws`, `http2`,
  `quic` (implies `tls`), `http3` (implies `quic`), and `full`; `marmo` also
  has opt-in `dns` (included in `full`). `marmo-transport` defaults to `full`;
  `marmo` defaults to `["tls", "ws", "http2", "quic", "http3"]`. No feature
  selects a backend or a transport implementation, and disabled capabilities
  are rejected at validation with a path-aware error naming the feature. No
  other feature flags exist beyond test/bench support.
- Errors are `thiserror` enums, `#[non_exhaustive]`; `anyhow` stays in examples
  and tests. Config is schema version 3; TLS credentials are inline PEM
  (ADR-0023).
- Every `marmo-proto` decoder has a fuzz target. Wire-format fixtures cover
  the encoder-backed codecs, including the HTTP/1 request and CONNECT response
  parser and Mux.Cool metadata. Every bug fix adds a regression test.
- Public items need documentation. `missing_docs` is denied by CI.
- License is MIT OR Apache-2.0. Dependency changes record a
  `cargo deny --locked check licenses` result; CI enforces the ADR-0020
  allowlist. Apache-2.0-only crates are accepted; `cargo-audit` covers
  advisories.

See [`../docs/architecture.md`](../docs/architecture.md) and
[`../docs/decisions/`](../docs/decisions/) before changing a boundary.
