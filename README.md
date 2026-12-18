# marmo

An embeddable Rust library for TCP/UDP proxying: L4/L7 inbounds, multiple
proxy protocols, rule-based routing, and latency-aware outbound selection.

**Version:** 0.0.4 (unreleased; API may change between minor versions.)

## Features

- Inbounds: SOCKS5 (CONNECT and UDP ASSOCIATE), HTTP CONNECT and forward
  proxying, Shadowsocks 2022, Trojan, VLESS, VMess (AEAD, TCP/UDP, Mux.Cool
  termination), TUIC v5, and Hysteria2 over QUIC.
- Outbounds: direct, HTTP CONNECT, Shadowsocks 2022, Trojan, VLESS, VMess,
  TUIC v5, Hysteria2, and selectors with manual, round-robin, random,
  fallback, and least-latency strategies.
- Transports: TCP, TLS 1.3 (`rustls`), WebSocket (`ws-net`), HTTP/2 (`h2`), and
  QUIC (`quinn`). VLESS supports TCP, simple UoT, XUDP, and Mux.Cool; VMess
  supports TCP, direct UDP, and Mux.Cool. The `mux` object enables client-side
  pooling for both: `mode: "protocol"` selects Mux.Cool and
  `mode: "transport"` uses the HTTP/2 pool. HTTP/2 connections are pooled and
  carry many streams per connection (ADR-0031, ADR-0044). XHTTP runs `auto`,
  `stream-one`, `stream-up`, and `packet-up` over H2 and H3; `transport.xmux`
  follows Xray's connection-reuse policy with hard caps, and packet-up POSTs
  migrate to a bounded connection after the request budget (ADR-0039..ADR-0055).
  TUIC supports TCP,
  native QUIC datagram UDP, and quic-mode stream UDP, with a bounded
  four-connection pool when `mux.mode` is `auto` or `transport` (ADR-0036,
  ADR-0046).
  Hysteria2 supports HTTP/3 authentication, TCP, and QUIC-datagram UDP, with a
  bounded four-connection pool when `mux.mode` is `auto` or `transport`,
  static-string or injected-provider masquerade, and a bounded
  Brutal-compatible controller (ADR-0037, ADR-0046, ADR-0052).
- Routing: exact/suffix/keyword domains, IP CIDR, port and port ranges,
  network, and inbound tags; large domain/IP sets and process identity are
  supplied by the embedder through injected providers.
- Limits: global connection and logical-session caps plus handshake, idle, and
  half-close timeouts, outbound admission budgets, and an opt-in
  `session-memory` feature for instance-wide dynamic payload byte accounting.
- Metrics: connection, HTTP/2/TUIC/Hysteria2 stream, pooled-connection, byte,
  timeout, UDP-session, association, health-probe, and DNS counters, plus XHTTP
  pooled-connection counters, with an optional `MetricsSink`.
- Optional DNS (`dns` feature): a bounded TTL cache, UDP/TCP/DoT/DoH upstreams,
  explicit fallback, and an injectable `DnsResolver` override.
- Strict JSON configuration, schema version 3. TLS credentials are inline PEM.

### Capability features

Transport capabilities are additive Cargo features; no feature selects a
backend or changes the behavior of another (ADR-0057). `marmo` defaults to
`["tls", "ws", "http2", "quic", "http3", "tracing"]`; `dns` and
`session-memory` remain opt-in. `full` enables every feature.

| Feature | Enables | Implies |
| --- | --- | --- |
| `tls` | TLS-terminating inbounds/outbounds, TLS layer | — |
| `ws` | WebSocket transport | — |
| `http2` | HTTP/2 transport, gRPC, XHTTP over H2, H2 pool | — |
| `quic` | TUIC, QUIC carrier | `tls` |
| `http3` | Hysteria2, H3 transport, XHTTP over H3 | `quic` |
| `dns` | bounded resolver, DoH/DoT | — |
| `session-memory` | instance-wide atomic CAS byte budget for dynamic payloads | — |
| `tracing` | structured `tracing` diagnostics in `marmo` and `marmo-transport` | — |
| `full` | all of the above | all |

`marmo-transport` exposes the same transport features and defaults to
`["tls", "ws", "http2", "quic", "http3", "tracing"]`; `session-memory` is opt-in
and included in `full`. Without `session-memory`, `limits.session_memory_bytes` is
still parsed and validated for configuration compatibility, but the global
byte cap is not enforced and structural per-session limits remain active.
With `default-features = false`, SOCKS5, HTTP, Shadowsocks, plain TCP
VLESS/VMess, routing, and metrics still build without TLS, HTTP/2, HTTP/3,
QUIC, or WebSocket dependencies. The configuration model stays compiled:
a document that requires a disabled capability is rejected at validation with
a path-aware error naming the feature, for example
``inbounds[0].tls: TLS support is not compiled in; enable the `tls` feature``.

## Workspace

| Crate             | Purpose                                                                  |
| ----------------- | ------------------------------------------------------------------------ |
| `marmo`           | Public facade: `Instance`, config, routing, inbounds, outbounds, metrics |
| `marmo-proto`     | HTTP/1, SOCKS5, SS2022, Trojan, TUIC v5, Hysteria2, VLESS, VMess, Mux; no I/O |
| `marmo-net`       | `Endpoint`, CIDR, and `Network`                                          |
| `marmo-transport` | Capability-gated stream layers, HTTP/2, HTTP/3, gRPC, QUIC, TLS, WebSocket, XHTTP adapters, and the relay |

## Public paths

The public API is grouped by concept with no crate-root re-export layer:

- `marmo::{config, instance, routing, provider, metrics, protocol, net, dns}`
- `marmo_proto::{id, address}` plus one module per codec
- `marmo_transport::{stream, relay}` plus the capability-gated adapter modules
  `tls`, `ws`, `h2`, `h3`, `grpc`, `quic`, and `xhttp`

## Example

```rust
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = marmo::config::Config::from_json(r#"{
      "inbounds": [
        { "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:1080" }
      ],
      "outbounds": [
        { "tag": "direct", "protocol": "direct" }
      ],
      "route": { "final": "direct" }
    }"#)?;

    let instance = marmo::instance::Instance::builder(config)
        .shutdown_grace(Duration::from_secs(10))
        .build()?;

    instance.serve().await?;
    Ok(())
}
```

Runnable examples live in [`crates/marmo/examples/`](crates/marmo/examples/):

```sh
cargo run -p marmo --example socks5 -- 127.0.0.1:1080
cargo run -p marmo --example vless -- client 127.0.0.1:1080 127.0.0.1:443 UUID tcp /
cargo run -p marmo --example vmess -- client 127.0.0.1:1080 127.0.0.1:8443 UUID tcp
```

DNS is opt-in with the `dns` feature. A minimal DoH configuration:

```json
{
  "dns": {
    "servers": [
      { "protocol": "https", "address": "1.1.1.1:443", "server_name": "cloudflare-dns.com" }
    ],
    "cache_capacity": 1024,
    "timeout_ms": 5000
  }
}
```

Build with `cargo test -p marmo --features dns` or `--features full` (or enable
the feature in the embedding crate). Without a `dns` block, direct dials keep
the system resolver.

## Development

MSRV is Rust 1.88. The workspace uses edition 2024. Transports are enabled by
default and `dns` is opt-in; run the minimal suite with `--no-default-features`
and the full feature suite with `--all-features`.

```sh
cargo test --workspace --locked
cargo test --workspace --locked --no-default-features
cargo test --workspace --locked --all-features
cargo check -p marmo --all-targets --locked --no-default-features --features dns
cargo check -p marmo --all-targets --locked --no-default-features --features session-memory
cargo check -p marmo --all-targets --locked --no-default-features --features tracing
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps --locked
cargo +nightly fuzz build
```

Protocol tests are in `crates/*/tests/`, unit tests beside the code, and fuzz
targets in [`fuzz/`](fuzz/). CI runs Linux, macOS, and Windows across the
default, minimal, and all-feature suites, plus single-feature compile checks,
minimal clippy/docs on Linux, the MSRV jobs, the dependency audit, and a
bounded fuzz smoke.

See [docs/architecture.md](docs/architecture.md) for the design,
[docs/roadmap.md](docs/roadmap.md) for the dependency-ordered phases, and
[docs/decisions/](docs/decisions/) for the ADR record. Workspace rules are in
[crates/README.md](crates/README.md).

## License

Licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at
your option.
