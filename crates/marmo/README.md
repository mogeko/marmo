# marmo

An embeddable Rust library for TCP/UDP proxying: L4/L7 inbounds, multiple proxy
protocols, rule-based routing, and latency-aware outbound selection.

`marmo` is the facade crate. `Config` is the strict JSON schema and `Instance`
is the composition root: build, bind, serve, then shut down. The library never
creates or shuts down a runtime and never installs process-level signal
handlers; you supply the tokio context.

**Version 0.0.4.** The API may change between minor versions until the project
declares API stability.

## Features

- **Inbounds:** SOCKS5 (CONNECT and UDP ASSOCIATE), HTTP CONNECT and forward
  proxying, Shadowsocks 2022, Trojan, VLESS, VMess (AEAD, TCP/UDP, Mux.Cool
  termination), TUIC v5, and Hysteria2 over QUIC.
- **Outbounds:** direct, HTTP CONNECT, Shadowsocks 2022, Trojan, VLESS, VMess,
  TUIC v5, Hysteria2, and selectors with manual, round-robin, random, fallback,
  and least-latency strategies plus health probes.
- **Transports:** TCP, TLS 1.3 (`rustls`), WebSocket (`ws-net`), HTTP/2 (`h2`),
  and QUIC (`quinn`). VLESS supports TCP, simple UoT, XUDP, and Mux.Cool; VMess
  supports TCP, direct UDP, and Mux.Cool. The `mux` object enables client-side
  pooling for both: `mode: "protocol"` selects Mux.Cool and
  `mode: "transport"` uses the HTTP/2 pool. HTTP/2 connections also carry many
  streams per connection and are pooled for both protocols (ADR-0031,
  ADR-0044). TUIC supports TCP, native QUIC datagram UDP, and quic-mode
  stream UDP, with a bounded four-connection pool when `mux.mode` is `auto` or
  `transport` (ADR-0036, ADR-0046). Hysteria2 supports HTTP/3 authentication,
  TCP, UDP, a bounded four-connection pool when `mux.mode` is `auto` or
  `transport`, static-string or injected-provider masquerade, and a bounded
  Brutal-compatible controller (ADR-0037, ADR-0046, ADR-0052).
- **Routing:** exact, suffix, keyword, and injected domain sets; IP CIDR and
  injected IP sets; destination port and port ranges; network; inbound tag;
  and injected process identity.
- **Limits:** global connection cap plus handshake, idle, and half-close
  timeouts.
- **Metrics:** connection, HTTP/2/TUIC/Hysteria2 stream, pooled-connection,
  byte, timeout,
  UDP-session, health-probe, and DNS counters with an optional `MetricsSink`.
- **DNS (`dns` feature, off by default):** a bounded TTL cache, UDP/TCP/DoT/DoH
  upstreams, explicit fallback, and an injectable resolver.

## Cargo features

Capabilities are additive Cargo features; no feature selects a backend or
changes the behavior of another (ADR-0057, ADR-0060). The default feature set is
`["tls", "ws", "http2", "quic", "http3", "tracing"]`; `dns` and
`session-memory` are opt-in, and `full` enables all features.

| Feature | Enables | Implies |
| --- | --- | --- |
| `tls` | TLS-terminating inbounds/outbounds, TLS layer | — |
| `ws` | WebSocket transport | — |
| `http2` | HTTP/2 transport, gRPC, XHTTP over H2, H2 pool | — |
| `quic` | TUIC, QUIC carrier | `tls` |
| `http3` | Hysteria2, H3 transport, XHTTP over H3 | `quic` |
| `dns` | bounded resolver, DoH/DoT | — |
| `session-memory` | instance-wide byte budget for dynamic payloads | — |
| `tracing` | structured diagnostics without installing a subscriber | — |
| `full` | all of the above | all |

Each transport feature forwards to the same capability on `marmo-transport`.
The configuration model is always compiled; `config::compile::capability` is
the single validation gate that rejects a document requiring a disabled
capability with a path-aware `ConfigError::Validate` naming the feature:

```text
inbounds[0].tls: TLS support is not compiled in; enable the `tls` feature
```

With `default-features = false`, SOCKS5, HTTP, Shadowsocks, plain TCP
VLESS/VMess, routing, and metrics still build without the TLS, HTTP/2, HTTP/3,
QUIC, and WebSocket dependency stacks. `docs.rs` builds with `features = ["full"]`.

## Example

```rust
use std::time::Duration;

#[tokio::main(flavor = "current_thread")]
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

`serve` runs until shutdown. Use `serve_with_shutdown` with a future such as
your own `CancellationToken::cancelled()`; take `Instance::handle` before
`serve` for the shutdown trigger and metric snapshots.

## Configuration

Configuration is schema version 3 and is parsed strictly: unknown fields, a
wrong version, and out-of-range values are errors reported with a JSON path.
TLS credentials are inline PEM. See the
[configuration reference](https://github.com/mogeko/marmo/blob/master/docs/architecture.md)
for the full schema.

The public API uses concept paths only, with no crate-root compatibility
re-exports: `marmo::{config, instance, routing, provider, metrics, protocol,
net, dns}`. Shared protocol identifiers and addresses live in
`marmo_proto::{id, address}` (plus the codec modules); stream and transport
adapters live in `marmo_transport::{stream, relay}` and the feature-gated
adapter modules.

Runnable examples live in
[`crates/marmo/examples/`](https://github.com/mogeko/marmo/tree/master/crates/marmo/examples):

```sh
cargo run -p marmo --example socks5 -- 127.0.0.1:1080
cargo run -p marmo --example vless -- client 127.0.0.1:1080 127.0.0.1:443 UUID tcp /
cargo run -p marmo --example vmess -- client 127.0.0.1:1080 127.0.0.1:8443 UUID tcp
```

## Routing data and process identity

Large domain/IP sets and process identity are supplied by the embedder; the
library never reads rule files or OS process tables:

```rust,ignore
let instance = marmo::instance::Instance::builder(config)
    .domain_set("geosite-cn", domain_set) // Arc<dyn marmo::provider::DomainSet>
    .ip_set("geoip-cn", ip_set)           // Arc<dyn marmo::provider::IpSet>
    .process_resolver(resolver)            // Arc<dyn marmo::provider::ProcessResolver>
    .build()?;
```

`DomainSet::contains` and `IpSet::contains` must be in-memory, non-blocking,
allocation-free, bounded, and panic-free. Process lookups add a bounded cache,
a timeout, and an in-flight limit; unknown process identity fails open. Data
may be hot-swapped inside the provider without rebuilding the instance.

## DNS

The `dns` feature adds an opt-in resolver. Either configure explicit upstreams
in the `dns` block, or inject an embedder resolver; the library cache, deadline,
in-flight limit, and address cap apply in both cases:

```rust,ignore
let instance = marmo::instance::Instance::builder(config)
    .dns_resolver(resolver) // Arc<dyn marmo::dns::DnsResolver>
    .build()?;
```

Without the feature, a document containing a `dns` block is rejected with a
validation error naming the `dns` feature. Without a `dns` block, direct dials
use the system resolver. `full` includes `dns`; the default transport feature
set does not.

## Workspace

| Crate | Role |
| --- | --- |
| `marmo` | This crate: public facade |
| [`marmo-proto`](https://crates.io/crates/marmo-proto) | Wire codecs; no I/O, no tokio |
| [`marmo-net`](https://crates.io/crates/marmo-net) | Endpoints, CIDR, and network types |
| [`marmo-transport`](https://crates.io/crates/marmo-transport) | Streams, HTTP/2 connection adapters, relay |

## License

Licensed under either of [MIT] or [Apache-2.0] at your option.

[MIT]: https://github.com/mogeko/marmo/blob/master/LICENSE-MIT
[Apache-2.0]: https://github.com/mogeko/marmo/blob/master/LICENSE-APACHE
