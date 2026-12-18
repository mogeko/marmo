# Architecture

Status: **Current Rust architecture.** Accepted decisions are ADR-0017 through
ADR-0058. The library is the only implementation in this repository; there is
no CLI, daemon, GUI, or application layer.

## 1. Purpose

marmo is an embeddable Rust library that accepts L4/L7 proxy traffic, decides
where it should go, and forwards it through a proxy protocol or directly.

The repository contains the library only: no CLI, daemon, GUI, or system
service. Applications that embed marmo own the process lifecycle, signal
handling, and configuration storage.

## 2. Goals

- L4 proxying: TCP streams and UDP datagrams, including UDP-over-stream
  (SOCKS5 UDP ASSOCIATE, VLESS UDP, Shadowsocks UDP, Trojan UDP).
- L7 proxying: HTTP/1.1 `CONNECT` and forward proxying, and L7 transports used
  by proxy protocols (TLS, WebSocket, HTTP/2, gRPC, QUIC).
- Inbounds: SOCKS5, HTTP, mixed, Shadowsocks, Trojan, VLESS, VMess, TUIC,
  Hysteria2; TUN later.
- Outbounds: direct, HTTP CONNECT, Shadowsocks, VMess, VLESS, Trojan, TUIC,
  Hysteria2; SOCKS5 outbound is later work.
- Rule-based routing on domain, IP/CIDR, GEOIP/GEOSITE, port, network,
  inbound, and process.
- Outbound groups with manual, round-robin, random, fallback, and
  least-latency selection plus health checks.
- Bounded memory, explicit cancellation, graceful shutdown, no global state.
- Linux, macOS, and Windows from the first release of the Rust tree.

## 3. Non-goals

- TLS interception or MITM with generated certificates.
- A CLI, daemon, GUI, subscription-format parsing, or provider ecosystem
  compatibility.
- Fake-IP DNS, transparent proxying (`iptables`/TPROXY), TUN inbounds before a
  later phase.
- HTTP caching, content rewriting, or a general-purpose HTTP server.
- Snell (deferred: no official specification) and WireGuard (an L3 VPN, not a
  stream proxy; abandoned, see ADR-0002).
- A userspace TCP/IP stack.

## 4. Constraints

- **Language**: Rust, edition 2024. The MSRV is the lowest stable release that
  satisfies the pinned dependency set; it starts at 1.88 and is recorded in
  `Cargo.toml`. CI builds both the current stable and 1.88.0. The MSRV rose
  from 1.85 to 1.87 for `ctutils` >= 0.4.4 (RUSTSEC-2026-0385), then from 1.87
  to 1.88 for `hickory-resolver` 0.26.3 (ADR-0030; 0.26.4 is the current
  patch). Raising it again needs a commit message that names the dependency and
  the version that forced it.
- **Runtime**: tokio is the only supported runtime. The embedder owns the
  runtime; the library takes a `tokio::runtime::Handle` and never builds one
  implicitly. Codecs and policy code are runtime-free, but the I/O layer is
  not runtime-agnostic. See ADR-0017 for the cost of the alternative.
- **Dependencies**: crates.io dependencies are allowed, including a C
  toolchain for the crypto provider. TLS, HTTP/2, WebSocket, and QUIC are
  upstream crates. See ADR-0018 and ADR-0035.
- **License**: MIT OR Apache-2.0 (ADR-0020). Protocol work remains
  clean-room: implement from specifications, never port GPL/AGPL/MPL code, and
  keep fixture provenance.
- **Platforms**: Linux (x86_64, aarch64), macOS (arm64, x86_64), and Windows
  (x86_64) are CI targets from the first milestone. Other targets are
  best-effort.
- **Bounded state**: every queue, session table, cache, buffer, and
  library-owned index has an upper bound fixed at initialization; injected
  provider data is bounded by the embedder contract. The normative bounds,
  aggregate formulas, and enforcement points are recorded in
  [limits.md](security/limits.md); the current limits baseline is
  [ADR-0059](decisions/0059-resource-limits-baseline.md).
- **No global state**: no global allocator, logger, runtime, or process signal
  handler in the library.

### 4.1 Scope

The current release covers the implemented protocol and transport set.
Everything else is future work (§19):

| Current | Future |
| --- | --- |
| SOCKS5 CONNECT + UDP ASSOCIATE inbound | — |
| HTTP CONNECT + forward inbound | — |
| HTTP CONNECT outbound | — |
| Shadowsocks 2022 TCP/UDP | — |
| Trojan inbound/outbound (TLS, TCP/UDP, fallback) | — |
| VLESS inbound/outbound (TCP/TLS/WS/H2/gRPC/XHTTP, TCP/UoT/XUDP, Mux.Cool) | — |
| VMess inbound/outbound (AEAD, TCP/UDP, Mux.Cool, TLS/WS/H2/gRPC/XHTTP) | — |
| TLS 1.3 client/server, ALPN, mTLS | `http_head` probes, jitter, backoff |
| QUIC endpoint, stream, and datagram adapters (`quinn`) | Salamander GSO/GRO batching (P3-20) |
| TUIC v5 inbound/outbound over QUIC | — |
| Hysteria2 inbound/outbound over QUIC | Salamander GSO/GRO batching (P3-20) |
| manual/RR/random/fallback/least-latency, TCP probes, root-level H2 pooling | — |
| domain/suffix/keyword/CIDR/port/range/inbound rules; injected domain/IP sets | TUN, transparent proxying |
| process rules via an injected `ProcessResolver` | Windows-specific process matching |
| strict JSON config, limits, metrics | — |
| DNS TTL cache, DoH/DoT, injected resolver | — |
| TLS/HTTP/H2 sniffing with buffered replay | — |

## 5. Runtime model

tokio is the runtime and the cancellation model. The embedder creates the
runtime; the builder defaults to `Handle::try_current()` and can be given an
explicit handle. The library spawns only through that handle and owns every
task it creates.

```rust
let config = marmo::config::Config::from_json(&text)?;
let instance = marmo::instance::Instance::builder(config).build()?;
instance
    .serve_with_shutdown(async { tokio::signal::ctrl_c().await.ok(); })
    .await?;
```

Rules:

- **One cancellation tree.** `Instance` owns a root
  `CancellationToken`; listeners and connections hold child tokens. Shutdown
  cancels the root and awaits the task sets with a grace timeout.
- **Every task is owned.** Listeners use a `JoinSet`, outbound Mux pools use a
  `TaskTracker`, and other background work holds its `JoinHandle` or abort
  handle explicitly. The one exception is a blocking provider call
  (`ProcessResolver`): a timeout detaches it because a blocking thread cannot
  be interrupted; the provider contract requires it to bound itself.
- **Timeouts are local.** Handshake, idle, and half-close deadlines use
  `tokio::time::timeout` or `Sleep` inside `select!`. A small per-listener
  reaper expires Shadowsocks UDP sessions; there is no global connection or
  deadline registry. Admission control is a `Semaphore` permit. ADR-0015's
  2026-11-20 implementation amendment describes an earlier reaper design; the
  current Rust tree uses local deadlines plus that per-listener table reaper.
- **Dropping is cancellation.** A dropped connection future must leave the
  session table, metrics, and peer stream in a consistent state. Every
  `select!` branch is either cancel-safe or is not dropped (ADR-0017).
- **No filesystem I/O in the library.** TLS credentials arrive as inline PEM
  in the configuration and are parsed during `bind()`; the embedder reads
  files or fetches secrets (ADR-0023). Rule-set data and process identity are
  injected as `DomainSet`/`IpSet` and `ProcessResolver` implementations; the
  embedder owns storage, OS access, and reload (ADR-0028, ADR-0029). DNS
  upstreams are explicit IP endpoints; the resolver never reads `resolv.conf`
  or `hosts` (ADR-0030).
- **Config is immutable per instance.** Reload is future work: it
  builds a new `CompiledConfig` and publishes it through `ArcSwap`, so the data
  plane never locks.

The library still works under a current-thread runtime. Tests run both
flavors; no design decision may assume a work-stealing scheduler.

### 5.1 Connection model

Mux is a connection-plane concern, not a protocol feature and not a `Layer`.
The architecture distinguishes:

- **Physical connection**: a socket-level connection. Inbound physical
  connections are bounded by `limits.max_connections`; outbound pools bound
  physical connections per node.
- **Carrier**: a physical connection plus a multiplexing layer that opens
  independent **carrier streams** and optionally **carrier datagrams**.
  Transport carriers are HTTP/2, QUIC, and XHTTP; Mux.Cool is a protocol
  carrier.
- **Carrier stream**: one independent byte stream on a carrier: an HTTP/2
  stream, a QUIC bidirectional stream, an XHTTP request pair, or a Mux.Cool
  session.
- **Protocol session**: one protocol handshake/request over a carrier stream,
  or a protocol request that establishes a protocol carrier. It either carries
  a target itself (VLESS/VMess/TUIC/Hysteria2) or relies on the carrier
  stream's target (Mux.Cool).
- **Logical session**: the routed unit presented to the relay: one TCP stream
  or one UDP association.
- **Pool and admission**: a bounded set of carriers per outbound node, plus
  instance-wide physical and logical-session budgets and the opt-in
  session-memory byte budget.

```text
physical connection
  └─ transport carrier (HTTP/2, QUIC, XHTTP)      optional
       └─ carrier stream
            └─ protocol session (VLESS/VMess/...)  → logical session

physical connection (or a carrier stream)
  └─ protocol session (Mux.Cool request)          optional
       └─ protocol carrier (Mux.Cool)
            └─ carrier stream carrying its target  → logical session
```

Ownership follows the model:

- `marmo-proto` owns wire framing only, including Mux.Cool frames.
- `marmo-transport` owns transport carriers (HTTP/2, QUIC, XHTTP) and their
  stream/datagram primitives.
- `marmo` owns the connection plane: the carrier contract, `SessionPool`,
  Mux.Cool I/O, capability resolution, and the shared session budget.
- Inbound and outbound adapters choose a mode and write the protocol request;
  routing sees only logical sessions.

`SessionPool` owns up to a fixed number of carriers; each carrier opens logical
streams or datagrams. `mode: off` disables protocol Mux.Cool but HTTP/2 and
gRPC still pool their own streams; `mode: protocol` uses Mux.Cool;
`mode: transport` forces the HTTP/2 or gRPC pool. A Mux.Cool carrier may itself
be dialed as an HTTP/2 stream, as ADR-0031 permits.

## 6. Layers

| Layer | Crate | Responsibility | Must not know about |
| --- | --- | --- | --- |
| core | `marmo` | limits, errors, metrics, config | protocols, sockets |
| net | `marmo-net` | addresses, endpoints, network | proxy protocols |
| transport | `marmo-transport` | stream/datagram adapters: TLS, WebSocket, HTTP/2, HTTP/3 auth, QUIC, relay | routing, config, pools |
| connection | `marmo` (`connection`) | carrier contract, session pool, Mux.Cool I/O, capability resolution, admission | routing rules, config parsing |
| protocol | `marmo-proto` | wire codecs (header encode/decode, auth, per-connection state) | routing, config, listeners, pools |
| inbound | `marmo` | accept loops, protocol handshakes, connection metadata | outbound selection |
| outbound | `marmo` | dialers, protocol handshakes, groups, health checks | inbound parsing |
| routing | `marmo` | metadata, compiled rules, action selection | transport details |

There is no `app` layer. `Instance` is the composition root: it parses config,
owns listeners and selector state, and wires the layers together. Dependency
direction is strictly downward: `marmo` → every crate, `marmo-proto` →
`marmo-net` (address parsing only), `marmo-net` → nothing. `marmo-transport`
depends only on upstream crates and the erased stream boundary. The connection
plane lives in `marmo` because it composes transport carriers, protocol
carriers, the cancellation tree, and admission; it is not a fifth published
crate.

### 6.1 Module concepts (ADR-0056)

The layer table names runtime responsibilities; the code tree names the
concepts. A concept is a directory with a thin facade (`mod.rs`/`lib.rs`) and
implementation files underneath. Facades contain documentation, `mod`
declarations, and re-exports; behavior belongs in implementation files.
Existing facades that still carry behavior are a reviewed allowlist and must
not grow.

| Crate | Concept | Responsibility |
| --- | --- | --- |
| `marmo` | `config` | strict document, schema, typed model, one-pass compilation |
| `marmo` | `routing` | metadata, action, compiled rules, route selection |
| `marmo` | `provider` | injected domain/IP sets, process resolver, masquerade, DNS resolver |
| `marmo` | `session` | logical-session boundary: `Connected`, `Datagram`, `BoxDatagram` |
| `marmo` | `runtime` | context, supervisor, deadlines, limits, base dialer, process cache |
| `marmo` | `wire` | async sequencing of `marmo-proto` codecs over streams |
| `marmo` | `connection` | carrier contract, session pool, Mux.Cool I/O (formerly `mux`) |
| `marmo` | `inbound` | accept loops, protocol handshakes, sniffing, stream acceptors |
| `marmo` | `outbound` | direct dialer, protocol dialers, selectors, carrier adapters |
| `marmo` | `instance` | lifecycle, build/bind/serve, config-to-runtime wiring |
| `marmo` | `dns` | feature-gated resolver |
| `marmo` | `metrics` | counters, events, snapshots, sink |
| `marmo` | `net`, `protocol` | public re-export facades over `marmo-net` values and protocol identifiers |
| `marmo` | `capability` | crate-private protocol capability flags on the connection plane |
| `marmo-proto` | `id`, `address` | shared UUID and address dialects |
| `marmo-proto` | one module per codec | wire codecs, `sniff`; no I/O and no tokio |
| `marmo-transport` | `stream`, `relay` | erased stream/layer contract and bidirectional relay |
| `marmo-transport` | `tls`, `ws`, `h2`, `h3`, `grpc`, `quic`, `xhttp` | upstream adapters; `tls`/`ws`/`h2`/`grpc`/`quic`/`h3` are capability-gated, `xhttp` is always compiled (ADR-0057) |
| `marmo-net` | `cidr`, `endpoint`, `network` | protocol-agnostic values |

Dependency direction is downward and is reviewed, not scripted:

- `config` may use `marmo-net`, protocol identifiers, and pure transport
  option types. It must not import `connection`, `inbound`, `outbound`, or
  `instance`.
- `connection` uses `runtime`, `session`, and `metrics`; it must not import
  `outbound` or `inbound`.
- `wire` uses the base dialer, `session`, and `metrics`; it must not import
  `outbound` or `inbound`.
- `inbound` and `outbound` use `runtime`, `session`, `wire`, `connection`,
  `provider`, and `metrics`; `instance` wires all of them.
- `marmo-proto` and `marmo-net` perform no I/O and do not depend on tokio,
  `marmo-transport`, or `marmo`.
- `marmo-transport` depends on upstream crates only; it has no proxy or
  routing knowledge.

Cross-concept code imports through the concept facade, not a sibling
implementation file. The public API is the concept path:
`marmo::{config, instance, routing, provider, metrics, protocol, net, dns}`,
`marmo_proto::{id, address}` plus one module per codec, and
`marmo_transport::{stream, relay, observe}` plus the capability-gated adapters
`tls`, `ws`, `h2`, `h3`, `grpc`, and `quic`, and always-present `xhttp`. The
crate-private concepts `capability`, `connection`, `inbound`, `outbound`,
`runtime`, `session`, and `wire` are reached through their facades; the crate
root is not a second flat surface.

## 7. Component overview

```
                    +-------------------------------------------+
  config (JSON) --> | Instance: API, config, wiring, limits      |
                    +---------------------+---------------------+
                                          |
        +-----------------+---------------+------------------+
        |                 |                                  |
  +-----v-----+     +-----v------+                    +------v-----+
  |  inbound  |     |  routing   |                    |  outbound  |
  |  accept   | --> |  rules     | -----------------> |  groups    |
  |  + codecs |     |            |                    |  + dialers |
  +-----+-----+     +-----+------+                    +------+-----+
        |                 |                                  |
        |           +-----v------+                           |
        |           |    dns     |                           |
        |           |  resolver  |                           |
        |           +-----+------+                           |
        |                 |                                  |
        +-----------------+---------------+------------------+
                                          |
                     +--------------------v----------------------+
                     | connection: carriers | session pools   |
                     | Mux.Cool | H2 | QUIC | XHTTP | admission|
                     +--------------------+----------------------+
                                          |
                     +--------------------v----------------------+
                     | transport: stream | datagram | relay     |
                     | rustls | ws-net           | h2 | quinn  |
                     +--------------------+----------------------+
                                          |
                     +--------------------v----------------------+
                     | net: tokio tcp/udp | resolver                 |
                     +--------------------+----------------------+
                                          |
                     +--------------------v----------------------+
                     | core: tokio runtime handle | limits      |
                     +-------------------------------------------+
```

## 8. Workspace and interfaces

### 8.1 Crates

| Crate | Published | Contents |
| --- | --- | --- |
| `marmo` | yes | public facade: `config`, `instance`, `routing`, `provider`, `metrics`, `protocol`, `net`, `dns`, plus internal `connection`, `wire`, `inbound`, `outbound`, `runtime`, and `session` concepts |
| `marmo-proto` | yes | HTTP/1, SOCKS5, SS2022, Trojan, TUIC v5, Hysteria2, VLESS, VMess, Mux.Cool, and sniff codecs; no I/O, no tokio |
| `marmo-net` | yes | `Endpoint`, CIDR, `Network` |
| `marmo-transport` | yes | stream/relay contract, TLS/WS/HTTP/2/HTTP/3/QUIC/gRPC/XHTTP adapters behind capability features |

Four crates. `inbound`, `outbound`, `routing`, and `config` stay inside
`marmo` because `Instance` wires all of them and splitting would only add
re-export churn. Public paths follow the concept tree in §6.1: `marmo::config`,
`marmo::instance`, `marmo::routing`, `marmo::provider`, `marmo::metrics`,
`marmo::protocol`, `marmo::net`, `marmo::dns`; `marmo_proto::id`,
`marmo_proto::address`, and one module per codec; `marmo_transport::stream`,
`marmo_transport::relay`, `marmo_transport::observe`, and the capability-gated
adapters `tls`, `ws`, `h2`, `h3`, `grpc`, `quic`, and `xhttp`. All crates version together at `0.x` until
the API is stable.

### 8.2 Streams and datagrams

`Stream` is a bound, not a bespoke trait. This is the only thing relay code
needs to know.

```rust
pub trait AsyncStream: AsyncRead + AsyncWrite + Send + Unpin + 'static {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> AsyncStream for T {}

pub type BoxStream = Box<dyn AsyncStream>;
pub type BoxFuture<'a, T> =
    Pin<Box<dyn Future<Output = T> + Send + 'a>>;
```

Contract:

- `poll_read` returning `Ok(0)` means clean EOF.
- `poll_shutdown` propagates TCP half-close; relay code must not turn a
  half-close into a full close.
- Dropping a stream closes it; there is no `close` method and no
  "must unblock pending I/O" contract. Cancellation is `select!` plus drop.
- Ownership is explicit: the connection task owns both streams and every
  buffer they borrow.

Datagrams use the internal object-safe `Datagram` boundary in
`outbound/datagram.rs` (ADR-0033): `send_to`/`recv_from` return a
`DatagramError`, and `BoxDatagram` mirrors `BoxStream`. Implementations cover a
direct socket with a bounded destination set, or a protocol-owned association
(Shadowsocks, Trojan, VLESS/XUDP, VMess, Mux.Cool). Each bounds its queues and
drops or rejects datagrams under pressure. Replies from unknown sources are not
an I/O error: a direct association reports `DatagramError::NoReply`, which
inbound UDP loops treat as "keep waiting" rather than closing the association.

QUIC datagrams are a transport primitive in `marmo-transport::quic` (ADR-0035).
Protocol adapters still implement this internal `Datagram` boundary, so a TUIC
or Hysteria2 destination header stays in `marmo` and never becomes a transport
concern.

The connection plane reuses both boundaries. A `SessionConnection` carrier
opens a `BoxStream` or `BoxDatagram`; a transport carrier (HTTP/2, QUIC, XHTTP)
leaves the target to the caller, while Mux.Cool encodes it in the carrier
stream. `SessionPool` owns the carriers and their permits;
`PooledStream`/`PooledDatagram` keep a pool permit, an operation lease, and a
per-carrier session permit for the session lifetime.

Connection lifecycle follows ADR-0058. Every active stream, HTTP request,
packet-up POST, datagram association, or Mux.Cool session holds an RAII
operation lease on its physical connection. Owners (pool slots or inbound
connection supervisors) move through `Active -> Retired -> Draining -> Closed`:
budget/prune/shutdown only retires selection; the last lease drop moves to
draining; graceful close and transport flush run only after drain; `abort` is
reserved for `shutdown_grace` expiry and reports a reset/closed error rather
than clean EOF. `SessionConnection` exposes `retire`, `wait_closed`, graceful
`close`, and forced `abort`; transport connection types implement the
`marmo_transport::stream::ConnectionLifecycle` contract (`retire`,
`wait_drained`, `close`, `abort`, `is_closed`). Streams hold leases so dropping
a connection handle cannot abort an active operation; normal completion calls
`poll_shutdown`/finish and lets the transport flush before close. Clean
`poll_read` EOF is reserved for explicit FIN/end-stream; transport resets and
truncated framing remain errors.

### 8.3 Transport composition

Composition keeps ADR-0004's model for stream layers: a protocol dialer wraps
transport layers, which wrap a base connect.

```
Outbound -> protocol -> [tls | ws | tcp] -> base connect
```

The connection plane sits above these layers. `SessionPool<C>` owns a bounded
set of carriers and either waits (HTTP/2) or rejects (Mux.Cool) at its limits.
`MuxCoolConnection` is the protocol carrier; `H2Connection` adapts the HTTP/2
manager. `mux.mode` selects the carrier; because HTTP/2 and gRPC are
multiplexed transports, `mode: off` still uses the H2 pool while
`mode: transport` makes that reuse explicit (ADR-0044 amendment).

Every multiplexed adapter follows the ADR-0058 lifecycle boundary. H2 and H3
stop admission with GOAWAY, finish/drain active streams, and keep connection
state alive through stream leases; H3/XHTTP stream tasks use cooperative
cancellation and join after flush instead of aborting on normal close; QUIC
closes only after active streams/datagrams drain (with the endpoint kept alive
by connections while they are active); TUIC and Hysteria2 inbound shutdown
drains handler tasks before closing QUIC. The pool closes slots only after
their last operation lease drops, and the existing `shutdown_grace` (default
10 seconds) bounds forced abort.

HTTP/2 is a root connection manager, not a `Layer` (ADR-0031).
`H2Connection` adapts it to the carrier boundary, and the outbound
`H2Pool = SessionPool<H2Connection>` owns a small set of TCP + TLS connections
and opens streams on them, while the inbound accepts every stream on one
accepted connection. gRPC is a framing mode over that manager, not a second
connection type (ADR-0038): each HTTP/2 stream carries
`/{serviceName}/Tun`, five-byte message headers, protobuf `Hunk` payloads, and
trailers, and the resulting `BoxStream` is unchanged for the protocol layer.
QUIC follows the same root-connection shape (ADR-0035):
`marmo-transport::quic` owns one UDP endpoint per outbound node or inbound
listener, and each connection multiplexes bidirectional streams,
unidirectional streams, and datagrams. The adapter applies per-protocol
profiles (ADR-0059) rather than `quinn`'s defaults: XHTTP H3 uses 128 streams,
2/4/4 MiB stream/connection/send windows, 256 KiB datagram buffers, and 300 s
idle; TUIC and Hysteria2 use 1024 streams, 8/20/20 MiB windows, 1 MiB datagram
buffers, and 30 s idle. A client endpoint allows four connections by default
(an explicit XHTTP pool may raise the endpoint limit to its pool cap, never
above 64), and a server endpoint uses a 64-entry incoming queue with a 1 MiB
total handshake buffer. TUIC implements its protocol framing in `marmo` over
these primitives; Hysteria2 does the same.
TUIC and Hysteria2 use one `SessionPool` per outbound (ADR-0046): `mux.mode = "off"` keeps one
connection, `auto`/`transport` allow four, and selection is least-loaded. Each
carrier owns its authentication, UDP association namespace, reply dispatcher,
TUIC heartbeat or Hysteria2 H3 guard, and 64-session budget. XHTTP
`stream-one` is an H2 mode under ADR-0039 and an H3 mode
under ADR-0040; the H3 path is a UDP-only QUIC listener and reuses the same
QUIC endpoint. XHTTP `stream-up` adds a bounded per-inbound session table for
upload/download pairing; H2 and H3 share the table rules but use their own
request adapters. XMUX (ADR-0047) uses the same `SessionPool` for H2 and H3:
absent or all-zero `xmux` follows Xray's defaults (three connections,
600..900 requests, 1800..3000 seconds, 45/10-second keepalive), an explicit
object is bounded to 16 connections and 256 sessions, and retirement honours
reuse, request, and age limits. XHTTP XMUX selects randomly among eligible
connections; non-XHTTP carriers keep round-robin or least-loaded. H2 keepalive
tracks transport-level read activity, sends a PING after the configured idle
interval, and closes the connection when the 15-second PONG window expires.
Byte-level tracking is a safe superset of Go's frame-level read-idle because
the `h2` crate exposes no frame hook; QUIC uses
`TransportConfig::keep_alive_interval`.

TUIC v5 is the first protocol over that endpoint (ADR-0036). A TUIC inbound is
a UDP-only QUIC listener; `BoundInbound` carries either a TCP listener or a QUIC
endpoint, and `BoundAddr.network` reports `Udp`. One accepted QUIC connection
counts against `max_connections`; each TUIC TCP stream and UDP association is
bounded separately. `tls.alpn` defaults to `h3` when absent, and the
`congestion_control` option selects CUBIC, NewReno, or BBR. Credentials are a
bounded table of at most 1024 `uuid`/`password` entries (ADR-0048); the legacy
single-user pair remains accepted and normalizes to one entry. Duplicate UUIDs
are rejected, and the table is built once in `build()`.

Hysteria2 authenticates with one HTTP/3 `POST /auth` request through the
`marmo-transport::h3` adapter (`h3` + `h3-quinn`), keeps the HTTP/3 state alive
while the same QUIC connection carries TCP streams and datagrams, and falls
back to a static string or 404 for unauthenticated requests. It accepts either
one opaque `password` or a bounded table of up to 1024 `{id, password}`
entries; multi-user clients send `id:password`, IDs are matched ASCII
case-insensitively, and failures take the same masquerade path (ADR-0049). Its
`congestion` option adds a bounded ACK-delay-compensated Brutal-compatible
controller with ackRate loss compensation and a BBR fallback on top of BBR,
CUBIC, and NewReno (ADR-0050). An optional `obfs` object adds Salamander at the
UDP socket boundary with a 1464-byte QUIC payload (ADR-0051); P3-10 is
single-segment and P3-20 adds bounded batching; the Linux benchmark is closed.

`Dialer` and `Transport` are builders, not per-operation vtables. A stream
layer implements `Layer` once; the stack is composed at startup and the hot
path only sees the resulting `BoxStream`.

```rust
pub trait Layer: Send + Sync {
    fn wrap<'a>(
        &'a self,
        inner: BoxStream,
    ) -> BoxFuture<'a, Result<BoxStream, LayerError>>;

    fn accept<'a>(&'a self, inner: BoxStream)
        -> BoxFuture<'a, Result<BoxStream, LayerError>>;

    fn accept_stream<'a>(&'a self, inner: AcceptedStream)
        -> BoxFuture<'a, Result<AcceptedStream, LayerError>>;
}
```

Layers are compiled from config into a `Vec<Arc<dyn Layer>>` in spec order (for
example VLESS → TLS → WebSocket → TCP). Transport parameters (SNI, ALPN,
`Host`, path, subprotocols, WebSocket origin allowlist) are bound when the
layer is built, never read from globals. The origin allowlist is the opt-in
configuration recorded in the 2026-11-25 amendment to
[ADR-0021](decisions/0021-websocket-backend.md). Inbound stacks mirror the same
order. `accept` defaults to `LayerError::Unsupported` for client-only layers.
`accept_stream` carries the TLS-selected ALPN through later layers; the HTTP/2
inbound requires `h2`.

Connection reuse is owned by the connection plane described in §5.1 and this
section: one `SessionPool`, one carrier contract, and one admission budget.
Mux.Cool is a protocol carrier; HTTP/2, QUIC, and XHTTP are transport
carriers. [ADR-0043](decisions/0043-unified-mux.md) records the model and
[ADR-0044](decisions/0044-mux-config.md) records the `mux` object and schema
revision 3 under [ADR-0045](decisions/0045-schema-versioning.md). QUIC pooling
(P3-8, ADR-0046) and XMUX (P3-17, ADR-0047) use the same pool.

### 8.4 Inbound and metadata

There is no public `Connection` wrapper: each inbound handler owns its stream
or datagram path and constructs `Metadata` directly.

```rust
pub struct Metadata<'a> {
    pub network: Network,               // tcp | udp
    pub source: Endpoint,
    pub destination: Endpoint,          // literal IP or unresolved domain + port
    pub domain: Option<&'a str>,        // inbound protocol or sniffer
    pub inbound: Option<&'a str>,       // inbound tag
    pub process: Option<ProcessInfo>,   // injected resolver, opt-in
}
```

`Metadata` is immutable once routing starts. It borrows the domain and inbound
tag for the duration of the routing call; anything that must outlive the task
is an `Arc`.

### 8.5 Outbound

```rust
pub(crate) trait Outbound: Send + Sync {
    fn connect<'a>(&'a self, target: &'a Endpoint)
        -> BoxFuture<'a, io::Result<Connected>>;

    fn connect_datagram<'a>(&'a self, target: &'a Endpoint, ipv4: bool)
        -> BoxFuture<'a, io::Result<Option<BoxDatagram>>>;

    fn is_direct(&self) -> bool;
    fn udp_direct(&self) -> bool;
    fn start(&self, runtime: &Handle, token: &CancellationToken) -> Vec<JoinHandle<()>>;
    fn start_health(&self, runtime: &Handle, token: &CancellationToken)
        -> Option<JoinHandle<()>>;
}
```

The trait is internal to the facade. Groups implement it and contain an ordered
node list; nesting is limited to one level. `Arc<dyn Outbound>` is created once
at startup; the connection path makes one virtual call per dial, not per byte.

### 8.6 Router

```rust
pub trait Router: Send + Sync {
    fn route(&self, metadata: &Metadata) -> Action;
}
```

`route` is synchronous, allocation-free, and safe for concurrent reads. Rule
targets compile to `OutboundId(u32)` instead of `&str`, so a match returns a
small copy type. Rules are immutable after construction and live behind an
`Arc`.

### 8.7 Resolver and sniffer

The resolver is opt-in through a `dns` configuration block and the non-default
`dns` Cargo feature (ADR-0030). It owns a bounded TTL cache, a total lookup
deadline, an in-flight limit, two upstream tiers, and UDP/TCP/DoT/DoH
transports through `hickory-resolver`. Embedders may replace the upstream with
`InstanceBuilder::dns_resolver`; the library cache and bounds still apply. A
literal IP bypasses DNS. Without a `dns` block, dials use the system resolver
(`tokio::net::lookup_host`).

The sniffer is opt-in per inbound
(`"sniffing": { "enabled": true, "protocols": [...] }`). It peeks at a
bounded prefix of the stream and returns a domain from a TLS
`ClientHello` server name, an HTTP/1 `Host` header, or the first plaintext
HTTP/2 `:authority`. Sniffed bytes are buffered and replayed to the relay so no
data is lost. An inbound-provided domain always wins; sniffing only fills the
routing domain when the request carried an IP destination. TLS interception is
not performed, so HTTP/2 inside TLS is identified by SNI only.

### 8.8 Codec

Wire codecs are plain functions plus per-connection state structs. They do not
perform I/O and do not import tokio. `marmo-proto` exposes shared `id` and
`address` modules and one module per codec (`http`, `socks5`, `shadowsocks`,
`trojan`, `tuic`, `hysteria2`, `vless`, `vmess`, `mux`), plus `sniff` for
first-byte protocol detection. Larger codec concepts use a facade directory
with implementation files (`shadowsocks`, `vmess`, `sniff`). `marmo-proto` is
shared by inbound and outbound halves so header/auth logic has one
implementation.

`marmo::wire` holds the async sequencing adapters that drive those codecs over
`BoxStream`/`BoxDatagram`: Trojan and Hysteria2 frame helpers, VLESS and VMess
stream state, and the Shadowsocks replay/stream adapters. It uses `runtime`,
`session`, and `metrics` and does not import `outbound` or `inbound`. Every
decoder takes a bounded input (`&mut Bytes` or `&[u8]`), returns a typed error,
never panics, and never allocates based on an unvalidated length.

## 9. Data flow

### 9.1 TCP

1. The listener accepts a physical connection, acquires a connection permit,
   and creates a child cancellation token.
2. The transport carrier (if any) yields a carrier stream, or the protocol
   handshake establishes a Mux.Cool carrier. A carrier stream or Mux.Cool
   session additionally takes a session permit from the shared budget; a plain
   TCP connection is bounded by its connection permit. The session fills
   `Metadata` (destination from the protocol header or the carrier stream)
   under `handshake_timeout`.
3. Routing selects an `OutboundId`; the outbound chooses a carrier — protocol
   mux, transport reuse, or a base stream — and dials the target through its
   layer stack under the same deadline.
4. Relay runs `copy_bidirectional_with_sizes(32 KiB)` wrapped in counters and
   an activity-based idle deadline. Half-close is propagated in both
   directions.
5. The first terminal error cancels the peer direction, then both streams are
   dropped and metrics are recorded once. The permit is released when the
   connection task ends. Outbound carriers retire before close: active
   operations drain under their leases, and transport shutdown runs after the
   last lease releases or at `shutdown_grace` abort (ADR-0058).

`limits.max_connections` is enforced by `try_acquire_owned` before the
handshake, so an overloaded instance rejects instead of queueing. The shared
`sessions` budget bounds logical sessions across HTTP/2 and H3 streams,
Mux.Cool sessions, XHTTP request streams, Shadowsocks UDP sessions, and
TUIC/Hysteria2 streams and associations. When the opt-in `session-memory`
Cargo feature is enabled, `limits.session_memory_bytes` (default 64 MiB,
configurable at build time) is a shared atomic CAS byte budget that charges
dynamic payload buffers across protocols and transports; when disabled
(default), the field remains parsed and validated but dynamic buffers rely on
their per-session/per-queue structural bounds. Separate instance-wide
`limits.max_outbound_connections` and `limits.max_outbound_sessions` budgets
bound outbound fan-out in addition to per-node pool caps. Idle and half-close
deadlines are per-connection timers, not a shared scan. The normative limit
ledger is [security/limits.md](security/limits.md).

An HTTP/2 inbound still counts one accepted TCP connection against
`max_connections`, but each stream is a separate logical session: it takes a
session permit from the shared budget, gets its own handshake deadline, and
runs the same protocol handler and relay as a plain TCP connection. A rejected
stream is reset without closing the shared connection (ADR-0031).

### 9.2 UDP

- Shadowsocks 2022 has a per-listener session table keyed by client session ID,
  capped at 512 sessions; each session consumes the shared logical-session
  budget. Each session owns one wildcard UDP socket, one reply
  task, a sliding replay window, and a bounded set of destinations whose
  replies it accepts. Sessions expire on an idle period that is never shorter
  than 60 seconds; when the table is full a new session is dropped rather than
  evicting an active one. Routing is evaluated per datagram because each
  packet carries its own destination.
- TUIC uses a per-QUIC-connection association table capped at 128 entries.
  Each association takes a session permit and an operation lease from the
  shared budget and is bound
  to the outbound tag selected by its first packet; `native` carries packets in
  QUIC datagrams and `quic` in unidirectional streams. With `mux.mode =
  "auto"` or `"transport"`, up to four authenticated connections share the
  instance session budget; association IDs stay per connection. An
  authenticated direct association uses a full-cone socket that accepts
  replies from any source, while routed outbounds keep their own source
  policy. Fragments are reassembled under fixed count, size, and timeout
  bounds. Each connection authenticates one credential from the inbound's
  bounded table, which is immutable for the instance lifetime.
- Hysteria2 uses a per-connection UDP session table capped at 128 sessions.
  Each association takes a session permit and an operation lease from the
  shared budget and expires after its activity-based idle period (falling back
  to 300 s when relay idle is disabled). With
  `mux.mode = "auto"` or `"transport"`, up to four authenticated connections
  share the instance session budget; a server with UDP disabled returns
  `Unsupported` without pruning the carrier. Session IDs are 32-bit and
  carried in QUIC datagrams; fragments are bounded to 64 per packet, 64 KiB of
  reassembly, 5 s, and 64 incomplete packets. Each connection authenticates
  one credential from the inbound's bounded table, which is immutable for the
  instance lifetime. An authenticated direct session uses the same bounded
  full-cone socket as TUIC.
- SOCKS5, Trojan, VLESS, and VMess UDP associations are per-stream rather than
  table entries. A Mux.Cool UDP session additionally takes a session permit; a
  plain TCP association is bounded by its connection permit. Routing runs per
  datagram; the first accepted datagram selects the outbound tag, and later
  datagrams that select a different tag are dropped. Replies go back on the
  original association.
- There is no configurable `max_udp_sessions` yet; per-inbound table caps
  remain fixed, and every logical association also consumes the shared session
  budget.
- Oversized datagrams are bounded by the relay buffer and are not fragmented by
  the library. Direct UDP paths track a bounded destination set so packets from
  unrelated sources are not forwarded as replies. The forwarding path still
  allocates for protocol frames and endpoint names; there is no global
  zero-allocation guarantee.

Trojan and SOCKS5 UDP associations are per-stream rather than table entries.
Each datagram is routed independently; the first accepted datagram selects the
outbound tag, and later datagrams that select a different tag are dropped. A
Trojan association may send to multiple destinations through the same
datagram channel when the selected outbound supports it (direct and Trojan;
VLESS simple UoT binds one destination).

### 9.3 L7 HTTP

- `CONNECT host:port` becomes a TCP relay; the response is sent only after the
  outbound connects.
- Forward-proxy requests are rewritten from absolute-form to origin-form, with
  `Host` taken from the URI authority and hop-by-hop headers stripped, including
  fields nominated by `Connection:`. Upstream is forced to
  `Connection: close`. One request head is parsed per connection; bytes after
  it are relayed as opaque data, and pipelined requests are not routed
  individually.
- HTTP/1.1 only; no request rewriting beyond the request line and headers.
- No caching, content rewriting, or authentication beyond optional inbound
  credentials.
- L7 transports (WebSocket, HTTP/2, gRPC) are transport adapters, not part of
  the HTTP inbound.

### 9.4 DNS

- Inbound-provided domains (SOCKS5/HTTP) are authoritative and avoid DNS on the
  proxy side until the outbound needs an IP.
- The resolver is used for direct dials that need an IP: the `direct`
  outbound, direct UDP, and every configured proxy-server endpoint. A protocol
  outbound sends a domain destination unresolved, so remote DNS remains the
  default for proxied traffic.
- `ip_cidr` and `geoip` match literal destination IPs only. DNS is not
  performed to satisfy a routing rule; that would query for traffic a remote
  outbound could resolve itself and would need a detour policy (ADR-0030).
- Without a `dns` block, `direct` uses the system resolver. With one, the
  configured upstreams are authoritative; there is no implicit system or
  plaintext fallback. Cache TTL, capacity, timeout, in-flight limit, and
  fallback policy are bounded by config.
- Sniffing is opt-in per inbound and never replaces an inbound-provided
  domain. It fills the routing domain from TLS SNI, HTTP/1 `Host`, or plaintext
  HTTP/2 `:authority`; the peeked bytes are replayed unchanged.
- Fake-IP is out of scope until a TUN inbound exists.

## 10. Routing model

Rules are an ordered list; the first match wins; the last rule is an explicit
default. Each rule has an action and one or more matchers (AND within a rule).

Matchers in the current set:

| Matcher | Notes |
| --- | --- |
| `domain` | exact match, ASCII-case-insensitive |
| `domain_suffix` | suffix match on label boundaries, no regex |
| `domain_keyword` | compiled `aho-corasick` automaton, no regex |
| `domain_set` | injected `DomainSet` by tag; provider defines exact/suffix/keyword semantics |
| `ip_cidr` | sorted ranges + binary search |
| `geoip` | injected `IpSet` by tag; sorted membership query |
| `port` | destination port |
| `port_range` | inclusive ranges, normalized and merged |
| `network` | `tcp` / `udp` |
| `inbound` | inbound tag |
| `process_name` | exact executable name from an injected `ProcessResolver` |
| `process_path` | exact executable path from an injected `ProcessResolver` |

Domain names are canonicalized to ASCII/punycode with IDNA at `Endpoint` parse,
and exact/suffix domain rules are compiled in the same form, so a Unicode name
and its punycode representation match the same rule. `domain_keyword` values
must be ASCII/punycode; validation rejects non-ASCII keywords.

`domain_set` and `geoip` do not have a library-owned file format. The embedder
registers an `Arc<dyn DomainSet>` or `Arc<dyn IpSet>` at build time; the data
may live in a tree, a sorted array, a SQLite snapshot, or another store. The
provider contract requires an in-memory, non-blocking, allocation-free,
bounded, panic-free `contains`. Set data can be swapped inside the provider
without rebuilding the instance; rule/config reload remains future work.

Process identity is best-effort and opt-in. The embedder injects a
`ProcessResolver`; the library owns the `process_name`/`process_path` matchers,
a bounded cache, a lookup timeout, and an in-flight limit. Unknown, timeout,
resolver panic, and platform absence all return "unknown" and never fail the
connection. Process matching is not a security boundary.

Sniffed `protocol` matching remains deferred; it is not part of the current
matcher set.

## 11. Outbound groups and selection

| Type | Behavior |
| --- | --- |
| `manual` | fixed node |
| `round_robin` | rotate per new connection/session |
| `random` | uniform choice |
| `fallback` | first node, advance on connect failure, sticky until config reload |
| `least_latency` | EWMA latency, lowest wins; ties by order |

Selection state is `AtomicU64`/`AtomicU32` per node; node-set replacement, when
reload lands, uses `ArcSwap` and never appears on the connect path. Health checks
are opt-in per group: `tcp_connect` to a host:port with interval and timeout,
driven by a task owned by the instance's `JoinSet`. Results feed a per-node
EWMA (`alpha = 0.2`); a failed probe sets the node's EWMA to its maximum until
the next success, and the instance records aggregate failure counters.
`http_head`, jitter, and exponential backoff are future work. No traffic is
generated unless configured.

## 12. Protocol support matrix

`Supported` means the feature is implemented and covered by the current test
and interop suite. `Future` means it is not part of the current release.

| Protocol | Transport | TCP | UDP | Inbound | Outbound | Scope |
| --- | --- | --- | --- | --- | --- | --- |
| Direct | any | yes | yes | — | yes | supported |
| SOCKS5 | TCP (+UDP ASSOCIATE) | yes | yes | yes | no | supported |
| HTTP proxy | TCP | yes | no | yes | yes | supported |
| Shadowsocks 2022 | TCP/UDP | yes | yes | yes | yes | supported |
| Trojan | TLS | yes | yes | yes | yes | supported |
| VLESS | TCP/TLS/WS/H2/gRPC/XHTTP(H2/H3) | yes | yes | yes | yes | supported |
| VMess | TCP/TLS/WS/H2/gRPC/XHTTP(H2/H3) | yes | yes | yes | yes | supported |
| TUIC | QUIC | yes | yes | yes | yes | supported |
| Hysteria2 | QUIC + TLS | yes | yes | yes | yes | supported |

### 12.1 Connection reuse and UDP carriage

| Protocol | `mux.mode` | `mux.udp` |
| --- | --- | --- |
| VLESS | `off`, `auto`, `protocol` (Mux.Cool), `transport` (H2/gRPC) | `stream`, `xudp`, `mux` |
| VMess | `off`, `auto`, `protocol`, `transport` | `stream`, `mux` |
| TUIC | `off`, `auto`, `transport` (four-connection pool) | protocol-native (`native`, `quic`) |
| Hysteria2 | `off`, `auto`, `transport` (four-connection pool) | QUIC datagrams |
| Others | `off` | protocol-native |

`mux` is accepted on VLESS, VMess, TUIC, and Hysteria2. For VLESS/VMess,
`transport` is limited to H2 and gRPC; XHTTP reuse is configured by
`transport.xmux` (ADR-0047), not by `mux.mode`. TUIC and
Hysteria2 use the QUIC pool from ADR-0046: `off` is one connection and
`auto`/`transport` is up to four, with protocol-native UDP carriage. `protocol`
and `udp: "xudp"` are rejected over XHTTP. Because HTTP/2 and gRPC are
multiplexed transports, `off` still uses their pool while `transport` makes
the reuse explicit.

All carrier pools and multiplexed transports follow ADR-0058 retirement: a
budget, reuse, or age limit retires a carrier from new sessions/POSTs without
interrupting active operations; migration POSTs and the original packet-up GET
hold operation leases; the carrier closes only after the last lease drops,
bounded by `shutdown_grace` on forced instance shutdown. The original GET stays
on its connection until the session ends, while only new POSTs move to bounded
migration slots.

The QUIC endpoint, stream, and datagram adapter is implemented and tested
(ADR-0035). TUIC v5 uses it for TCP, native UDP, and quic-mode UDP (ADR-0036);
connection pooling is implemented (P3-8, ADR-0046), and multi-user credentials
are implemented (P3-7, ADR-0048). Hysteria2
uses HTTP/3 authentication and QUIC datagrams (ADR-0037); multi-user
authentication is implemented (P3-11, ADR-0049), Brutal parity is implemented
(P3-9, ADR-0050), Salamander is implemented (P3-10, ADR-0051), and the
injected masquerade provider is implemented (P3-12, ADR-0052). P3-20 is closed
with bounded Salamander GSO/GRO batching.

VLESS supports TCP, simple UoT over every transport, and XUDP over TCP, TLS,
WebSocket, HTTP/2, and gRPC (XUDP is rejected over XHTTP), with the strict
`transport` object of ADR-0016. Its inbound
terminates full Mux.Cool for TCP and UDP sessions (ADR-0026);
`mux.mode = "protocol"` pools outbound TCP and UDP sessions over up to four
physical connections (ADR-0027, ADR-0044). The inbound serves every stream on
one HTTP/2 connection under the shared session budget; the outbound `H2Pool`
keeps up to four connections with 64 streams each and 256 streams in flight, so
protocol mux can nest over pooled HTTP/2 streams when forced (ADR-0031). gRPC
is in-tree framing over the same HTTP/2 manager under ADR-0038: gun mode uses
`POST /{serviceName}/Tun` with protobuf `Hunk` messages, and `multi_mode` uses
`POST /{serviceName}/TunMulti` with `MultiHunk` batches (ADR-0053). The inbound
accepts both methods; `MultiHunk` batches buffers within one logical session
and is not a second multiplexing layer. XHTTP `stream-one` is implemented over TLS + h2
under ADR-0039 and over QUIC/H3 under ADR-0040. The H3 inbound is UDP-only; its
outbound uses the `SessionPool` (three connections by default, or `xmux`).
XHTTP `stream-up` is implemented over both H2 and H3 under ADR-0041: an upload POST
and download GET pair by a path session ID, with a bounded per-inbound session
table, 30-second unpaired TTL, and POST keep-alive padding. XHTTP `packet-up`
is implemented over both transports under ADR-0042: sequential POSTs are
bounded to 1,000,000 bytes and reordered with a 30-post / 32 MiB per-session
limit; when `session-memory` is enabled the dynamic payload is charged to the
shared session byte budget. XHTTP `auto` is implemented under ADR-0054: clients resolve `auto` to
`packet-up` on H2 and H3, and servers accept stream-one, stream-up, and
packet-up with one kind per session and a single bounded session table. XMUX is
implemented for XHTTP outbounds under
ADR-0047: `transport.xmux` follows Xray's field names, ranges, defaults, and
keepalive, with hard connection and session caps. Packet-up POST migration is
implemented under ADR-0055: a POST whose connection has exhausted
`hMaxRequestTimes` or `hMaxReusableSecs` moves to a bounded migration
connection while the GET stays on the original connection. The total physical
connection count is `maxConnections + maxMigrations <= 32`, and the XHTTP
H2 stream budget is 256 and H3 stream profile is 128 so the 64-session XMUX
target can hold a GET and one in-flight POST per session.
VMess implements
the AEAD header only; legacy CFB is not planned. Its inbound terminates
Mux.Cool for TCP and UDP sessions; the outbound uses direct UDP by default and
`mux.mode = "protocol"` for client-side pooling (ADR-0027, ADR-0044). VMess
uses the same inbound stream budget and outbound HTTP/2 pool as VLESS
(ADR-0031).

## 13. Dependencies and transports

| Need | Crate | Notes |
| --- | --- | --- |
| Runtime, TCP/UDP, timers, sync | `tokio` | only supported runtime |
| Cancellation, task tracking | `tokio-util` | `CancellationToken`, `TaskTracker` |
| TLS 1.3 client/server, ALPN, mTLS (`tls` feature) | `rustls`, `tokio-rustls` | TLS 1.3 only; platform verifier |
| HTTP/2 (`http2` feature) | `h2` | framing, HPACK, flow control, 1xx, trailers |
| gRPC framing (`http2` feature) | `h2` | in-tree gRPC messages with `Hunk`/`MultiHunk` payloads and trailers; no `tonic` (ADR-0038, ADR-0053) |
| WebSocket (`ws` feature) | `ws-net` | RFC 6455, permessage-deflate, subprotocols |
| HTTP/1.1 | `httparse` (+ `hyper` only if needed) | the inbound is minimal; no general server |
| IDN | `idna` | RFC 3492/UTS-46 canonical form for domains and rules |
| VMess crypto | `md-5`, `shake`, `hmac`, `chacha20poly1305` | CmdKey, SHAKE128 masks, HMAC KDF, ChaCha body |
| QUIC (`quic` feature) | `quinn` | root endpoint, streams, datagrams; CUBIC/NewReno/BBR/Brutal approximation; default features off (ADR-0035, ADR-0036, ADR-0037) |
| QUIC controller internals (`quic` feature) | `quinn-proto` | `RttEstimator` and controller trait for Brutal; default features off |
| HTTP/3 auth and XHTTP H3 (`http3` feature) | `h3`, `h3-quinn` | Hysteria2 request/response and XHTTP stream-one duplex (ADR-0037, ADR-0040) |
| DNS (`dns` feature) | `hickory-resolver` | UDP, TCP, DoT, DoH, TTL cache |
| Config | `serde`, `serde_json`, `serde_path_to_error` | strict parsing, path-aware errors |
| Errors | `thiserror` | typed errors; `anyhow` only in examples/tests |
| Secrets | `zeroize` | redacted `Debug` and explicit zeroization for credential-bearing types |
| Buffers | `bytes` | zero-copy header parsing |
| Random | `getrandom` | protocol nonces and XHTTP padding; no deterministic fallback |
| Reload (future) | `arc-swap` | lock-free config swap |
| Sockets | `tokio` | TCP/UDP sockets; keepalive/buffer tuning is not implemented |
| IP/CIDR | `std` | hand-written compiled ranges; no `ipnet` dependency |
| Domain keywords | `aho-corasick` | inline `domain_keyword` automata |
| Domain/IP sets and process identity | embedder-provided | `DomainSet`/`IpSet` and `ProcessResolver`; no library file or OS access |
| Hysteria2 masquerade file/proxy content | embedder-provided | `MasqueradeProvider`; no library filesystem or upstream HTTP access (ADR-0052) |

### Capability features (ADR-0057)

Capabilities are additive Cargo features. A feature enables a capability and
its dependencies or omits them; no feature selects between two implementations
or changes the behavior of another.

| Feature | `marmo-transport` | `marmo` | Implies |
| --- | --- | --- | --- |
| `tls` | yes | yes | — |
| `ws` | yes | yes | — |
| `http2` | yes | yes | — |
| `quic` | yes | yes | `tls` |
| `http3` | yes | yes | `quic` |
| `dns` | — | yes | — |
| `session-memory` | yes | yes | — (opt-in) |
| `tracing` | yes | yes | — (default on) |
| `full` | yes | yes | all |

`marmo-transport` defaults to `["tls", "ws", "http2", "quic", "http3", "tracing"]`.
`marmo` uses the same default; `dns` and `session-memory` are opt-in, `tracing`
is on by default, and `full` includes them (ADR-0059 Amendment, ADR-0060). Each
transport or optional feature on `marmo` forwards to the same-name feature on
`marmo-transport`. Disabling
features is an explicit `default-features = false` or feature selection. The
JSON schema stays revision 3, and the configuration model stays compiled in
every build so disabled capabilities are reported by validation rather than as
missing fields or unknown protocol variants. `session-memory` is an optional
accounting capability rather than a configuration gate:
`limits.session_memory_bytes` is always parsed and validated, but its global
byte admission is enforced only when the feature is enabled.

`config::compile::capability` is the single gate. It rejects a document that
requires a disabled capability with the existing path-aware
`ConfigError::Validate`, whose message names the feature:

```text
inbounds[0].tls: TLS support is not compiled in; enable the `tls` feature
```

Validation keeps the existing order: version, limits, process, DNS, inbounds,
outbounds, route. Runtime adapters and their dependencies are gated with
`#[cfg]`; there is no runtime fallback when a capability is disabled.

Rules:

- **No forked TLS, HTTP/2, HTTP/3, WebSocket, or QUIC.** When a needed
  capability is missing upstream, pin a newer version; do not fork a transport
  into this repository.
- **Capability features are gates, not backends.** `tls`, `ws`, `http2`,
  `quic`, `http3`, `dns`, `session-memory`, and `tracing` include or omit a
  capability and its dependencies; they do not select a backend or transport
  implementation.
  There is no runtime fallback when a transport/DNS capability is disabled:
  configuration that requires it is a validation error naming the feature.
  `session-memory` gates optional byte-budget accounting without rejecting
  configuration; structural and per-item bounds always apply (ADR-0059
  Amendment). `tracing` gates the optional tracing facade in `marmo` and
  `marmo-transport`; it never selects a subscriber or changes behavior
  (ADR-0060).
- **One crypto provider.** `aws-lc-rs` (the `rustls` default) is pinned; it
  requires a C toolchain and assembly. `ring` is not a second supported
  backend. ADR-0018 records the accepted build prerequisite.
- **Crypto primitives** come from the TLS provider or RustCrypto crates
  (`aes-gcm`, `chacha20poly1305`, `blake3`, `sha2`, `shake`, `hmac`, `md-5`);
  never implement AES, ChaCha20, Poly1305, BLAKE, SHA, HKDF, or X25519 by
  hand.
- **License gate.** CI runs `cargo deny --locked check licenses`. The
  auto-discovered `.deny.toml` enforces the ADR-0020 allowlist over the
  all-features crate graph.
  Dependency-changing PRs record the same result as a license review.
  `cargo-audit` covers advisories; `Cargo.lock` is committed and CI uses
  `--locked`.
- **Config validation** rejects a transport or protocol that is not
  implemented yet; there is no runtime fallback or hidden backend.

## 14. Public API and configuration

The API follows the shape Rust network libraries converged on: a builder for
construction, a future for running, and a cloneable handle for control. Hyper
separates protocol construction (`Builder`) from connection driving
(`serve_connection`); marmo separates instance construction (`InstanceBuilder`)
from listener driving (`bind`/`serve`). Hyper's `Service` is per request; the
per-connection equivalent here is the internal `Outbound` trait.

| Idiom (hyper / axum / tokio) | marmo |
| --- | --- |
| `hyper::server::conn::http1::Builder` | `Instance::builder(config)` |
| `Builder::serve_connection(io, service)` | `Instance::bind().await` → `BoundInstance::serve()` |
| `axum::serve(listener, app)` | `Instance::serve()` / `serve_with_shutdown(fut)` |
| `.with_graceful_shutdown(signal)` | `serve_with_shutdown(signal)` |
| `hyper_util::server::graceful::GracefulShutdown` | `InstanceHandle::shutdown()` + drain |
| `TcpListener::bind(addr).await` | `Instance::bind().await` |
| `tokio::spawn(task)` | `handle()` then spawn `serve()` |
| `tower::Service` | internal `Outbound` trait |

Design rules:

- **Build is pure; bind and serve do I/O.** `Config::from_json` parses and
  validates the schema; `build()` compiles rules and selector graphs and
  allocates long-lived state. Neither opens a socket nor reads a file.
- **No `&mut self` lifecycle.** `bind`/`serve` consume the instance, and
  `handle()` returns a `Clone` control handle, so ownership stays obvious.
- **Shutdown is a future, not a timeout argument.** Cancellation is a
  `Future<Output = ()>` (a signal, a `CancellationToken::cancelled()`, or
  `std::future::pending()`), and the grace period is a builder option.
- **The runtime is ambient by default.** The builder uses
  `Handle::try_current()` and fails with `BuildError::NoRuntime` outside a
  runtime; `.runtime(handle)` overrides it.
- **Errors are values, not a side channel.** No `Diagnostic` out-parameter;
  `thiserror` enums carry the config path and the inbound tag.

### 14.1 Lifecycle

```rust
// Pure: parse, validate, compile rules.
let config = marmo::config::Config::from_json(&text)?;

// Pure: no sockets, no files, no tasks.
let instance = marmo::instance::Instance::builder(config)
    .runtime(runtime.handle().clone())        // optional; Handle::try_current()
    .metrics(sink)                            // optional
    .shutdown_grace(Duration::from_secs(10))  // default 10 s
    .build()?;

// Batteries-included: bind, accept, and drain when the signal resolves.
instance
    .serve_with_shutdown(async {
        tokio::signal::ctrl_c().await.ok();
    })
    .await?;
```

### 14.2 Explicit binding and control

For readiness, port 0 in tests, or a GUI that starts and stops the proxy:

```rust
let bound = instance.bind().await?;      // binds every inbound, rolls back on error
for addr in bound.local_addrs() {
    println!("{} {:?} {}", addr.tag, addr.network, addr.addr);
}

let ctl = bound.handle();                // Clone + Send + Sync
let serve = tokio::spawn(bound.serve()); // drains when ctl.shutdown() is called
ctl.shutdown();                          // non-blocking, idempotent
serve.await??;
```

`BoundInstance::serve()` runs until the handle shuts down or a listener fails.
`serve_with_shutdown(fut)` additionally stops when `fut` resolves; the internal
handle and the external future are combined with `select!`. Dropping a serve
future cancels it but does not wait.

### 14.3 Types

```rust
pub struct Config { /* validated; fields private (ADR-0032) */ }

impl Config {
    /// Strict JSON, version 3. Unknown fields and duplicate keys are errors.
    pub fn from_json(text: &str) -> Result<Self, ConfigError>;
    pub fn builder() -> ConfigBuilder;

    pub fn version(&self) -> u8;
    pub fn limits(&self) -> RuntimeLimits;
    pub fn process(&self) -> &Process;
    pub fn dns(&self) -> Option<&Dns>;
    pub fn inbounds(&self) -> &[Inbound];
    pub fn outbounds(&self) -> &[Outbound];
    pub fn route(&self) -> &Route;
}

impl std::str::FromStr for Config {
    type Err = ConfigError;
    fn from_str(text: &str) -> Result<Self, Self::Err> { Self::from_json(text) }
}

pub struct ConfigBuilder { /* private */ }

impl ConfigBuilder {
    pub fn new() -> Self;
    pub fn limits(self, limits: Limits) -> Self;
    pub fn process(self, process: Process) -> Self;
    pub fn dns(self, dns: Option<Dns>) -> Self;
    pub fn inbound(self, inbound: Inbound) -> Self;
    pub fn outbound(self, outbound: Outbound) -> Self;
    pub fn route(self, route: Route) -> Self;
    pub fn build(self) -> Result<Config, ConfigError>;
}

// Protocol-tagged, validated configuration values. Each variant carries only
// the fields that protocol uses; endpoints and UUIDs are parsed, and secrets
// are `SecretString`.
pub enum Inbound { Socks5 { .. }, Http { .. }, Shadowsocks { .. }, Trojan { .. }, Vless { .. }, Vmess { .. } }
pub enum Outbound { Direct { .. }, Http { .. }, Selector { .. }, Shadowsocks { .. }, Trojan { .. }, Vless { .. }, Vmess { .. } }

// Connection reuse and UDP carriage on VLESS and VMess. An absent JSON
// `mux` object is `Off`/`Stream`; a present object defaults to `Auto`/`Auto`
// and is resolved at build time.
pub enum MuxMode { Off, Auto, Protocol, Transport }
pub enum MuxUdp { Auto, Stream, Xudp, Mux }
pub struct Mux { pub mode: MuxMode, pub udp: MuxUdp }

pub struct Instance { /* Arc<Inner> */ }        // Send + Sync + 'static

impl Instance {
    pub fn builder(config: Config) -> InstanceBuilder;
    pub fn handle(&self) -> InstanceHandle;

    pub async fn bind(self) -> Result<BoundInstance, BindError>;
    pub async fn serve(self) -> Result<(), ServeError>;
    pub async fn serve_with_shutdown<F>(self, shutdown: F) -> Result<(), ServeError>
    where
        F: Future<Output = ()> + Send + 'static;
}

pub struct InstanceBuilder { /* ... */ }

impl InstanceBuilder {
    pub fn runtime(self, handle: tokio::runtime::Handle) -> Self;
    pub fn metrics(self, sink: Arc<dyn MetricsSink>) -> Self;
    pub fn shutdown_grace(self, grace: Duration) -> Self;
    // DNS is compiled only with the `dns` feature and conflicts with built-in
    // dns.servers/fallback/tls.
    pub fn dns_resolver(self, resolver: Arc<dyn DnsResolver>) -> Self;
    pub fn masquerade_provider(
        self,
        inbound: impl Into<Arc<str>>,
        provider: Arc<dyn MasqueradeProvider>,
        limits: MasqueradeLimits,
    ) -> Self;
    pub fn build(self) -> Result<Instance, BuildError>;
}

pub struct BoundInstance { /* bound listeners + compiled state */ }

impl BoundInstance {
    pub fn local_addrs(&self) -> impl Iterator<Item = BoundAddr<'_>>;
    pub fn handle(&self) -> InstanceHandle;
    pub async fn serve(self) -> Result<(), ServeError>;
    pub async fn serve_with_shutdown<F>(self, shutdown: F) -> Result<(), ServeError>
    where
        F: Future<Output = ()> + Send + 'static;
}

pub struct BoundAddr<'a> {
    pub tag: &'a str,
    pub network: Network,
    pub addr: SocketAddr,
}

#[derive(Clone)]
pub struct InstanceHandle { /* CancellationToken */ }

impl InstanceHandle {
    pub fn shutdown(&self);          // non-blocking, idempotent
    pub fn is_shutdown(&self) -> bool;
}
```

Errors:

- `ConfigError` renders the JSON path (`inbounds[0].port`) via
  `serde_path_to_error`; it is the only error a config typo produces.
- `BuildError` covers `NoRuntime`, unresolved outbound/tag references,
  selector-graph invariants, DNS construction, and a DNS resolver/server
  conflict. No I/O happens here.
- `BindError` carries the inbound tag, the resolved address, and the
  `io::Error`. A partial bind rolls back every listener already bound.
- `ServeError` is fatal listener failure or a drain failure; normal shutdown
  returns `Ok(())`. `serve()` binds internally, so bind failures surface as
  `ServeError::Bind`; `bind()` returns `BindError` directly.
- All are `#[non_exhaustive]` and implement `std::error::Error`; `anyhow` never
  appears in a public signature.

`Config` implements `FromStr`, so `text.parse()?` is equivalent to
`Config::from_json(text)`. There is no `tower::Service` at the facade: a
proxy's unit of work is a connection, not a request. `Inbound` and `Outbound`
are the validated configuration types; the runtime `Outbound` trait is
crate-private. `tower` compatibility is not promised.

### 14.4 Configuration and secrets

- Config is strict JSON (`"version": 3`): unknown fields rejected, duplicate
  keys rejected, defaults documented. TLS credentials are inline PEM in the
  configuration (ADR-0023), so a version 1 document with file paths is
  rejected explicitly rather than parsed as DER.
- Schema revision 3 replaces the outbound `mux` and `xudp` booleans with the
  `mux` object (`mode`, `udp`) from ADR-0044. VLESS and VMess use both axes; a
  version 2 document is rejected with a migration hint.
- TUIC and Hysteria2 accept `mux` with `mode: off|auto|transport`: `off` keeps
  one QUIC connection, `auto`/`transport` enables the four-connection pool
  (ADR-0046); `protocol` and explicit `udp` are rejected. TUIC keeps
  `udp_relay_mode` and Hysteria2 keeps its datagram carriage.
- A TUIC inbound takes either the legacy `uuid` + `password` pair or a `users`
  array of at most 1024 `{uuid, password}` entries, never both. Each entry
  needs a valid UUID and a non-empty password; duplicate UUIDs are rejected.
  The runtime table is a preallocated `HashMap` keyed by UUID and is shared by
  every connection on the inbound. The library does not manage, persist, or
  reload users; the embedder supplies the array and rebuilds the instance to
  change it (ADR-0048).
- A Hysteria2 inbound takes either one opaque `password` or a `users` array of
  at most 1024 `{id, password}` entries, never both. IDs are non-empty ASCII,
  cannot contain `:`, and are matched case-insensitively; passwords may contain
  `:` and are compared exactly. Duplicate IDs after case folding are rejected.
  The runtime table is a preallocated `HashMap` keyed by the lowercase ID
  (ADR-0049).
- XHTTP `transport.mode` defaults to `auto` (ADR-0054). Clients resolve `auto`
  to `packet-up`; servers accept `stream-one`, `stream-up`, and `packet-up`,
  with one upload kind per session. Explicit `stream-one`, `stream-up`, and
  `packet-up` keep their previous meanings.
- XHTTP outbounds accept `transport.xmux`; missing or all-zero values follow
  Xray's defaults, and every explicit policy is capped at 16 physical
  connections and 256 in-flight sessions (ADR-0047). An inbound rejects the
  field. Packet-up POSTs migrate to a bounded migration connection when the
  current connection exhausts `hMaxRequestTimes` or `hMaxReusableSecs`; the
  total is capped at `maxConnections + maxMigrations` (ADR-0055).
- gRPC outbounds accept `transport.multi_mode` (default `false`) to select
  `/TunMulti` and `MultiHunk`; inbounds accept both gRPC methods and ignore
  the field. `multi_mode` is rejected on every other transport and does not
  change `mux.mode`, pooling, or session admission (ADR-0053).
- Global `limits` (`max_connections`, `handshake_timeout_s`,
  `idle_timeout_s`, `uplink_only_s`, `downlink_only_s`,
  `session_memory_bytes`, `max_outbound_connections`,
  `max_outbound_sessions`) are validated when the `Config` is built and
  exposed as `RuntimeLimits` (durations) plus runtime admission budgets. UDP
  session caps remain per-inbound fixed bounds. Logical sessions use one
  in-memory budget of the same size as `max_connections` across HTTP/2 and H3
  streams, Mux.Cool sessions, XHTTP request streams (a stream-up pair consumes
  two), Shadowsocks UDP sessions, and TUIC/Hysteria2 streams and associations
  (ADR-0043); when the opt-in `session-memory` feature is enabled, dynamic
  payload buffers share the configurable `session_memory_bytes` atomic byte
  budget, while without it the field is accepted/validated but not enforced
  and per-session structural bounds remain authoritative (ADR-0059 and its
  2026-12-15 Amendment); outbound fan-out is bounded by the two outbound
  budgets (always enabled) in addition to per-node pool caps. See
  [security/limits.md](security/limits.md) for the full ledger of fixed and
  configured bounds.
- A top-level `dns` object is optional. It is accepted only when the `dns`
  Cargo feature is enabled; without it the same document fails validation with
  a clear feature error naming `dns`. Transport and protocol fields follow the
  same capability gate (`config::compile::capability`) for `tls`, `ws`, `http2`,
  `quic`, and `http3`. Upstream addresses are literal IP endpoints, and the
  TLS trust store is the platform store or an inline `dns.tls.ca` PEM.
- The library performs no filesystem I/O for credentials: `build()` and
  `bind()` never read files, and `spawn_blocking` is not needed on this path.
- Secrets are held in ordinary owned strings/arrays with explicit `zeroize` on
  drop and redacted `Debug` for the credential-bearing types. There is no
  `secrecy` dependency. The library emits no payloads, credentials, SNI, or DNS
  query names through its optional `tracing` events or metrics.
- The library installs no global tracing subscriber and no signal handler; the
  embedder owns both (ADR-0060).
- No C ABI in v1. Semver applies to the Rust API; until API stability is
  declared, breaking changes may occur between minor versions.

There is no CLI, daemon, or `app` layer. `Instance` is the only composition
root.

## 15. Repository layout

```text
Cargo.toml                 workspace + MSRV
crates/
  marmo/                   concept tree: config, instance, routing, provider,
                           metrics, dns, connection, wire, inbound, outbound
    tests/                 loopback integration tests
    examples/              runnable examples
  marmo-proto/             codecs, no I/O
  marmo-net/               endpoints, CIDR, network
  marmo-transport/         stream traits, Layer adapters, H2/QUIC adapters, relay
fuzz/                      cargo-fuzz crate and corpus
docs/
  architecture.md          this file
  decisions/               ADR index and records
  protocols/               protocol notes and sources
  security/                threat model, audit findings
```

Module boundaries inside `marmo` are enforced by review, not by the compiler.

## 16. Testing strategy

- Unit tests live beside the code and need no network. Most use the default
  `current_thread` flavor; concurrency-sensitive integration tests also run
  `multi_thread` explicitly.
- `tokio::io::duplex` replaces sockets for codec and relay tests;
  `tokio::time::pause()` makes timeout and half-close tests deterministic.
- Integration tests bind loopback port 0 and exercise real sockets through
  tokio. No live third-party servers in CI. The instance handle reports when
  its accept loops are running, and QUIC reference processes are probed with a
  bounded handshake; tests do not use fixed startup sleeps.
- DNS integration tests are feature-gated (`--features dns`) and use local UDP,
  DoT, and DoH fixtures; they never contact a public resolver.
- Protocol tests use synthetic vectors, golden wire images in
  `crates/marmo-proto/tests/fixtures/`, and the fuzz corpus in `fuzz/corpus/`;
  no fixture is a capture of real traffic. Seed provenance is recorded in
  `fuzz/corpus/README.md`, and differential reference results are in
  `docs/protocols/interop.md`.
- HTTP/2 multiplexing is covered at three levels: transport connection tests,
  inbound session-budget tests, and integration tests that open several proxied
  connections and assert one accepted TCP connection at the HTTP/2 peer.
- `SessionPool` tests cover reuse, `Wait`/`Reject` backpressure, connection and
  session caps, dead-carrier replacement, id exhaustion, cancellation, and
  supervisor drain. Mux.Cool and HTTP/2 carriers run through the same pool;
  mixed TCP/UDP integration tests assert that the shared session budget rejects
  the next logical session.
- QUIC loopback tests cover concurrent bidirectional streams, unidirectional
  streams, half-close, datagram echo and oversize rejection, ALPN mismatch,
  idle timeout, server connection refusal, endpoint close, and `wait_idle`.
  QUIC framing is `quinn`'s, so P3-2 adds no decoder or fuzz target.
- TUIC tests cover TCP relay, native and quic-mode UDP, fragmentation,
  full-cone replies, bad credentials, authentication timeout, multi-user
  authentication (two users on one listener, cross-credential rejection, and
  unknown UUIDs), and config validation. The TUIC codec has a fuzz target in
  the CI smoke; reference interop is recorded in
  `docs/protocols/interop.md`.
- Hysteria2 tests cover HTTP/3 auth success and failure, static and injected
  provider masquerade (inline and streamed bodies, limits, errors, sanitized
  requests, and build-time registration), TCP, UDP, fragmentation, multi-user
  authentication (two users on one
  listener, case-insensitive IDs, cross-credential rejection, unknown IDs, and
  passwords containing `:`), and config validation. The Hysteria2 codec has a
  fuzz target; reference interop is recorded in
  `docs/protocols/interop.md`.
- XHTTP H2 and H3 tests cover stream-one echo, stream-up POST/GET pairing,
  packet-up reordering and bounds, half-close, concurrent sessions, large
  payloads, missing/oversized padding, bad request metadata, session
  duplicates, ALPN selection, and reference interop. H3 carriage is upstream;
  path, session, sequence, and padding boundaries are unit and property tested.
- `proptest` covers config, endpoint, and routing boundaries.
  `cargo-fuzz` covers every `marmo-proto` decoder, including Mux.Cool metadata
  (nightly only); the Mux.Cool frame reader is covered by unit tests rather
  than a separate fuzz target. `ss2022_tcp_auth`, `ss2022_udp_auth`, and
  `vmess_auth` seal fixed-key plaintext before decoding so post-auth address,
  padding, length, and chunk parsers are reached; the raw targets still cover
  authentication failures. Malformed input returns a typed error, never
  panics. The CI fuzz workflow runs a short bounded smoke per target on
  relevant pull requests; longer runs are optional local work. The DNS wire
  decoder is hickory's, so the feature adds config tests rather than a new fuzz
  target.
- Interop runs against self-hosted reference binaries outside CI. The ignored
  harnesses live in `crates/marmo/tests/interop/`; binaries and their
  configs are not committed. No GPL code is linked, ported, or distributed.
- CI matrix: Linux x86_64, macOS arm64, Windows x86_64; `cargo fmt --check`,
  `clippy -D warnings`, default/minimal/all-feature `cargo test`, `cargo
  audit`, and the license allowlist check. Linux also runs single-feature
  `cargo check -p marmo --all-targets --no-default-features --features <f>`
  for `dns`, `session-memory`, `tls`, `ws`, `http2`, `quic`, `http3`, and
  `tracing`, plus single-feature `marmo-transport` checks and minimal clippy.
  The MSRV job runs the minimal and all-feature tests. A Linux docs job builds
  all features and a minimal docs build with `RUSTDOCFLAGS="-D warnings"` so
  broken intra-doc links and other rustdoc warnings fail CI.
- Benchmarks (`criterion`) and `miri`/`loom` runs are not part of the current
  tree; adding them is future work and would not be part of the default job.

## 17. Observability

The normative tracing directory, metric scenario catalog, redaction policy, and
embedder examples are in [`docs/observability.md`](observability.md). ADR-0060
records the boundary: tracing diagnostics and metrics are separate surfaces.

- `tracing` is an optional, default-enabled dependency in `marmo` and
  `marmo-transport` (never `marmo-proto` or `marmo-net`). The library installs
  no subscriber, sets no global maximum level, writes no files, and never
  enables `tracing/log`. `--no-default-features` compiles without marmo's own
  tracing instrumentation; upstream `h2`, `quinn`, and `hickory` may still emit
  their own events when those capabilities are enabled.
- Internal `observability` facades in both crates are no-ops when the feature
  is off; business code does not scatter `#[cfg(feature = "tracing")]`.
  Parent spans created in `marmo` carry inbound/outbound tags across
  `marmo-transport` boundaries via `.instrument()`.
- `MetricsSnapshot` remains a cheap global `Copy` view covering accepted,
  active, rejected, and closed connections and sessions; per-carrier streams
  and associations; pooled connections; bytes; timeouts; UDP sessions; health
  probes and state changes; DNS queries/cache/fallback/failures; route
  decisions and fallbacks; dropped datagrams; outbound dial failures; XHTTP
  migrations; and budget denials.
- `MetricsSink` receives scenario-based `MetricEvent` values with borrowed
  configured tags and closed reason/outcome/kind enums. It is not a tracing
  mirror. `marmo_transport::observe` provides a small aggregate port for
  transport-internal XHTTP table/expiry/drop observations; `marmo` adapts it
  to tagged metric events. No Prometheus or OpenTelemetry dependency enters the
  core.
- The library records no payloads, credentials, UUIDs, SNI, DNS query names,
  addresses, or user identities through either surface. Tags are public
  metadata; cardinality is bounded by configured inbounds, outbounds,
  selectors, and rules. Metrics-sink and observer implementations are trusted
  embedder code and must not block or panic.

## 18. Security

- The threat model, audit findings, obligations, and residual risks are in
  [`docs/security/audit.md`](security/audit.md).
- Untrusted bytes never panic, recurse, or allocate unboundedly. Decoders are
  fuzzed; length fields are bounded before allocation.
- Physical connections, logical sessions, and queued session memory have
  separate fixed bounds at initialization. A carrier that receives the wrong
  target shape returns a typed error; a pool never grows past its configured
  connection, session, or in-flight limits.
- Owned secret material is zeroized; password comparisons and UUID equality
  checks are constant time. `unsafe` is
  `forbid`-denied in `marmo-proto` and `marmo` and requires a written
  justification in `marmo-transport`.
- Dependency surface is part of the security surface: pinned lockfile, the
  license allowlist check, `cargo-audit`, and a documented review before
  accepting a new crate with `unsafe` or a build script.
- Cancellation safety is a security property: a dropped protocol state machine
  must not leave a half-authenticated session reachable. TUIC holds relay tasks
  until the TLS-exporter token verifies and closes the whole QUIC connection on
  an authentication failure or timeout.
- TUIC multi-user credentials are an immutable, bounded table (1024 entries)
  keyed by UUID. Duplicate UUIDs are rejected, each password is a
  `SecretString` zeroized on drop, and the exporter token is compared in
  constant time. The raw password is required because it is the exporter
  context, so the library cannot hash it; sourcing and storing secrets remain
  the embedder's responsibility. Changing users requires rebuilding the
  `Instance` (ADR-0048).
- TUIC's full-cone direct path accepts UDP replies from any source for an
  authenticated association. This is the intended protocol behavior, bounded by
  the association and destination caps; routed outbounds keep source filtering.
- Hysteria2 authentication is one HTTP/3 request with a constant-time
  credential comparison; proxy streams/datagrams are refused until it
  succeeds. The inbound table is an immutable, bounded snapshot of at most
  1024 `{id, password}` entries keyed by ASCII-lowercased ID; duplicate IDs are
  rejected, secrets zeroize on drop, and unknown IDs, wrong passwords, and
  malformed `id:password` values all take the same masquerade path. The raw
  shared secret is required for comparison and the library does not own a
  verifier or external auth backend (ADR-0049). Static masquerade content is
  inline and bounded; an injected provider supplies file or reverse-proxy
  content as bounded inline bytes or a bounded stream, and HTTP/3 field
  sections/headers are bounded by the adapter (ADR-0052). The full-cone direct
  policy is the same as TUIC.
- DNS answers are untrusted input. The resolver bounds the address list,
  in-flight queries, cache entries, and the total deadline; TLS verification
  uses the platform store or an explicit inline CA, and plaintext fallback is
  an explicit configuration choice (ADR-0030).
- Injected `DomainSet`/`IpSet`, `ProcessResolver`, `DnsResolver`, and
  `MasqueradeProvider` implementations are trusted embedder code. The library
  bounds tag count, process and DNS cache size, lookup timeout, in-flight
  calls, masquerade paths/headers/bodies, and provider deadlines, but it
  cannot verify provider memory bounds, checksums, upstream policy, or
  platform behavior.
  Process identity is not a security boundary; process names, paths, and DNS
  query names are never logged.

## 19. Roadmap

The current release line is `0.0.4`. The dependency-ordered work list is in
[`roadmap.md`](roadmap.md); the summary is:

| Item | Enabled by |
| --- | --- |
| QUIC, TUIC, Hysteria2 | `quinn` |
| gRPC transport | `h2` (in-tree framing; gun and `MultiHunk` modes, ADR-0053) |
| XHTTP transport | `h2`; `quinn` H3; XMUX (ADR-0047); auto (ADR-0054) |
| Rule sets, GEOIP/GEOSITE | injected `DomainSet`/`IpSet` |
| Process rules | injected `ProcessResolver` |
| `http_head` health checks, jitter, backoff | `tokio::time` |

## 20. Risks and open questions

| Risk | Mitigation |
| --- | --- |
| Cancellation-safety bugs in protocol state machines | drop-mid-await tests; `select!` review |
| Dependency supply chain | pinned lockfile, `--locked`, license allowlist check, `cargo-audit`, review new build scripts |
| Injected provider contract violations | documented contract, fake-provider tests, per-provider audit; library bounds tags, cache, timeout, and in-flight calls |
| C toolchain friction on Windows/macOS | one pinned provider, CI images documented; a platform that cannot build `aws-lc-rs` needs a new ADR, not a silent backend switch |
| License-change consent | both copyright holders must agree; ADR-0020 records the decision |
| Tokio lock-in | accepted in ADR-0017; codecs and policy remain runtime-free |
| Ecosystem churn in `rustls`/`quinn`/`h2` | adapters isolate versions; pin minor ranges |
| TUIC inbound credentials | 1024 per inbound; duplicate UUIDs rejected (ADR-0048) |
| Hysteria2 inbound credentials | 1024 per inbound; duplicate IDs rejected; IDs ASCII and case-insensitive (ADR-0049) |
| TUIC full-cone direct replies | only authenticated associations; 128 associations and 128 destinations per association; routed outbounds keep source filtering |
| TUIC/Hysteria2 stream ceiling | four-connection pool; 64 sessions per connection, least-loaded (ADR-0046) |
| XHTTP XMUX unbounded growth | explicit 16-connection and 256-session caps; packet-up POSTs migrate to a bounded migration pool and the fallback path keeps the request budget soft (ADR-0047, ADR-0055) |
| Hysteria2 HTTP/3 dependency and handoff | h3/h3-quinn adapter is isolated; a handoff test proves the QUIC connection survives auth |
| Hysteria2 Brutal approximation | ACK-delay-compensated 1×–2× BDP window, ackRate loss compensation, and BBR fallback; `quinn`'s pacer shape remains approximate (ADR-0050) |
| Hysteria2 Salamander obfuscation | obfuscation only, not encryption; PSK 4–1024 bytes; 1464/1472 MTU split; P3-10 single-segment; P3-20 bounded batching (ADR-0051) |
| Hysteria2 Brutal endpoint-wide rate | one rate handle per QUIC endpoint (ADR-0046); an inbound shares the most recent positive client rate; per-connection server rates need a new transport API |
| Hysteria2 masquerade fingerprinting | static string, injected file/proxy provider, or 404; embedder owns SSRF and file policy (ADR-0052) |
| gRPC trailer and half-close mismatch | h2 loopback tests; missing `grpc-status` accepted; reference interop records the observed close behavior |
| gRPC multi-mode framing | `MultiHunk` batches buffers inside one logical session; no stream IDs or second multiplexer; Xray 26.11.9 interop (ADR-0053) |
| DNS dependency churn and MSRV | `hickory-resolver` 0.26.4 is pinned and feature-gated; ADR-0030 records the MSRV bump and review |
| External audit | accepted risk for the 0.x line; revisit before a production-readiness claim or an embedder requirement |

Open questions:

- Whether a second runtime is required by an actual embedder (revisit ADR-0017
  only with a named embedder and a budget).
- Whether to publish crates individually or only `marmo` when the project
  declares API stability.
- Whether `quinn` will expose a controller-provided pacing rate; if it does,
  ADR-0050 can be superseded with the reference 2× BDP window and an exact
  pacer.

## 21. Decision index

Current decisions are ADR-0017 through ADR-0058. Historical decisions from the
initial implementation are ADR-0001 through ADR-0016 and remain in
[`docs/decisions/`](decisions/README.md); their bodies are unchanged.

| ADR | Topic | Status |
| --- | --- | --- |
| [0017](decisions/0017-language-and-runtime.md) | Language, runtime, and interface model | Accepted |
| [0018](decisions/0018-dependencies-and-crypto.md) | Dependencies and crypto backend | Accepted |
| [0019](decisions/0019-workspace-and-packaging.md) | Workspace layout and packaging | Accepted |
| [0020](decisions/0020-license.md) | License change | Accepted |
| [0021](decisions/0021-websocket-backend.md) | WebSocket backend and permessage-deflate | Accepted; amended |
| [0022](decisions/0022-vless-http2-method.md) | VLESS HTTP/2 transport method | Accepted |
| [0023](decisions/0023-tls-credentials-inline.md) | TLS credentials as inline configuration | Accepted |
| [0024](decisions/0024-drop-testkit.md) | Drop the unused testkit crate | Accepted |
| [0025](decisions/0025-vmess-aead.md) | VMess AEAD, UDP, and Mux.Cool | Accepted |
| [0026](decisions/0026-vless-mux.md) | VLESS inbound Mux.Cool | Accepted |
| [0027](decisions/0027-client-mux.md) | Client-side Mux.Cool outbound | Accepted; config superseded by ADR-0044 |
| [0028](decisions/0028-rule-sets.md) | Injected rule sets | Accepted |
| [0029](decisions/0029-process-identity.md) | Process identity injection | Accepted |
| [0030](decisions/0030-dns-resolver.md) | DNS cache and DoH/DoT resolver | Accepted |
| [0031](decisions/0031-root-http2-multiplexing.md) | Root-level HTTP/2 multiplexing and pooling | Accepted |
| [0032](decisions/0032-validated-config-api.md) | Validated configuration and runtime limits | Accepted |
| [0033](decisions/0033-datagram-boundary.md) | Datagram boundary for UDP outbounds | Accepted |
| [0034](decisions/0034-http1-single-request-policy.md) | HTTP/1 single-request forwarding policy | Accepted |
| [0035](decisions/0035-quic-endpoint-boundary.md) | QUIC endpoint boundary and `quinn` adapter | Accepted |
| [0036](decisions/0036-tuic-v5.md) | TUIC v5 inbound and outbound | Accepted |
| [0037](decisions/0037-hysteria2.md) | Hysteria2 inbound and outbound | Accepted |
| [0038](decisions/0038-grpc-transport.md) | gRPC transport over HTTP/2 | Accepted |
| [0039](decisions/0039-xhttp-stream-one.md) | XHTTP stream-one transport over HTTP/2 | Accepted |
| [0040](decisions/0040-xhttp-h3.md) | XHTTP stream-one over HTTP/3 | Accepted |
| [0041](decisions/0041-xhttp-stream-up.md) | XHTTP stream-up over HTTP/2 and HTTP/3 | Accepted |
| [0042](decisions/0042-xhttp-packet-up.md) | XHTTP packet-up over HTTP/2 and HTTP/3 | Accepted |
| [0043](decisions/0043-unified-mux.md) | Connection and session model for multiplexing | Accepted |
| [0044](decisions/0044-mux-config.md) | Mux and UDP configuration | Accepted |
| [0045](decisions/0045-schema-versioning.md) | Schema revision policy | Accepted |
| [0046](decisions/0046-quic-pooling.md) | QUIC connection pooling | Accepted |
| [0047](decisions/0047-xhttp-xmux.md) | XHTTP XMUX connection reuse | Accepted |
| [0048](decisions/0048-tuic-multi-user.md) | TUIC v5 multi-user inbound | Accepted |
| [0049](decisions/0049-hysteria2-multi-user.md) | Hysteria2 multi-user authentication | Accepted |
| [0050](decisions/0050-hysteria2-brutal-parity.md) | Hysteria2 Brutal pacing parity within `quinn` 0.11 | Accepted |
| [0051](decisions/0051-hysteria2-salamander.md) | Hysteria2 Salamander obfuscation | Accepted |
| [0052](decisions/0052-hysteria2-masquerade-provider.md) | Hysteria2 injected masquerade provider | Accepted |
| [0053](decisions/0053-grpc-multi-mode.md) | gRPC multi-mode framing (`TunMulti`) | Accepted |
| [0054](decisions/0054-xhttp-auto.md) | XHTTP `auto` mode and server dispatch | Accepted |
| [0055](decisions/0055-xhttp-packet-migration.md) | XHTTP packet-up POST migration | Accepted |
| [0056](decisions/0056-module-concept-paths.md) | Module concept paths and facades | Accepted |
| [0057](decisions/0057-capability-features.md) | Capability features for optional transports | Accepted |
| [0058](decisions/0058-graceful-stream-completion.md) | Graceful stream completion and connection retirement | Accepted |
| [0059](decisions/0059-resource-limits-baseline.md) | Resource limits baseline and accounting | Accepted; amended (2026-12-15) |
