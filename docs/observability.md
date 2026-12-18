# Observability

- Status: Accepted with [ADR-0060](decisions/0060-observability-tracing-metric-events.md)
  (2026-12-19).
- Scope: tracing directory, metric scenario catalog, redaction rules, feature
  model, and embedder integration for `marmo` and `marmo-transport`.
- Related: [architecture.md](architecture.md) §17,
  [security/audit.md](security/audit.md),
  [security/limits.md](security/limits.md).

## 1. Principles

`marmo` is an embeddable library. It produces diagnostics and metrics; the
embedder owns the subscriber, filters, formatting, sampling, aggregation,
export, and process lifecycle.

Two output surfaces are kept separate:

| Surface | Purpose | Cadence | Consumer |
| --- | --- | --- | --- |
| `tracing` spans/events | Diagnose one connection, session, or operation | Boundary events and spans, never per packet | Embedder's `tracing` subscriber |
| `MetricsSnapshot` / `MetricsSink` | Aggregate traffic, admission, pool, health, and failure counts | Once per connection/session transition or close | Pull snapshot or embedder sink |

Rules:

- The library never installs a `tracing` subscriber, changes global log
  levels, opens log files, or chooses an exporter.
- `MetricsSink` is not a tracing mirror. Do not emit every span/event through
  the sink; do not emit a tracing event only to drive a counter.
- Errors returned as `BuildError`, `BindError`, `ServeError`, or protocol
  errors remain the API contract. Tracing does not replace them; the library
  does not duplicate a returned error as an `error!` event.
- Observability must not change protocol behavior, limits, admission, or
  error values. The data path must not allocate or block for observability.
- Secrets and unbounded input-derived values never reach either surface.
  See §6.

## 2. Feature model

`tracing` is an optional, default-enabled Cargo feature in both `marmo` and
`marmo-transport`:

```toml
# marmo-transport/Cargo.toml
[dependencies]
tracing = { version = "0.1", optional = true, default-features = false, features = ["std"] }

[features]
default = ["tls", "ws", "http2", "quic", "http3", "tracing"]
tracing = ["dep:tracing"]

# marmo/Cargo.toml
[features]
default = ["tls", "ws", "http2", "quic", "http3", "tracing"]
tracing = ["dep:tracing", "marmo-transport/tracing"]
```

- The feature is named `tracing`, not `log`. It does not enable the `log`
  crate or the `tracing/log` bridge.
- `default-features = false` on the `tracing` dependency matches `h2`, `quinn`,
  and `hickory` and avoids `tracing-attributes`; instrumentation uses explicit
  spans/events rather than `#[instrument]` on argument lists.
- `marmo --no-default-features` does not enable `marmo-transport/tracing`.
  Enabling `--no-default-features --features tracing` enables instrumentation
  in both crates.
- Disabling the feature removes marmo's own instrumentation. It does not remove
  transitive `tracing` from enabled capabilities (`http2`, `quic`, `dns`), nor
  suppress upstream `h2`/`quinn`/`hickory` events. Those events have their own
  targets and are not part of this directory.
- `marmo-proto` and `marmo-net` have no `tracing` dependency. They perform no
  I/O and return typed errors.
- The `tracing` feature does not gate metrics. `MetricsSnapshot`,
  `MetricsSink`, and the `marmo_transport::observe` port are
  available when `tracing` is disabled.

Implementation uses an internal no-op facade in each crate. Business code does
not scatter `#[cfg(feature = "tracing")]`; field expressions are not evaluated
when the feature is off, and the disabled path must compile warning-free under
`clippy -D warnings`. Public types do not expose `tracing` types.

## 3. Embedder setup

The library does not depend on `tracing-subscriber`. An embedder that wants
text or JSON output supplies its own subscriber, for example:

```rust
// Embedder code; not part of marmo.
tracing_subscriber::fmt()
    .with_env_filter(
        tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| "info,marmo=debug,marmo_transport=debug".into()),
    )
    .json()
    .init();
```

Filtering suggestions:

- `marmo=debug,marmo_transport=debug` for connection and pool diagnosis;
- `marmo::routing=trace,marmo_transport::pool=debug` for targeted debugging;
- keep `warn` in production unless investigating; high-volume rejections are
  aggregated in metrics and emitted at `debug`/`trace`.

An embedder using only metrics can implement `MetricsSink` and/or poll
`Instance::metrics()` without adding a tracing subscriber.

## 4. Tracing directory

Targets, span names, and field names are a documented contract even before API
stability is declared. All field names are `snake_case`; classification
fields are closed enums or short static names, not formatted error strings.

### 4.1 Targets and spans

| Target | Events / spans | Fields | Notes |
| --- | --- | --- | --- |
| `marmo::instance` | `phase` events: `build`, `bind`, `ready`, `drain`, `stop` | `phase`, `reason` (`optional`), `inbound_count`, `outbound_count` | `info`; no config dump or endpoints beyond already-returned bind results |
| `marmo::inbound` | bind/accept/reject events | `inbound`, `network`, `error_kind` or `reason` | bind failures are also returned as `BindError` |
| `marmo::connection` | connection span and close event | `inbound`, `protocol`, `network`, `outcome`, `duration_ms`, `client_to_remote`, `remote_to_client` (when applicable) | one span per accepted connection; bytes/duration recorded at close |
| `marmo::routing` | route decision | `rule` (`optional`), `outbound`, `decision` (`rule`/`final`/`fallback`) | `debug`/`trace`; no destination host or IP |
| `marmo::outbound` | dial/pool/selection events | `outbound`, `protocol`, `attempt`, `outcome`, `error_kind`, pool counts where available | no destination address |
| `marmo::selector` | health probe and transition events | `selector`, `outbound`, `healthy`, `latency_ms`, `ok`, `reason` on transition | transitions at `warn` if actionable; probe details at `debug` |
| `marmo::session` | carrier/session lifecycle | `inbound`/`outbound` where applicable, `carrier`, `kind`, `outcome`, `reason` | one event per accepted/rejected/closed session, not per frame |
| `marmo::dns` | lookup result | `tier` (`system`/`inline`/`fallback`), `cache_hit`, `fallback`, `outcome`, `duration_ms` | never the query name or resolved address |
| `marmo_transport::pool` | pool/session lifecycle | `carrier`, `kind`, `reason`, `outcome`, `connections_active`, `sessions_active` | no inbound/outbound tag; inherited from parent span |
| `marmo_transport::xhttp` | session, reorder, migration | `carrier` (`xhttp`), `kind`, `reason`, `outcome` | drops/expiry/migration/fallback |
| `marmo_transport::relay` | relay finish/timeout | `outcome`, `error_kind`, byte counters | once per relay lifetime |
| `marmo_transport::{h2,h3,quic,tls,ws}` | adapter/handshake boundary | `carrier`, `outcome`, `error_kind` | boundary outcomes only; upstream internals stay upstream |

### 4.2 Spans and correlation

`marmo` creates spans with configured tags (for example inbound or outbound
tags) and wraps transport future calls with `.instrument(span)`. Transport
events use `tracing`'s normal current-span propagation, so they inherit the
parent span without adding tag fields to `marmo-transport` public options.
Background transport tasks capture the current span when spawned and
instrument the spawned task.

Do not hold unbounded collections of spans or carry spans as long-lived owned
state per packet. Do not enter a span across an `.await` boundary without
`Instrument`; do not use `Span::enter()` around asynchronous code.

### 4.3 Levels and volume

| Level | Use |
| --- | --- |
| `info` | instance build/bind summary, ready, shutdown request, drain completion |
| `warn` | admission/budget rejection, handshake/relay timeout, task panic, sustained health failure, listener failure |
| `debug` | connection/session outcome, dial attempt result, route outcome, DNS cache/fallback, health probe details |
| `trace` | fine-grained candidate/rule evaluation; no payload or packet events |

High-volume rejections are counted in metrics and emitted as `debug`/`trace`
events. Never emit per-packet, per-frame, or per-chunk tracing events. The
library does not sample or rate-limit; that is the subscriber's responsibility.

### 4.4 Domain behavior

- **Instance lifecycle**: one event per phase. `build` and `bind` failures are
  returned to the caller; the library does not duplicate them as `error!`.
  Drain/stop events report why serving ended.
- **Connections**: accepted/rejected/closed outcome with duration and byte
  counts recorded at close. A rejected connection carries `RejectReason`;
  malformed input is classified, not formatted into a field.
- **Routing**: record the matched rule tag/index when present, the selected
  outbound tag, and whether the result was a rule, final, or fallback. Do not
  record destination hostnames or addresses.
- **Outbound and selector**: each dial attempt gets a closed failure
  classification and duration; selector health emits a state transition only
  when health changes, not for every probe unless `debug` is enabled.
- **Sessions and pools**: record carrier/session open, reject, close, reuse,
  retirement, and migration boundary events. Internal pool counters are
  exposed through metrics when needed; per-frame detail is not.
- **DNS**: record tier, cache hit, fallback, outcome, and duration. Query names,
  resolver addresses, and response records are forbidden.

## 5. Metrics contract

### 5.1 Surfaces

- **`MetricsSnapshot`** is a cheap, global, `Copy` point-in-time view of
  counters. It stays map-free; per-node dimensions do not move into it.
- **`MetricsSink`** receives structured `MetricEvent` values synchronously.
  Core atomic counters update first, then the installed sink is called once
  for the event. The sink is optional; atomics work without it.
- `MetricsSink::record` is called on the connection path and must not block,
  panic, or re-enter the instance. Embedders that need buffering own a bounded
  queue or batching layer.
- Per-node and per-rule dimensions come from event fields (configured tags),
  not from `MetricsSnapshot`. Any future pull-style per-node status API is a
  separate decision.

### 5.2 Metric scenarios

Metric events exist only for these operator questions:

| Scenario | Answers | Key dimensions / fields |
| --- | --- | --- |
| Traffic and admission | How many connections/sessions are accepted, active, closed, or rejected? | inbound/outbound tag, network, protocol, `RejectReason` |
| Traffic volume | How much data moved in each direction? | inbound/outbound tag, `client_to_remote`, `remote_to_client` at session close |
| Routing and selection | Which outbound was chosen and why? How often did dialing fail? | rule tag (`optional`), outbound tag, decision/fallback, `OutboundFailureReason` |
| Pools and carriers | Are pools saturated, reused, retiring, or rejecting? | carrier, kind, pool/session counts, reason/outcome |
| XHTTP and queues | Are packets dropped, sessions expiring, or migrations falling back? | inbound tag, carrier, `DropReason`/migration outcome |
| Health and DNS | Is an outbound healthy? How are DNS tiers behaving? | selector/outbound tag, `ok`, latency, DNS tier/cache/fallback/outcome |
| Lifecycle anomalies | Are timeouts, panics, or listener failures increasing? | scope/tag, classified kind/reason |

Metric event non-goals: per-packet/per-frame events, candidate-by-candidate
diagnostic traces, raw error strings, lifecycle text messages, payloads,
addresses/domain names/query names, credentials, UUIDs, SNI, user IDs, and
per-peer or per-destination labels.

### 5.3 Event shape

`MetricEvent` is redesigned directly for `0.0.x` (no compatibility shims),
remains `#[non_exhaustive]`, and uses borrowed configuration tags so it stays
allocation-free and `Copy` where possible. Classification enums live in
`marmo::metrics` and are `#[non_exhaustive]`:

```rust
pub enum RejectReason {
    MaxConnections,
    SessionBudget,
    SessionMemoryBudget,
    HandshakeTimeout,
    AuthenticationFailed,
    MalformedRequest,
    UnsupportedFeature,
    Shutdown,
}

pub enum DropReason {
    Oversize,
    BufferBudget,
    SessionCap,
    NoSession,
    SendFailed,
    DecodeError,
}

pub enum OutboundFailureReason {
    DialTimeout,
    ConnectFailed,
    TlsFailed,
    ProtocolError,
    PoolBudget,
    HealthUnavailable,
}

pub enum CloseOutcome {
    Normal,
    Eof,
    Cancelled,
    Timeout,
    ProtocolError,
    IoError,
    InternalFailure,
}

#[non_exhaustive]
pub enum MetricEvent<'a> {
    ConnectionAccepted {
        inbound: &'a str,
        network: Network,
        protocol: ProtocolKind,
    },
    ConnectionRejected {
        inbound: &'a str,
        network: Network,
        protocol: ProtocolKind,
        reason: RejectReason,
    },
    ConnectionClosed {
        inbound: &'a str,
        outbound: Option<&'a str>,
        network: Network,
        protocol: ProtocolKind,
        outcome: CloseOutcome,
        duration: Duration,
    },
    BytesRelayed {
        inbound: &'a str,
        outbound: &'a str,
        client_to_remote: u64,
        remote_to_client: u64,
    },
    RouteDecision {
        rule: Option<&'a str>,
        outbound: &'a str,
        decision: RouteDecision,
    },
    DroppedDatagram {
        inbound: &'a str,
        reason: DropReason,
    },
    OutboundDialFailed {
        outbound: &'a str,
        protocol: ProtocolKind,
        reason: OutboundFailureReason,
    },
    OutboundSelected {
        selector: &'a str,
        outbound: &'a str,
    },
    HealthProbe {
        selector: Option<&'a str>,
        outbound: &'a str,
        latency: Duration,
        ok: bool,
    },
    HealthStateChanged {
        selector: &'a str,
        outbound: &'a str,
        healthy: bool,
    },
    HandshakeTimeout {
        inbound: &'a str,
        network: Network,
        protocol: ProtocolKind,
    },
    RelayTimeout {
        inbound: &'a str,
        outbound: Option<&'a str>,
        network: Network,
    },
    SessionAccepted {
        inbound: Option<&'a str>,
        outbound: Option<&'a str>,
        carrier: Carrier,
        kind: SessionKind,
    },
    SessionRejected {
        inbound: Option<&'a str>,
        outbound: Option<&'a str>,
        carrier: Carrier,
        kind: SessionKind,
        reason: RejectReason,
    },
    SessionClosed {
        inbound: Option<&'a str>,
        outbound: Option<&'a str>,
        carrier: Carrier,
        kind: SessionKind,
        outcome: CloseOutcome,
        duration: Duration,
    },
    DnsFallback {
        tier: DnsTier,
    },
    DnsFailure {
        tier: DnsTier,
        reason: DnsFailureReason,
    },
    TaskPanicked {
        scope: TaskScope,
    },
    // Additional pool/transport aggregate variants map from
    // marmo_transport::observe without exposing transport types.
    ..
}
```

Exact enum and variant names are recorded here; the required semantic fields are normative:
applicable tags, network/protocol/carrier/kind, closed outcome/reason, and
duration where a span of work finishes. Existing protocol-specific counters
(H2/H3/TUIC/Hysteria2/XHTTP) are either represented by `Session*`/pool events
with `carrier`/`kind` or remain as global `MetricsSnapshot` counters, not both
as duplicate sink events.

### 5.4 Snapshot additions

`MetricsSnapshot` keeps the existing global counters and adds global totals
for the new operator scenarios, for example:

- route decisions and route fallbacks;
- dropped datagrams;
- outbound dial failures;
- health state changes;
- pool connection retirements/replacements (from transport observation).

Per-reason, per-inbound, per-outbound, and per-rule breakdowns are delivered
through `MetricsSink` events; snapshot remains bounded and `Copy`. A future
`InstanceStatus`/health pull API is out of scope for ADR-0060.

### 5.5 Transport observation port

Transport-internal aggregate events cannot all be reconstructed at the `marmo`
boundary. The public port in `marmo_transport::observe` (wired into XHTTP
session tables for expiry/drop observations; pool/session lifecycle events are
emitted directly by `marmo`):

```rust
// marmo_transport::observe
pub trait TransportObserver: Send + Sync {
    fn record(&self, event: &TransportEvent<'_>);
}

#[non_exhaustive]
pub enum TransportEvent<'a> {
    PoolConnectionOpened { carrier: Carrier },
    PoolConnectionClosed { carrier: Carrier, outcome: CloseOutcome },
    PoolConnectionRetired { carrier: Carrier, reason: RetireReason },
    SessionCreated { carrier: Carrier, kind: SessionKind },
    SessionReused { carrier: Carrier, kind: SessionKind },
    SessionRejected { carrier: Carrier, kind: SessionKind, reason: RejectReason },
    XhttpDrop { reason: DropReason },
    XhttpExpired { kind: SessionKind },
    XhttpMigration { outcome: MigrationOutcome },
    RelayFinished { outcome: CloseOutcome, client_to_remote: u64, remote_to_client: u64 },
    BudgetDenied { kind: BudgetKind },
    Other { marker: &'a str },
    ..
}
```

The port:

- carries no inbound/outbound tag and no `marmo` metrics types;
  `marmo-transport` remains independent of `marmo`;
- is wired by `marmo` with an adapter that attaches configured tags and maps
  each event to the corresponding `MetricEvent`, core atomics, and optional
  `MetricsSink`; `XhttpSessionTable`, `XhttpPacketTable`, and `XhttpAutoTable`
  expose `with_observer(...)` and emit expiry/drop events when installed;
- is not gated by the `tracing` feature and does not depend on tracing;
- has a no-op path for direct `marmo-transport` users that do not install an
  observer;
- follows the same non-blocking/non-panicking contract as `MetricsSink` and
  must not be used for per-frame/per-packet events;
- is a public `marmo_transport` path documented with ADR-0056.

## 6. Security, privacy, and cardinality

Allowed fields:

- configuration-defined tags: `inbound`, `outbound`, `selector`, `rule`;
- closed enums/classifications: network, protocol, carrier, kind, outcome,
  reason, error kind, DNS tier/budget kind;
- booleans, counts, durations, latency, byte counters, and bounded pool/session
  sizes.

Forbidden fields:

- payloads, raw traffic bytes, or arbitrary user input text;
- passwords, PSKs, tokens, UUIDs, private keys, `SecretString` values, or
  `Debug`/`Display` output of credential-bearing types;
- SNI, TLS certificate contents, DNS query names, resolved addresses, raw
  destination host/IP, peer address, or user identity;
- authenticated user IDs, credential-table keys, session IDs, or trace IDs
  derived from untrusted input;
- raw configuration documents or values;
- full `Debug`/`Display` of errors or arbitrary error strings. Use the closed
  `error_kind`/`reason` vocabulary.

Tags are public metadata. Documentation for configuration tags must state that
they are emitted through tracing and metrics and must not contain secrets.
Metric and span cardinality is bounded by the set of configured inbounds,
outbounds, selectors, and rules (config is bounded by its existing 4 MiB
limit); no label or field may be derived from peer traffic. The library does
not add metric queues; embedder sinks/exporters own any buffering bounds.
Observability adds no new runtime limit to the ledger in
[security/limits.md](security/limits.md), and must not change existing limit
enforcement or counts.

Credentials and auth failure causes are classified only as
`AuthenticationFailed` or an equivalent closed reason; the specific credential,
user ID, UUID, or password is never emitted. Tests must assert this for every
authentication path and DNS path.

## 7. Compatibility and documentation policy

- `MetricEvent` and its replacement enums are a breaking API change for 0.0.x.
  No old variants or compatibility aliases are kept; in-tree callers, tests,
  examples, and docs update together.
- The tracing directory and metric event semantics in this document are
  reviewed contract for instruments and field names even though semver
  stability is not promised before the stability milestone.
- Any change to targets, fields, reasons, levels, or metric scenarios updates
  this document and the changelog in the same change.
- ADR-0060 acceptance updates `docs/architecture.md` §17,
  `docs/roadmap.md` P5-4, `docs/security/audit.md`, feature tables for
  `marmo` and `marmo-transport`, ADR-0008/ADR-0035/ADR-0056/ADR-0057 notes,
  and the ADR index.

## 8. Tests and acceptance checks

- Feature matrix: default and `--all-features` with tracing on;
  `--no-default-features` with tracing off for both `marmo` and
  `marmo-transport`; and single-capability checks
  `--no-default-features --features tracing` in both crates.
- `cargo fmt --all --check`, `cargo clippy --workspace --all-targets
  -- -D warnings` in default/minimal/all-feature configurations, and docs with
  `RUSTDOCFLAGS="-D warnings"` in minimal/all-feature configurations.
- Scoped-subscriber capture tests (using `tracing-subscriber` as a
  dev-dependency only) assert required target/span fields, parent-span
  correlation across `marmo` to `marmo-transport`, and absence of secrets,
  UUIDs, SNI, query names, addresses, and payload markers.
- `MetricsSink` tests assert event fields and snapshot counter consistency;
  transport observer tests assert mapping from emitted transport events to
  tagged metric events and snapshot counters. Run metrics with tracing
  disabled to prove the surfaces are independent.
- Disabled-tracing builds must not evaluate field expressions, allocate, or
  carry unused-code warnings; enabled tracing must not emit per-packet events
  or hold unbounded spans.
- Update the redaction test matrix whenever a new protocol, authentication
  path, or field is added.
