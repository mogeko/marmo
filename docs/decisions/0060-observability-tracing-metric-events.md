# ADR-0060: Observability: tracing feature and metric event contract

- Status: Accepted (2026-12-19)
- Date: 2026-12-15
- Deciders: @mogeko
- Related: ADR-0008, ADR-0015, ADR-0018, ADR-0030, ADR-0035, ADR-0041,
  ADR-0056, ADR-0057, ADR-0059

## Context

`marmo` is an embeddable library. Today an embedder can read aggregate counters
from `MetricsSnapshot` and optionally receive `MetricEvent` values through
`MetricsSink`, but most operational questions cannot be answered:

- Connection, rejection, timeout, byte, and pool events do not carry the
  inbound or outbound tag, network, protocol, reason, outcome, or duration.
  A sink can see that a connection was rejected, not which listener rejected
  it or why.
- Route decisions, dropped datagrams, outbound dial failures, selector health
  state changes, and per-node health are not observable. `MetricsSnapshot`
  only has global totals; there is no safe dimension for per-node data.
- There are no structured logs or tracing spans. Per-connection failures that
  are intentionally swallowed after classification leave no trace.
- Upstream dependencies already use the `tracing` facade:
  - `h2` has an unconditional non-optional `tracing` dependency.
  - `quinn` and `quinn-proto` have unconditional non-optional `tracing`
    dependencies; `quinn` enables `quinn-udp/tracing` explicitly. `marmo`
    disables `quinn` default features, so the `quinn` `log` feature
    (`tracing/log`) is not enabled.
  - `hickory-resolver`, `hickory-net`, and `hickory-proto` have unconditional
    non-optional `tracing` dependencies, but are only present with the
    non-default `dns` feature.
  They emit events through the facade and never install a subscriber. Their
  `tracing-subscriber` dependencies are dev-dependencies only.
- The default `marmo` feature set (`http2`, `quic`) already brings in
  `tracing` transitively. `--no-default-features` currently does not.

The library must improve observability without violating existing boundaries:

- The library never installs a subscriber or owns global log configuration;
  the embedder owns filtering, formatting, sampling, and export (ADR-0008,
  architecture §17).
- Errors returned as values remain the API contract. Tracing does not become
  a side channel that replaces or duplicates returned errors.
- No payloads, credentials, UUIDs, keys, SNI, DNS query names, or user
  identities may appear in metrics or tracing fields. Metrics and tracing
  must not change protocol behavior.
- The data path must not allocate, block, or take new unbounded state for
  observability.
- The library is pre-stability and has not promised API stability (ADR-0045,
  ADR-0056). There is no need to preserve the current `MetricEvent` shape or
  add compatibility shims.

## Decision (recommended)

Treat `tracing` diagnostics and `MetricsSink` metrics as separate output
surfaces with different contracts, instruments, and rates. Adopt a `tracing`
facade behind an optional, default-enabled `tracing` Cargo feature in both
`marmo` and `marmo-transport`, route all library instrumentation through an
internal no-op-capable facade, and redesign `MetricEvent` with bounded
structured context for operator scenarios. Document the tracing directory and
the metric scenario catalog separately in `docs/observability.md`; they are
part of the reviewed contract even though semver stability is not yet promised.

### D0. Observability boundaries and separate surfaces

- The library is a producer only. It does not initialize or install a
  `tracing` subscriber, set a global maximum level, write files, or choose an
  exporter. No Prometheus or OpenTelemetry dependency enters the core.
- `tracing` is a diagnostic supplement, not an error-reporting replacement.
  `build`, `bind`, and `serve` errors remain the returned error values; the
  library does not emit duplicate `error!` events for errors the caller
  receives. Per-connection failures classified and discarded internally are
  the primary tracing targets.
- `tracing` and `MetricsSink` are not two views of the same stream. Tracing
  carries complete boundary and internal diagnostic context for a single
  flow, including events that are expensive or meaningless to aggregate.
  `MetricsSink` carries only low-cardinality, aggregation-ready events that
  answer an operator question and map cleanly to counters, gauges, or
  histograms. Do not mirror tracing events one-for-one through the sink, and
  do not emit tracing events solely to implement a counter.
- Per-packet or per-byte tracing is forbidden; byte counts and durations are
  recorded at connection or session closure. Metrics use the same cadence:
  relay bytes and session durations are recorded once per session, not per
  chunk.
- No event or span field may contain payloads, credentials, passwords, PSKs,
  UUIDs, private keys, SNI, DNS query names, authenticated user identities, raw
  config values, or `Debug`/`Display` output of secret-bearing types. Raw peer
  and destination addresses, domain names, and SNI are excluded by default.
- Allowed fields are configuration-defined tags (`inbound`, `outbound`,
  `selector`, `rule`), closed enum classifications (`network`, `protocol`,
  `kind`, `reason`, `outcome`, `error_kind`), booleans, counts, durations, and
  bounded pool/session sizes. Tags are public metadata; the configuration
  documentation must tell embedders not to put secrets in tag strings.
- Cardinality is bounded by the configuration (inbounds, outbounds, selectors,
  and rules), not by peer traffic. No metric label or span field is derived
  from a destination host, destination IP, DNS name, user ID, session ID, or
  any other attacker-controlled unbounded value. Metrics use the same
  redaction policy as tracing.

### D1. Optional default-enabled `tracing` feature

In both `marmo` and `marmo-transport`:

```toml
[dependencies]
tracing = { version = "0.1", optional = true, default-features = false, features = ["std"] }

[features]
default = [/* existing capabilities */, "tracing"]
tracing = ["dep:tracing"]
```

`marmo` forwards the feature to the transport crate:

```toml
[features]
tracing = ["dep:tracing", "marmo-transport/tracing"]
```

- The feature is named `tracing`, not `log`. A `log` feature would be
  ambiguous with the `log` crate and with `tracing/log`/`quinn/log` log
  bridging. The `tracing` feature enables marmo's own instrumentation in both
  crates; it does not enable `tracing/log` or add the `log` crate.
- `default-features = false, features = ["std"]` matches `h2`, `quinn`, and
  `hickory`; it avoids pulling `tracing-attributes` solely for the `#[instrument]`
  attribute macro. Instrumentation uses explicit spans/events rather than
  attribute macros that could capture whole argument lists.
- `tracing` is optional, not unconditional. Enabling it must not alter
  protocol behavior, limits, errors, or metric snapshots. Disabling it removes
  marmo's own instrumented code; it does not remove transitive `tracing`
  from enabled capabilities such as `http2`, `quic`, and `dns`, nor suppress
  events emitted by those upstream crates.
- The feature is enabled by default so a default embedder gets instrumented
  binaries without extra configuration. Embedders using
  `default-features = false` must add `tracing` to receive marmo and
  `marmo-transport` events. `marmo` depends on `marmo-transport` with
  `default-features = false`, so `marmo --no-default-features` compiles both
  crates without marmo's tracing dependency.
- `marmo-transport` gets direct tracing instrumentation because pools, XHTTP
  state tables, buffer budgets, relay, and transport adapters make decisions
  that `marmo` cannot see or reconstruct from returned errors. `marmo-proto`
  and `marmo-net` remain without a `tracing` dependency: they perform no I/O
  and return typed errors. Instrumentation in `marmo` is at the instance
  lifecycle, inbound/outbound, routing, session, and DNS boundaries;
  instrumentation in `marmo-transport` is at pool, session, XHTTP, relay, and
  transport-adapter boundaries.
- Upstream `h2`, `quinn`, and `hickory` events remain their own diagnostics and
  are not part of the marmo target directory or metric contract.

### D2. Internal no-op facade

Add an internal `observability` concept in `marmo` and an equivalent internal
module in `marmo-transport`, with no public path and no public types. Each
imports `tracing` only when the `tracing` feature is enabled and imports no
marmo concept in the transport crate. In `marmo`, concrete concepts
(`instance`, `inbound`, `outbound`, `connection`, `wire`, `routing`, `session`,
`dns`, and `runtime` where needed) may import the internal facade. This is an
amendment to the concept tree and dependency edges in ADR-0056; `config`,
`provider`, `marmo-proto`, and `marmo-net` stay unchanged.

Each facade provides macros and small wrapper types with two compile-time
implementations:

- enabled: delegate fields, events, and spans to `tracing`;
- disabled: expand to no code, do not evaluate field expressions, do not
  allocate, and do not create spans or future wrappers.

Callers must not scatter `#[cfg(feature = "tracing")]` through business logic.
The disabled path must be warning-free under `clippy -D warnings` and must not
leave unused imports or variables. Asynchronous instrumentation uses the
facade's `Instrumented` wrapper so the disabled path returns the unmodified
future. The public API exposes no `tracing` types.

Parent/child context crosses the crate boundary through `tracing`'s normal
current-span propagation: `marmo` creates spans carrying inbound/outbound tags
and wraps transport calls with `.instrument()`. Transport events record
`carrier`, `kind`, `reason`, `outcome`, counts, and durations; they inherit the
parent span where the call is instrumented. Background transport tasks capture
the current span when spawned and instrument the spawned future, so pool and
reaper events retain correlation without adding tag fields to transport public
options. A `tracing` span must never be used as an owned value in a way that
keeps an unbounded number of spans alive.

### D3. Stable span and event directory

Create `docs/observability.md` with the normative target names, span names,
field names, value ranges, levels, and redaction rules. At minimum:

| Target | Events / span | Required fields |
| --- | --- | --- |
| `marmo::instance` | lifecycle events | `phase` (`build`/`bind`/`serve`/`ready`/`drain`/`stop`), `reason` |
| `marmo::inbound` | bind/accept/reject | `inbound`, `network`, `error_kind` or `reason` |
| `marmo::connection` | per-connection span and close event | `inbound`, `protocol`, `network`, `outcome`, `duration_ms`, byte counters where available |
| `marmo::routing` | route decision | `rule` (optional), `outbound`, `decision` (`rule`/`final`/`fallback`) |
| `marmo::outbound` | dial, pool, selection | `outbound`, `protocol`, `attempt`, `outcome`, `error_kind` |
| `marmo::selector` | health probe and transition | `selector`, `outbound`, `healthy`, `latency_ms`, `ok`, reason on transition |
| `marmo::session` | carrier/session lifecycle | `carrier`, `kind`, `outbound`/`inbound` where applicable, `outcome`, `reason` |
| `marmo::dns` | lookup result | `tier`, `cache_hit`, `fallback`, `outcome`, `duration_ms`; never the query name |
| `marmo_transport::pool` | pool/session lifecycle | `carrier`, `kind`, `reason`, `outcome`, pool/session counts |
| `marmo_transport::xhttp` | session, reorder, migration | `carrier`, `kind`, `reason`, `outcome` |
| `marmo_transport::relay` | relay finish/timeout | `outcome`, `error_kind`, byte counters |
| `marmo_transport::{h2,h3,quic,tls,ws}` | adapter/handshake boundary | `carrier`, `outcome`, `error_kind` |

Level conventions:

- `info`: instance start, bind summary, ready, shutdown request, drain
  completion.
- `warn`: admission or budget rejection, handshake/relay timeout, task panic,
  sustained health failure, listener failure.
- `debug`: connection/session outcome, per-attempt dial result, route outcome,
  DNS cache/fallback, health probe details.
- `trace`: fine-grained candidate or rule evaluation; no payload or packet
  events.

High-volume rejections use aggregate counters plus `debug`/`trace` events so
untrusted traffic cannot force unbounded `info`/`warn` volume. The library does
not sample or rate-limit; filtering is owned by the embedder's subscriber.
Span fields are recorded once at the relevant boundary, not updated per
packet. Errors are represented by closed classification fields, not formatted
error strings.

### D4. Scenario-based `MetricsSink` contract

Redesign `MetricEvent` directly for `0.0.x`: no old variants are retained and
no aliases or conversion shims are added. `MetricEvent` remains
`#[non_exhaustive]`, keeps borrowed configuration tags, and remains `Copy`/
allocation-free where its fields allow it.

Define the metric set from operator scenarios, not from the tracing event
directory. Each metric event must answer at least one of:

1. **Traffic and admission**: accepted/active/closed connections and sessions
   by inbound tag, network, and protocol; rejected admissions by inbound and
   closed reason.
2. **Traffic volume**: bytes relayed per inbound/outbound pair, recorded at
   session close, not per chunk.
3. **Routing and outbound selection**: rule/final/fallback decisions and
   per-outbound dial failures or selection changes.
4. **Pool and carrier health**: pooled connection opened/active/closed/retired,
   session reused/created/rejected, pool budget rejections, and carrier
   rejection by kind/reason.
5. **XHTTP and bounded queues**: reorder drops, unpaired-session expiry,
   migration attempts and fallback, and budget denials by reason.
6. **Health and DNS**: probe latency/success, health state transitions, DNS
   queries/cache/fallback/failure by tier, and DNS latency.
7. **Lifecycle anomalies**: handshake/relay timeouts, task panics, and
   listener/transport failures by classified reason.

Explicit non-goals for `MetricsSink`:

- no one-for-one mirror of tracing spans/events;
- no per-packet, per-frame, or per-chunk events;
- no diagnostic-only detail such as individual candidate ordering inside a
  selector or protocol frame fields;
- no raw error strings, addresses, domain names, query names, credentials,
  UUIDs, SNI, or per-peer/per-destination labels;
- no lifecycle log messages as metric events; lifecycle state is exposed by
  tracing and, if needed later, by a separate status query.

Transport-internal aggregate metrics cannot all be reconstructed at the marmo
boundary. Add a small public `marmo_transport::observe` port solely for the
scenario categories above:

- `TransportObserver` (or equivalent, `Send + Sync`) receives bounded
  `TransportEvent` values with borrowed/closed fields: pool connection
  opened/closed/retired, session reused/created/rejected with reason, XHTTP
  drop/expiry/migration/fallback reason, relay outcome, and buffer/session
  budget denial kind.
- The port carries no inbound/outbound tag and no marmo metrics types;
  `marmo-transport` remains independent of `marmo`. `marmo` installs an
  adapter during wiring that adds configured tags and maps each transport
  event to the corresponding `MetricEvent`, core atomics, and optional
  `MetricsSink`.
- The port is not gated by the `tracing` feature: disabling tracing must not
  disable metrics. Absence of an observer is a no-op for direct
  `marmo-transport` users. Observer calls obey the same non-blocking,
  non-panicking contract as `MetricsSink`.
- The port does not carry per-frame or tracing-only events. Adding
  `marmo_transport::observe` requires updating the public path list in
  ADR-0056 on acceptance.

The public `marmo::metrics` module gains closed, `#[non_exhaustive]` enums for
the classification fields:

- `RejectReason`: connection/session admission and memory budgets, handshake
  timeout, authentication, malformed input, unsupported feature, shutdown;
- `DropReason`: oversize, buffer budget, session cap, no session, send
  failure, decode error;
- `OutboundFailureReason`: dial timeout, connect failure, TLS failure,
  protocol error, pool budget, health unavailable;
- `CloseOutcome`/`FailureKind`: normal, EOF, cancelled, timeout, protocol
  error, I/O error, and internal failure classifications.

Every connection, stream, association, and pooled-connection event carries
the applicable configuration tag(s), network/protocol/kind, and a closed
reason/outcome. `BytesRelayed` carries `inbound` and `outbound` tags and is
emitted once per relayed session or on closure of a long-lived session, not
per chunk. Add events and global counters for:

- route decisions (`RouteDecision`/per-rule results through the sink, plus
  global decision/fallback counters);
- dropped datagrams with `DropReason` and inbound tag;
- outbound dial failures and selection with outbound/selector tags;
- per-node health probe failures and health state transitions;
- session/carrier rejections with the same reason taxonomy.

`MetricsSnapshot` stays a cheap global `Copy` view; it does not grow
per-inbound/per-outbound maps. Per-node dimensions are delivered through
`MetricsSink` events and, if a pull view is later required, through a separate
status query rather than by making the snapshot unbounded. `MetricsSink`
remains synchronous and must not block or panic; core atomics do not depend on
a sink being installed. A sink receives each event once after core counters
are updated.

The event directory, field meanings, and breaking-change record belong in
`docs/observability.md` and the changelog. Existing in-tree consumers, tests,
examples, and docs are updated in the same change; no deprecated variants are
kept.

### D5. Documentation, tests, and feature matrix

- Add `docs/observability.md` with the event/span catalog, field policies,
  forbidden fields, cardinality rules, level conventions, embedder subscriber
  example, and sink/exporter examples. The library still never installs a
  subscriber.
- Update `docs/architecture.md` §17, `docs/roadmap.md` P5-4,
  `docs/security/audit.md`, the `marmo` and `marmo-transport` feature tables,
  and related ADR notes on acceptance. This ADR amends ADR-0008's historical
  logger clause, ADR-0035's "no direct tracing dependency" clause,
  ADR-0056's module edges and public paths (`marmo_transport::observe`), and
  ADR-0057's feature lists; their original text is not rewritten.
- Capture tracing in tests with a scoped subscriber from
  `tracing-subscriber` as a dev-dependency only. Assert required fields and
  assert that secrets, UUIDs, SNI, query names, and payload markers never
  appear. Add tests for parent-span correlation across `marmo` and
  `marmo-transport` and for `MetricsSink`/observer mapping of transport
  aggregate events.
- Run both feature states: default and `--all-features` with tracing enabled;
  `--no-default-features` with tracing disabled; and single-capability checks
  `--no-default-features --features tracing` for both `marmo` and
  `marmo-transport`. Add tracing to the CI single-feature compile loop and
  keep clippy/doc clean for both states. Also verify metric events and the
  transport observer still compile and work when `tracing` is disabled.
- Verify the disabled path adds no per-connection work beyond the compile-time
  elimination, and the enabled path emits only boundary events, not
  per-packet allocations.

## Alternatives

1. **Make `tracing` an unconditional dependency.** Simpler, with no cfg
   branches and no instrumentation drift. It would add `tracing` to
   `--no-default-features` builds and conflicts with the repository's
   capability-feature discipline (ADR-0057), so the optional default-on feature
   is preferred.
2. **Name the feature `log`.** Short, but ambiguous with the `log` crate and
   with `tracing/log` and `quinn/log`, which mean log bridging rather than
   enabling tracing. Rejected.
3. **Make `tracing` optional and default off.** Preserves the smallest
   dependency graph, but default embedders would silently receive no
   observability and would have to discover an extra feature. Rejected;
   default-on improves the out-of-box experience without imposing the
   dependency on `--no-default-features`.
4. **Add a metrics backend (Prometheus/OpenTelemetry) or a subscriber to the
   core.** Couples the library to an exporter, conflicts with ADR-0018's
   dependency policy and architecture §17, and takes control of process-global
   state from the embedder. Rejected.
5. **Keep the existing `MetricEvent` shape and append variants.** Faster in
   the short term, but leaves unlabelled events, forces sinks to guess
   attribution, and mixes old and new reason models. ADR-0056 already
   forbids compatibility shims; direct redesign is preferred.
6. **Emit tracing events per packet or per byte.** Provides maximal detail
   but can allocate and overwhelm subscribers on the data path, and creates a
   log-flooding vector. Rejected; use aggregate counters and boundary events.
7. **Mirror every tracing event into `MetricsSink`.** Gives one apparent
   pipeline but mixes diagnostic detail with aggregation, increases
   cardinality and sink cost, and makes metric stability depend on trace
   formatting. Rejected; metrics are designed from operator scenarios.
8. **Keep `MetricsSink` strictly at the `marmo` boundary and let transport
   internals go only to tracing.** Simpler layering, but loses aggregate
   counts for pool pressure, XHTTP drops/migrations, and budget denials that
   never surface as a single marmo event, and cannot be fixed by subtracting
   counters. Rejected; a small `marmo_transport::observe` port is preferred
   over either a full event mirror or an unobservable gap.

## Consequences

Positive:

- Embedders get structured, redacted per-connection diagnostics and a
  registry/sink event model with usable labels for aggregation. The default
  build has observability without extra configuration.
- The library remains a producer: subscriber, filtering, format, sampling, and
  export stay with the embedder. No backend dependency enters the core.
- `--no-default-features` can omit marmo's own tracing instrumentation, and
  the compile-time no-op facade keeps feature-on and feature-off business code
  identical.
- The event/span directory gives tests and embedders a concrete contract
  before API stability is promised.

Negative:

- The `MetricEvent` and `MetricsSnapshot` changes are a breaking public API
  change for any embedder using a sink; all in-tree consumers must move at
  once and no compatibility layer is provided.
- The `tracing` feature adds a second compile configuration in both crates
  and requires CI coverage for both states; cfg mistakes can hide warnings or
  alter behavior if the facade is bypassed.
- Transitive `tracing` dependencies from `h2`, `quinn`, and `hickory` remain
  even when marmo's feature is disabled, so "feature off" does not mean "no
  tracing in the process."
- More events and per-connection spans increase code size and subscriber work
  when enabled; embedder filters and sampling are required to control volume,
  and the library accepts the cost of the boundary instrumentation.
- The new `marmo_transport::observe` port adds a small public API surface to
  `marmo-transport` that must be documented, versioned with the crate, and
  tested for no-op behavior and non-blocking observer contracts. It is
  intentionally narrower than the tracing surface and must not grow into a
  general event bus.

Follow-up work and tests:

- Acceptance requires the ADR-0056 dependency-edge and public-path amendment,
  the new `docs/observability.md`, feature-matrix checks, scoped-subscriber
  redaction tests, observer mapping tests, and updated docs/changelog.
  `InstanceStatus`/node-health pull APIs, if needed, require a separate
  decision.
- Validate no-secret output for every protocol auth path and DNS path, and
  verify tracing-disabled builds produce no tracing dependency from marmo's
  own crate and no warnings under clippy.

## Approval

- [x] Accept the recommendation.
- [ ] Choose an alternative: ...
