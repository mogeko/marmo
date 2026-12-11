# ADR-0050: Hysteria2 Brutal pacing parity within `quinn` 0.11

- Status: Accepted (2026-12-11)
- Date: 2026-12-11
- Deciders: @mogeko
- Related: ADR-0009, ADR-0018, ADR-0033, ADR-0035, ADR-0037, ADR-0046,
  ADR-0049

## Context

P3-9 is the remaining Hysteria2 follow-up from ADR-0037. That ADR accepted a
bounded fixed-rate controller and recorded the gap against the reference
implementation. P3-9 must either match quic-go or record why the approximation
is sufficient.

### Reference behavior

The reference algorithm is pinned at Hysteria `app/v2.14.0`:

- [`core/internal/congestion/brutal/brutal.go`](https://github.com/HyNetworks/hysteria/blob/app/v2.14.0/core/internal/congestion/brutal/brutal.go):
  `cwnd = bps × SRTT × 2 / ackRate`, minimum one datagram, `10240` when
  `SRTT <= 0`; five one-second ack/loss slots, minimum 50 samples, ack-rate
  floor `0.8`; loss never shrinks the window.
- [`core/internal/congestion/common/pacer.go`](https://github.com/HyNetworks/hysteria/blob/app/v2.14.0/core/internal/congestion/common/pacer.go):
  independent token bucket at `bps / ackRate`; maximum burst
  `max(4 ms × rate, 10 × MTU)`; minimum pacing delay `1 ms`.

### `quinn` 0.11.19

`marmo-transport` uses `quinn` 0.11.12 and `quinn-proto` 0.11.19. In this
release:

- `Controller::window()` is both the congestion window and the input to
  `quinn`'s pacer. The pacer refills at `1.25 × window / SRTT`
  ([`connection/pacing.rs`](https://github.com/quinn-rs/quinn/blob/quinn-proto-0.11.19/quinn-proto/src/connection/pacing.rs)).
- There is no post-handshake controller replacement and no controller-provided
  pacing rate.
- `Connection::set_send_window` is a stream buffer limit, not a wire pacer; it
  does not cover retransmissions, ACK/control frames, or QUIC datagrams.
- `max_outgoing_bytes_per_second` exists on `main` but not in 0.11.19; it is a
  static per-connection value, so it cannot follow the post-auth
  `Hysteria-CC-RX` update on the server.

The current controller uses `window = rate × SRTT` and ignores loss
([`brutal.rs`](../../crates/marmo-transport/src/quic/brutal.rs)). Copying the
reference `2 × BDP` window is not viable: `quinn` would also double the pacer
rate.

### Publish constraint

`marmo` publishes four crates to crates.io. crates.io does not allow published
packages to depend on git or path sources. A `quinn-proto` fork with a
`Controller::pacing_rate()` hook compiles locally and passes the existing pacer
tests, but a downstream build resolves the official `quinn-proto`; the
published crate would not compile. Exact pacer parity therefore needs an
upstream `quinn` release, not a `[patch]`.

### Endpoint-wide rate

ADR-0046 records that Hysteria2 Brutal uses one rate handle per QUIC endpoint.
`marmo-transport` keeps that boundary in P3-9:

- an outbound pool shares one handle, which is correct because every physical
  connection dials the same server with the same client configuration;
- an inbound endpoint with several clients shares the most recently applied
  positive `Hysteria-CC-RX` value; a fresh endpoint starts at `0` and uses BBR.

Per-connection server rates would need a new transport API that associates a
rate handle with each accepted connection. That is outside P3-9 and would need
its own ADR. The server therefore never overwrites a positive endpoint rate
with `0`; a `0`-only client on a used endpoint inherits the endpoint's current
rate instead of forcing every connection to BBR.

### CC-RX semantics

The Hysteria protocol defines asymmetric values for `Hysteria-CC-RX`
([`PROTOCOL.md`](https://github.com/HyNetworks/hysteria/blob/app/v2.14.0/PROTOCOL.md#congestion-control)):

- client sends `0`: it does not know its receive rate; the server MUST use a
  congestion control algorithm;
- server responds `0`: no receive limit; the client MAY transmit at any rate;
- server responds `auto`: the client MUST use a congestion control algorithm.

ADR-0037 already requires a fallback for `0`/`auto`:

> If the client or server sends a bandwidth of `0`/`auto`, fall back to the
> configured BBR/CUBIC/NewReno controller instead of Brutal.

The current code does not implement that fallback:

- the inbound stores any parsed client value, including `0`, so a client `0`
  clamps the Brutal window to one MTU;
- the client stores a server `0` as its rate, so the window collapses;
- the client ignores `auto` (the `u64` parse fails) and keeps Brutal with its
  own `up_bps`;
- the client does not cap a positive server rate at its own `up_bps`;
- the inbound always answers `auto` even though it has no receive limit and
  keeps using the client's `CC-RX` as its send rate.

This is a protocol and ADR-0037 conformance gap, not a new feature. P3-9 is one
item: the controller and the CC-RX selection land together, with no separate
follow-up item.

### Evidence

A packet-level simulation (10 MB/s, RTT 100 ms, 1200-byte packets, 5% loss)
compares the choices:

| ACK delay | Brutal | current | ack-rate only | ACK-delay compensated |
| --- | --- | --- | --- | --- |
| 0 ms | 9.95 | 9.95 | 9.95 | 9.95 |
| 40 ms | 9.93 | 7.10 | 7.10 | 9.93 |
| 40 ms, 5% loss | 9.93 | 6.74 | 6.74 | 9.94 |

Ack-rate compensation fixes loss but not ACK delay. The reference `2 × BDP`
window without independent pacing doubles throughput (`19.9 MB/s`), so the
window multiplier alone is not usable.

## Decision (recommended)

Close P3-9 with a publishable approximation that matches the reference
throughput envelope, and fix the CC-RX selection in the same change.

### Controller

Replace `window = rate × SRTT` with an ACK-delay-aware BDP:

```text
effective_rtt = SRTT + min(estimated_ack_delay, SRTT)   // 1×–2× BDP
window        = rate × effective_rtt / ack_rate          // [2 × MTU, 1 GiB]
```

The `2 × MTU` floor is deliberate: `quinn` blocks when
`in_flight + bytes_to_send >= window`, so a one-MTU window blocks every
full-sized packet. The reference's one-datagram minimum assumes a `<=` check.
For a very small configured rate the floor can exceed the nominal BDP; that is
bounded by two MTUs per connection.

- `estimated_ack_delay` is an EWMA of `(now - sent) - rtt.get()` from
  `on_ack`, clamped to `min(SRTT, 1 s)`. `rtt.get()` is `quinn`'s adjusted
  SRTT; the difference estimates the peer's ACK delay plus jitter.
- `ack_rate` uses five one-second slots, fixed-size and allocation-free:
  acked packets from `on_ack`; lost packets from `ceil(lost_bytes / MTU)` in
  `on_congestion_event`; `lost_bytes == 0` (ECN) is ignored. Fewer than 50
  samples means `1.0`; the floor is `0.8`.
- Loss never shrinks the window; it raises `rate / ack_rate`, matching Brutal's
  compensation.
- `window` remains the input to `quinn`'s pacer. The pacer still runs at
  `1.25 × window / SRTT`; the window cap keeps the average at
  `rate / ack_rate`, and bursts stay bounded by `quinn`'s 2 ms capacity.

This matches the reference throughput envelope, not its token-bucket shape.
The remaining differences are recorded under Consequences.

### Fallback

`quinn` cannot swap controllers after the handshake. Wrap the Brutal state
with a BBR fallback:

- `rate == 0` uses BBR for `window`, callbacks, and `initial_window`;
- `rate > 0` uses Brutal;
- both receive the same events so the fallback is warm on a switch;
- `clone_box` preserves both states.

BBR is Hysteria's default configured controller. No new configuration field is
added.

### CC-RX selection

Client (`crates/marmo/src/outbound/hysteria2.rs`):

- the shared rate starts at the client's `bandwidth.up_bps` for pre-auth
  traffic;
- `auto` selects `0` (BBR fallback), per the protocol rule;
- missing or `0` uses the client's own `bandwidth.up_bps`; if that is also `0`,
  the selection is `0` for the BBR fallback;
- a positive server rate uses `min(server_rate, own_up_bps)` when the client
  has an uplink limit, otherwise the server rate;
- after auth, store and apply the selected rate even when it is `0`; otherwise
  an `auto` response would leave the pre-auth `up_bps` in the Brutal
  controller.

Server (`crates/marmo/src/inbound/hysteria2.rs`):

- a positive client `Hysteria-CC-RX` updates the endpoint-wide send rate;
- `0`, missing, or an invalid value does not overwrite an existing positive
  endpoint rate; a fresh endpoint (rate `0`) uses the BBR fallback;
- answer `Hysteria-CC-RX: 0` instead of `auto`, matching Hysteria's default
  `MaxRx = 0`; a client interprets `0` as "no server limit".

Invalid header values are treated like a missing value; they never panic and
never create a zero-sized window.

### Bounds

| Bound | Value |
| --- | --- |
| ack-rate slots | 5, fixed array |
| minimum samples | 50 |
| ack-rate floor | 0.8 |
| ACK-delay estimate | EWMA, ≤ `min(SRTT, 1 s)` |
| window multiplier | 1×–2× BDP |
| window floor | 2 × MTU |
| window ceiling | 1 GiB |
| rate conversion | clamp above `2^53` before `f64` |

No task, queue, cache, or allocation is added to the packet path. No config
schema change is needed.

## Alternatives

1. **Fork `quinn-proto` and add `Controller::pacing_rate()`.** Closest to
   byte-for-byte parity and a prototype works, but crates.io forbids git/path
   dependencies in published crates. Rejected for this release line; pursue
   upstream.
2. **Wait for `max_outgoing_bytes_per_second`.** Merged on `main`, not in
   0.11.19, static per connection, and unable to follow the post-auth
   `Hysteria-CC-RX` update on the server. Rejected for P3-9.
3. **Application-level token bucket over `quinn` streams.** Does not cover
   retransmissions, ACK/control frames, or datagrams; changes the
   `AsyncWrite`/`send_datagram` shape and adds backpressure complexity.
   Rejected.
4. **Copy the reference `2 × BDP` window without pacing control.** Doubles the
   sending rate because `quinn`'s pacer consumes the same window. Rejected.
5. **Add ackRate only, keep 1 BDP.** Under 40 ms ACK delay the simulation
   loses roughly 29% goodput against Brutal, which is not "sufficient".
   Rejected.
6. **Land the controller first and fix CC-RX later.** Leaves `0` and `auto`
   collapsing the window and violates ADR-0037 in the interval. P3-9 is one
   item; the controller and CC-RX selection land together. Rejected.
7. **Keep the inbound `auto` response and make the client fall back to BBR.**
   A marmo server has no receive limit, so `0` is the accurate value; `auto`
   would force BBR for client upload even when the client has a configured
   rate. Rejected.
8. **Expose `disable_loss_compensation` now.** Hysteria supports it, but it is
   not required by P3-9 and adds configuration surface. Deferred.

## Consequences

Positive:

- The controller remains publishable with a single dependency version.
- ACK-delay and loss behavior track the reference throughput within the
  measurement gate.
- `0`/`auto` no longer collapse the window to one MTU.
- The client stops overshooting a server rate above its own uplink.
- No fork, no new unsafe, no new build script, no new packet-path allocation,
  and no config schema change.

Negative:

- The pacer token-bucket shape and burst interval are not identical to
  quic-go; only the average rate and the 1×–2× BDP envelope are aligned.
- Lost packet counts are derived from `lost_bytes / MTU`; `quinn` does not
  expose the lost packet list.
- The ACK-delay estimate can be noisy on paths with queueing.
- The two-MTU window floor can exceed a very small configured rate; without it
  `quinn` blocks every full-sized packet on low-RTT paths.
- The QUIC endpoint has one rate handle (ADR-0046), so an inbound with several
  clients shares the most recent positive rate. Per-connection server rates
  need a new transport API and ADR.
- Exact pacer parity waits for an upstream `quinn` hook.
- Changing the inbound response from `auto` to `0` is wire-visible, though both
  values are valid.

Tests and observation:

- Ack-rate table: no loss, 20%, 50% floor, fewer than 50 samples, slot
  rollover, stale slots.
- Window table: no ACK delay → 1 BDP; ACK delay ≥ SRTT → 2 BDP; two-MTU
  floor (including a low-RTT sendability regression); rate 0 fallback; 1 GiB
  ceiling.
- ACK-delay EWMA step and jitter tests.
- Controller rate update from 0 to positive and back; `clone_box`.
- CC-RX selection table: `auto`, missing, `0`, positive below/above own,
  positive with own `0`, invalid value.
- Hysteria2 loopback with `congestion = "brutal"` and non-zero bandwidth;
  inbound answers `hysteria-cc-rx: 0`; an 8 KiB TCP transfer exercises the
  two-MTU floor on a low-RTT path; no zero-sized window after auth.
- Ignored Hysteria interop harness with bandwidth; record goodput and loss
  recovery in `docs/protocols/interop.md`.
- Bottleneck-queue or `tc netem` comparison (not CI): goodput ≥95% of the
  reference without loss and ACK delay ≤40 ms, ≥90% at 5% loss, no sustained
  2× overshoot.

Docs updated on acceptance: `docs/decisions/README.md`,
`docs/protocols/hysteria2.md`, `docs/architecture.md`,
`docs/security/audit.md`, `docs/roadmap.md`, `CHANGELOG.md`.

## Follow-up

- Track `quinn` for a dynamic controller pacing-rate hook. If released,
  follow up with a new ADR that replaces the ACK-delay-compensated window
  with the reference `2 × BDP` window and a `bps / ackRate` pacer.
- Expose `disable_loss_compensation` only with an embedder requirement.
- Revisit ACK-delay estimation if real-network measurements show queueing
  noise or under-utilization.

## Approval

- [x] Accept the recommendation (ACK-delay-compensated 1×–2× BDP window,
      ackRate loss compensation, BBR fallback, CC-RX selection, no fork).
- [ ] Accept only ackRate and keep the 1 BDP window; record the ACK-delay
      shortfall.
- [ ] Require exact pacer parity and accept a quinn fork or upstream wait.
- [ ] Reject this scope.
