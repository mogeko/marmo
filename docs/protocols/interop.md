# Differential interop records

This file records local differential checks: the same protocol path is run
against a reference implementation and against marmo, in both directions where
the reference supports it. It is evidence for P2-13, not a CI job.

Rules:

- Only self-hosted references on loopback are used. No live third-party
  servers.
- Reference binaries, their config files, and certificates are not committed.
  The ignored harnesses live in `crates/marmo/tests/interop/`; they write
  temporary configs and clean them up on exit.
- Reference projects may be GPL/AGPL/MPL. Only their published wire behavior
  was exercised; no code, patch, or fixture is copied (ADR-0009).
- A missing direction or transport is a gap, not an implied pass.
- Records below were collected during Phase 2 development (2026-11-19 through
  2026-11-24) unless a different date is noted.

## In-tree harnesses

These tests are `#[ignore]`d by default and never run in CI. Each harness names
the binary it needs; set `MARMO_XRAY_BIN`, `MARMO_SING_BOX_BIN`,
`MARMO_HYSTERIA_BIN`, `MARMO_SSSERVER_BIN`, or `MARMO_SSLOCAL_BIN` to override
the program name. Set `MARMO_INTEROP_LOG=1` to forward reference output.

| ID | Protocol | Reference | Harness | Status |
| --- | --- | --- | --- | --- |
| INT-1 | TUIC v5 | sing-box | `tests/interop/tuic.rs` | Done |
| INT-2 | Hysteria2 | Hysteria | `tests/interop/hysteria2.rs` | Done |
| INT-3 | Shadowsocks 2022 | shadowsocks-rust | `tests/interop/shadowsocks.rs` | Done |
| INT-4 | Trojan | Xray-core | `tests/interop/trojan.rs` | Done |
| INT-5 | HTTP/1, SOCKS5 | curl | `tests/interop/curl.rs` | Done |
| INT-6 | Trojan | trojan-gfw | `tests/interop/trojan_gfw.rs` | Done |
| INT-7 | VLESS HTTP/2 | V2Ray 5.53 | `tests/interop/v2ray.rs` | Done |
| INT-8 | XHTTP stream-one | Xray-core | `tests/interop/vless.rs` | Done |
| INT-9 | XHTTP H3 stream-one | Xray-core | `tests/interop/vless.rs` | Done |
| INT-10 | XHTTP stream-up (H2/H3) | Xray-core | `tests/interop/vless.rs` | Done |
| INT-11 | XHTTP packet-up (H2/H3) | Xray-core | `tests/interop/vless.rs` | Done |
| INT-12 | XHTTP XMUX (H2/H3) | Xray-core | `tests/interop/vless.rs` | Done |

These are maintenance items for already-implemented protocols. They are not
roadmap gate items and never run in CI.

```sh
# All ignored interop tests.
cargo test -p marmo --test interop -- --ignored --nocapture

# One reference family; use the module filter.
cargo test -p marmo --test interop tuic:: -- --ignored --nocapture
cargo test -p marmo --test interop hysteria2:: -- --ignored --nocapture
cargo test -p marmo --test interop shadowsocks:: -- --ignored --nocapture
cargo test -p marmo --test interop trojan:: -- --ignored --nocapture
cargo test -p marmo --test interop trojan_gfw:: -- --ignored --nocapture
cargo test -p marmo --test interop curl:: -- --ignored --nocapture
cargo test -p marmo --test interop v2ray:: -- --ignored --nocapture
cargo test -p marmo --test interop vless:: -- --ignored --nocapture
cargo test -p marmo --test interop vmess:: -- --ignored --nocapture
```

Harness reruns on 2026-12-11 used Hysteria 2.14.0 for Hysteria2 multi-user,
Brutal/CC-RX parity, and Salamander obfuscation.
Harness reruns on 2026-12-10 used sing-box 1.14.7 for TUIC multi-user.
Harness reruns on 2026-12-05 used sing-box 1.14.7, Hysteria 2.14.0,
shadowsocks-rust 1.25.0, Xray-core 26.11.9, curl 8.7.1, V2Ray 5.53.0, and
trojan-gfw 1.16.0 on macOS arm64 (trojan-gfw under Rosetta 2). TCP and UDP
passed in both directions for TUIC (native and quic modes, plus a fragmented
datagram), Hysteria2 (plus a fragmented datagram), Shadowsocks 2022, Trojan
(Xray and trojan-gfw), VLESS HTTP/2, and XHTTP
`stream-one`/`stream-up`/`packet-up` over H2 and H3; curl passed forward,
CONNECT, and SOCKS5 CONNECT.

## Summary

| Protocol | Reference | Version | Directions checked | Transport / mode | TCP | UDP | Mux | Result |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| HTTP/1 | curl | 8.7.1 | client -> marmo | forward proxy | yes | — | — | pass |
| HTTP/1 | curl | 8.7.1 | client -> marmo | CONNECT proxy | yes | — | — | pass |
| SOCKS5 | curl | 8.7.1 | client -> marmo | CONNECT | yes | — | — | pass |
| SOCKS5 | loopback tests | — | client -> marmo | UDP ASSOCIATE | — | yes | — | pass |
| Shadowsocks 2022 | shadowsocks-rust | 1.25.0 | both | TCP, UDP | yes | yes | — | pass |
| Trojan | Xray-core | 26.11.9 | both | TLS | yes | yes | — | pass |
| Trojan | trojan-gfw | 1.16.0 | both | TLS | yes | yes | — | pass |
| VLESS | Xray-core | 26.11.9 | both | TLS, TCP/UDP/XUDP/Mux | yes | yes | yes | pass |
| VLESS | Xray-core | 26.11.9 | both | TLS + XHTTP `stream-one` | yes | yes | no | pass |
| VLESS | Xray-core | 26.11.9 | both | TLS + XHTTP H3 `stream-one` | yes | yes | no | pass |
| VLESS | Xray-core | 26.11.9 | both | TLS + XHTTP `stream-up` H2/H3 | yes | yes | no | pass |
| VLESS | Xray-core | 26.11.9 | both | TLS + XHTTP `packet-up` H2/H3 | yes | yes | no | pass |
| VMess | Xray-core | 26.11.9 | both | TLS + XHTTP `stream-one` | yes | — | no | pass |
| VMess | Xray-core | 26.11.9 | both | TLS + XHTTP H3 `stream-one` | yes | — | no | pass |
| VMess | Xray-core | 26.11.9 | both | TLS + XHTTP `stream-up` H2/H3 | yes | — | no | pass |
| VMess | Xray-core | 26.11.9 | both | TLS + XHTTP `packet-up` H2/H3 | yes | — | no | pass |
| VLESS | Xray-core | 26.11.9 | both | TLS + WebSocket | yes | yes | opt-in | pass |
| VLESS | V2Ray | 5.53 | both | HTTP/2 `PUT` | yes | yes | opt-in | pass |
| VMess | Xray-core | 26.11.9 | both | TCP, TLS + WebSocket | yes | yes | yes | pass |
| Mux.Cool | Xray-core | 26.11.9 | both | carried by VLESS and VMess | yes | yes | yes | pass |
| TUIC v5 | sing-box | 1.14.7 | both | QUIC + TLS, native/quic UDP, multi-user | yes | yes | outbound pool | pass |
| Hysteria2 | Hysteria | 2.14.0 | both | HTTP/3 auth, QUIC datagrams, multi-user, Brutal/CC-RX, Salamander | yes | yes | outbound pool | pass |

## HTTP/1 and SOCKS5

These are RFC-conformance checks rather than third-party proxy interop:

- Local HTTP server: Python `http.server` on loopback.
- Local reference client: curl 8.7.1 (macOS, LibreSSL build).
- `curl -x http://127.0.0.1:<http-port> http://127.0.0.1:<echo-port>/`:
  forward request passed through the marmo HTTP inbound.
- `curl -p -x http://127.0.0.1:<http-port> http://127.0.0.1:<echo-port>/`:
  proxied CONNECT passed.
- `curl --socks5-hostname 127.0.0.1:<socks-port> http://127.0.0.1:<echo-port>/`:
  SOCKS5 CONNECT passed.
- SOCKS5 UDP ASSOCIATE has no curl path in this build; it is covered by the
  loopback integration tests listed in [`socks5.md`](socks5.md).

Checked 2026-11-24.

## Shadowsocks 2022

Local self-hosted `shadowsocks-rust` 1.25.0:

- reference client -> marmo Shadowsocks inbound: TCP and UDP passed;
- marmo outbound -> reference server: TCP and UDP passed;
- both directions used the same 2022-blake3 AES-128-GCM method.

The ignored harness is `crates/marmo/tests/interop/shadowsocks.rs`. The
protocol notes and limits are in [`shadowsocks.md`](shadowsocks.md).

## Trojan

Local self-hosted references:

- Xray-core 26.11.9: SOCKS client -> marmo Trojan inbound over TLS -> direct
  TCP/UDP passed; marmo SOCKS client -> Xray Trojan server over TLS -> direct
  TCP/UDP passed. The Xray client pinned the local self-signed ECDSA P-256
  certificate with `pinnedPeerCertSha256`; the Xray server needed `finalRules`
  to allow loopback targets.
- trojan-gfw 1.16.0 (macOS x86_64 under Rosetta 2): TCP and UDP passed in both
  directions. The reference client used an empty ALPN list and `verify: false`;
  the server used TLS 1.3 and `cipher_tls13: TLS_AES_128_GCM_SHA256`.
- The trojan-gfw client sends UDP ASSOCIATE to `0.0.0.0:0`; marmo routes the
  first datagram, so the association works.

Details and known TLS caveats are in [`trojan.md`](trojan.md).

## VLESS

- Xray-core 26.11.9:
  - Xray client with mux enabled -> marmo VLESS inbound: TCP and UDP passed over
    TLS with a pinned test certificate;
  - marmo VLESS outbound with `mux.mode = "protocol"` -> Xray VLESS inbound: TCP and UDP
    passed;
  - TCP and UDP/XUDP passed in both directions over TLS, WebSocket, and HTTP/2.
- V2Ray 5.53: HTTP/2 `PUT` client and server paths passed. V2Ray requires the
  configured `:authority` to match exactly, so `transport.host` must match the
  reference's host.
- Xray 26.11 and later removed HTTP/2 in favour of XHTTP; V2Ray 5.53 and Xray
  1.8-era builds remain the HTTP/2 references.

Details are in [`vless.md`](vless.md).

## VMess

- Xray-core 26.11.9, both directions:
  - marmo outbound -> Xray: TCP and WebSocket, with and without `mux.mode = "protocol"`;
  - Xray -> marmo inbound: TCP and UDP, with mux disabled and enabled.
- The mux-enabled client exercised XUDP session `0`.
- AES-128-GCM and ChaCha20-Poly1305 body ciphers were exercised by the local
  loopback suite; reference interop used the default AES-128-GCM path.

Details are in [`vmess.md`](vmess.md).

## TUIC v5

Checked 2026-11-29 against a self-hosted sing-box 1.14.6 on macOS arm64,
using the fixture ECDSA certificate over loopback and `insecure: true` on the
marmo client only:

- sing-box TUIC client -> marmo TUIC inbound: TCP passed, native UDP passed,
  `udp_relay_mode = "quic"` UDP passed.
- marmo TUIC outbound -> sing-box TUIC inbound: TCP passed, native UDP passed,
  quic-mode UDP passed.
- Matrix per direction and per TUIC UDP mode (`native`/`quic`): TCP ping,
  domain target (`localhost`), 128 KiB TCP payload, 8 concurrent TCP
  connections, small UDP, 4 concurrent UDP sessions, and a 3000-byte
  fragmented UDP payload. 28/28 TUIC checks passed across the four
  direction/mode combinations; 42/42 checks passed including Hysteria2.
- The test target was a loopback TCP echo server and a loopback UDP echo
  server; no public server or real credential was used.
- Checked 2026-12-07: `mux.mode = "auto"` with the four-connection pool
  relayed TCP and native UDP to the same sing-box TUIC inbound over one
  reused authenticated connection.
- Checked 2026-12-10 against sing-box 1.14.7 for multi-user credentials:
  - two sing-box clients, each configured with a different UUID and password,
    relayed TCP through one marmo TUIC inbound with a two-entry `users` table;
  - a marmo TUIC outbound using the second credential relayed TCP to a
    sing-box TUIC inbound with the same two-entry `users` table.
- The reference binary and its configuration were temporary and are not
  committed.

## Hysteria2

Checked 2026-12-01 against the official Hysteria 2.14.0 binary on macOS arm64,
using the fixture ECDSA certificate over loopback and `insecure: true` only on
the marmo client:

- Official Hysteria client -> marmo Hysteria2 inbound: HTTP/3 auth, TCP, UDP,
  and a 3000-byte fragmented UDP payload passed.
- marmo Hysteria2 outbound -> official Hysteria server: HTTP/3 auth, TCP, UDP,
  and a 3000-byte fragmented UDP payload passed.
- Matrix per direction: TCP ping, domain target (`localhost`), 128 KiB TCP
  payload, 8 concurrent TCP connections, small UDP, 4 concurrent UDP sessions,
  and a 3000-byte fragmented UDP payload. 14/14 Hysteria2 checks passed.
- The masquerade response was a static `hello` string; the auth credential was
  a temporary test password.
- Checked 2026-12-07: `mux.mode = "auto"` with the four-connection pool
  relayed TCP and UDP to the same Hysteria2 server over one reused
  authenticated connection.
- Checked 2026-12-11 for multi-user authentication:
  - two official Hysteria clients, configured with `alice:one` and `bob:two`,
    relayed TCP through one marmo Hysteria2 inbound with a two-entry `users`
    table;
  - a marmo Hysteria2 outbound using `bob:two` relayed TCP and UDP to an
    official Hysteria server with `auth.type: userpass` and the same two
    users.
- Checked 2026-12-11 for ADR-0050 Brutal and CC-RX parity:
  - marmo `congestion: brutal`, `up_bps = down_bps = 1 MB/s` to Hysteria
    2.14.0 (server response `0`) relayed TCP and UDP; both sides selected
    Brutal from the exchanged rates;
  - an official Hysteria client with `bandwidth.up/down = 8 mbps` to a marmo
    inbound with `congestion: brutal` relayed TCP and UDP; the server used the
    client's `Hysteria-CC-RX`, and the client used its own `up` rate;
  - a Hysteria server with `ignoreClientBandwidth: true` (response `auto`) to
    a marmo Brutal outbound relayed TCP; the marmo client selected the BBR
    fallback instead of a zero rate;
  - all 12 Hysteria2 interop tests passed, including the nine pre-existing
    BBR, multi-user, pool, and UDP cases.
- Checked 2026-12-11 for Salamander (ADR-0051):
  - an official Hysteria 2.14.0 server with `obfs.type: salamander` and a
    marmo Brutal-free outbound with the flat `obfs` object relayed TCP and UDP;
  - an official Hysteria client with Salamander connected to a marmo inbound
    with the matching `obfs` object and relayed TCP and UDP;
  - all 14 Hysteria2 interop tests passed, including the 12 pre-existing
    Brutal, BBR, multi-user, pool, and UDP cases and the two Salamander cases;
  - the obfuscated path stayed on single-datagram GSO/GRO, matching the
    reference wrapper.
- The reference binary and its configuration were temporary and are not
  committed.
- Half-close was not part of this SOCKS5 matrix: a reference-to-reference
  control (sing-box or Hysteria client to its own server) also closed the whole
  connection on the client FIN. Half-close is covered by the marmo loopback
  tests instead.

### Salamander throughput

Benchmarked 2026-12-11 on macOS arm64 over loopback with a 64 MiB TCP
download in a **release build**, four runs per path and the median of the last
three. Values are MiB/s; the plain and Salamander paths used the same topology.

| Path | Plain | Salamander | Salamander / plain |
| --- | ---: | ---: | ---: |
| marmo outbound -> marmo inbound | 194.6 | 159.6 | 82% |
| marmo outbound -> Hysteria 2.14.0 | 175.2 | 144.0 | 82% |
| Hysteria 2.14.0 client -> marmo inbound | 177.8 | 143.4 | 81% |
| Hysteria 2.14.0 -> Hysteria 2.14.0 | 144.9 | 124.2 | 86% |

P3-10 is roughly 18% below plain QUIC but **above** the Hysteria Salamander
reference on this platform (144.0 vs 124.2 MiB/s in the mixed direction). The
benchmark is the ignored `hysteria2::benchmark_salamander_throughput` test; it
is not a CI job and does not assert timing. A debug-build run of the same test
is not representative and was discarded.

The same benchmark was run in a Linux arm64 Docker container
(`rust:1-trixie`, Hysteria 2.14.0 linux-arm64), where `quinn-udp` enables GSO
and GRO:

| Path | Plain | Salamander | Salamander / plain |
| --- | ---: | ---: | ---: |
| marmo -> marmo | 724.0 | 444.9 | 61% |
| marmo -> Hysteria | 451.9 | 215.4 | 48% |
| Hysteria -> marmo | 424.9 | 333.5 | 78% |
| Hysteria -> Hysteria | 414.8 | 238.7 | 58% |

P3-20 (segmented sends plus buffered salts) raises marmo-to-marmo Salamander
from 327.4 to 444.9 MiB/s versus the P3-10 single-segment baseline (+36%), and
is about 86% faster than the Hysteria Salamander reference in the same
topology. P3-20 is closed with that measured improvement as its acceptance;
the former 95%-of-plain target was withdrawn because per-packet BLAKE2b is
mandatory and even the reference is only 58% of plain.

## gRPC

Checked 2026-12-02 against Xray 26.11.9 on macOS arm64, using the fixture ECDSA
certificate over loopback and `serviceName: "svc"`. Multi-mode was checked
again on 2026-12-13 with the same binary:

- Xray VLESS gRPC client -> marmo VLESS inbound: TCP relay passed.
- marmo VLESS gRPC outbound -> Xray server: TCP relay passed.
- Xray VMess gRPC client -> marmo VMess inbound: TCP relay passed.
- marmo VMess gRPC outbound -> Xray server: TCP relay passed.
- Gun mode uses `/Tun` + `Hunk`; `multi_mode` uses `/TunMulti` +
  `MultiHunk`. Xray multi-mode clients and servers passed in both directions
  for VLESS and VMess, including a Mux.Cool carrier over the multi stream
  (ADR-0053). `MultiHunk` batches several 8 KiB entries per gRPC message; it
  does not add stream IDs or connection multiplexing.
- Xray 26.11.9 logs the gRPC transport as deprecated, but it remains the
  available reference for this wire format.
- The tests are ignored by default:
  `cargo test -p marmo --test interop grpc -- --ignored --nocapture`
  runs both the VLESS and VMess gRPC cases.

## XHTTP

Checked 2026-12-03 against Xray 26.11.9 on macOS arm64, using the fixture
ECDSA certificate over loopback and `mode: "stream-one"` on the Xray client:

- Xray VLESS XHTTP client -> marmo VLESS inbound: TCP and XUDP passed.
- marmo VLESS XHTTP outbound -> Xray XHTTP server: TCP and XUDP passed.
- Xray VMess XHTTP client -> marmo VMess inbound: TCP passed.
- marmo VMess XHTTP outbound -> Xray XHTTP server: TCP passed.
- The Xray client sent `/xhttp/` after path normalization; the marmo server
  accepted it with the configured `/xhttp` path.
- Xray 26.11.9 sends a padded `Referer`; a request without `x_padding` is
  rejected by the marmo inbound.
- Only `stream-one` was exercised in this section; `auto`, stream-up, and
  packet-up have their own sections. XMUX is covered below.

The tests are ignored by default:
`cargo test -p marmo --test interop xhttp -- --ignored --nocapture`.

## XHTTP H3

Checked 2026-12-03 against Xray 26.11.9 on macOS arm64, using the fixture
ECDSA certificate over loopback and ALPN `h3`:

- Xray VLESS XHTTP H3 client -> marmo inbound: TCP and XUDP passed.
- marmo VLESS XHTTP H3 outbound -> Xray server: TCP and XUDP passed.
- Xray VMess XHTTP H3 client -> marmo inbound: TCP passed.
- marmo VMess XHTTP H3 outbound -> Xray server: TCP passed.
- The marmo inbound is UDP-only; the outbound uses the bounded H3 pool, with
  three connections by default.
- `stream-up` and `packet-up` have their own sections; XMUX is covered below.

The tests are ignored by default:
`cargo test -p marmo --test interop xhttp_h3 -- --ignored --nocapture`.

## XHTTP XMUX

Checked 2026-12-07 against Xray 26.11.9 on macOS arm64, using the fixture
ECDSA certificate over loopback and `transport.xmux` on the marmo outbound:

- marmo VLESS XHTTP H2 outbound -> Xray server with
  `maxConnections: 1`: eight concurrent TCP sessions passed and the snapshot
  reported exactly one XHTTP connection opened.
- marmo VLESS XHTTP H3 outbound -> Xray server with
  `maxConnections: 1`: eight concurrent TCP sessions passed and the snapshot
  reported exactly one XHTTP connection opened.
- The outbound defaults follow Xray: three connections, 600..900 requests,
  1800..3000 seconds, and 45/10-second H2/H3 keepalive. The local safety cap is
  16 connections and 256 sessions.
- The server does not consume XMUX; an inbound rejects the field. Packet-up
  mid-session POST migration is P3-19 and was not exercised.

The tests are ignored by default:
`cargo test -p marmo --test interop xmux -- --ignored --nocapture`.

## XHTTP packet-up migration

Checked 2026-12-13 against Xray 26.11.9 on macOS arm64, using the fixture
ECDSA certificate over loopback, `mode: "auto"`, a 3 MB payload, and
`xmux: { "maxConnections": 1, "hMaxRequestTimes": 2 }`:

- marmo VLESS XHTTP H2 outbound -> Xray server: the 3 MB echo passed and the
  snapshot reported at least two XHTTP connections opened. The GET stayed on
  the original connection and POSTs migrated after the request budget was
  exhausted.
- marmo VLESS XHTTP H3 outbound -> Xray server: the same test passed over QUIC.
- Xray VLESS XHTTP H2 client -> marmo inbound: passed. The Xray client migrated
  POSTs to a second physical connection; the marmo inbound paired them by
  session path.
- Xray VLESS XHTTP H3 client -> marmo inbound: the reference client failed.
  Xray 26.11.9 logs the exhausted migration client with `Running = 0` and
  `LeftRequests = 0`, closes its H3 transport, and the download ends with an
  early EOF. Marmo's inbound accepts migrated POSTs over H3 in the loopback
  suite, so this is recorded as a reference limitation, not a marmo server
  rejection.
- The migration connections are bounded by `maxConnections + maxMigrations`;
  the marmo loopback test also covers the fallback path when no migration slot
  is available.

The tests are ignored by default:
`cargo test -p marmo --test interop xhttp_packet_migration -- --ignored --nocapture`.

## XHTTP stream-up

Checked 2026-12-05 against Xray 26.11.9 on macOS arm64, using the fixture
ECDSA certificate over loopback and `mode: "stream-up"`:

- Xray VLESS XHTTP stream-up client -> marmo inbound: H2 and H3 TCP/XUDP
  passed.
- marmo VLESS XHTTP stream-up outbound -> Xray server: H2 and H3 TCP/XUDP
  passed.
- Xray VMess XHTTP stream-up client -> marmo inbound: H2 and H3 TCP passed.
- marmo VMess XHTTP stream-up outbound -> Xray server: H2 and H3 TCP passed.
- The marmo inbound bounds unfinished sessions, pairs POST/GET by path session
  ID, and writes POST keep-alive padding.
- `packet-up` is P3-16 and XMUX is covered below.

The tests are ignored by default:
`cargo test -p marmo --test interop stream_up -- --ignored --nocapture`.

## XHTTP packet-up

Checked 2026-12-05 against Xray 26.11.9 on macOS arm64, using the fixture
ECDSA certificate over loopback and `mode: "packet-up"`:

- Xray VLESS XHTTP packet-up client -> marmo inbound: H2 and H3 TCP/XUDP
  passed.
- marmo VLESS XHTTP packet-up outbound -> Xray server: H2 and H3 TCP/XUDP
  passed.
- Xray VMess XHTTP packet-up client -> marmo inbound: H2 and H3 TCP passed.
- marmo VMess XHTTP packet-up outbound -> Xray server: H2 and H3 TCP passed.
- The marmo server bounds POSTs to 1,000,000 bytes, reorders at most 30 posts
  and 8 MiB per session, and rejects duplicate sequences.
- `auto` has its own section; XMUX is covered above.

The tests are ignored by default:
`cargo test -p marmo --test interop packet_up -- --ignored --nocapture`.

## XHTTP auto

Checked 2026-12-13 against Xray 26.11.9 on macOS arm64, using the fixture
ECDSA certificate over loopback and `mode: "auto"` on both sides:

- Xray VLESS XHTTP auto client -> marmo inbound: H2 and H3 TCP/XUDP passed.
- marmo VLESS XHTTP auto outbound -> Xray server: H2 and H3 TCP/XUDP passed.
- Xray VMess XHTTP auto client -> marmo inbound: H2 and H3 TCP passed.
- marmo VMess XHTTP auto outbound -> Xray server: H2 and H3 TCP passed.
- Xray resolves auto to packet-up; the marmo inbound accepts stream-one,
  stream-up, and packet-up and keeps one upload kind per session.
- The inbound uses one bounded auto table per inbound (1024 sessions total),
  parks a download until the first upload claims the kind, and expires
  unpaired sessions after 30 seconds.

The tests are ignored by default:
`cargo test -p marmo --test interop xhttp_auto -- --ignored --nocapture`.

## Mux.Cool

Mux.Cool was checked through both carriers:

- Xray mux client -> marmo VLESS/VMess inbound: concurrent TCP and UDP sessions
  on one physical stream passed;
- marmo VLESS/VMess outbound with `mux.mode = "protocol"` -> Xray: TCP and UDP sessions
  passed, including the XUDP session-`0` path.

The shared codec is documented in [`vless.md`](vless.md) and
[`vmess.md`](vmess.md).

## Gaps

- No live third-party servers are used.
- HTTP/2 reference interop depends on V2Ray or older Xray builds.
- TUN is out of scope for this record. XHTTP `auto`, XMUX, and packet-up POST
  migration are covered above. Xray 26.11.9's H3 client closes migration
  connections, so the H3 client -> marmo inbound migration case is a reference
  limitation; marmo's H3 outbound and loopback server paths pass. The harness
  is not retried; marmo-side connection retirement and graceful close are
  covered by ADR-0058.
- gRPC reference interop covers gun and multi mode for VLESS and VMess.
- SOCKS5 half-close through reference clients is not a reliable interop
  signal; reference-to-reference control also loses the reply after a client
  FIN. The loopback suite covers the marmo half-close contract.
- Reference binaries are not part of CI; the committed fixtures provide the
  offline regression surface.
