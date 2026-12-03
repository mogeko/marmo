# Decoder fuzz targets

`cargo-fuzz` targets for the `marmo-proto` decoders. Nightly only; the library
stays on stable.

```sh
cargo +nightly fuzz run ss2022_tcp -- -runs=20000 -max_len=4096
cargo +nightly fuzz run ss2022_tcp_auth -- -runs=20000 -max_len=4096
cargo +nightly fuzz run ss2022_udp -- -runs=20000 -max_len=4096
cargo +nightly fuzz run ss2022_udp_auth -- -runs=20000 -max_len=4096
cargo +nightly fuzz run socks5 -- -runs=20000 -max_len=4096
cargo +nightly fuzz run sniff -- -runs=20000 -max_len=8192
cargo +nightly fuzz run trojan -- -runs=20000 -max_len=4096
cargo +nightly fuzz run vless -- -runs=20000 -max_len=4096
cargo +nightly fuzz run vmess -- -runs=20000 -max_len=4096
cargo +nightly fuzz run vmess_auth -- -runs=20000 -max_len=4096
cargo +nightly fuzz run mux -- -runs=20000 -max_len=4096
cargo +nightly fuzz run http -- -runs=20000 -max_len=8192
```

Long runs use the same targets with wall-clock limits, e.g.
`cargo +nightly fuzz run ss2022_tcp -- -max_total_time=300 -max_len=8192`.

The crate is outside the root workspace so `cargo test --workspace` and the
MSRV job never require nightly. CI runs a bounded smoke pass on PRs that change
a codec or the fuzz crate; long runs are manual (`workflow_dispatch` or local)
because a `schedule` would only run from the repository default branch.

## Targets

| Target | Decoders |
| --- | --- |
| `http` | request head, absolute-form target, CONNECT response head |
| `ss2022_tcp` | raw client request (whole and fixed/variable), server response, length/payload chunks |
| `ss2022_tcp_auth` | authenticated request/response frames with arbitrary variable headers and chunk plaintext |
| `ss2022_udp` | raw UDP packet in both directions, packet-id replay window |
| `ss2022_udp_auth` | authenticated UDP body with arbitrary address/padding/payload plaintext |
| `socks5` | greeting, request, UDP datagram |
| `sniff` | TLS ClientHello SNI, HTTP Host, HTTP/2 preface and HEADERS HPACK |
| `trojan` | authentication prefix, request headers, UDP frame headers |
| `vless` | request headers, response header, UoT length, address parsing |
| `vmess` | raw AEAD request/response headers, chunks, Mux.Cool metadata |
| `vmess_auth` | valid authenticated request/response headers and chunk bodies over arbitrary payloads |
| `mux` | New/Keep/End/KeepAlive metadata and frame headers |

The SS2022 targets take the first byte as the method selector (bit 0: 0 =
`2022-blake3-aes-128-gcm`, 1 = `2022-blake3-aes-256-gcm`); the rest is the wire
input.

## Corpus

`corpus/<target>/` contains synthetic seeds:

- encoder-produced greetings, requests, responses, chunks, UDP packets, and
  Mux.Cool metadata with fixed keys and timestamps;
- spec-derived fixtures shared with `crates/marmo-proto/tests/fixtures/`.

Per-target provenance is recorded in [`corpus/README.md`](corpus/README.md).
None is a capture of real traffic. libFuzzer writes newly minimised inputs into
the corpus directory during a run; do not commit those.
