# ADR-0052: Hysteria2 injected masquerade provider

- Status: Accepted (2026-12-12)
- Date: 2026-12-12
- Deciders: @mogeko
- Related: ADR-0028, ADR-0029, ADR-0030, ADR-0035, ADR-0037, ADR-0045,
  ADR-0051

## Context

P3-12 is the remaining Hysteria2 masquerade follow-up from ADR-0037. P3-4
shipped a bounded inline string plus a 404 default. Hysteria 2.14.0 also
supports, in
[`app/cmd/server.go`](https://github.com/HyNetworks/hysteria/blob/app/v2.14.0/app/cmd/server.go)
and [`extras/masq/server.go`](https://github.com/HyNetworks/hysteria/blob/app/v2.14.0/extras/masq/server.go):

- `file`: `http.FileServer(http.Dir(dir))`;
- `proxy`: a fixed `url` through `httputil.ReverseProxy` (HTTP, HTTPS, or a
  Unix socket), with `rewriteHost`, `xForwarded`, and `insecure` options;
- an optional TCP HTTP/HTTPS listener with `Alt-Svc` injection.

The last item is deployment infrastructure and is out of scope for an
embeddable library. File serving and reverse proxying are useful, but putting
them inside marmo would require filesystem I/O, an HTTP client, redirect
handling, DNS rebinding defenses, and a private-address policy. ADR-0037
already recorded that file serving, reverse proxying, and site policy belong to
the embedder.

The current adapter is synchronous: `h3::serve` accepts
`FnOnce(&Request<()>) -> H3Reply`, and `H3Reply` carries a bounded inline
`Vec<u8>`. `InstanceBuilder` already supports injected `DomainSet`/`IpSet`,
`ProcessResolver`, `DnsResolver`, and `MetricsSink`, so P3-12 can follow the
same provider pattern.

## Decision (recommended)

Add an optional, embedder-supplied `MasqueradeProvider` for Hysteria2 inbounds.
The library never opens files or performs outbound HTTP for masquerade.

### Configuration

Add a provider kind:

```json
"masquerade": { "type": "provider" }
```

- `type` accepts the existing `string` and the new `provider`;
- `provider` rejects non-empty `content` or `headers`, and a non-default
  `status_code`;
- it remains Hysteria2-only;
- the schema revision stays `3`; old documents remain valid;
- `MasqueradeKind` gains a variant, which is a breaking Rust API change.

### Public API

Add to `marmo`:

```rust
pub struct MasqueradeRequest {
    pub method: http::Method,
    pub path: String,
    pub headers: http::HeaderMap,
    pub peer: std::net::SocketAddr,
}

pub enum MasqueradeBody {
    /// Small in-memory content.
    Bytes(bytes::Bytes),
    /// File or generated content streamed to HTTP/3.
    Reader(Box<dyn tokio::io::AsyncRead + Send + Unpin + 'static>),
}

pub struct MasqueradeResponse {
    pub status: u16,
    pub headers: http::HeaderMap,
    pub body: MasqueradeBody,
}

pub struct MasqueradeLimits {
    pub call_timeout: Duration,
    pub body_idle_timeout: Duration,
    pub body_total_timeout: Duration,
    pub max_inline_body: usize,
    pub max_stream_body: u64,
    pub max_in_flight: usize,
}

#[non_exhaustive]
pub enum MasqueradeError {
    Provider(String),
}

pub type MasqueradeFuture<'a, T> =
    Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait MasqueradeProvider: Send + Sync {
    fn respond<'a>(
        &'a self,
        request: &'a MasqueradeRequest,
    ) -> MasqueradeFuture<'a, Result<MasqueradeResponse, MasqueradeError>>;
}

impl InstanceBuilder {
    pub fn masquerade_provider(
        self,
        inbound_tag: impl Into<Arc<str>>,
        provider: Arc<dyn MasqueradeProvider>,
        limits: MasqueradeLimits,
    ) -> Self;
}
```

- `path` is always origin-form (`path_and_query`); the provider never receives
  a scheme or authority from the request.
- `host`, `content-length`, `transfer-encoding`, `connection`, `proxy-*`,
  `keep-alive`, `te`, `trailer`, `upgrade`, and every `hysteria-*` field are
  removed from the request headers, so the attempted credential and protocol
  fields never reach the provider.
- `peer` comes from the QUIC connection, not from a header.
- A provider is registered by inbound tag. The tag must name a Hysteria2
  inbound whose masquerade type is `provider`; duplicates, an unknown tag, and
  a missing registration fail at build time.
- `http` 1 types are part of this public contract; the crate already uses
  `http` 1 internally.

### Provider runtime

The build wraps each provider in a bounded runtime:

| Bound | Value |
| --- | --- |
| providers | 64 per instance |
| call timeout | 5 s default |
| in-flight calls | 64 per inbound |
| request path | 8 KiB |
| request headers | 32, name 64 B, value 1024 B |
| inline body | 1 MiB |
| stream body | 64 MiB default, 4 GiB hard maximum |
| body idle timeout | 30 s of no progress |
| body total timeout | 10 min default |
| response headers | 16, name 64 B, value 1024 B |
| status | 100–599, except 233 |

`MasqueradeLimits` may lower or raise these per provider. `max_inline_body`
has a 64 MiB hard maximum and may not exceed `max_stream_body`;
`max_stream_body` has a 4 GiB hard maximum; `max_in_flight` is 1–1024.

- A successful authentication still returns `233 HyOK` and never calls the
  provider.
- A failed authentication calls the provider.
- Provider error, timeout, invalid status/header, or an inline body over
  `max_inline_body` returns `404`; the provider error is not exposed to the
  peer or logged with request data.
- A `Reader` body is streamed in fixed 16 KiB chunks with HTTP/3 backpressure.
  It is cut off at `max_stream_body`, `body_idle_timeout`, or
  `body_total_timeout`. Once the response head has been sent, a body failure
  only resets or closes the stream; it cannot become a 404.
- The library does not cache provider responses; caching belongs to the
  embedder.
- `serve_with` applies the inbound handshake timeout to connection setup, the
  request, the handler, and the response head. Body streaming then has the
  separate idle/total deadlines above, so a slow file transfer cannot extend
  the unauthenticated request phase.

### File and proxy providers

File content can be returned as `Bytes` for small files or as a `Reader` for
large files. The library never receives a path and never calls the filesystem.
A typical file provider opens `tokio::fs::File`, sets `Content-Length` from
metadata, and returns `MasqueradeBody::Reader(Box::new(file))`; the library
streams it with a fixed 16 KiB buffer. `Content-Length` and `Range` handling
belong to the provider.

For a reverse proxy, the embedder owns the upstream URL, HTTP client, redirect
policy, and SSRF policy. The library only supplies an origin-form path and
sanitized headers. A provider must not derive an upstream from `Host`,
`X-Forwarded-*`, an absolute URI, or `:authority`. The provider contract
requires an explicit policy for private, loopback, link-local, and cloud
metadata addresses, redirects, DNS rebinding, timeouts, and upstream
allowlists. No built-in reverse proxy or default SSRF policy is provided.

### HTTP/3 adapter

Add an async entry point in `marmo-transport::h3`:

```rust
pub struct H3Limits {
    pub handshake_timeout: Duration,
    pub max_body: u64,
    pub idle_timeout: Duration,
    pub total_timeout: Duration,
}

pub async fn serve_with<F, Fut>(
    connection: QuicConnection,
    handler: F,
    limits: H3Limits,
) -> Result<H3ServerGuard, H3Error>
where
    F: FnOnce(Request<()>) -> Fut + Send,
    Fut: Future<Output = H3Reply> + Send;
```

`H3Reply` changes its body from `Vec<u8>` to `H3Body::{Bytes, Reader}`;
`serve` and `serve_with` send `Bytes` in one frame and stream `Reader` in
16 KiB chunks. `serve` remains as the synchronous handler entry point (its body
may still be streamed). Hysteria2 uses `serve_with` and awaits the provider only
on authentication failure. Static `type: "string"` responses continue through
the existing path.

### Build errors

Add:

```rust
BuildError::MissingMasqueradeProvider { inbound: String }
BuildError::MasqueradeProvider { inbound: String, reason: String }
```

- missing provider for `type: "provider"`;
- duplicate or empty inbound tag;
- provider registered for an inbound that is not Hysteria2 or does not use
  `type: "provider"`;
- more than 64 providers.

## Alternatives

1. **Implement file serving in the library.** Requires filesystem I/O, path
   traversal and symlink policy, permissions, and error mapping; violates
   ADR-0037. Rejected.
2. **Implement reverse proxying in the library.** Requires an HTTP client,
   redirect handling, DNS rebinding protection, private/loopback/metadata
   filtering, and connection pooling; puts SSRF policy in the wrong layer.
   Rejected.
3. **Configure `file.dir` or `proxy.url` and let the library perform I/O.**
   Closer to Hysteria's YAML, but violates the embedder-owned I/O boundary and
   makes the SSRF policy implicit. Rejected.
4. **Keep only static strings and 404.** P3-12 exists to add file/proxy
   content. Rejected.
5. **Use one global provider per instance.** Simpler, but multiple Hysteria2
   inbounds cannot bind different sites. Rejected.
6. **Keep the provider trait synchronous.** File reads and upstream requests
   are usually async; a sync trait would force embedders to block or spawn
   inside the auth path. Rejected.
7. **Pass the HTTP/3 request body to the provider.** Authentication requests
   have no body; masquerade probes do not need it, and forwarding it adds
   streaming bounds. Rejected.
8. **Add a built-in proxy helper with a default SSRF policy.** A meaningful
   policy depends on the embedder's network, DNS, and deployment; a default
   would be unsafe or misleading. Rejected for P3-12; a separate ADR can add a
   helper with an explicit policy.

## Consequences

Positive:

- File and reverse-proxy content can be served without library filesystem or
  network I/O.
- Multiple Hysteria2 inbounds can bind different providers.
- Headers, body, timeout, path, and concurrency are bounded by the library.
- The SSRF boundary is explicit: the library passes origin-form requests and
  the embedder owns the upstream policy.
- No new HTTP client or filesystem dependency.

Negative:

- The provider contract is trusted embedder code; the library cannot enforce
  the provider's SSRF, file, or memory policy.
- A streamed body is still capped; larger content needs a larger configured
  `max_stream_body`, up to the 4 GiB hard maximum.
- File and proxy I/O, SSRF policy, and response caching remain embedder code.
- `h3::serve_with` and `MasqueradeKind::Provider` are public API additions;
  `MasqueradeKind` is a breaking enum change.
- Provider errors are intentionally reduced to 404, which makes debugging
  depend on embedder observability.
- The provider is called on the authentication path; a slow provider delays
  failed-auth responses up to 5 s.

Tests and observation:

- Fake provider returns a static response on failed auth; success still returns
  233 and never calls it.
- Inline-body boundaries at 64 KiB, 1 MiB, and 1 MiB + 1.
- `Reader` streaming across several 16 KiB chunks, including `Content-Length`
  and `Range`; stream cap, idle timeout, and total timeout.
- Invalid status (233, 99, 600), 17 headers, oversized headers, and
  hop-by-hop headers.
- Provider error, timeout, and cancellation return 404.
- Request authority/host removal and origin-form path.
- Multiple inbounds with different providers; duplicate, missing, and
  unregistered tags.
- `masquerade.type=provider` on a non-Hysteria2 protocol is rejected.
- H3 `serve_with` sync/async compatibility and cancellation.
- Reference Hysteria client probes with a wrong password and parses the
  response; content is provider-defined.
- Full workspace, MSRV 1.88, fmt, clippy, docs, audit, and license checks.

Docs updated on acceptance: `docs/decisions/README.md`,
`docs/protocols/hysteria2.md`, `docs/architecture.md`,
`docs/security/audit.md`, `docs/roadmap.md`, `CHANGELOG.md`.

## Approval

- [x] Accept the recommendation (inbound-tag provider, async H3 entry,
      `Bytes`/`Reader` bodies, 1 MiB inline, 64 MiB default stream cap with a
      4 GiB hard maximum, 5 s call timeout, 30 s idle and 10 min total body
      deadlines, 64 in-flight, embedder-owned file/proxy and SSRF policy).
- [ ] Accept but use a global provider instead of per-inbound tags.
- [ ] Accept but add a provider tag in the config object instead of using the
      inbound tag.
- [ ] Accept but use a fixed 64 MiB stream cap instead of configurable
      `MasqueradeLimits`.
- [ ] Accept but keep the 64 KiB static-string body limit for providers too.
- [ ] Accept but add a built-in proxy helper with an explicit SSRF policy.
- [ ] Reject this scope.
