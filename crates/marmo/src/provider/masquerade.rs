//! Injected Hysteria2 masquerade responses (ADR-0052).
//!
//! The embedder owns file and proxy I/O. The library only bounds the request
//! and response, and never opens files or performs outbound HTTP itself.

use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
#[cfg(any(feature = "http3", test))]
use http::HeaderValue;
use http::{HeaderMap, Method};
use tokio::io::AsyncRead;

/// Hard upper bound for one streamed masquerade body.
pub const MAX_MASQUERADE_STREAM: u64 = 4 * 1024 * 1024 * 1024;
/// Maximum providers registered on one instance.
pub(crate) const MAX_MASQUERADE_PROVIDERS: usize = 64;
/// Default inline masquerade body bound.
pub const DEFAULT_MASQUERADE_INLINE: usize = 1024 * 1024;
/// Hard upper bound for one inline masquerade body.
pub const MAX_MASQUERADE_INLINE: usize = 64 * 1024 * 1024;
/// Default streamed masquerade body bound.
pub const DEFAULT_MASQUERADE_STREAM: u64 = 64 * 1024 * 1024;

/// A boxed future returned by a [`MasqueradeProvider`].
pub type MasqueradeFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// One unauthenticated HTTP/3 request passed to a masquerade provider.
#[derive(Clone, Debug)]
pub struct MasqueradeRequest {
    /// Request method.
    pub method: Method,
    /// Origin-form path and query; never a scheme or authority.
    pub path: String,
    /// Request headers with authority and hop-by-hop fields removed.
    pub headers: HeaderMap,
    /// Remote peer address from the QUIC connection.
    pub peer: SocketAddr,
}

/// The body of a masquerade response.
pub enum MasqueradeBody {
    /// Small in-memory content.
    Bytes(Bytes),
    /// File or generated content streamed to HTTP/3.
    Reader(Box<dyn AsyncRead + Send + Unpin + 'static>),
}

impl fmt::Debug for MasqueradeBody {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bytes(bytes) => formatter
                .debug_struct("Bytes")
                .field("len", &bytes.len())
                .finish(),
            Self::Reader(_) => formatter.write_str("Reader(..)"),
        }
    }
}

/// A masquerade response produced by the embedder.
#[derive(Debug)]
pub struct MasqueradeResponse {
    /// HTTP status; 100–599, except the reserved `233`.
    pub status: u16,
    /// Response headers; hop-by-hop fields are dropped by the library.
    pub headers: HeaderMap,
    /// Bounded response body.
    pub body: MasqueradeBody,
}

impl MasqueradeResponse {
    /// Builds a response with an inline body.
    #[must_use]
    pub fn bytes(status: u16, body: impl Into<Bytes>) -> Self {
        Self {
            status,
            headers: HeaderMap::new(),
            body: MasqueradeBody::Bytes(body.into()),
        }
    }
}

/// Why a masquerade provider could not produce a response.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MasqueradeError {
    /// The provider failed; details stay on the embedder side.
    #[error("masquerade provider failed: {0}")]
    Provider(String),
}

/// An embedder-owned source of masquerade responses.
///
/// The provider may serve a preloaded file, open a file handle, or proxy a
/// fixed upstream. It must not derive the upstream from request headers.
pub trait MasqueradeProvider: Send + Sync {
    /// Produces one response for an unauthenticated request.
    fn respond<'a>(
        &'a self, request: &'a MasqueradeRequest,
    ) -> MasqueradeFuture<'a, Result<MasqueradeResponse, MasqueradeError>>;
}

/// Per-provider bounds.
#[derive(Clone, Copy, Debug)]
pub struct MasqueradeLimits {
    /// Maximum time to produce the response head.
    pub call_timeout: Duration,
    /// Maximum time without body progress.
    pub body_idle_timeout: Duration,
    /// Maximum total body time.
    pub body_total_timeout: Duration,
    /// Maximum inline body bytes.
    pub max_inline_body: usize,
    /// Maximum streamed body bytes.
    pub max_stream_body: u64,
    /// Maximum concurrent provider calls for one inbound.
    pub max_in_flight: usize,
}

impl Default for MasqueradeLimits {
    fn default() -> Self {
        Self {
            call_timeout: Duration::from_secs(5),
            body_idle_timeout: Duration::from_secs(30),
            body_total_timeout: Duration::from_secs(10 * 60),
            max_inline_body: DEFAULT_MASQUERADE_INLINE,
            max_stream_body: DEFAULT_MASQUERADE_STREAM,
            max_in_flight: 64,
        }
    }
}

impl MasqueradeLimits {
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if self.call_timeout.is_zero()
            || self.body_idle_timeout.is_zero()
            || self.body_total_timeout.is_zero()
        {
            return Err("masquerade timeouts must be greater than zero");
        }
        if self.max_inline_body == 0 || self.max_inline_body > MAX_MASQUERADE_INLINE {
            return Err("max_inline_body is outside the accepted range");
        }
        if self.max_stream_body == 0 || self.max_stream_body > MAX_MASQUERADE_STREAM {
            return Err("max_stream_body is outside the accepted range");
        }
        if self.max_inline_body as u64 > self.max_stream_body {
            return Err("max_inline_body must not exceed max_stream_body");
        }
        if self.max_in_flight == 0 || self.max_in_flight > 1024 {
            return Err("max_in_flight must be between 1 and 1024");
        }
        Ok(())
    }
}

#[cfg(any(feature = "http3", test))]
const MAX_REQUEST_PATH: usize = 8 * 1024;
#[cfg(any(feature = "http3", test))]
const MAX_REQUEST_HEADERS: usize = 32;
#[cfg(any(feature = "http3", test))]
const MAX_REQUEST_HEADER_NAME: usize = 64;
#[cfg(any(feature = "http3", test))]
const MAX_REQUEST_HEADER_VALUE: usize = 1024;
#[cfg(any(feature = "http3", test))]
const MAX_RESPONSE_HEADERS: usize = 16;
#[cfg(any(feature = "http3", test))]
const MAX_RESPONSE_HEADER_NAME: usize = 64;
#[cfg(any(feature = "http3", test))]
const MAX_RESPONSE_HEADER_VALUE: usize = 1024;

/// A bounded runtime around one injected provider.
#[cfg_attr(not(feature = "http3"), allow(dead_code))]
pub(crate) struct MasqueradeRuntime {
    provider: Arc<dyn MasqueradeProvider>,
    limits: MasqueradeLimits,
    permits: Arc<tokio::sync::Semaphore>,
}

impl MasqueradeRuntime {
    pub(crate) fn new(
        provider: Arc<dyn MasqueradeProvider>, limits: MasqueradeLimits,
    ) -> Result<Self, &'static str> {
        limits.validate()?;
        Ok(Self {
            provider,
            limits,
            permits: Arc::new(tokio::sync::Semaphore::new(limits.max_in_flight)),
        })
    }

    #[cfg(feature = "http3")]
    pub(crate) fn h3_limits(&self, handshake_timeout: Duration) -> marmo_transport::h3::H3Limits {
        marmo_transport::h3::H3Limits {
            handshake_timeout,
            max_body: self.limits.max_stream_body,
            idle_timeout: self.limits.body_idle_timeout,
            total_timeout: self.limits.body_total_timeout,
        }
    }

    #[cfg(feature = "http3")]
    pub(crate) async fn respond(
        &self, request: &http::Request<()>, peer: SocketAddr,
    ) -> marmo_transport::h3::H3Reply {
        let Ok(_permit) = self.permits.try_acquire() else {
            return not_found();
        };
        let Some(request) = request_from_http(request, peer) else {
            return not_found();
        };
        let Ok(Ok(response)) =
            tokio::time::timeout(self.limits.call_timeout, self.provider.respond(&request)).await
        else {
            return not_found();
        };
        self.render(response).unwrap_or_else(not_found)
    }

    #[cfg(feature = "http3")]
    fn render(&self, response: MasqueradeResponse) -> Option<marmo_transport::h3::H3Reply> {
        if !(100..=599).contains(&response.status) || response.status == 233 {
            return None;
        }
        let status = http::StatusCode::from_u16(response.status).ok()?;
        let headers = response_headers(&response.headers)?;
        let mut builder = http::Response::builder().status(status);
        for (name, value) in &headers {
            builder = builder.header(name, value);
        }
        let head = builder.body(()).ok()?;
        let body = match response.body {
            MasqueradeBody::Bytes(bytes) => {
                if bytes.len() > self.limits.max_inline_body {
                    return None;
                }
                marmo_transport::h3::H3Body::Bytes(bytes)
            }
            MasqueradeBody::Reader(reader) => marmo_transport::h3::H3Body::Reader(reader),
        };
        Some(marmo_transport::h3::H3Reply {
            response: head,
            body,
        })
    }
}

#[cfg(feature = "http3")]
pub(crate) fn not_found() -> marmo_transport::h3::H3Reply {
    marmo_transport::h3::H3Reply::empty(
        http::Response::builder()
            .status(http::StatusCode::NOT_FOUND)
            .body(())
            .expect("response"),
    )
}

#[cfg(any(feature = "http3", test))]
fn request_from_http(request: &http::Request<()>, peer: SocketAddr) -> Option<MasqueradeRequest> {
    let path = request
        .uri()
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or("/");
    if path.len() > MAX_REQUEST_PATH {
        return None;
    }
    let mut headers = HeaderMap::new();
    for (name, value) in request.headers() {
        if headers.len() >= MAX_REQUEST_HEADERS || !is_request_header(name) {
            continue;
        }
        if name.as_str().len() > MAX_REQUEST_HEADER_NAME || value.len() > MAX_REQUEST_HEADER_VALUE {
            continue;
        }
        headers.append(name.clone(), value.clone());
    }
    Some(MasqueradeRequest {
        method: request.method().clone(),
        path: path.to_owned(),
        headers,
        peer,
    })
}

#[cfg(any(feature = "http3", test))]
fn response_headers(headers: &HeaderMap) -> Option<HeaderMap> {
    let mut output = HeaderMap::new();
    for (name, value) in headers {
        if is_hop_by_hop(name) {
            continue;
        }
        if output.len() >= MAX_RESPONSE_HEADERS {
            return None;
        }
        if name.as_str().len() > MAX_RESPONSE_HEADER_NAME
            || value.len() > MAX_RESPONSE_HEADER_VALUE
            || HeaderValue::from_bytes(value.as_bytes()).is_err()
        {
            return None;
        }
        output.append(name.clone(), value.clone());
    }
    Some(output)
}

#[cfg(any(feature = "http3", test))]
fn is_hop_by_hop(name: &http::HeaderName) -> bool {
    name.as_str().starts_with("proxy-")
        || matches!(
            name.as_str(),
            "connection" | "keep-alive" | "te" | "trailer" | "transfer-encoding" | "upgrade"
        )
}

#[cfg(any(feature = "http3", test))]
fn is_request_header(name: &http::HeaderName) -> bool {
    !is_hop_by_hop(name)
        && !name.as_str().starts_with("hysteria-")
        && name != http::header::HOST
        && name != http::header::CONTENT_LENGTH
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> http::Request<()> {
        http::Request::builder()
            .method("GET")
            .uri("https://evil.example/site/page?q=1")
            .header("host", "evil.example")
            .header("connection", "close")
            .header("content-length", "0")
            .header("proxy-authorization", "secret")
            .header("x-test", "yes")
            .header("hysteria-auth", "wrong")
            .body(())
            .expect("request")
    }

    #[test]
    fn sanitizes_provider_request() {
        let request =
            request_from_http(&request(), SocketAddr::from(([127, 0, 0, 1], 1))).expect("request");
        assert_eq!(request.method, Method::GET);
        assert_eq!(request.path, "/site/page?q=1");
        assert_eq!(
            request
                .headers
                .get("x-test")
                .and_then(|value| value.to_str().ok()),
            Some("yes")
        );
        for name in [
            "host",
            "connection",
            "content-length",
            "proxy-authorization",
            "hysteria-auth",
        ] {
            assert!(!request.headers.contains_key(name), "{name} was forwarded");
        }
    }

    #[test]
    fn rejects_long_paths() {
        let path = format!("/{}", "x".repeat(MAX_REQUEST_PATH));
        let request = http::Request::builder()
            .uri(path)
            .body(())
            .expect("request");
        assert!(request_from_http(&request, SocketAddr::from(([127, 0, 0, 1], 1))).is_none());
    }

    #[test]
    fn bounds_response_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("10"));
        assert_eq!(
            response_headers(&headers)
                .expect("headers")
                .get(http::header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok()),
            Some("10")
        );

        let mut hop_by_hop = HeaderMap::new();
        hop_by_hop.insert("connection", HeaderValue::from_static("close"));
        assert!(response_headers(&hop_by_hop).expect("headers").is_empty());

        let mut long_value = HeaderMap::new();
        long_value.insert(
            "x-test",
            HeaderValue::from_bytes(&vec![b'v'; MAX_RESPONSE_HEADER_VALUE + 1]).expect("value"),
        );
        assert!(response_headers(&long_value).is_none());

        let mut too_many = HeaderMap::new();
        for index in 0..=MAX_RESPONSE_HEADERS {
            too_many.insert(
                http::HeaderName::from_bytes(format!("x-{index}").as_bytes()).expect("name"),
                HeaderValue::from_static("v"),
            );
        }
        assert!(response_headers(&too_many).is_none());
    }

    #[test]
    fn validates_limits() {
        assert!(MasqueradeLimits::default().validate().is_ok());

        let zero_timeout = MasqueradeLimits {
            call_timeout: Duration::ZERO,
            ..MasqueradeLimits::default()
        };
        assert!(zero_timeout.validate().is_err());

        let large_inline = MasqueradeLimits {
            max_inline_body: MAX_MASQUERADE_INLINE + 1,
            ..MasqueradeLimits::default()
        };
        assert!(large_inline.validate().is_err());

        let large_stream = MasqueradeLimits {
            max_stream_body: MAX_MASQUERADE_STREAM + 1,
            ..MasqueradeLimits::default()
        };
        assert!(large_stream.validate().is_err());

        let no_permits = MasqueradeLimits {
            max_in_flight: 0,
            ..MasqueradeLimits::default()
        };
        assert!(no_permits.validate().is_err());

        let inline_over_stream = MasqueradeLimits {
            max_inline_body: 1024,
            max_stream_body: 512,
            ..MasqueradeLimits::default()
        };
        assert!(inline_over_stream.validate().is_err());
    }
}
