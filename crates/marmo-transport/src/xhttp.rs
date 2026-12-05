//! XHTTP stream-one request metadata and header handling (ADR-0039).
//!
//! `stream-one` carries one proxy byte stream in a POST request body and the
//! other direction in the response body. This module owns path normalization,
//! request padding, and the fixed response headers; the HTTP/2 adapter owns
//! the request and response lifecycle.

use http::header::{self, HeaderMap, HeaderValue};
use http::{Method, Request, Uri};
use thiserror::Error;

/// Smallest response padding generated.
pub const MIN_PADDING: usize = 100;
/// Largest response padding generated.
pub const MAX_PADDING: usize = 1000;
/// Largest request padding accepted from a peer.
pub const MAX_REQUEST_PADDING: usize = 2048;
/// Largest configured path and query.
pub const MAX_PATH: usize = 255;
/// Request padding query key.
pub const PADDING_KEY: &str = "x_padding";
/// Request content type used as the XHTTP disguise.
pub const CONTENT_TYPE: &str = "application/grpc";
/// Downstream response content type.
pub const RESPONSE_CONTENT_TYPE: &str = "text/event-stream";

/// XHTTP stream-one path metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct XhttpOptions {
    path: String,
    query: Option<String>,
}

impl XhttpOptions {
    /// Builds options from a configured path, which may include a query.
    ///
    /// The path is normalized to end with `/` for `stream-one`. A query is
    /// preserved on the client and ignored when matching on the server.
    pub fn new(path: impl Into<String>) -> Result<Self, XhttpError> {
        let raw = path.into();
        if raw.is_empty() {
            return Err(XhttpError::InvalidPath("must not be empty"));
        }
        if raw.len() > MAX_PATH {
            return Err(XhttpError::InvalidPath("must not exceed 255 bytes"));
        }
        let (path, query) = match raw.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (raw.as_str(), None),
        };
        if !path.starts_with('/') {
            return Err(XhttpError::InvalidPath("must start with '/'"));
        }
        if invalid_component(path) {
            return Err(XhttpError::InvalidPath(
                "must not contain control characters or '#'",
            ));
        }
        if let Some(query) = query
            && invalid_component(query)
        {
            return Err(XhttpError::InvalidPath(
                "query must not contain control characters or '#'",
            ));
        }
        let mut normalized = path.to_owned();
        if !normalized.ends_with('/') {
            normalized.push('/');
        }
        Ok(Self {
            path: normalized,
            query: query.map(str::to_owned),
        })
    }

    /// Returns the normalized request path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns the configured query, if any.
    #[must_use]
    pub fn query(&self) -> Option<&str> {
        self.query.as_deref()
    }

    /// Whether a request path matches the configured path.
    ///
    /// The server accepts the normalized path and the same path without its
    /// trailing slash.
    #[must_use]
    pub fn matches_path(&self, path: &str) -> bool {
        if path == self.path {
            return true;
        }
        let without_slash = self.path.strip_suffix('/').unwrap_or(&self.path);
        !without_slash.is_empty() && path == without_slash
    }

    pub(crate) fn path_and_query(&self) -> String {
        match self.query.as_deref() {
            Some(query) if !query.is_empty() => format!("{}?{query}", self.path),
            _ => self.path.clone(),
        }
    }

    pub(crate) fn request_uri(&self, scheme: &str, authority: &str) -> String {
        format!("{scheme}://{authority}{}", self.path_and_query())
    }

    pub(crate) fn referer_uri(&self, scheme: &str, authority: &str, padding: &str) -> String {
        format!(
            "{scheme}://{authority}{}?{PADDING_KEY}={padding}",
            self.path
        )
    }
}

/// Why XHTTP metadata or header handling failed.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum XhttpError {
    /// The configured path is invalid.
    #[error("invalid XHTTP path: {0}")]
    InvalidPath(&'static str),
    /// A request has no `x_padding` value.
    #[error("missing XHTTP padding")]
    MissingPadding,
    /// A request padding value is empty or too long.
    #[error("invalid XHTTP padding")]
    InvalidPadding,
    /// A response header value could not be built.
    #[error("invalid XHTTP header value")]
    Header,
    /// The random source is unavailable.
    #[error("random source unavailable")]
    Random,
}

pub(crate) fn is_content_type(value: &str) -> bool {
    let value = value.split(';').next().unwrap_or("").trim();
    value.len() >= CONTENT_TYPE.len()
        && value.as_bytes()[..CONTENT_TYPE.len()].eq_ignore_ascii_case(CONTENT_TYPE.as_bytes())
}

pub(crate) fn validate_request<B>(request: &Request<B>, options: &XhttpOptions) -> bool {
    let content_type = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(is_content_type);
    *request.method() == Method::POST
        && options.matches_path(request.uri().path())
        && content_type
        && validate_request_padding(request.headers(), request.uri()).is_ok()
}

pub(crate) fn padding() -> Result<String, XhttpError> {
    let mut random = [0_u8; 4];
    getrandom::fill(&mut random).map_err(|_| XhttpError::Random)?;
    let span = (MAX_PADDING - MIN_PADDING + 1) as u32;
    let length = MIN_PADDING + (u32::from_le_bytes(random) % span) as usize;
    Ok("X".repeat(length))
}

pub(crate) fn validate_request_padding(headers: &HeaderMap, uri: &Uri) -> Result<(), XhttpError> {
    if let Some(referer) = headers.get(header::REFERER) {
        let referer = referer.to_str().map_err(|_| XhttpError::InvalidPadding)?;
        if let Ok(referer) = referer.parse::<Uri>()
            && let Some(value) = query_value(referer.query(), PADDING_KEY)
        {
            return validate_padding(value);
        }
    }
    if let Some(value) = query_value(uri.query(), PADDING_KEY) {
        return validate_padding(value);
    }
    Err(XhttpError::MissingPadding)
}

pub(crate) fn response_headers(padding: &str) -> Result<HeaderMap, XhttpError> {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(RESPONSE_CONTENT_TYPE),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST"),
    );
    headers.insert(
        "x-padding",
        HeaderValue::from_str(padding).map_err(|_| XhttpError::Header)?,
    );
    Ok(headers)
}

fn validate_padding(value: &str) -> Result<(), XhttpError> {
    if value.is_empty() || value.len() > MAX_REQUEST_PADDING {
        return Err(XhttpError::InvalidPadding);
    }
    Ok(())
}

fn query_value<'a>(query: Option<&'a str>, key: &str) -> Option<&'a str> {
    query?.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        (name == key).then_some(value)
    })
}

fn invalid_component(value: &str) -> bool {
    !value.is_ascii()
        || value
            .bytes()
            .any(|byte| byte <= 0x20 || byte == 0x7f || byte == b'#')
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderName;

    #[test]
    fn normalizes_paths_and_keeps_the_query() {
        let options = XhttpOptions::new("/xhttp?token=1").expect("options");
        assert_eq!(options.path(), "/xhttp/");
        assert_eq!(options.query(), Some("token=1"));
        assert_eq!(options.path_and_query(), "/xhttp/?token=1");
        assert_eq!(
            options.request_uri("https", "cdn.example.com"),
            "https://cdn.example.com/xhttp/?token=1"
        );
        assert_eq!(
            options.referer_uri("https", "cdn.example.com", "XXX"),
            "https://cdn.example.com/xhttp/?x_padding=XXX"
        );
    }

    #[test]
    fn matches_with_and_without_the_trailing_slash() {
        let options = XhttpOptions::new("/xhttp").expect("options");
        assert!(options.matches_path("/xhttp/"));
        assert!(options.matches_path("/xhttp"));
        assert!(!options.matches_path("/xhttp/other"));
        let root = XhttpOptions::new("/").expect("root");
        assert!(root.matches_path("/"));
        assert!(!root.matches_path(""));
    }

    #[test]
    fn rejects_invalid_paths() {
        for path in ["", "xhttp", "/x#y", "/x y", "/x\u{7f}"] {
            assert!(XhttpOptions::new(path).is_err(), "{path:?}");
        }
        assert!(XhttpOptions::new(format!("/{}", "x".repeat(MAX_PATH))).is_err());
    }

    #[test]
    fn accepts_grpc_content_types() {
        assert!(is_content_type("application/grpc"));
        assert!(is_content_type("Application/GRPC+proto"));
        assert!(is_content_type("application/grpc; charset=utf-8"));
        assert!(!is_content_type("text/plain"));
    }

    #[test]
    fn padding_is_bounded_and_ascii() {
        for _ in 0..64 {
            let padding = padding().expect("padding");
            assert!((MIN_PADDING..=MAX_PADDING).contains(&padding.len()));
            assert!(padding.bytes().all(|byte| byte == b'X'));
        }
    }

    #[test]
    fn reads_padding_from_referer_then_query() {
        let uri = "/xhttp/?x_padding=query"
            .parse::<Uri>()
            .expect("request uri");
        let mut headers = HeaderMap::new();
        headers.insert(
            header::REFERER,
            HeaderValue::from_static("https://example.com/xhttp/?x_padding=header"),
        );
        assert!(validate_request_padding(&headers, &uri).is_ok());

        headers.remove(header::REFERER);
        assert!(validate_request_padding(&headers, &uri).is_ok());

        headers.insert(
            header::REFERER,
            HeaderValue::from_static("https://example.com/"),
        );
        assert!(matches!(validate_request_padding(&headers, &uri), Ok(())));
    }

    #[test]
    fn rejects_missing_and_oversized_padding() {
        let uri = "/xhttp/".parse::<Uri>().expect("request uri");
        assert!(matches!(
            validate_request_padding(&HeaderMap::new(), &uri),
            Err(XhttpError::MissingPadding)
        ));

        let oversized = "X".repeat(MAX_REQUEST_PADDING + 1);
        let value = HeaderValue::from_str(&oversized).expect("header");
        let mut headers = HeaderMap::new();
        headers.insert(HeaderName::from_static("x-test"), value);
        let referer = format!("https://example.com/xhttp/?x_padding={oversized}");
        headers.insert(
            header::REFERER,
            HeaderValue::from_str(&referer).expect("referer"),
        );
        assert!(matches!(
            validate_request_padding(&headers, &uri),
            Err(XhttpError::InvalidPadding)
        ));
    }

    #[test]
    fn response_headers_match_the_reference_shape() {
        let headers = response_headers("XXX").expect("headers");
        assert_eq!(
            headers.get(header::CONTENT_TYPE).expect("content type"),
            RESPONSE_CONTENT_TYPE
        );
        assert_eq!(
            headers.get(header::CACHE_CONTROL).expect("cache"),
            "no-store"
        );
        assert_eq!(headers.get("x-padding").expect("padding"), "XXX");
    }
}
