//! XHTTP request validation, classification, and padding.

use http::header::{self, HeaderMap, HeaderValue};
use http::{Method, Request, Uri};

use super::options::{
    CONTENT_TYPE, MAX_PADDING, MAX_REQUEST_PADDING, MAX_SESSION_ID, MIN_PADDING, PADDING_KEY,
    RESPONSE_CONTENT_TYPE, XhttpError, XhttpOptions, XhttpSessionRole,
};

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

/// Validates a stream-up request and returns its session ID and role.
pub(crate) fn validate_stream_up_request<B>(
    request: &Request<B>, options: &XhttpOptions,
) -> Result<(String, XhttpSessionRole), XhttpError> {
    let session = options
        .session_id(request.uri().path())
        .ok_or(XhttpError::InvalidSession)?;
    validate_request_padding(request.headers(), request.uri())?;
    let role = match *request.method() {
        Method::POST => {
            let content_type = request
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .is_some_and(is_content_type);
            if !content_type {
                return Err(XhttpError::InvalidRequest);
            }
            XhttpSessionRole::Upload
        }
        Method::GET => XhttpSessionRole::Download,
        _ => return Err(XhttpError::InvalidRequest),
    };
    Ok((session.to_owned(), role))
}

/// Validates a packet-up upload POST and returns its session and sequence.
pub(crate) fn validate_packet_upload<B>(
    request: &Request<B>, options: &XhttpOptions,
) -> Result<(String, u64), XhttpError> {
    if *request.method() != Method::POST {
        return Err(XhttpError::InvalidRequest);
    }
    let (session, sequence) = options
        .packet_parts(request.uri().path())
        .ok_or(XhttpError::InvalidSession)?;
    validate_request_padding(request.headers(), request.uri())?;
    Ok((session.to_owned(), sequence))
}

/// The request shape of one XHTTP server request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum XhttpRequestKind {
    /// One request carries both directions.
    StreamOne,
    /// The upload half of a stream-up session.
    StreamUpUpload { session: String },
    /// One packet-up POST with its sequence number.
    PacketUpload { session: String, sequence: u64 },
    /// The download half shared by stream-up and packet-up.
    Download { session: String },
}

/// Classifies one XHTTP request by path shape and method.
pub(crate) fn classify_request<B>(
    request: &Request<B>, options: &XhttpOptions,
) -> Result<XhttpRequestKind, XhttpError> {
    let path = request.uri().path();
    if options.packet_parts(path).is_some() {
        let (session, sequence) = validate_packet_upload(request, options)?;
        return Ok(XhttpRequestKind::PacketUpload { session, sequence });
    }
    if options.session_id(path).is_some() {
        let (session, role) = validate_stream_up_request(request, options)?;
        return Ok(match role {
            XhttpSessionRole::Upload => XhttpRequestKind::StreamUpUpload { session },
            XhttpSessionRole::Download => XhttpRequestKind::Download { session },
        });
    }
    if options.matches_path(path) && validate_request(request, options) {
        return Ok(XhttpRequestKind::StreamOne);
    }
    Err(XhttpError::InvalidRequest)
}

pub(super) fn canonical_sequence(sequence: &str) -> Option<u64> {
    if sequence.is_empty()
        || sequence.len() > 20
        || (sequence.len() > 1 && sequence.starts_with('0'))
        || !sequence.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    sequence.parse().ok()
}

pub(crate) fn generate_session_id() -> Result<String, XhttpError> {
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random).map_err(|_| XhttpError::Random)?;
    let mut out = String::with_capacity(32);
    for byte in random {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(out)
}

pub(crate) fn valid_session_id(session: &str) -> bool {
    !session.is_empty()
        && session.len() <= MAX_SESSION_ID
        && session
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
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

pub(super) fn validate_padding(value: &str) -> Result<(), XhttpError> {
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

pub(super) fn invalid_component(value: &str) -> bool {
    !value.is_ascii()
        || value
            .bytes()
            .any(|byte| byte <= 0x20 || byte == 0x7f || byte == b'#')
}
