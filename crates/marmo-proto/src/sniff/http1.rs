//! HTTP/1 request-line and Host detection.

use super::{SniffError, normalize_host};

/// Whether the prefix can still become an HTTP/1 request line.
///
/// This keeps arbitrary binary or line protocols (SSH, SMTP, early TLS bytes
/// that are not handshakes) from waiting for an HTTP head that will never
/// arrive.
pub(super) fn http_candidate(input: &[u8]) -> bool {
    const METHOD_MAX: usize = 16;
    if !input.first().is_some_and(u8::is_ascii_uppercase) {
        return false;
    }
    for (index, byte) in input.iter().copied().enumerate() {
        if byte == b' ' {
            return index > 0;
        }
        if index >= METHOD_MAX || !is_http_token_byte(byte) {
            return false;
        }
    }
    true
}

fn is_http_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Returns the domain from an HTTP/1 `Host` header or absolute target.
pub(super) fn http_host(input: &[u8]) -> Result<Option<String>, SniffError> {
    use crate::http::{HttpError, parse_absolute, parse_request};

    match parse_request(input) {
        Ok(request) => {
            for header in request.headers() {
                if header.name.eq_ignore_ascii_case("host") {
                    let Ok(value) = std::str::from_utf8(header.value) else {
                        return Ok(None);
                    };
                    return Ok(authority_domain(value));
                }
            }
            if let Ok(target) = parse_absolute(request.target) {
                return Ok(target.endpoint.domain().map(str::to_owned));
            }
            Ok(None)
        }
        Err(HttpError::Incomplete) => Err(SniffError::NeedMore),
        Err(_) => Ok(None),
    }
}

fn authority_domain(value: &str) -> Option<String> {
    let host = if value.starts_with('[') {
        return None;
    } else {
        match value.split_once(':') {
            Some((host, port))
                if !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) =>
            {
                host
            }
            Some(_) => return None,
            None => value,
        }
    };
    normalize_host(host)
}
