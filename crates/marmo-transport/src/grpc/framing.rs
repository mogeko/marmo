//! gRPC protobuf framing and trailer validation.

use http::{HeaderMap, HeaderValue};

use super::error::GrpcError;

pub(super) fn varint_len(mut value: usize) -> usize {
    let mut length = 1;
    while value >= 0x80 {
        value >>= 7;
        length += 1;
    }
    length
}

pub(super) fn push_varint(frame: &mut Vec<u8>, mut value: usize) {
    while value >= 0x80 {
        frame.push((value as u8) | 0x80);
        value >>= 7;
    }
    frame.push(value as u8);
}

/// Validates the service name used in `/{service}/Tun`.
pub(crate) fn validate_service_name(service: &str) -> Result<(), GrpcError> {
    if service.is_empty() {
        return Ok(());
    }
    if service.len() > 255 {
        return Err(GrpcError::InvalidServiceName("longer than 255 bytes"));
    }
    let mut segments = 0;
    for segment in service.split('/') {
        segments += 1;
        if segments > 8 {
            return Err(GrpcError::InvalidServiceName("more than 8 segments"));
        }
        if segment.is_empty() {
            return Err(GrpcError::InvalidServiceName("empty segment"));
        }
        if segment.len() > 64 {
            return Err(GrpcError::InvalidServiceName(
                "segment longer than 64 bytes",
            ));
        }
        if segment == "." || segment == ".." {
            return Err(GrpcError::InvalidServiceName("relative segment"));
        }
        if !segment.bytes().all(is_unreserved) {
            return Err(GrpcError::InvalidServiceName(
                "character outside the unreserved set",
            ));
        }
    }
    Ok(())
}

pub(super) fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// Whether a `content-type` value names a gRPC media type.
pub(crate) fn is_content_type(value: &str) -> bool {
    let value = value.split(';').next().unwrap_or("").trim();
    let bytes = value.as_bytes();
    const BASE: &[u8] = b"application/grpc";
    if bytes.len() < BASE.len() || !bytes[..BASE.len()].eq_ignore_ascii_case(BASE) {
        return false;
    }
    matches!(bytes.get(BASE.len()), None | Some(&b'+'))
}

/// Builds the trailers a server sends on a clean close.
pub(crate) fn server_trailers() -> HeaderMap {
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static("0"));
    trailers
}

/// Validates response trailers received by a client.
pub(crate) fn validate_trailers(trailers: &HeaderMap) -> Result<(), GrpcError> {
    let Some(value) = trailers.get("grpc-status") else {
        return Ok(());
    };
    let text = value.to_str().map_err(|_| GrpcError::StatusMalformed)?;
    let status = text
        .parse::<u32>()
        .map_err(|_| GrpcError::StatusMalformed)?;
    if status > 16 {
        return Err(GrpcError::StatusMalformed);
    }
    if status == 0 {
        Ok(())
    } else {
        Err(GrpcError::Status(status))
    }
}
