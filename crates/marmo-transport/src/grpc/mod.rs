//! gRPC message framing over an HTTP/2 stream (ADR-0038).
//!
//! gRPC carries a bidirectional byte stream as a sequence of length-prefixed
//! messages: one compression flag byte, a four-byte big-endian length, and the
//! message payload. The reference transport wraps each byte chunk in a
//! protobuf `Hunk { bytes data = 1; }`, so the payload is a one-byte field tag,
//! a varint length, and the bytes. This module only turns that sequence back
//! into a byte stream.

mod error;
mod framing;
mod options;
mod stream;

pub use self::error::GrpcError;
pub use self::options::{
    GrpcOptions, GrpcRole, HunkMode, MAX_HUNKS_PER_MESSAGE, MAX_MESSAGE_SIZE, WRITE_CHUNK,
};
pub use self::stream::GrpcStream;

pub(crate) use self::framing::{is_content_type, server_trailers, validate_trailers};

#[cfg(test)]
mod tests;
