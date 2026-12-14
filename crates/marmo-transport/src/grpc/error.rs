//! gRPC framing errors.

use std::io;

use thiserror::Error;

/// Why gRPC framing failed.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum GrpcError {
    /// The service name is not a bounded path prefix.
    #[error("invalid gRPC service name: {0}")]
    InvalidServiceName(&'static str),
    /// A peer sent a compressed message; compression is not supported.
    #[error("compressed gRPC messages are not supported")]
    Compressed,
    /// A declared message length exceeds [`crate::grpc::MAX_MESSAGE_SIZE`].
    #[error("gRPC message length {0} exceeds the {1} byte limit")]
    MessageTooLarge(usize, usize),
    /// A `MultiHunk` has more data entries than the limit allows.
    #[error("gRPC message has {0} hunks, exceeding the {1} limit")]
    TooManyHunks(usize, usize),
    /// The stream ended in the middle of a message.
    #[error("truncated gRPC message")]
    Truncated,
    /// The peer's gRPC trailers carry a non-zero status.
    #[error("gRPC status {0}")]
    Status(u32),
    /// The gRPC status trailer is malformed.
    #[error("malformed gRPC status trailer")]
    StatusMalformed,
    /// The request or response does not follow the gRPC HTTP/2 contract.
    #[error("gRPC protocol error: {0}")]
    Protocol(String),
}

impl GrpcError {
    pub(crate) fn io(self) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, self)
    }
}
