//! gRPC framing options and roles.

use super::error::GrpcError;
use super::framing::validate_service_name;

/// Largest gRPC message accepted.
pub const MAX_MESSAGE_SIZE: usize = 4 * 1024 * 1024;
/// Largest payload placed in one gRPC message.
pub const WRITE_CHUNK: usize = 16 * 1024;
/// Largest number of `MultiHunk` data entries accepted in one message.
pub const MAX_HUNKS_PER_MESSAGE: usize = 1024;
/// One compression flag byte and a four-byte big-endian length.
pub(super) const HEADER_LEN: usize = 5;
/// Protobuf field 1 with the length-delimited wire type.
pub(super) const HUNK_TAG: u8 = 0x0a;
/// A protobuf length varint is at most four bytes for a bounded message.
pub(super) const MAX_VARINT_BYTES: usize = 4;

/// How gRPC messages are framed.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum HunkMode {
    /// One `Hunk` per gRPC message, used by `/{service}/Tun`.
    #[default]
    Gun,
    /// A `MultiHunk` with one or more data entries, used by
    /// `/{service}/TunMulti`.
    Multi,
}

/// gRPC request and response metadata.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GrpcOptions {
    service: String,
    multi: bool,
}

impl GrpcOptions {
    /// Builds gun-mode options from an optional service name.
    ///
    /// The name is the path prefix used by the reference transport:
    /// `/{service}/Tun`. An empty name produces `/Tun`.
    pub fn new(service: impl Into<String>) -> Result<Self, GrpcError> {
        let service = service.into();
        validate_service_name(&service)?;
        Ok(Self {
            service,
            multi: false,
        })
    }

    /// Selects multi mode (`/{service}/TunMulti` and `MultiHunk`).
    #[must_use]
    pub fn with_multi(mut self, multi: bool) -> Self {
        self.multi = multi;
        self
    }

    /// Returns the configured service name.
    #[must_use]
    pub fn service(&self) -> &str {
        &self.service
    }

    /// Returns whether multi mode is selected.
    #[must_use]
    pub fn multi(&self) -> bool {
        self.multi
    }

    /// Returns the framing selected by [`Self::multi`].
    #[must_use]
    pub fn mode(&self) -> HunkMode {
        if self.multi {
            HunkMode::Multi
        } else {
            HunkMode::Gun
        }
    }

    /// Returns the gRPC method path for one framing mode.
    pub(crate) fn method_path_for(&self, mode: HunkMode) -> String {
        let method = match mode {
            HunkMode::Gun => "Tun",
            HunkMode::Multi => "TunMulti",
        };
        if self.service.is_empty() {
            format!("/{method}")
        } else {
            format!("/{}/{method}", self.service)
        }
    }

    /// Returns the gRPC method path for the configured mode.
    pub(crate) fn method_path(&self) -> String {
        self.method_path_for(self.mode())
    }
}

/// Whether a [`crate::grpc::GrpcStream`] is the client or the server side.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrpcRole {
    /// The HTTP/2 client side.
    Client,
    /// The HTTP/2 server side.
    Server,
}
