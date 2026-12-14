//! VMess AEAD codec: auth IDs, instructions, responses, and chunked bodies.
//!
//! Only the AEAD header authentication is implemented. Legacy MD5 + AES-128-CFB
//! headers, body `None`/`Zero`, and the authenticated-length experiment are
//! rejected. The codec performs no I/O and never reads the clock; callers pass
//! `now_unix` and all random material.

use thiserror::Error;

/// VMess protocol version.
pub const VERSION: u8 = 1;
/// Auth-ID length.
pub const AUTH_ID_LEN: usize = 16;
/// Connection nonce length.
pub const CONNECTION_NONCE_LEN: usize = 8;
/// Encrypted instruction-length block: 2 bytes plus a 16-byte tag.
pub const LENGTH_BLOCK_LEN: usize = 2 + TAG_LEN;
/// AEAD tag length.
pub const TAG_LEN: usize = 16;
/// Maximum decrypted instruction length.
pub const INSTRUCTION_MAX: usize = 317;
/// Maximum padding bytes in the instruction.
pub const HEADER_PADDING_MAX: usize = 15;
/// Maximum request header on the wire.
pub const REQUEST_HEADER_MAX: usize =
    AUTH_ID_LEN + LENGTH_BLOCK_LEN + CONNECTION_NONCE_LEN + INSTRUCTION_MAX + TAG_LEN;
/// Maximum chunk length, including the tag and padding.
pub const CHUNK_LENGTH_MAX: usize = 16 * 1024;
/// Maximum chunk padding.
pub const CHUNK_PADDING_MAX: usize = 63;
/// Maximum payload the encoder accepts for one chunk.
pub const CHUNK_PLAINTEXT_MAX: usize = CHUNK_LENGTH_MAX - TAG_LEN - CHUNK_PADDING_MAX;
/// Maximum chunk bytes on the wire.
pub const CHUNK_WIRE_MAX: usize = 2 + CHUNK_LENGTH_MAX;
/// Maximum chunks per direction before the key must not be reused.
pub const MAX_CHUNKS: u32 = 65_536;
/// Accepted clock skew for the auth-ID timestamp.
pub const TIMESTAMP_WINDOW_S: u64 = 120;
/// TCP command.
pub const COMMAND_TCP: u8 = 1;
/// UDP command.
pub const COMMAND_UDP: u8 = 2;
/// Mux command.
pub const COMMAND_MUX: u8 = 3;
/// Stream option.
pub const OPTION_STREAM: u8 = 0x01;
/// Deprecated connection-reuse option; ignored when set.
pub const OPTION_REUSE: u8 = 0x02;
/// Chunk-mask option.
pub const OPTION_MASKING: u8 = 0x04;
/// Global padding option.
pub const OPTION_PADDING: u8 = 0x08;
/// Authenticated-length experiment; not supported.
pub const OPTION_AUTHENTICATED_LENGTH: u8 = 0x10;
/// Body security: AES-128-GCM.
pub const SECURITY_AES128_GCM: u8 = 0x03;
/// Body security: ChaCha20-Poly1305.
pub const SECURITY_CHACHA20_POLY1305: u8 = 0x04;
/// Synthetic Mux.Cool target domain.
pub const MUX_DOMAIN: &str = "v1.mux.cool";
/// Synthetic Mux.Cool target port.
pub const MUX_PORT: u16 = 0;

/// Body cipher selected by the instruction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Security {
    /// AES-128-GCM (`0x03`).
    Aes128Gcm,
    /// ChaCha20-Poly1305 (`0x04`).
    ChaCha20Poly1305,
}

impl Security {
    /// Parses the four-bit security value.
    pub fn from_wire(value: u8) -> Result<Self, VmessError> {
        match value {
            SECURITY_AES128_GCM => Ok(Self::Aes128Gcm),
            SECURITY_CHACHA20_POLY1305 => Ok(Self::ChaCha20Poly1305),
            _ => Err(VmessError::UnsupportedSecurity),
        }
    }

    /// Returns the four-bit security value.
    #[must_use]
    pub const fn to_wire(self) -> u8 {
        match self {
            Self::Aes128Gcm => SECURITY_AES128_GCM,
            Self::ChaCha20Poly1305 => SECURITY_CHACHA20_POLY1305,
        }
    }
}

/// UUID-derived command key, compared and zeroized as a secret.
mod auth;
mod body;
mod crypto;
mod kdf;
mod request;
mod response;

pub use self::auth::CmdKey;
pub use self::body::{ChunkDecoder, ChunkEncoder, ChunkProgress};
pub use self::kdf::response_keys;
pub use self::request::{
    Request, RequestProgress, RequestSecrets, RequestSpec, encode_request, is_mux_target,
    request_progress,
};
pub use self::response::{ResponseProgress, encode_response, response_progress};

/// Why a VMess operation failed.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum VmessError {
    /// The output buffer was too small.
    #[error("output buffer is too small")]
    NoSpace,
    /// The instruction or a frame is malformed.
    #[error("invalid VMess header")]
    InvalidHeader,
    /// The instruction length exceeds the fixed bound.
    #[error("VMess header is too big")]
    HeaderTooBig,
    /// The command is not supported.
    #[error("unsupported VMess command")]
    UnsupportedCommand,
    /// The body security value is not supported.
    #[error("unsupported VMess security")]
    UnsupportedSecurity,
    /// An option bit is not supported.
    #[error("unsupported VMess option")]
    UnsupportedOption,
    /// The authenticated data did not verify.
    #[error("VMess authentication failed")]
    AuthenticationFailed,
    /// The 16-bit chunk counter is exhausted.
    #[error("VMess chunk limit reached")]
    ChunkLimit,
    /// A payload is too large for one chunk.
    #[error("VMess message is too big")]
    MessageTooBig,
    /// A cryptographic primitive rejected its input.
    #[error("VMess crypto error")]
    Crypto,
}

#[cfg(test)]
mod tests;
