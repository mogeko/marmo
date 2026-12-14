//! Shadowsocks 2022 (SIP022): keys, AEAD framing, addresses, and UDP packets.
//!
//! Only `2022-blake3-aes-128-gcm` and `2022-blake3-aes-256-gcm` are
//! implemented. The TCP request/response streams and replay caches build on
//! these primitives in the inbound/outbound layers.

use marmo_net::Endpoint;
use thiserror::Error;

use crate::address::{AddressError, socks};

/// AEAD tag length.
pub const TAG_LENGTH: usize = 16;
/// AEAD nonce length.
pub const NONCE_LENGTH: usize = 12;
/// Maximum plaintext body for one UDP packet.
pub const MAX_PAYLOAD: usize = 65_535;
/// Allowed timestamp skew in seconds.
pub const TIMESTAMP_WINDOW_S: u64 = 30;
/// Maximum request padding accepted by the server.
pub const MAX_PADDING: usize = 900;

const SUBKEY_CONTEXT: &str = "shadowsocks 2022 session subkey";
/// Reads a big-endian `u16` from two bytes.
fn read_u16(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

mod chunk;
mod crypto;
mod method;
mod tcp;
mod udp;

pub use self::chunk::{open_chunk, seal_chunk};
pub use self::crypto::{
    Window, derive_subkey, next_counter, nonce_from_counter, open, seal, validate_timestamp,
};
pub use self::method::{Key, Method};
pub use self::tcp::{
    ClientRequest, ClientRequestFixed, ServerResponse, ServerResponseFixed, decode_client_fixed,
    decode_client_request, decode_client_variable, decode_server_fixed, decode_server_response,
    decode_server_variable, encode_client_request, encode_server_response,
};
pub use self::udp::{Direction, UdpDecoded, UdpPacket, decode_udp_packet, encode_udp_packet};

/// Decodes a SOCKS-style address starting at `start`.
pub(crate) fn decode_address(bytes: &[u8], start: usize) -> Result<(Endpoint, usize), SsError> {
    socks::decode(bytes, start).map_err(map_address)
}

/// Encodes a SOCKS-style address into `out`.
pub(crate) fn encode_address(endpoint: &Endpoint, out: &mut [u8]) -> Result<usize, SsError> {
    socks::encode(endpoint, out).map_err(map_address)
}

fn map_address(error: AddressError) -> SsError {
    match error {
        AddressError::NoSpace => SsError::NoSpace,
        AddressError::Truncated | AddressError::EmptyDomain | AddressError::TruncatedDomain => {
            SsError::MalformedAddress
        }
        AddressError::InvalidDomain => SsError::InvalidDomain,
        AddressError::UnsupportedAddress => SsError::UnsupportedAddress,
    }
}

/// Why a Shadowsocks 2022 operation failed.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum SsError {
    /// The PSK was not valid base64 or had the wrong length.
    #[error("invalid pre-shared key")]
    InvalidKey,
    /// An AEAD operation failed.
    #[error("cryptographic failure")]
    Crypto,
    /// The authentication tag did not verify.
    #[error("authentication failed")]
    AuthenticationFailed,
    /// The output buffer was too small.
    #[error("output buffer is too small")]
    NoSpace,
    /// The UDP replay counter is exhausted.
    #[error("counter exhausted")]
    CounterExhausted,
    /// The address type is unknown.
    #[error("unsupported address type")]
    UnsupportedAddress,
    /// The address was truncated.
    #[error("malformed address")]
    MalformedAddress,
    /// The domain was empty, too long, or not UTF-8.
    #[error("invalid domain")]
    InvalidDomain,
    /// The authenticated body had the wrong type or fields.
    #[error("protocol violation")]
    ProtocolViolation,
    /// The packet was too short.
    #[error("malformed packet")]
    MalformedPacket,
    /// A server-to-client packet omitted the client session.
    #[error("missing client session")]
    MissingClientSession,
}

#[cfg(test)]
mod tests;
