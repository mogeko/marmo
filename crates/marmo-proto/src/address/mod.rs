//! Shared address dialects used by several wire codecs.
//!
//! `xray` carries a bare IPv4/domain/IPv6 tag with no port; `socks` carries
//! the SOCKS/Shadowsocks/Trojan layout with a trailing port. TUIC keeps its
//! own dialect and is not part of these modules.

use thiserror::Error;

pub mod socks;
pub mod xray;

/// Why a shared address operation failed.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub(crate) enum AddressError {
    /// The output buffer was too small.
    #[error("output buffer is too small")]
    NoSpace,
    /// The input ended before the fixed part of the address.
    #[error("malformed address")]
    Truncated,
    /// The domain length byte was zero.
    #[error("malformed address")]
    EmptyDomain,
    /// The input ended inside the domain or port.
    #[error("malformed address")]
    TruncatedDomain,
    /// The domain was too long, not UTF-8, or otherwise invalid.
    #[error("invalid domain")]
    InvalidDomain,
    /// The address type is unknown.
    #[error("unsupported address type")]
    UnsupportedAddress,
}
