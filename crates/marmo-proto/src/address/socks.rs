//! SOCKS-style address layout used by Shadowsocks 2022 and Trojan.

use marmo_net::Endpoint;

use super::AddressError;

/// IPv4 address type.
pub(crate) const ATYP_IPV4: u8 = 1;
/// Domain address type.
pub(crate) const ATYP_DOMAIN: u8 = 3;
/// IPv6 address type.
pub(crate) const ATYP_IPV6: u8 = 4;

/// Decodes a SOCKS-style address starting at `start`.
pub(crate) fn decode(bytes: &[u8], start: usize) -> Result<(Endpoint, usize), AddressError> {
    if start >= bytes.len() {
        return Err(AddressError::Truncated);
    }
    let mut offset = start;
    let address_type = bytes[offset];
    offset += 1;
    match address_type {
        ATYP_IPV4 => {
            if offset + 6 > bytes.len() {
                return Err(AddressError::Truncated);
            }
            let address = std::net::Ipv4Addr::from([
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
            ]);
            let port = u16::from_be_bytes([bytes[offset + 4], bytes[offset + 5]]);
            Ok((Endpoint::from_ip(address.into(), port), offset + 6))
        }
        ATYP_IPV6 => {
            if offset + 18 > bytes.len() {
                return Err(AddressError::Truncated);
            }
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&bytes[offset..offset + 16]);
            let port = u16::from_be_bytes([bytes[offset + 16], bytes[offset + 17]]);
            Ok((
                Endpoint::from_ip(std::net::Ipv6Addr::from(octets).into(), port),
                offset + 18,
            ))
        }
        ATYP_DOMAIN => {
            if offset + 3 > bytes.len() {
                return Err(AddressError::Truncated);
            }
            let length = usize::from(bytes[offset]);
            offset += 1;
            if length == 0 {
                return Err(AddressError::EmptyDomain);
            }
            if offset + length + 2 > bytes.len() {
                return Err(AddressError::TruncatedDomain);
            }
            let name = std::str::from_utf8(&bytes[offset..offset + length])
                .map_err(|_| AddressError::InvalidDomain)?;
            offset += length;
            let port = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
            let endpoint =
                Endpoint::from_domain(name, port).map_err(|_| AddressError::InvalidDomain)?;
            Ok((endpoint, offset + 2))
        }
        _ => Err(AddressError::UnsupportedAddress),
    }
}

/// Encodes a SOCKS-style address into `out`.
pub(crate) fn encode(endpoint: &Endpoint, out: &mut [u8]) -> Result<usize, AddressError> {
    match endpoint.ip() {
        Some(std::net::IpAddr::V4(address)) => {
            if out.len() < 7 {
                return Err(AddressError::NoSpace);
            }
            out[0] = ATYP_IPV4;
            out[1..5].copy_from_slice(&address.octets());
            out[5..7].copy_from_slice(&endpoint.port().to_be_bytes());
            Ok(7)
        }
        Some(std::net::IpAddr::V6(address)) => {
            if out.len() < 19 {
                return Err(AddressError::NoSpace);
            }
            out[0] = ATYP_IPV6;
            out[1..17].copy_from_slice(&address.octets());
            out[17..19].copy_from_slice(&endpoint.port().to_be_bytes());
            Ok(19)
        }
        None => {
            let domain = endpoint.domain().ok_or(AddressError::InvalidDomain)?;
            let length = u8::try_from(domain.len()).map_err(|_| AddressError::InvalidDomain)?;
            if length == 0 {
                return Err(AddressError::InvalidDomain);
            }
            let needed = 1 + 1 + domain.len() + 2;
            if out.len() < needed {
                return Err(AddressError::NoSpace);
            }
            out[0] = ATYP_DOMAIN;
            out[1] = length;
            out[2..2 + domain.len()].copy_from_slice(domain.as_bytes());
            out[2 + domain.len()..needed].copy_from_slice(&endpoint.port().to_be_bytes());
            Ok(needed)
        }
    }
}
