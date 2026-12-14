//! Xray address layout used by VLESS, VMess, and Mux.Cool.

use marmo_net::Endpoint;

use super::AddressError;

/// IPv4 address type.
pub(crate) const ATYP_IPV4: u8 = 1;
/// Domain address type.
pub(crate) const ATYP_DOMAIN: u8 = 2;
/// IPv6 address type.
pub(crate) const ATYP_IPV6: u8 = 3;

/// Encodes an Xray address, excluding the port.
pub(crate) fn encode(endpoint: &Endpoint, out: &mut [u8]) -> Result<usize, AddressError> {
    match endpoint.ip() {
        Some(std::net::IpAddr::V4(address)) => {
            if out.len() < 5 {
                return Err(AddressError::NoSpace);
            }
            out[0] = ATYP_IPV4;
            out[1..5].copy_from_slice(&address.octets());
            Ok(5)
        }
        Some(std::net::IpAddr::V6(address)) => {
            if out.len() < 17 {
                return Err(AddressError::NoSpace);
            }
            out[0] = ATYP_IPV6;
            out[1..17].copy_from_slice(&address.octets());
            Ok(17)
        }
        None => {
            let domain = endpoint.domain().ok_or(AddressError::InvalidDomain)?;
            let length = u8::try_from(domain.len()).map_err(|_| AddressError::InvalidDomain)?;
            if length == 0 {
                return Err(AddressError::InvalidDomain);
            }
            let needed = 2 + domain.len();
            if out.len() < needed {
                return Err(AddressError::NoSpace);
            }
            out[0] = ATYP_DOMAIN;
            out[1] = length;
            out[2..needed].copy_from_slice(domain.as_bytes());
            Ok(needed)
        }
    }
}

/// Decodes an Xray address starting at `start`; `Ok(None)` means more bytes.
pub(crate) fn decode(
    bytes: &[u8], start: usize, port: u16,
) -> Result<Option<(Endpoint, usize)>, AddressError> {
    if start >= bytes.len() {
        return Ok(None);
    }
    let address_type = bytes[start];
    match address_type {
        ATYP_IPV4 => {
            let end = start + 1 + 4;
            if bytes.len() < end {
                return Ok(None);
            }
            let address = std::net::Ipv4Addr::from([
                bytes[start + 1],
                bytes[start + 2],
                bytes[start + 3],
                bytes[start + 4],
            ]);
            Ok(Some((Endpoint::from_ip(address.into(), port), end)))
        }
        ATYP_IPV6 => {
            let end = start + 1 + 16;
            if bytes.len() < end {
                return Ok(None);
            }
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&bytes[start + 1..end]);
            Ok(Some((
                Endpoint::from_ip(std::net::Ipv6Addr::from(octets).into(), port),
                end,
            )))
        }
        ATYP_DOMAIN => {
            if bytes.len() < start + 2 {
                return Ok(None);
            }
            let length = usize::from(bytes[start + 1]);
            if length == 0 {
                return Err(AddressError::InvalidDomain);
            }
            let end = start + 2 + length;
            if bytes.len() < end {
                return Ok(None);
            }
            let name = std::str::from_utf8(&bytes[start + 2..end])
                .map_err(|_| AddressError::InvalidDomain)?;
            let endpoint =
                Endpoint::from_domain(name, port).map_err(|_| AddressError::InvalidDomain)?;
            Ok(Some((endpoint, end)))
        }
        _ => Err(AddressError::UnsupportedAddress),
    }
}
