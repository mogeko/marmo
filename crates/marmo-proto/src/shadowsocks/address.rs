//! SOCKS-style address encoding used by Shadowsocks 2022.

use marmo_net::Endpoint;

use super::{SsError, read_u16};

/// Decodes an address starting at `start`; `Ok(None)` is not used here.
pub fn decode_address(bytes: &[u8], start: usize) -> Result<(Endpoint, usize), SsError> {
    if start >= bytes.len() {
        return Err(SsError::MalformedAddress);
    }
    let mut offset = start;
    let address_type = bytes[offset];
    offset += 1;
    match address_type {
        0x01 => {
            if offset + 6 > bytes.len() {
                return Err(SsError::MalformedAddress);
            }
            let address = std::net::Ipv4Addr::from([
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
            ]);
            let port = read_u16(&bytes[offset + 4..offset + 6]);
            Ok((Endpoint::from_ip(address.into(), port), offset + 6))
        }
        0x03 => {
            if offset + 1 > bytes.len() {
                return Err(SsError::MalformedAddress);
            }
            let length = usize::from(bytes[offset]);
            offset += 1;
            if length == 0 || offset + length + 2 > bytes.len() {
                return Err(SsError::MalformedAddress);
            }
            let name = std::str::from_utf8(&bytes[offset..offset + length])
                .map_err(|_| SsError::InvalidDomain)?;
            offset += length;
            let port = read_u16(&bytes[offset..offset + 2]);
            let endpoint = Endpoint::from_domain(name, port).map_err(|_| SsError::InvalidDomain)?;
            Ok((endpoint, offset + 2))
        }
        0x04 => {
            if offset + 18 > bytes.len() {
                return Err(SsError::MalformedAddress);
            }
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&bytes[offset..offset + 16]);
            let port = read_u16(&bytes[offset + 16..offset + 18]);
            Ok((
                Endpoint::from_ip(std::net::Ipv6Addr::from(octets).into(), port),
                offset + 18,
            ))
        }
        _ => Err(SsError::UnsupportedAddress),
    }
}

/// Encodes an `ATYP` address into `out`.
pub fn encode_address(endpoint: &Endpoint, out: &mut [u8]) -> Result<usize, SsError> {
    match endpoint.ip() {
        Some(std::net::IpAddr::V4(address)) => {
            if out.len() < 7 {
                return Err(SsError::NoSpace);
            }
            out[0] = 0x01;
            out[1..5].copy_from_slice(&address.octets());
            out[5..7].copy_from_slice(&endpoint.port().to_be_bytes());
            Ok(7)
        }
        Some(std::net::IpAddr::V6(address)) => {
            if out.len() < 19 {
                return Err(SsError::NoSpace);
            }
            out[0] = 0x04;
            out[1..17].copy_from_slice(&address.octets());
            out[17..19].copy_from_slice(&endpoint.port().to_be_bytes());
            Ok(19)
        }
        None => {
            let domain = endpoint.domain().ok_or(SsError::InvalidDomain)?;
            let length = u8::try_from(domain.len()).map_err(|_| SsError::InvalidDomain)?;
            if length == 0 {
                return Err(SsError::InvalidDomain);
            }
            let needed = 1 + 1 + domain.len() + 2;
            if out.len() < needed {
                return Err(SsError::NoSpace);
            }
            out[0] = 0x03;
            out[1] = length;
            out[2..2 + domain.len()].copy_from_slice(domain.as_bytes());
            out[2 + domain.len()..needed].copy_from_slice(&endpoint.port().to_be_bytes());
            Ok(needed)
        }
    }
}
