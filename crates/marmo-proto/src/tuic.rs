//! TUIC v5 command and address codec (ADR-0036).
//!
//! The wire format is defined by
//! `tuic-protocol/tuic/SPEC.md` version `0x05`. Decoders return `None` when
//! more bytes are needed and a typed error for an invalid prefix. No decoder
//! allocates from an unvalidated length.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use marmo_net::Endpoint;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroize;

use crate::vless::Uuid;

/// Protocol version.
pub const VERSION: u8 = 0x05;
/// `Authenticate` command.
pub const COMMAND_AUTHENTICATE: u8 = 0x00;
/// `Connect` command.
pub const COMMAND_CONNECT: u8 = 0x01;
/// `Packet` command.
pub const COMMAND_PACKET: u8 = 0x02;
/// `Dissociate` command.
pub const COMMAND_DISSOCIATE: u8 = 0x03;
/// `Heartbeat` command.
pub const COMMAND_HEARTBEAT: u8 = 0x04;

/// No address; used by non-first UDP fragments.
pub const ADDRESS_NONE: u8 = 0xff;
/// Domain-name address.
pub const ADDRESS_DOMAIN: u8 = 0x00;
/// IPv4 address.
pub const ADDRESS_IPV4: u8 = 0x01;
/// IPv6 address.
pub const ADDRESS_IPV6: u8 = 0x02;

/// Maximum domain-name length.
pub const MAX_DOMAIN_LEN: usize = 255;
/// Maximum encoded address length including type and port.
pub const MAX_ADDRESS_LEN: usize = 1 + 1 + MAX_DOMAIN_LEN + 2;
/// Maximum fragments marmo accepts for one UDP datagram.
pub const MAX_FRAGMENTS: u8 = 64;
/// Length of an `Authenticate` command.
pub const AUTHENTICATE_LEN: usize = 2 + 16 + 32;
/// Maximum `Connect` command header length.
pub const CONNECT_HEADER_MAX: usize = 2 + MAX_ADDRESS_LEN;
/// Maximum `Packet` command header length, excluding payload.
pub const PACKET_HEADER_MAX: usize = 2 + 2 + 2 + 1 + 1 + 2 + MAX_ADDRESS_LEN;
/// Length of a `Dissociate` command.
pub const DISSOCIATE_LEN: usize = 4;

/// A TUIC v5 command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command {
    /// Connection authentication.
    Authenticate,
    /// TCP relay setup.
    Connect,
    /// UDP packet or fragment.
    Packet,
    /// UDP association teardown.
    Dissociate,
    /// Keep-alive.
    Heartbeat,
}

impl Command {
    /// Parses a command byte.
    pub fn from_byte(byte: u8) -> Result<Self, TuicError> {
        match byte {
            COMMAND_AUTHENTICATE => Ok(Self::Authenticate),
            COMMAND_CONNECT => Ok(Self::Connect),
            COMMAND_PACKET => Ok(Self::Packet),
            COMMAND_DISSOCIATE => Ok(Self::Dissociate),
            COMMAND_HEARTBEAT => Ok(Self::Heartbeat),
            other => Err(TuicError::Command(other)),
        }
    }

    /// Returns the wire byte.
    #[must_use]
    pub fn to_byte(self) -> u8 {
        match self {
            Self::Authenticate => COMMAND_AUTHENTICATE,
            Self::Connect => COMMAND_CONNECT,
            Self::Packet => COMMAND_PACKET,
            Self::Dissociate => COMMAND_DISSOCIATE,
            Self::Heartbeat => COMMAND_HEARTBEAT,
        }
    }
}

/// A parsed `Authenticate` command.
pub struct Authenticate {
    uuid: Uuid,
    token: [u8; 32],
}

impl Authenticate {
    /// Returns the client UUID.
    #[must_use]
    pub fn uuid(&self) -> &Uuid {
        &self.uuid
    }

    /// Returns the session-bound token.
    #[must_use]
    pub fn token(&self) -> &[u8; 32] {
        &self.token
    }
}

impl fmt::Debug for Authenticate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authenticate")
            .field("uuid", &self.uuid)
            .field("token", &"<redacted>")
            .finish()
    }
}

impl Drop for Authenticate {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

/// A parsed UDP `Packet` header.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PacketHeader {
    /// UDP association identifier.
    pub assoc_id: u16,
    /// Identifier shared by every fragment of one datagram.
    pub packet_id: u16,
    /// Number of fragments in the datagram.
    pub frag_total: u8,
    /// Index of this fragment.
    pub frag_id: u8,
    /// Payload length of this fragment.
    pub size: u16,
    /// Destination or source; `None` on continuation fragments.
    pub address: Option<Endpoint>,
}

/// Decodes the two-byte command head.
pub fn decode_command(bytes: &[u8]) -> Result<Option<Command>, TuicError> {
    if bytes.len() < 2 {
        return Ok(None);
    }
    if bytes[0] != VERSION {
        return Err(TuicError::Version(bytes[0]));
    }
    Command::from_byte(bytes[1]).map(Some)
}

/// Decodes a complete `Authenticate` command.
pub fn decode_authenticate(bytes: &[u8]) -> Result<Option<Authenticate>, TuicError> {
    if bytes.len() < AUTHENTICATE_LEN {
        return Ok(None);
    }
    if decode_command(bytes)? != Some(Command::Authenticate) {
        return Err(TuicError::Command(bytes[1]));
    }
    let mut uuid = [0_u8; 16];
    uuid.copy_from_slice(&bytes[2..18]);
    let mut token = [0_u8; 32];
    token.copy_from_slice(&bytes[18..50]);
    Ok(Some(Authenticate {
        uuid: Uuid::from_bytes(uuid),
        token,
    }))
}

/// Encodes a complete `Authenticate` command.
#[must_use]
pub fn encode_authenticate(uuid: &Uuid, token: &[u8; 32]) -> [u8; AUTHENTICATE_LEN] {
    let mut out = [0_u8; AUTHENTICATE_LEN];
    out[0] = VERSION;
    out[1] = COMMAND_AUTHENTICATE;
    out[2..18].copy_from_slice(uuid.as_bytes());
    out[18..50].copy_from_slice(token);
    out
}

/// Decodes a complete `Connect` command; the returned length is the header
/// length, and later bytes are application payload.
pub fn decode_connect(bytes: &[u8]) -> Result<Option<(Endpoint, usize)>, TuicError> {
    if bytes.len() < 2 {
        return Ok(None);
    }
    if decode_command(bytes)? != Some(Command::Connect) {
        return Err(TuicError::Command(bytes[1]));
    }
    let Some((address, consumed)) = decode_address(bytes, 2)? else {
        return Ok(None);
    };
    let address = address.ok_or(TuicError::AddressRequired)?;
    Ok(Some((address, consumed)))
}

/// Encodes a complete `Connect` command.
pub fn encode_connect(endpoint: &Endpoint) -> Result<Vec<u8>, TuicError> {
    let mut out = Vec::with_capacity(CONNECT_HEADER_MAX);
    out.push(VERSION);
    out.push(COMMAND_CONNECT);
    encode_address(endpoint, &mut out)?;
    Ok(out)
}

/// Decodes a complete `Packet` header; the returned length excludes payload.
pub fn decode_packet(bytes: &[u8]) -> Result<Option<(PacketHeader, usize)>, TuicError> {
    if bytes.len() < 10 {
        return Ok(None);
    }
    if decode_command(bytes)? != Some(Command::Packet) {
        return Err(TuicError::Command(bytes[1]));
    }
    let assoc_id = u16::from_be_bytes([bytes[2], bytes[3]]);
    let packet_id = u16::from_be_bytes([bytes[4], bytes[5]]);
    let frag_total = bytes[6];
    let frag_id = bytes[7];
    let size = u16::from_be_bytes([bytes[8], bytes[9]]);
    if frag_total == 0 || frag_total > MAX_FRAGMENTS || frag_id >= frag_total {
        return Err(TuicError::Fragment);
    }
    let Some((address, consumed)) = decode_address(bytes, 10)? else {
        return Ok(None);
    };
    if frag_id == 0 && address.is_none() {
        return Err(TuicError::AddressRequired);
    }
    Ok(Some((
        PacketHeader {
            assoc_id,
            packet_id,
            frag_total,
            frag_id,
            size,
            address,
        },
        consumed,
    )))
}

/// Encodes a complete `Packet` command with its payload.
pub fn encode_packet(header: &PacketHeader, payload: &[u8]) -> Result<Vec<u8>, TuicError> {
    if usize::from(header.size) != payload.len() {
        return Err(TuicError::Size);
    }
    if header.frag_total == 0
        || header.frag_total > MAX_FRAGMENTS
        || header.frag_id >= header.frag_total
    {
        return Err(TuicError::Fragment);
    }
    if header.frag_id == 0 && header.address.is_none() {
        return Err(TuicError::AddressRequired);
    }
    let mut out = Vec::with_capacity(PACKET_HEADER_MAX + payload.len());
    out.push(VERSION);
    out.push(COMMAND_PACKET);
    out.extend_from_slice(&header.assoc_id.to_be_bytes());
    out.extend_from_slice(&header.packet_id.to_be_bytes());
    out.push(header.frag_total);
    out.push(header.frag_id);
    out.extend_from_slice(&header.size.to_be_bytes());
    match header.address.as_ref() {
        Some(address) => encode_address(address, &mut out)?,
        None => out.push(ADDRESS_NONE),
    }
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes a complete `Dissociate` command.
pub fn decode_dissociate(bytes: &[u8]) -> Result<Option<u16>, TuicError> {
    if bytes.len() < DISSOCIATE_LEN {
        return Ok(None);
    }
    if decode_command(bytes)? != Some(Command::Dissociate) {
        return Err(TuicError::Command(bytes[1]));
    }
    Ok(Some(u16::from_be_bytes([bytes[2], bytes[3]])))
}

/// Encodes a `Dissociate` command.
#[must_use]
pub fn encode_dissociate(assoc_id: u16) -> [u8; DISSOCIATE_LEN] {
    let [high, low] = assoc_id.to_be_bytes();
    [VERSION, COMMAND_DISSOCIATE, high, low]
}

/// Encodes a `Heartbeat` command.
#[must_use]
pub fn encode_heartbeat() -> [u8; 2] {
    [VERSION, COMMAND_HEARTBEAT]
}

/// Decodes an address at `start`, returning the address (`None` for `0xff`)
/// and the next offset.
pub fn decode_address(
    bytes: &[u8], start: usize,
) -> Result<Option<(Option<Endpoint>, usize)>, TuicError> {
    if start >= bytes.len() {
        return Ok(None);
    }
    match bytes[start] {
        ADDRESS_NONE => Ok(Some((None, start + 1))),
        ADDRESS_IPV4 => {
            let end = start + 1 + 4 + 2;
            if bytes.len() < end {
                return Ok(None);
            }
            let address = Ipv4Addr::from([
                bytes[start + 1],
                bytes[start + 2],
                bytes[start + 3],
                bytes[start + 4],
            ]);
            let port = u16::from_be_bytes([bytes[start + 5], bytes[start + 6]]);
            Ok(Some((Some(Endpoint::from_ip(address.into(), port)), end)))
        }
        ADDRESS_IPV6 => {
            let end = start + 1 + 16 + 2;
            if bytes.len() < end {
                return Ok(None);
            }
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&bytes[start + 1..start + 17]);
            let port = u16::from_be_bytes([bytes[start + 17], bytes[start + 18]]);
            Ok(Some((
                Some(Endpoint::from_ip(Ipv6Addr::from(octets).into(), port)),
                end,
            )))
        }
        ADDRESS_DOMAIN => {
            if bytes.len() < start + 2 {
                return Ok(None);
            }
            let length = usize::from(bytes[start + 1]);
            if length == 0 {
                return Err(TuicError::Domain);
            }
            let end = start + 2 + length + 2;
            if bytes.len() < end {
                return Ok(None);
            }
            let name = std::str::from_utf8(&bytes[start + 2..start + 2 + length])
                .map_err(|_| TuicError::Domain)?;
            let port = u16::from_be_bytes([bytes[end - 2], bytes[end - 1]]);
            let endpoint = Endpoint::from_domain(name, port).map_err(|_| TuicError::Domain)?;
            Ok(Some((Some(endpoint), end)))
        }
        other => Err(TuicError::AddressType(other)),
    }
}

fn encode_address(endpoint: &Endpoint, out: &mut Vec<u8>) -> Result<(), TuicError> {
    match endpoint.ip() {
        Some(std::net::IpAddr::V4(address)) => {
            out.push(ADDRESS_IPV4);
            out.extend_from_slice(&address.octets());
            out.extend_from_slice(&endpoint.port().to_be_bytes());
        }
        Some(std::net::IpAddr::V6(address)) => {
            out.push(ADDRESS_IPV6);
            out.extend_from_slice(&address.octets());
            out.extend_from_slice(&endpoint.port().to_be_bytes());
        }
        None => {
            let domain = endpoint.domain().ok_or(TuicError::Domain)?;
            let length = u8::try_from(domain.len()).map_err(|_| TuicError::Domain)?;
            if length == 0 {
                return Err(TuicError::Domain);
            }
            out.push(ADDRESS_DOMAIN);
            out.push(length);
            out.extend_from_slice(domain.as_bytes());
            out.extend_from_slice(&endpoint.port().to_be_bytes());
        }
    }
    Ok(())
}

/// Compares an expected token with a candidate in constant time.
#[must_use]
pub fn token_matches(expected: &[u8; 32], candidate: &[u8]) -> bool {
    candidate.len() == expected.len() && expected.as_slice().ct_eq(candidate).into()
}

/// Why a TUIC command or address could not be decoded.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum TuicError {
    /// The protocol version is not v5.
    #[error("unsupported TUIC version {0}")]
    Version(u8),
    /// The command type is unknown.
    #[error("unknown TUIC command {0}")]
    Command(u8),
    /// The command type does not match the requested decoder.
    #[error("unexpected TUIC command")]
    WrongCommand,
    /// The address type is unknown.
    #[error("unsupported TUIC address type {0}")]
    AddressType(u8),
    /// A first fragment or `Connect` requires an address.
    #[error("TUIC address is required")]
    AddressRequired,
    /// The domain name is empty, too long, or not UTF-8.
    #[error("invalid TUIC domain")]
    Domain,
    /// Fragment fields are inconsistent.
    #[error("invalid TUIC fragment fields")]
    Fragment,
    /// The declared payload size does not match the payload.
    #[error("TUIC packet size does not match its payload")]
    Size,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint(host: &str, port: u16) -> Endpoint {
        Endpoint::parse(&format!("{host}:{port}")).expect("endpoint")
    }

    #[test]
    fn round_trips_authenticate() {
        let uuid = Uuid::parse("123e4567-e89b-12d3-a456-426614174000").expect("uuid");
        let token = [7_u8; 32];
        let encoded = encode_authenticate(&uuid, &token);
        assert_eq!(encoded[0], VERSION);
        assert_eq!(encoded[1], COMMAND_AUTHENTICATE);
        let decoded = decode_authenticate(&encoded)
            .expect("decode")
            .expect("complete");
        assert_eq!(decoded.uuid(), &uuid);
        assert!(token_matches(decoded.token(), &token));
        assert!(!token_matches(decoded.token(), &[8_u8; 32]));
    }

    #[test]
    fn round_trips_connect_for_every_address_type() {
        for text in ["127.0.0.1:443", "[2001:db8::1]:443", "example.com:443"] {
            let target = Endpoint::parse(text).expect("endpoint");
            let encoded = encode_connect(&target).expect("encode");
            let (decoded, consumed) = decode_connect(&encoded).expect("decode").expect("complete");
            assert_eq!(decoded, target);
            assert_eq!(consumed, encoded.len());
        }
    }

    #[test]
    fn round_trips_fragmented_packet() {
        let target = endpoint("example.com", 53);
        let first = PacketHeader {
            assoc_id: 7,
            packet_id: 9,
            frag_total: 2,
            frag_id: 0,
            size: 3,
            address: Some(target.clone()),
        };
        let encoded = encode_packet(&first, b"abc").expect("encode");
        let (decoded, consumed) = decode_packet(&encoded).expect("decode").expect("complete");
        assert_eq!(decoded, first);
        assert_eq!(&encoded[consumed..], b"abc");

        let next = PacketHeader {
            assoc_id: 7,
            packet_id: 9,
            frag_total: 2,
            frag_id: 1,
            size: 3,
            address: None,
        };
        let encoded = encode_packet(&next, b"def").expect("encode");
        let (decoded, _) = decode_packet(&encoded).expect("decode").expect("complete");
        assert_eq!(decoded.address, None);
    }

    #[test]
    fn rejects_invalid_prefixes() {
        assert!(matches!(
            decode_command(&[0x04, COMMAND_HEARTBEAT]),
            Err(TuicError::Version(4))
        ));
        assert!(matches!(
            decode_command(&[VERSION, 0x7f]),
            Err(TuicError::Command(0x7f))
        ));
        assert!(decode_command(&[VERSION]).expect("partial").is_none());

        let packet = [
            VERSION,
            COMMAND_PACKET,
            0,
            1,
            0,
            2,
            2,
            2,
            0,
            0,
            ADDRESS_NONE,
        ];
        assert!(matches!(decode_packet(&packet), Err(TuicError::Fragment)));

        let too_many = [
            VERSION,
            COMMAND_PACKET,
            0,
            1,
            0,
            2,
            65,
            0,
            0,
            0,
            ADDRESS_NONE,
        ];
        assert!(matches!(decode_packet(&too_many), Err(TuicError::Fragment)));

        let missing = [
            VERSION,
            COMMAND_PACKET,
            0,
            1,
            0,
            2,
            1,
            0,
            0,
            0,
            ADDRESS_NONE,
        ];
        assert!(matches!(
            decode_packet(&missing),
            Err(TuicError::AddressRequired)
        ));
    }

    #[test]
    fn rejects_a_size_mismatch() {
        let header = PacketHeader {
            assoc_id: 1,
            packet_id: 2,
            frag_total: 1,
            frag_id: 0,
            size: 3,
            address: Some(endpoint("127.0.0.1", 80)),
        };
        assert!(matches!(
            encode_packet(&header, b"xx"),
            Err(TuicError::Size)
        ));
    }

    #[test]
    fn round_trips_control_commands() {
        let encoded = encode_dissociate(0x1234);
        assert_eq!(decode_dissociate(&encoded).expect("decode"), Some(0x1234));
        assert_eq!(encode_heartbeat(), [VERSION, COMMAND_HEARTBEAT]);
    }
}
