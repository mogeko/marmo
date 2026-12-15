//! Hysteria2 TCP request/response and UDP datagram codec (ADR-0037).
//!
//! The wire format is defined by `HyNetworks/hysteria/PROTOCOL.md`. Varints are
//! QUIC variable-length integers (RFC 9000 §16); every decoder is incremental
//! and returns `None` until enough bytes are present.

use std::fmt;

use marmo_net::Endpoint;
use subtle::ConstantTimeEq;
use thiserror::Error;

/// TCP request command identifier.
pub const TCP_REQUEST_ID: u64 = 0x401;
/// Successful TCP response status.
pub const TCP_STATUS_OK: u8 = 0x00;
/// Failed TCP response status.
pub const TCP_STATUS_ERROR: u8 = 0x01;
/// Maximum UTF-8 address string length.
pub const MAX_ADDRESS_LEN: usize = 2048;
/// Maximum TCP request/response padding.
pub const MAX_PADDING: usize = 4096;
/// Maximum TCP response message.
pub const MAX_MESSAGE: usize = 2048;
/// Maximum UDP fragments in one datagram.
pub const MAX_FRAGMENTS: u8 = 64;
/// Maximum reassembled UDP payload.
pub const MAX_UDP_PAYLOAD: usize = 65_535;

/// Compares an authentication string in constant time.
#[must_use]
pub fn auth_matches(expected: &str, candidate: &str) -> bool {
    expected.as_bytes().ct_eq(candidate.as_bytes()).into()
}

/// A decoded QUIC varint.
pub fn decode_varint(bytes: &[u8]) -> Result<Option<(u64, usize)>, Hysteria2Error> {
    let Some(first) = bytes.first().copied() else {
        return Ok(None);
    };
    let length = 1 << (first >> 6);
    if bytes.len() < length {
        return Ok(None);
    }
    let mut value = u64::from(first & 0x3f);
    for byte in &bytes[1..length] {
        value = (value << 8) | u64::from(*byte);
    }
    Ok(Some((value, length)))
}

/// Encodes a QUIC varint into `out`.
pub fn encode_varint(value: u64, out: &mut Vec<u8>) {
    if value < 64 {
        out.push(value as u8);
    } else if value < 16_384 {
        out.extend_from_slice(&(0x4000 | value as u16).to_be_bytes());
    } else if value < 1_073_741_824 {
        out.extend_from_slice(&(0x8000_0000 | value as u32).to_be_bytes());
    } else {
        out.extend_from_slice(&(0xc000_0000_0000_0000 | value).to_be_bytes());
    }
}

/// Decodes a TCP request, returning the target and consumed header length.
pub fn decode_tcp_request(bytes: &[u8]) -> Result<Option<(Endpoint, usize)>, Hysteria2Error> {
    let Some((id, mut offset)) = decode_varint(bytes)? else {
        return Ok(None);
    };
    if id != TCP_REQUEST_ID {
        return Err(Hysteria2Error::TcpCommand(id));
    }
    let Some((address_len, length)) = decode_varint(&bytes[offset..])? else {
        return Ok(None);
    };
    offset += length;
    let address_len = usize::try_from(address_len).map_err(|_| Hysteria2Error::Address)?;
    if address_len == 0 || address_len > MAX_ADDRESS_LEN {
        return Err(Hysteria2Error::Address);
    }
    if bytes.len() < offset + address_len {
        return Ok(None);
    }
    let address = std::str::from_utf8(&bytes[offset..offset + address_len])
        .map_err(|_| Hysteria2Error::Address)?;
    let target = Endpoint::parse(address).map_err(|_| Hysteria2Error::Address)?;
    offset += address_len;
    let Some((padding_len, length)) = decode_varint(&bytes[offset..])? else {
        return Ok(None);
    };
    offset += length;
    let padding_len = usize::try_from(padding_len).map_err(|_| Hysteria2Error::Padding)?;
    if padding_len > MAX_PADDING {
        return Err(Hysteria2Error::Padding);
    }
    if bytes.len() < offset + padding_len {
        return Ok(None);
    }
    Ok(Some((target, offset + padding_len)))
}

/// Encodes a TCP request.
pub fn encode_tcp_request(target: &Endpoint, padding: &[u8]) -> Result<Vec<u8>, Hysteria2Error> {
    if padding.len() > MAX_PADDING {
        return Err(Hysteria2Error::Padding);
    }
    let address = target.to_string();
    if address.len() > MAX_ADDRESS_LEN {
        return Err(Hysteria2Error::Address);
    }
    let mut out = Vec::with_capacity(16 + address.len() + padding.len());
    encode_varint(TCP_REQUEST_ID, &mut out);
    encode_varint(address.len() as u64, &mut out);
    out.extend_from_slice(address.as_bytes());
    encode_varint(padding.len() as u64, &mut out);
    out.extend_from_slice(padding);
    Ok(out)
}

/// A decoded TCP response head.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TcpResponse {
    /// Status byte.
    pub status: u8,
    /// Optional error message.
    pub message: String,
    /// Consumed header length.
    pub consumed: usize,
}

/// Decodes a TCP response head.
pub fn decode_tcp_response(bytes: &[u8]) -> Result<Option<TcpResponse>, Hysteria2Error> {
    let Some(status) = bytes.first().copied() else {
        return Ok(None);
    };
    if status > TCP_STATUS_ERROR {
        return Err(Hysteria2Error::Status(status));
    }
    let Some((message_len, mut offset)) = decode_varint(&bytes[1..])? else {
        return Ok(None);
    };
    offset += 1;
    let message_len = usize::try_from(message_len).map_err(|_| Hysteria2Error::Message)?;
    if message_len > MAX_MESSAGE {
        return Err(Hysteria2Error::Message);
    }
    if bytes.len() < offset + message_len {
        return Ok(None);
    }
    let message = std::str::from_utf8(&bytes[offset..offset + message_len])
        .map_err(|_| Hysteria2Error::Message)?
        .to_owned();
    offset += message_len;
    let Some((padding_len, length)) = decode_varint(&bytes[offset..])? else {
        return Ok(None);
    };
    offset += length;
    let padding_len = usize::try_from(padding_len).map_err(|_| Hysteria2Error::Padding)?;
    if padding_len > MAX_PADDING {
        return Err(Hysteria2Error::Padding);
    }
    if bytes.len() < offset + padding_len {
        return Ok(None);
    }
    Ok(Some(TcpResponse {
        status,
        message,
        consumed: offset + padding_len,
    }))
}

/// Encodes a TCP response.
pub fn encode_tcp_response(
    status: u8, message: &str, padding: &[u8],
) -> Result<Vec<u8>, Hysteria2Error> {
    if status > TCP_STATUS_ERROR {
        return Err(Hysteria2Error::Status(status));
    }
    if message.len() > MAX_MESSAGE {
        return Err(Hysteria2Error::Message);
    }
    if padding.len() > MAX_PADDING {
        return Err(Hysteria2Error::Padding);
    }
    let mut out = Vec::with_capacity(8 + message.len() + padding.len());
    out.push(status);
    encode_varint(message.len() as u64, &mut out);
    out.extend_from_slice(message.as_bytes());
    encode_varint(padding.len() as u64, &mut out);
    out.extend_from_slice(padding);
    Ok(out)
}

/// A decoded Hysteria2 UDP message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UdpMessage {
    /// UDP session identifier.
    pub session_id: u32,
    /// Packet identifier shared by fragments.
    pub packet_id: u16,
    /// Fragment index.
    pub fragment_id: u8,
    /// Fragment count.
    pub fragment_count: u8,
    /// Destination or source.
    pub address: Endpoint,
    /// Fragment payload.
    pub payload: Vec<u8>,
}

/// Decodes a UDP message datagram.
pub fn decode_udp_message(bytes: &[u8]) -> Result<Option<UdpMessage>, Hysteria2Error> {
    if bytes.len() < 8 {
        return Ok(None);
    }
    let session_id = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let packet_id = u16::from_be_bytes([bytes[4], bytes[5]]);
    let fragment_id = bytes[6];
    let fragment_count = bytes[7];
    if fragment_count == 0 || fragment_count > MAX_FRAGMENTS || fragment_id >= fragment_count {
        return Err(Hysteria2Error::Fragment);
    }
    let Some((address_len, length)) = decode_varint(&bytes[8..])? else {
        return Ok(None);
    };
    let offset = 8 + length;
    let address_len = usize::try_from(address_len).map_err(|_| Hysteria2Error::Address)?;
    if address_len == 0 || address_len > MAX_ADDRESS_LEN {
        return Err(Hysteria2Error::Address);
    }
    if bytes.len() < offset + address_len {
        return Ok(None);
    }
    let address = std::str::from_utf8(&bytes[offset..offset + address_len])
        .map_err(|_| Hysteria2Error::Address)?;
    let address = Endpoint::parse(address).map_err(|_| Hysteria2Error::Address)?;
    let payload = bytes[offset + address_len..].to_vec();
    if payload.len() > MAX_UDP_PAYLOAD {
        return Err(Hysteria2Error::Payload);
    }
    Ok(Some(UdpMessage {
        session_id,
        packet_id,
        fragment_id,
        fragment_count,
        address,
        payload,
    }))
}

/// Encodes a UDP message datagram.
pub fn encode_udp_message(message: &UdpMessage) -> Result<Vec<u8>, Hysteria2Error> {
    if message.fragment_count == 0
        || message.fragment_count > MAX_FRAGMENTS
        || message.fragment_id >= message.fragment_count
    {
        return Err(Hysteria2Error::Fragment);
    }
    if message.payload.len() > MAX_UDP_PAYLOAD {
        return Err(Hysteria2Error::Payload);
    }
    let address = message.address.to_string();
    if address.len() > MAX_ADDRESS_LEN {
        return Err(Hysteria2Error::Address);
    }
    let mut out = Vec::with_capacity(16 + address.len() + message.payload.len());
    out.extend_from_slice(&message.session_id.to_be_bytes());
    out.extend_from_slice(&message.packet_id.to_be_bytes());
    out.push(message.fragment_id);
    out.push(message.fragment_count);
    encode_varint(address.len() as u64, &mut out);
    out.extend_from_slice(address.as_bytes());
    out.extend_from_slice(&message.payload);
    Ok(out)
}

/// Why a Hysteria2 message could not be decoded.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum Hysteria2Error {
    /// The TCP request command was not `0x401`.
    #[error("unsupported Hysteria2 TCP command {0}")]
    TcpCommand(u64),
    /// The TCP response status is unknown.
    #[error("invalid Hysteria2 TCP status {0}")]
    Status(u8),
    /// The address string is empty, too long, or not a valid endpoint.
    #[error("invalid Hysteria2 address")]
    Address,
    /// The padding exceeds its bound.
    #[error("Hysteria2 padding is too large")]
    Padding,
    /// The response message exceeds its bound.
    #[error("Hysteria2 message is too large")]
    Message,
    /// Fragment fields are inconsistent.
    #[error("invalid Hysteria2 fragment fields")]
    Fragment,
    /// The UDP payload exceeds its bound.
    #[error("Hysteria2 payload is too large")]
    Payload,
}

impl fmt::Display for TcpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "status={} message={}", self.status, self.message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_varints() {
        for value in [0, 63, 64, 16_383, 16_384, 1_073_741_823, 1_073_741_824] {
            let mut out = Vec::new();
            encode_varint(value, &mut out);
            let (decoded, length) = decode_varint(&out).expect("decode").expect("complete");
            assert_eq!(decoded, value);
            assert_eq!(length, out.len());
        }
        assert!(decode_varint(&[0x40]).expect("partial").is_none());
    }

    #[test]
    fn round_trips_tcp_messages() {
        let target = Endpoint::parse("example.com:443").expect("endpoint");
        let request = encode_tcp_request(&target, b"padding").expect("request");
        let (decoded, consumed) = decode_tcp_request(&request)
            .expect("decode")
            .expect("complete");
        assert_eq!(decoded, target);
        assert_eq!(consumed, request.len());

        let response = encode_tcp_response(TCP_STATUS_OK, "", b"pad").expect("response");
        let decoded = decode_tcp_response(&response)
            .expect("decode")
            .expect("complete");
        assert_eq!(decoded.status, TCP_STATUS_OK);
        assert_eq!(decoded.consumed, response.len());
    }

    #[test]
    fn round_trips_udp_messages() {
        let message = UdpMessage {
            session_id: 7,
            packet_id: 9,
            fragment_id: 0,
            fragment_count: 2,
            address: Endpoint::parse("[2001:db8::1]:53").expect("endpoint"),
            payload: b"payload".to_vec(),
        };
        let encoded = encode_udp_message(&message).expect("encode");
        let decoded = decode_udp_message(&encoded)
            .expect("decode")
            .expect("complete");
        assert_eq!(decoded, message);
    }

    #[test]
    fn rejects_invalid_fields() {
        let bad_status = encode_tcp_response(2, "", &[]).expect_err("status");
        assert!(matches!(bad_status, Hysteria2Error::Status(2)));
        let too_many = UdpMessage {
            session_id: 1,
            packet_id: 1,
            fragment_id: 0,
            fragment_count: 65,
            address: Endpoint::parse("127.0.0.1:1").expect("endpoint"),
            payload: Vec::new(),
        };
        assert!(matches!(
            encode_udp_message(&too_many),
            Err(Hysteria2Error::Fragment)
        ));
    }
}
