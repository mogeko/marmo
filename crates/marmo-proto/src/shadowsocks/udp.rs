//! Shadowsocks 2022 UDP packet framing.

use std::fmt;

use marmo_net::Endpoint;
use zeroize::Zeroize;

use super::crypto::{aes_block_decrypt, aes_block_encrypt, derive_subkey, open, seal};
use super::method::{Key, Method};
use super::{
    MAX_PADDING, MAX_PAYLOAD, NONCE_LENGTH, SsError, TAG_LENGTH, decode_address, encode_address,
    read_u16,
};

/// Direction of a Shadowsocks 2022 UDP packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    /// Client to server.
    ClientToServer,
    /// Server to client.
    ServerToClient,
}

/// One UDP packet before encoding.
pub struct UdpPacket<'a> {
    /// Direction and body type.
    pub direction: Direction,
    /// Session ID (also the subkey salt).
    pub session_id: [u8; 8],
    /// Monotonic packet ID.
    pub packet_id: u64,
    /// Client session echoed by server-to-client packets.
    pub client_session_id: Option<[u8; 8]>,
    /// Destination or source address.
    pub destination: &'a Endpoint,
    /// Payload after the address.
    pub payload: &'a [u8],
    /// Padding length; padding bytes are zero.
    pub padding_len: u16,
    /// Unix timestamp in seconds.
    pub timestamp: u64,
}

/// A decoded UDP packet borrowing the plaintext buffer.
#[derive(Clone, Eq, PartialEq)]
pub struct UdpDecoded<'a> {
    /// Direction read from the authenticated body.
    pub direction: Direction,
    /// Session ID.
    pub session_id: [u8; 8],
    /// Packet ID.
    pub packet_id: u64,
    /// Client session echoed by server-to-client packets.
    pub client_session_id: Option<[u8; 8]>,
    /// Timestamp from the body.
    pub timestamp: u64,
    /// Source or destination address.
    pub destination: Endpoint,
    /// Payload.
    pub payload: &'a [u8],
}

impl fmt::Debug for UdpDecoded<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UdpDecoded")
            .field("direction", &self.direction)
            .field("session_id", &self.session_id)
            .field("packet_id", &self.packet_id)
            .field("client_session_id", &self.client_session_id)
            .field("timestamp", &self.timestamp)
            .field("destination", &self.destination)
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

impl UdpPacket<'_> {
    /// Encodes this UDP packet with `key`.
    pub fn encode(&self, key: &Key, out: &mut [u8]) -> Result<usize, SsError> {
        let method = key.method();
        let psk = key.as_bytes();
        let packet = self;
        if psk.len() < method.key_len() {
            return Err(SsError::InvalidKey);
        }
        if packet.padding_len as usize > MAX_PADDING {
            return Err(SsError::NoSpace);
        }
        if packet.direction == Direction::ServerToClient
            && packet.client_session_id == Some(packet.session_id)
        {
            return Err(SsError::ProtocolViolation);
        }

        let mut body = [0_u8; MAX_PAYLOAD];
        let mut offset = 0;
        body[offset] = match packet.direction {
            Direction::ClientToServer => 0,
            Direction::ServerToClient => 1,
        };
        offset += 1;
        body[offset..offset + 8].copy_from_slice(&packet.timestamp.to_be_bytes());
        offset += 8;
        if packet.direction == Direction::ServerToClient {
            let client_session = packet
                .client_session_id
                .ok_or(SsError::MissingClientSession)?;
            body[offset..offset + 8].copy_from_slice(&client_session);
            offset += 8;
        }
        body[offset..offset + 2].copy_from_slice(&packet.padding_len.to_be_bytes());
        offset += 2;
        offset += usize::from(packet.padding_len);
        if offset > body.len() {
            return Err(SsError::NoSpace);
        }
        offset += encode_address(packet.destination, &mut body[offset..])?;
        if packet.payload.len() > body.len().saturating_sub(offset) {
            return Err(SsError::NoSpace);
        }
        body[offset..offset + packet.payload.len()].copy_from_slice(packet.payload);
        offset += packet.payload.len();

        if out.len() < 16 + offset + TAG_LENGTH {
            return Err(SsError::NoSpace);
        }
        let mut separate_plain = [0_u8; 16];
        separate_plain[..8].copy_from_slice(&packet.session_id);
        separate_plain[8..].copy_from_slice(&packet.packet_id.to_be_bytes());
        let separate_cipher = aes_block_encrypt(method, psk, &separate_plain)?;
        out[..16].copy_from_slice(&separate_cipher);

        let mut subkey = derive_subkey(method, psk, &packet.session_id);
        let mut nonce = [0_u8; NONCE_LENGTH];
        nonce.copy_from_slice(&separate_plain[4..16]);
        let sealed = seal(method, &subkey, nonce, &body[..offset], &mut out[16..]);
        subkey.zeroize();
        Ok(16 + sealed?)
    }
}

/// Decodes one UDP packet into `plaintext`.
pub fn decode_udp_packet<'a>(
    method: Method, psk: &[u8], packet: &[u8], expected_direction: Direction,
    expected_client_session: Option<[u8; 8]>, plaintext: &'a mut [u8],
) -> Result<UdpDecoded<'a>, SsError> {
    if psk.len() < method.key_len() {
        return Err(SsError::InvalidKey);
    }
    if packet.len() < 16 + TAG_LENGTH + 3 {
        return Err(SsError::MalformedPacket);
    }
    let separate_plain = aes_block_decrypt(method, psk, &packet[..16])?;
    let mut session_id = [0_u8; 8];
    session_id.copy_from_slice(&separate_plain[..8]);
    let packet_id = u64::from_be_bytes(
        separate_plain[8..16]
            .try_into()
            .map_err(|_| SsError::MalformedPacket)?,
    );
    if expected_direction == Direction::ServerToClient
        && expected_client_session.is_some_and(|client| client == session_id)
    {
        // Both directions would use the same key and nonce sequence.
        return Err(SsError::ProtocolViolation);
    }

    let mut subkey = derive_subkey(method, psk, &session_id);
    let mut nonce = [0_u8; NONCE_LENGTH];
    nonce.copy_from_slice(&separate_plain[4..16]);
    let body_len = open(method, &subkey, nonce, &packet[16..], plaintext);
    subkey.zeroize();
    let body_len = body_len?;
    if body_len < 11 {
        return Err(SsError::MalformedPacket);
    }

    let expected_type = match expected_direction {
        Direction::ClientToServer => 0,
        Direction::ServerToClient => 1,
    };
    if plaintext[0] != expected_type {
        return Err(SsError::ProtocolViolation);
    }
    let timestamp = u64::from_be_bytes(
        plaintext[1..9]
            .try_into()
            .map_err(|_| SsError::MalformedPacket)?,
    );
    let mut offset = 9;
    let mut client_session_id = None;
    if expected_direction == Direction::ServerToClient {
        if offset + 8 > body_len {
            return Err(SsError::MalformedPacket);
        }
        let mut id = [0_u8; 8];
        id.copy_from_slice(&plaintext[offset..offset + 8]);
        if let Some(expected) = expected_client_session
            && id != expected
        {
            return Err(SsError::ProtocolViolation);
        }
        client_session_id = Some(id);
        offset += 8;
    }
    if offset + 2 > body_len {
        return Err(SsError::MalformedPacket);
    }
    let padding_len = usize::from(read_u16(&plaintext[offset..offset + 2]));
    offset += 2;
    if offset + padding_len > body_len {
        return Err(SsError::MalformedPacket);
    }
    offset += padding_len;

    let (destination, next) = decode_address(&plaintext[..body_len], offset)?;
    Ok(UdpDecoded {
        direction: expected_direction,
        session_id,
        packet_id,
        client_session_id,
        timestamp,
        destination,
        payload: &plaintext[next..body_len],
    })
}
