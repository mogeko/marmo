//! Shadowsocks 2022 TCP request and response headers.

use std::fmt;

use marmo_net::Endpoint;
use zeroize::{Zeroize, Zeroizing};

use super::crypto::{derive_subkey, nonce_from_counter, open, seal, validate_timestamp};
use super::method::{Key, Method};
use super::{
    MAX_PADDING, MAX_PAYLOAD, SsError, TAG_LENGTH, decode_address, encode_address, read_u16,
};

/// The authenticated fixed header of a TCP client request.
pub struct ClientRequestFixed {
    /// Request salt (zero-padded).
    pub salt: [u8; 32],
    /// Salt length.
    pub salt_len: u8,
    /// Subkey for the request body.
    pub recv_key: [u8; 32],
    /// Variable-header length declared by the fixed header.
    pub variable_len: usize,
}

impl fmt::Debug for ClientRequestFixed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientRequestFixed")
            .field("salt_len", &self.salt_len)
            .field("recv_key", &"<redacted>")
            .field("variable_len", &self.variable_len)
            .finish()
    }
}

impl Drop for ClientRequestFixed {
    fn drop(&mut self) {
        self.recv_key.zeroize();
    }
}

/// Decodes only the fixed header of a TCP client request.
///
/// `bytes` must hold `salt_len + 11 + TAG_LENGTH` bytes; the caller reads the
/// variable header next using [`decode_client_variable`].
pub fn decode_client_fixed(
    method: Method, psk: &[u8], bytes: &[u8], now: u64,
) -> Result<ClientRequestFixed, SsError> {
    let salt_len = method.salt_len();
    if psk.len() < method.key_len() || bytes.len() < salt_len + 11 + TAG_LENGTH {
        return Err(SsError::MalformedPacket);
    }
    let salt = &bytes[..salt_len];
    let subkey = Zeroizing::new(derive_subkey(method, psk, salt));

    let mut fixed = [0_u8; 11];
    let fixed_len = open(
        method,
        &subkey[..],
        nonce_from_counter(0),
        &bytes[salt_len..salt_len + 11 + TAG_LENGTH],
        &mut fixed,
    )?;
    if fixed_len != 11 || fixed[0] != 0 {
        return Err(SsError::ProtocolViolation);
    }
    let timestamp = u64::from_be_bytes(
        fixed[1..9]
            .try_into()
            .map_err(|_| SsError::MalformedPacket)?,
    );
    if !validate_timestamp(timestamp, now) {
        return Err(SsError::ProtocolViolation);
    }
    let variable_len = usize::from(u16::from_be_bytes([fixed[9], fixed[10]]));
    if variable_len == 0 {
        return Err(SsError::ProtocolViolation);
    }

    let mut salt_copy = [0_u8; 32];
    salt_copy[..salt_len].copy_from_slice(salt);
    let mut recv_key = [0_u8; 32];
    recv_key[..method.key_len()].copy_from_slice(&subkey[..method.key_len()]);

    Ok(ClientRequestFixed {
        salt: salt_copy,
        salt_len: salt_len as u8,
        recv_key,
        variable_len,
    })
}

/// Decodes the variable header of a TCP client request.
///
/// `bytes` must hold `fixed.variable_len + TAG_LENGTH` bytes, and `plaintext`
/// must have room for `fixed.variable_len` bytes.
pub fn decode_client_variable<'a>(
    method: Method, fixed: &ClientRequestFixed, bytes: &[u8], plaintext: &'a mut [u8],
) -> Result<(Endpoint, &'a [u8]), SsError> {
    let variable_len = fixed.variable_len;
    if bytes.len() < variable_len + TAG_LENGTH || plaintext.len() < variable_len {
        return Err(SsError::MalformedPacket);
    }
    let plain_len = open(
        method,
        &fixed.recv_key,
        nonce_from_counter(1),
        &bytes[..variable_len + TAG_LENGTH],
        &mut plaintext[..variable_len],
    )?;
    if plain_len != variable_len {
        return Err(SsError::ProtocolViolation);
    }

    let (target, mut offset) = decode_address(&plaintext[..variable_len], 0)?;
    if offset + 2 > variable_len {
        return Err(SsError::ProtocolViolation);
    }
    let padding_len = usize::from(read_u16(&plaintext[offset..offset + 2]));
    offset += 2;
    if padding_len > MAX_PADDING || offset + padding_len > variable_len {
        return Err(SsError::ProtocolViolation);
    }
    offset += padding_len;
    let initial_payload = &plaintext[offset..variable_len];
    if initial_payload.is_empty() && padding_len == 0 {
        return Err(SsError::ProtocolViolation);
    }
    Ok((target, initial_payload))
}

/// A decoded TCP client request header.
#[derive(PartialEq, Eq)]
pub struct ClientRequest<'a> {
    /// Request salt (zero-padded).
    pub salt: [u8; 32],
    /// Salt length.
    pub salt_len: u8,
    /// Subkey for the request body.
    pub recv_key: [u8; 32],
    /// Requested target.
    pub target: Endpoint,
    /// Initial payload carried in the variable header.
    pub initial_payload: &'a [u8],
    /// Bytes consumed from the request buffer.
    pub consumed: usize,
}

impl fmt::Debug for ClientRequest<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientRequest")
            .field("salt_len", &self.salt_len)
            .field("recv_key", &"<redacted>")
            .field("target", &self.target)
            .field("initial_payload_len", &self.initial_payload.len())
            .field("consumed", &self.consumed)
            .finish()
    }
}

impl Drop for ClientRequest<'_> {
    fn drop(&mut self) {
        self.recv_key.zeroize();
    }
}

/// Parameters for one Shadowsocks 2022 TCP client request.
pub struct ClientRequestParams<'a> {
    /// Request salt.
    pub salt: &'a [u8],
    /// Target endpoint.
    pub target: &'a Endpoint,
    /// Unix timestamp in seconds.
    pub timestamp: u64,
    /// Padding bytes.
    pub padding: &'a [u8],
    /// Payload carried in the variable header.
    pub initial_payload: &'a [u8],
}

/// Parameters for one Shadowsocks 2022 TCP server response.
pub struct ServerResponseParams<'a> {
    /// Request salt echoed in the fixed header.
    pub request_salt: &'a [u8],
    /// Response salt.
    pub salt: &'a [u8],
    /// Unix timestamp in seconds.
    pub timestamp: u64,
    /// First payload carried after the fixed header.
    pub first_payload: &'a [u8],
}

impl Key {
    /// Encodes a TCP client request (salt, fixed header, variable header).
    pub fn encode_client_request(
        &self, params: ClientRequestParams<'_>, out: &mut [u8],
    ) -> Result<usize, SsError> {
        let method = self.method();
        let psk = self.as_bytes();
        let ClientRequestParams {
            salt,
            target,
            timestamp,
            padding,
            initial_payload,
        } = params;
        if salt.len() != method.salt_len() || psk.len() < method.key_len() {
            return Err(SsError::InvalidKey);
        }
        if padding.len() > MAX_PADDING {
            return Err(SsError::ProtocolViolation);
        }

        let mut variable = [0_u8; MAX_PAYLOAD];
        let mut offset = 0;
        offset += encode_address(target, &mut variable[offset..])?;
        let padding_len = u16::try_from(padding.len()).map_err(|_| SsError::NoSpace)?;
        if variable.len() < offset + 2 + padding.len() + initial_payload.len() {
            return Err(SsError::NoSpace);
        }
        variable[offset..offset + 2].copy_from_slice(&padding_len.to_be_bytes());
        offset += 2;
        variable[offset..offset + padding.len()].copy_from_slice(padding);
        offset += padding.len();
        variable[offset..offset + initial_payload.len()].copy_from_slice(initial_payload);
        offset += initial_payload.len();
        let variable_len = u16::try_from(offset).map_err(|_| SsError::NoSpace)?;

        let total = salt.len() + 11 + TAG_LENGTH + offset + TAG_LENGTH;
        if out.len() < total {
            return Err(SsError::NoSpace);
        }
        out[..salt.len()].copy_from_slice(salt);

        let mut fixed = [0_u8; 11];
        fixed[0] = 0;
        fixed[1..9].copy_from_slice(&timestamp.to_be_bytes());
        fixed[9..11].copy_from_slice(&variable_len.to_be_bytes());

        let subkey = Zeroizing::new(derive_subkey(method, psk, salt));
        let mut position = salt.len();
        position += seal(
            method,
            &subkey[..],
            nonce_from_counter(0),
            &fixed,
            &mut out[position..],
        )?;
        position += seal(
            method,
            &subkey[..],
            nonce_from_counter(1),
            &variable[..offset],
            &mut out[position..],
        )?;
        Ok(position)
    }
}

/// Decodes and authenticates a TCP client request.
pub fn decode_client_request<'a>(
    method: Method, psk: &[u8], bytes: &[u8], plaintext: &'a mut [u8], now: u64,
) -> Result<ClientRequest<'a>, SsError> {
    let fixed = decode_client_fixed(method, psk, bytes, now)?;
    let variable_start = usize::from(fixed.salt_len) + 11 + TAG_LENGTH;
    let total = variable_start + fixed.variable_len + TAG_LENGTH;
    if bytes.len() < total {
        return Err(SsError::MalformedPacket);
    }
    let (target, initial_payload) =
        decode_client_variable(method, &fixed, &bytes[variable_start..total], plaintext)?;
    Ok(ClientRequest {
        salt: fixed.salt,
        salt_len: fixed.salt_len,
        recv_key: fixed.recv_key,
        target,
        initial_payload,
        consumed: total,
    })
}

/// The authenticated fixed header of a TCP server response.
#[derive(Clone, PartialEq, Eq)]
pub struct ServerResponseFixed {
    /// Response salt (zero-padded).
    pub salt: [u8; 32],
    /// Salt length.
    pub salt_len: u8,
    /// Subkey for the response body.
    pub send_key: [u8; 32],
    /// Length of the first payload carried after the fixed header.
    pub first_len: usize,
}

impl fmt::Debug for ServerResponseFixed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServerResponseFixed")
            .field("salt_len", &self.salt_len)
            .field("send_key", &"<redacted>")
            .field("first_len", &self.first_len)
            .finish()
    }
}

impl Drop for ServerResponseFixed {
    fn drop(&mut self) {
        self.send_key.zeroize();
    }
}

/// Decodes only the fixed header of a TCP server response.
///
/// `bytes` must hold `salt_len + 11 + request_salt.len() + TAG_LENGTH` bytes;
/// the caller reads the first payload next using [`decode_server_variable`].
pub fn decode_server_fixed(
    method: Method, psk: &[u8], request_salt: &[u8], bytes: &[u8], now: u64,
) -> Result<ServerResponseFixed, SsError> {
    let salt_len = method.salt_len();
    let fixed_len = 11 + salt_len;
    if request_salt.len() != salt_len
        || psk.len() < method.key_len()
        || bytes.len() < salt_len + fixed_len + TAG_LENGTH
    {
        return Err(SsError::MalformedPacket);
    }
    let salt = &bytes[..salt_len];
    if salt == request_salt {
        // Request and response keys must differ; reusing the salt would reuse
        // the same key and nonce sequence in both directions.
        return Err(SsError::ProtocolViolation);
    }
    let subkey = Zeroizing::new(derive_subkey(method, psk, salt));
    let mut fixed = [0_u8; 43];
    let opened = open(
        method,
        &subkey[..],
        nonce_from_counter(0),
        &bytes[salt_len..salt_len + fixed_len + TAG_LENGTH],
        &mut fixed[..fixed_len],
    )?;
    if opened != fixed_len || fixed[0] != 1 {
        return Err(SsError::ProtocolViolation);
    }
    let timestamp = u64::from_be_bytes(
        fixed[1..9]
            .try_into()
            .map_err(|_| SsError::MalformedPacket)?,
    );
    if !validate_timestamp(timestamp, now) {
        return Err(SsError::ProtocolViolation);
    }
    if &fixed[9..9 + salt_len] != request_salt {
        return Err(SsError::ProtocolViolation);
    }
    let first_len = usize::from(u16::from_be_bytes([
        fixed[9 + salt_len],
        fixed[10 + salt_len],
    ]));
    if first_len == 0 {
        return Err(SsError::ProtocolViolation);
    }

    let mut salt_copy = [0_u8; 32];
    salt_copy[..salt_len].copy_from_slice(salt);
    let mut send_key = [0_u8; 32];
    send_key[..method.key_len()].copy_from_slice(&subkey[..method.key_len()]);
    Ok(ServerResponseFixed {
        salt: salt_copy,
        salt_len: salt_len as u8,
        send_key,
        first_len,
    })
}

/// Decodes the first payload of a TCP server response.
///
/// `bytes` must hold `fixed.first_len + TAG_LENGTH` bytes, and `plaintext`
/// must have room for `fixed.first_len` bytes.
pub fn decode_server_variable<'a>(
    method: Method, fixed: &ServerResponseFixed, bytes: &[u8], plaintext: &'a mut [u8],
) -> Result<&'a [u8], SsError> {
    let first_len = fixed.first_len;
    if bytes.len() < first_len + TAG_LENGTH || plaintext.len() < first_len {
        return Err(SsError::MalformedPacket);
    }
    let opened = open(
        method,
        &fixed.send_key,
        nonce_from_counter(1),
        &bytes[..first_len + TAG_LENGTH],
        &mut plaintext[..first_len],
    )?;
    if opened != first_len {
        return Err(SsError::ProtocolViolation);
    }
    Ok(&plaintext[..first_len])
}

/// A decoded TCP server response header.
#[derive(PartialEq, Eq)]
pub struct ServerResponse<'a> {
    /// Response salt (zero-padded).
    pub salt: [u8; 32],
    /// Salt length.
    pub salt_len: u8,
    /// Subkey for the response body.
    pub send_key: [u8; 32],
    /// First payload chunk.
    pub first_payload: &'a [u8],
    /// Bytes consumed from the response buffer.
    pub consumed: usize,
}

impl fmt::Debug for ServerResponse<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServerResponse")
            .field("salt_len", &self.salt_len)
            .field("send_key", &"<redacted>")
            .field("first_payload_len", &self.first_payload.len())
            .field("consumed", &self.consumed)
            .finish()
    }
}

impl Drop for ServerResponse<'_> {
    fn drop(&mut self) {
        self.send_key.zeroize();
    }
}

impl Key {
    /// Encodes a TCP server response (salt, fixed header, first payload).
    pub fn encode_server_response(
        &self, params: ServerResponseParams<'_>, out: &mut [u8],
    ) -> Result<usize, SsError> {
        let method = self.method();
        let psk = self.as_bytes();
        let ServerResponseParams {
            request_salt,
            salt,
            timestamp,
            first_payload,
        } = params;

        if salt.len() != method.salt_len()
            || request_salt.len() != method.salt_len()
            || psk.len() < method.key_len()
            || first_payload.is_empty()
        {
            return Err(SsError::InvalidKey);
        }
        if salt == request_salt {
            return Err(SsError::ProtocolViolation);
        }
        let fixed_len = 11 + request_salt.len();
        let total = salt.len() + fixed_len + TAG_LENGTH + first_payload.len() + TAG_LENGTH;
        if out.len() < total {
            return Err(SsError::NoSpace);
        }
        let first_len = u16::try_from(first_payload.len()).map_err(|_| SsError::NoSpace)?;
        let mut fixed = [0_u8; 43];
        fixed[0] = 1;
        fixed[1..9].copy_from_slice(&timestamp.to_be_bytes());
        fixed[9..9 + request_salt.len()].copy_from_slice(request_salt);
        fixed[9 + request_salt.len()..fixed_len].copy_from_slice(&first_len.to_be_bytes());

        out[..salt.len()].copy_from_slice(salt);
        let subkey = Zeroizing::new(derive_subkey(method, psk, salt));
        let mut position = salt.len();
        position += seal(
            method,
            &subkey[..],
            nonce_from_counter(0),
            &fixed[..fixed_len],
            &mut out[position..],
        )?;
        position += seal(
            method,
            &subkey[..],
            nonce_from_counter(1),
            first_payload,
            &mut out[position..],
        )?;
        Ok(position)
    }
}

/// Decodes and authenticates a TCP server response.
pub fn decode_server_response<'a>(
    method: Method, psk: &[u8], request_salt: &[u8], bytes: &[u8], plaintext: &'a mut [u8],
    now: u64,
) -> Result<ServerResponse<'a>, SsError> {
    let fixed = decode_server_fixed(method, psk, request_salt, bytes, now)?;
    let salt_len = usize::from(fixed.salt_len);
    let payload_start = salt_len + 11 + salt_len + TAG_LENGTH;
    let total = payload_start + fixed.first_len + TAG_LENGTH;
    if bytes.len() < total {
        return Err(SsError::MalformedPacket);
    }
    let first_payload =
        decode_server_variable(method, &fixed, &bytes[payload_start..total], plaintext)?;
    Ok(ServerResponse {
        salt: fixed.salt,
        salt_len: fixed.salt_len,
        send_key: fixed.send_key,
        first_payload,
        consumed: total,
    })
}
