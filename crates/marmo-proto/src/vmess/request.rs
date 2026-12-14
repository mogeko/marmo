//! VMess request instruction.

use std::fmt;

use marmo_net::Endpoint;
use zeroize::Zeroize;

use super::auth::{CmdKey, open_auth_id, seal_auth_id};
use super::crypto::{aes_open, aes_seal};
use super::kdf::{
    LABEL_HEADER_KEY, LABEL_HEADER_NONCE, LABEL_LENGTH_KEY, LABEL_LENGTH_NONCE, header_keys,
};
use super::{
    AUTH_ID_LEN, COMMAND_MUX, COMMAND_TCP, COMMAND_UDP, CONNECTION_NONCE_LEN, HEADER_PADDING_MAX,
    INSTRUCTION_MAX, LENGTH_BLOCK_LEN, MUX_DOMAIN, MUX_PORT, OPTION_AUTHENTICATED_LENGTH,
    OPTION_MASKING, OPTION_PADDING, OPTION_STREAM, Security, TAG_LEN, VERSION, VmessError,
};
use crate::vless::{self, VlessError};

/// Caller-generated material for one request.
#[derive(Clone)]
pub struct RequestSecrets {
    /// Request body IV.
    pub body_iv: [u8; 16],
    /// Request body key.
    pub body_key: [u8; 16],
    /// One-byte response authentication value.
    pub response_auth: u8,
    /// Auth-ID random field.
    pub auth_rand: [u8; 4],
    /// Connection nonce.
    pub connection_nonce: [u8; 8],
}

impl Drop for RequestSecrets {
    fn drop(&mut self) {
        self.body_iv.zeroize();
        self.body_key.zeroize();
        self.connection_nonce.zeroize();
    }
}

/// A decoded request.
pub struct Request {
    /// Raw auth ID from the wire.
    pub auth_id: [u8; AUTH_ID_LEN],
    /// `COMMAND_TCP`, `COMMAND_UDP`, or `COMMAND_MUX`.
    pub command: u8,
    /// Requested destination; the synthetic Mux target for `COMMAND_MUX`.
    pub target: Endpoint,
    /// Body cipher.
    pub security: Security,
    /// Option bits from the instruction.
    pub option: u8,
    /// Request body key.
    pub body_key: [u8; 16],
    /// Request body IV.
    pub body_iv: [u8; 16],
    /// One-byte response authentication value.
    pub response_auth: u8,
    /// Bytes consumed by the request header.
    pub consumed: usize,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("command", &self.command)
            .field("target", &self.target)
            .field("security", &self.security)
            .field("option", &self.option)
            .field("consumed", &self.consumed)
            .finish_non_exhaustive()
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        self.body_key.zeroize();
        self.body_iv.zeroize();
    }
}

/// Progress of a request header.
#[derive(Debug)]
pub enum RequestProgress {
    /// More bytes are needed.
    NeedMore,
    /// The auth ID or the header is invalid.
    Invalid,
    /// The auth ID did not authenticate within the window.
    Unauthorized,
    /// A complete, authenticated request.
    Complete(Request),
}

/// Caller-supplied inputs for one request header.
pub struct RequestSpec<'a> {
    /// Destination, or the synthetic Mux target.
    pub target: &'a Endpoint,
    /// `COMMAND_TCP`, `COMMAND_UDP`, or `COMMAND_MUX`.
    pub command: u8,
    /// Body cipher.
    pub security: Security,
    /// Unix timestamp in seconds.
    pub timestamp: u64,
    /// Header padding, at most 15 bytes.
    pub padding: &'a [u8],
    /// Connection secrets.
    pub secrets: &'a RequestSecrets,
}

/// Encodes a request header.
pub fn encode_request(
    cmd_key: &CmdKey, spec: &RequestSpec<'_>, out: &mut [u8],
) -> Result<usize, VmessError> {
    let RequestSpec {
        target,
        command,
        security,
        timestamp,
        padding,
        secrets,
    } = spec;
    let command = *command;
    let security = *security;
    if command != COMMAND_TCP && command != COMMAND_UDP && command != COMMAND_MUX {
        return Err(VmessError::UnsupportedCommand);
    }
    if padding.len() > HEADER_PADDING_MAX {
        return Err(VmessError::InvalidHeader);
    }
    let auth_id = seal_auth_id(cmd_key, *timestamp, &secrets.auth_rand);

    let mut instruction = [0_u8; INSTRUCTION_MAX];
    instruction[0] = VERSION;
    instruction[1..17].copy_from_slice(&secrets.body_iv);
    instruction[17..33].copy_from_slice(&secrets.body_key);
    instruction[33] = secrets.response_auth;
    let option = OPTION_STREAM | OPTION_MASKING | OPTION_PADDING;
    instruction[34] = option;
    let padding_len = u8::try_from(padding.len()).map_err(|_| VmessError::InvalidHeader)?;
    instruction[35] = (padding_len << 4) | security.to_wire();
    instruction[36] = 0;
    instruction[37] = command;
    let mut position = if command == COMMAND_MUX {
        38
    } else {
        instruction[38..40].copy_from_slice(&target.port().to_be_bytes());
        let address = vless::encode_address(target, &mut instruction[40..]).map_err(map_vless)?;
        40 + address
    };
    if position + padding.len() + 4 > INSTRUCTION_MAX {
        return Err(VmessError::InvalidHeader);
    }
    instruction[position..position + padding.len()].copy_from_slice(padding);
    position += padding.len();
    let checksum = fnv1a(&instruction[..position]);
    instruction[position..position + 4].copy_from_slice(&checksum.to_be_bytes());
    position += 4;

    let total = AUTH_ID_LEN + LENGTH_BLOCK_LEN + CONNECTION_NONCE_LEN + position + TAG_LEN;
    if out.len() < total {
        return Err(VmessError::NoSpace);
    }
    out[..AUTH_ID_LEN].copy_from_slice(&auth_id);
    let nonce = &secrets.connection_nonce;
    let (length_key, length_nonce) = header_keys(
        cmd_key,
        LABEL_LENGTH_KEY,
        LABEL_LENGTH_NONCE,
        &auth_id,
        nonce,
    );
    let length = u16::try_from(position).map_err(|_| VmessError::HeaderTooBig)?;
    aes_seal(
        &length_key,
        &length_nonce,
        &auth_id,
        &length.to_be_bytes(),
        &mut out[16..],
    )?;
    out[34..42].copy_from_slice(nonce);
    let (header_key, header_nonce) = header_keys(
        cmd_key,
        LABEL_HEADER_KEY,
        LABEL_HEADER_NONCE,
        &auth_id,
        nonce,
    );
    let seal_start = 42;
    let seal_end = seal_start + position + TAG_LEN;
    aes_seal(
        &header_key,
        &header_nonce,
        &auth_id,
        &instruction[..position],
        &mut out[seal_start..seal_end],
    )?;
    Ok(total)
}

/// Evaluates the bytes read so far as a request header.
#[must_use]
pub fn request_progress(bytes: &[u8], cmd_key: &CmdKey, now_unix: u64) -> RequestProgress {
    if bytes.len() < AUTH_ID_LEN {
        return RequestProgress::NeedMore;
    }
    let mut auth_id = [0_u8; AUTH_ID_LEN];
    auth_id.copy_from_slice(&bytes[..AUTH_ID_LEN]);
    if open_auth_id(cmd_key, &auth_id, now_unix).is_none() {
        return RequestProgress::Unauthorized;
    }
    if bytes.len() < AUTH_ID_LEN + LENGTH_BLOCK_LEN + CONNECTION_NONCE_LEN {
        return RequestProgress::NeedMore;
    }
    let nonce_start = AUTH_ID_LEN + LENGTH_BLOCK_LEN;
    let mut connection_nonce = [0_u8; CONNECTION_NONCE_LEN];
    connection_nonce.copy_from_slice(&bytes[nonce_start..nonce_start + CONNECTION_NONCE_LEN]);
    let (length_key, length_nonce) = header_keys(
        cmd_key,
        LABEL_LENGTH_KEY,
        LABEL_LENGTH_NONCE,
        &auth_id,
        &connection_nonce,
    );
    let mut length_bytes = [0_u8; 2];
    if aes_open(
        &length_key,
        &length_nonce,
        &auth_id,
        &bytes[AUTH_ID_LEN..nonce_start],
        &mut length_bytes,
    )
    .is_err()
    {
        return RequestProgress::Invalid;
    }
    let length = usize::from(u16::from_be_bytes(length_bytes));
    if length > INSTRUCTION_MAX {
        return RequestProgress::Invalid;
    }
    let total = nonce_start + CONNECTION_NONCE_LEN + length + TAG_LEN;
    if bytes.len() < total {
        return RequestProgress::NeedMore;
    }
    let (header_key, header_nonce) = header_keys(
        cmd_key,
        LABEL_HEADER_KEY,
        LABEL_HEADER_NONCE,
        &auth_id,
        &connection_nonce,
    );
    let mut instruction = [0_u8; INSTRUCTION_MAX];
    if aes_open(
        &header_key,
        &header_nonce,
        &auth_id,
        &bytes[nonce_start + CONNECTION_NONCE_LEN..total],
        &mut instruction[..length],
    )
    .is_err()
    {
        return RequestProgress::Invalid;
    }
    match parse_instruction(&instruction[..length]) {
        Ok(instruction) => RequestProgress::Complete(Request {
            auth_id,
            command: instruction.command,
            target: instruction.target,
            security: instruction.security,
            option: instruction.option,
            body_key: instruction.body_key,
            body_iv: instruction.body_iv,
            response_auth: instruction.response_auth,
            consumed: total,
        }),
        Err(_) => RequestProgress::Invalid,
    }
}

struct Instruction {
    command: u8,
    target: Endpoint,
    security: Security,
    option: u8,
    body_key: [u8; 16],
    body_iv: [u8; 16],
    response_auth: u8,
}

fn parse_instruction(instruction: &[u8]) -> Result<Instruction, VmessError> {
    if instruction.len() < 42 || instruction[0] != VERSION {
        return Err(VmessError::InvalidHeader);
    }
    let option = instruction[34];
    if option & (OPTION_AUTHENTICATED_LENGTH | 0xE0) != 0 || option & OPTION_STREAM == 0 {
        return Err(VmessError::UnsupportedOption);
    }
    if option & OPTION_PADDING != 0 && option & OPTION_MASKING == 0 {
        return Err(VmessError::UnsupportedOption);
    }
    if instruction[36] != 0 {
        return Err(VmessError::InvalidHeader);
    }
    let security = Security::from_wire(instruction[35] & 0x0F)?;
    let padding = usize::from(instruction[35] >> 4);
    let command = instruction[37];
    if command != COMMAND_TCP && command != COMMAND_UDP && command != COMMAND_MUX {
        return Err(VmessError::UnsupportedCommand);
    }
    let (target, next) = if command == COMMAND_MUX {
        (
            Endpoint::from_domain(MUX_DOMAIN, MUX_PORT).map_err(|_| VmessError::InvalidHeader)?,
            38,
        )
    } else {
        let port = u16::from_be_bytes([instruction[38], instruction[39]]);
        match vless::decode_address(instruction, 40, port) {
            Ok(Some(value)) => value,
            _ => return Err(VmessError::InvalidHeader),
        }
    };
    if next + padding + 4 != instruction.len() {
        return Err(VmessError::InvalidHeader);
    }
    let checksum_offset = instruction.len() - 4;
    let expected = u32::from_be_bytes([
        instruction[checksum_offset],
        instruction[checksum_offset + 1],
        instruction[checksum_offset + 2],
        instruction[checksum_offset + 3],
    ]);
    if fnv1a(&instruction[..checksum_offset]) != expected {
        return Err(VmessError::InvalidHeader);
    }
    let mut body_key = [0_u8; 16];
    let mut body_iv = [0_u8; 16];
    body_iv.copy_from_slice(&instruction[1..17]);
    body_key.copy_from_slice(&instruction[17..33]);
    Ok(Instruction {
        command,
        target,
        security,
        option,
        body_key,
        body_iv,
        response_auth: instruction[33],
    })
}

/// Returns true when `endpoint` is the synthetic Mux.Cool target.
#[must_use]
pub fn is_mux_target(endpoint: &Endpoint) -> bool {
    endpoint.domain() == Some(MUX_DOMAIN)
}

fn map_vless(error: VlessError) -> VmessError {
    match error {
        VlessError::NoSpace => VmessError::NoSpace,
        _ => VmessError::InvalidHeader,
    }
}

pub(super) fn fnv1a(data: &[u8]) -> u32 {
    let mut hash = 0x811c_9dc5_u32;
    for byte in data {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}
