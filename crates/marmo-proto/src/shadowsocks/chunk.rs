//! Shadowsocks 2022 TCP chunk framing.

use super::crypto::{next_counter, nonce_from_counter, open, seal};
use super::method::Method;
use super::{SsError, TAG_LENGTH};

/// Encodes one TCP length/payload chunk.
pub fn seal_chunk(
    method: Method, key: &[u8], counter: &mut u64, payload: &[u8], out: &mut [u8],
) -> Result<usize, SsError> {
    let length = u16::try_from(payload.len()).map_err(|_| SsError::NoSpace)?;
    if length == 0 {
        return Err(SsError::ProtocolViolation);
    }
    let total = 2 + TAG_LENGTH + payload.len() + TAG_LENGTH;
    if out.len() < total {
        return Err(SsError::NoSpace);
    }
    let length_plain = length.to_be_bytes();
    let mut position = seal(
        method,
        key,
        nonce_from_counter(next_counter(counter)?),
        &length_plain,
        &mut out[..2 + TAG_LENGTH],
    )?;
    position += seal(
        method,
        key,
        nonce_from_counter(next_counter(counter)?),
        payload,
        &mut out[position..],
    )?;
    Ok(position)
}

/// Decodes one TCP length/payload chunk into `plaintext`.
pub fn open_chunk(
    method: Method, key: &[u8], counter: &mut u64, bytes: &[u8], plaintext: &mut [u8],
) -> Result<(usize, usize), SsError> {
    if bytes.len() < 2 + TAG_LENGTH {
        return Err(SsError::MalformedPacket);
    }
    let mut length_plain = [0_u8; 2];
    let opened = open(
        method,
        key,
        nonce_from_counter(next_counter(counter)?),
        &bytes[..2 + TAG_LENGTH],
        &mut length_plain,
    )?;
    if opened != 2 {
        return Err(SsError::ProtocolViolation);
    }
    let length = usize::from(u16::from_be_bytes(length_plain));
    if length == 0 {
        return Err(SsError::ProtocolViolation);
    }
    let total = 2 + TAG_LENGTH + length + TAG_LENGTH;
    if bytes.len() < total || plaintext.len() < length {
        return Err(SsError::MalformedPacket);
    }
    let opened = open(
        method,
        key,
        nonce_from_counter(next_counter(counter)?),
        &bytes[2 + TAG_LENGTH..total],
        &mut plaintext[..length],
    )?;
    if opened != length {
        return Err(SsError::ProtocolViolation);
    }
    Ok((length, total))
}
