//! VMess response header.

use super::crypto::{aes_open, aes_seal};
use super::kdf::{
    LABEL_RESPONSE_KEY, LABEL_RESPONSE_LENGTH_KEY, LABEL_RESPONSE_LENGTH_NONCE,
    LABEL_RESPONSE_NONCE, response_header_keys, response_keys,
};
use super::request::Request;
use super::{LENGTH_BLOCK_LEN, TAG_LEN, VmessError};

/// Encodes the encrypted response header.
pub fn encode_response(request: &Request, out: &mut [u8]) -> Result<usize, VmessError> {
    let (response_key, response_iv) = response_keys(&request.body_key, &request.body_iv);
    let mut plaintext = [0_u8; 4];
    plaintext[0] = request.response_auth;
    let length_block = LENGTH_BLOCK_LEN;
    let payload_start = length_block;
    let payload_end = payload_start + plaintext.len() + TAG_LEN;
    if out.len() < payload_end {
        return Err(VmessError::NoSpace);
    }
    let (length_key, length_nonce) = response_header_keys(
        &response_key,
        &response_iv,
        LABEL_RESPONSE_LENGTH_KEY,
        LABEL_RESPONSE_LENGTH_NONCE,
    );
    aes_seal(
        &length_key,
        &length_nonce,
        b"",
        &(plaintext.len() as u16).to_be_bytes(),
        &mut out[..length_block],
    )?;
    let (key, nonce) = response_header_keys(
        &response_key,
        &response_iv,
        LABEL_RESPONSE_KEY,
        LABEL_RESPONSE_NONCE,
    );
    aes_seal(
        &key,
        &nonce,
        b"",
        &plaintext,
        &mut out[payload_start..payload_end],
    )?;
    Ok(payload_end)
}

/// Progress of a response header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponseProgress {
    /// More bytes are needed.
    NeedMore {
        /// Bytes needed to make progress.
        needed: usize,
    },
    /// The header is malformed or fails authentication.
    Invalid,
    /// A complete response header.
    Complete {
        /// Bytes consumed.
        consumed: usize,
    },
}

/// Evaluates the bytes read so far as a response header.
#[must_use]
pub fn response_progress(bytes: &[u8], request: &Request) -> ResponseProgress {
    let (response_key, response_iv) = response_keys(&request.body_key, &request.body_iv);
    let (length_key, length_nonce) = response_header_keys(
        &response_key,
        &response_iv,
        LABEL_RESPONSE_LENGTH_KEY,
        LABEL_RESPONSE_LENGTH_NONCE,
    );
    if bytes.len() < LENGTH_BLOCK_LEN {
        return ResponseProgress::NeedMore {
            needed: LENGTH_BLOCK_LEN,
        };
    }
    let mut length_bytes = [0_u8; 2];
    if aes_open(
        &length_key,
        &length_nonce,
        b"",
        &bytes[..LENGTH_BLOCK_LEN],
        &mut length_bytes,
    )
    .is_err()
    {
        return ResponseProgress::Invalid;
    }
    let length = usize::from(u16::from_be_bytes(length_bytes));
    if length == 0 || length > 255 {
        return ResponseProgress::Invalid;
    }
    let total = LENGTH_BLOCK_LEN + length + TAG_LEN;
    if bytes.len() < total {
        return ResponseProgress::NeedMore { needed: total };
    }
    let (key, nonce) = response_header_keys(
        &response_key,
        &response_iv,
        LABEL_RESPONSE_KEY,
        LABEL_RESPONSE_NONCE,
    );
    let mut plaintext = [0_u8; 255];
    if aes_open(
        &key,
        &nonce,
        b"",
        &bytes[LENGTH_BLOCK_LEN..total],
        &mut plaintext[..length],
    )
    .is_err()
    {
        return ResponseProgress::Invalid;
    }
    if plaintext[0] != request.response_auth || length < 4 {
        return ResponseProgress::Invalid;
    }
    match plaintext[2] {
        0 => {}
        _ => return ResponseProgress::Invalid,
    }
    if plaintext[3] != 0 {
        return ResponseProgress::Invalid;
    }
    ResponseProgress::Complete { consumed: total }
}
