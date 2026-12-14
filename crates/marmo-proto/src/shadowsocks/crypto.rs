//! AEAD, subkey derivation, timestamps, and the UDP replay window.

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit as BlockKeyInit};
use aes::{Aes128, Aes256};
use aes_gcm::aead::{AeadInOut, inout::InOutBuf};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce, Tag};

use super::method::Method;
use super::{NONCE_LENGTH, SUBKEY_CONTEXT, SsError, TAG_LENGTH, TIMESTAMP_WINDOW_S};

/// Derives the per-session subkey from the PSK and salt.
pub fn derive_subkey(method: Method, psk: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(SUBKEY_CONTEXT);
    hasher.update(psk);
    hasher.update(salt);
    let mut out = [0_u8; 32];
    hasher.finalize_xof().fill(&mut out[..method.key_len()]);
    out
}

/// Encrypts `plaintext` and appends the tag to `out`.
pub fn seal(
    method: Method, key: &[u8], nonce: [u8; NONCE_LENGTH], plaintext: &[u8], out: &mut [u8],
) -> Result<usize, SsError> {
    if key.len() < method.key_len() {
        return Err(SsError::InvalidKey);
    }
    let total = plaintext.len() + TAG_LENGTH;
    if out.len() < total {
        return Err(SsError::NoSpace);
    }
    let tag = match method {
        Method::Aes128Gcm => {
            let cipher = Aes128Gcm::new_from_slice(&key[..16]).map_err(|_| SsError::Crypto)?;
            let nonce = Nonce::try_from(&nonce[..]).map_err(|_| SsError::Crypto)?;
            let inout = InOutBuf::new(plaintext, &mut out[..plaintext.len()])
                .map_err(|_| SsError::NoSpace)?;
            cipher
                .encrypt_inout_detached(&nonce, b"", inout)
                .map_err(|_| SsError::Crypto)?
        }
        Method::Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(&key[..32]).map_err(|_| SsError::Crypto)?;
            let nonce = Nonce::try_from(&nonce[..]).map_err(|_| SsError::Crypto)?;
            let inout = InOutBuf::new(plaintext, &mut out[..plaintext.len()])
                .map_err(|_| SsError::NoSpace)?;
            cipher
                .encrypt_inout_detached(&nonce, b"", inout)
                .map_err(|_| SsError::Crypto)?
        }
    };
    out[plaintext.len()..total].copy_from_slice(&tag);
    Ok(total)
}

/// Decrypts `ciphertext` into `out`, verifying the tag.
pub fn open(
    method: Method, key: &[u8], nonce: [u8; NONCE_LENGTH], ciphertext: &[u8], out: &mut [u8],
) -> Result<usize, SsError> {
    if key.len() < method.key_len() {
        return Err(SsError::InvalidKey);
    }
    let plaintext_len = ciphertext
        .len()
        .checked_sub(TAG_LENGTH)
        .ok_or(SsError::AuthenticationFailed)?;
    if out.len() < plaintext_len {
        return Err(SsError::NoSpace);
    }
    out[..plaintext_len].copy_from_slice(&ciphertext[..plaintext_len]);
    let tag =
        Tag::try_from(&ciphertext[plaintext_len..]).map_err(|_| SsError::AuthenticationFailed)?;
    match method {
        Method::Aes128Gcm => {
            let cipher = Aes128Gcm::new_from_slice(&key[..16]).map_err(|_| SsError::Crypto)?;
            let nonce = Nonce::try_from(&nonce[..]).map_err(|_| SsError::Crypto)?;
            let inout = InOutBuf::new(&ciphertext[..plaintext_len], &mut out[..plaintext_len])
                .map_err(|_| SsError::NoSpace)?;
            cipher
                .decrypt_inout_detached(&nonce, b"", inout, &tag)
                .map_err(|_| SsError::AuthenticationFailed)?;
        }
        Method::Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(&key[..32]).map_err(|_| SsError::Crypto)?;
            let nonce = Nonce::try_from(&nonce[..]).map_err(|_| SsError::Crypto)?;
            let inout = InOutBuf::new(&ciphertext[..plaintext_len], &mut out[..plaintext_len])
                .map_err(|_| SsError::NoSpace)?;
            cipher
                .decrypt_inout_detached(&nonce, b"", inout, &tag)
                .map_err(|_| SsError::AuthenticationFailed)?;
        }
    }
    Ok(plaintext_len)
}

/// Builds the little-endian nonce for a counter.
#[must_use]
pub fn nonce_from_counter(counter: u64) -> [u8; NONCE_LENGTH] {
    let mut nonce = [0_u8; NONCE_LENGTH];
    nonce[..8].copy_from_slice(&counter.to_le_bytes());
    nonce
}

/// Returns the current counter and advances it, rejecting exhaustion.
pub fn next_counter(counter: &mut u64) -> Result<u64, SsError> {
    let value = *counter;
    *counter = counter.checked_add(1).ok_or(SsError::CounterExhausted)?;
    Ok(value)
}

pub(super) fn aes_block_encrypt(
    method: Method, key: &[u8], input: &[u8; 16],
) -> Result<[u8; 16], SsError> {
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(input);
    let mut block = aes::Block::from(bytes);
    match method {
        Method::Aes128Gcm => {
            let cipher = Aes128::new_from_slice(&key[..16]).map_err(|_| SsError::Crypto)?;
            cipher.encrypt_block(&mut block);
        }
        Method::Aes256Gcm => {
            let cipher = Aes256::new_from_slice(&key[..32]).map_err(|_| SsError::Crypto)?;
            cipher.encrypt_block(&mut block);
        }
    }
    let mut out = [0_u8; 16];
    out.copy_from_slice(&block);
    Ok(out)
}

pub(super) fn aes_block_decrypt(
    method: Method, key: &[u8], input: &[u8],
) -> Result<[u8; 16], SsError> {
    if input.len() != 16 {
        return Err(SsError::MalformedPacket);
    }
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(input);
    let mut block = aes::Block::from(bytes);
    match method {
        Method::Aes128Gcm => {
            let cipher = Aes128::new_from_slice(&key[..16]).map_err(|_| SsError::Crypto)?;
            cipher.decrypt_block(&mut block);
        }
        Method::Aes256Gcm => {
            let cipher = Aes256::new_from_slice(&key[..32]).map_err(|_| SsError::Crypto)?;
            cipher.decrypt_block(&mut block);
        }
    }
    let mut out = [0_u8; 16];
    out.copy_from_slice(&block);
    Ok(out)
}

/// Validates a timestamp against the allowed skew.
#[must_use]
pub fn validate_timestamp(timestamp: u64, now: u64) -> bool {
    timestamp.abs_diff(now) <= TIMESTAMP_WINDOW_S
}

/// Sliding replay window for UDP packet IDs.
#[derive(Clone, Copy, Debug, Default)]
pub struct Window {
    initialized: bool,
    max_id: u64,
    bitmap: u64,
}

impl Window {
    /// Returns false for duplicates and packet IDs older than the window.
    pub fn accept(&mut self, packet_id: u64) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.max_id = packet_id;
            self.bitmap = 1;
            return true;
        }
        if packet_id == self.max_id {
            return false;
        }
        if packet_id > self.max_id {
            let shift = packet_id - self.max_id;
            self.bitmap = if shift >= 64 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.max_id = packet_id;
            return true;
        }
        let delta = self.max_id - packet_id;
        if delta >= 64 {
            return false;
        }
        let bit = 1_u64 << delta;
        if self.bitmap & bit != 0 {
            return false;
        }
        self.bitmap |= bit;
        true
    }
}
