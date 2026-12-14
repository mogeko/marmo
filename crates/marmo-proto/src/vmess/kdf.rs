//! VMess AEAD KDF and response-key derivation.

use hmac::digest::KeyInit as _;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use super::auth::CmdKey;

pub(super) const KDF_SALT: &[u8] = b"VMess AEAD KDF";
pub(super) const LABEL_LENGTH_KEY: &[u8] = b"VMess Header AEAD Key_Length";
pub(super) const LABEL_LENGTH_NONCE: &[u8] = b"VMess Header AEAD Nonce_Length";
pub(super) const LABEL_HEADER_KEY: &[u8] = b"VMess Header AEAD Key";
pub(super) const LABEL_HEADER_NONCE: &[u8] = b"VMess Header AEAD Nonce";
pub(super) const LABEL_RESPONSE_LENGTH_KEY: &[u8] = b"AEAD Resp Header Len Key";
pub(super) const LABEL_RESPONSE_LENGTH_NONCE: &[u8] = b"AEAD Resp Header Len IV";
pub(super) const LABEL_RESPONSE_KEY: &[u8] = b"AEAD Resp Header Key";
pub(super) const LABEL_RESPONSE_NONCE: &[u8] = b"AEAD Resp Header IV";

pub(super) fn kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    kdf_level(path.len(), path, key)
}

/// The reference KDF nests the previous HMAC as the next HMAC's hash function:
///
/// ```text
/// H0(y) = HMAC-SHA256("VMess AEAD KDF", y)
/// Hn(y) = H(n-1)(opad || H(n-1)(ipad || y)), keyed by path[n-1]
/// ```
///
/// It is not a chain of HMAC keys; a plain keyed chain does not interoperate.
pub(super) fn kdf_level(level: usize, path: &[&[u8]], message: &[u8]) -> [u8; 32] {
    if level == 0 {
        let mut state = Hmac::<Sha256>::new_from_slice(KDF_SALT).expect("static KDF salt");
        state.update(message);
        let digest = state.finalize().into_bytes();
        let mut out = [0_u8; 32];
        out.copy_from_slice(&digest);
        return out;
    }
    let item = path[level - 1];
    let mut block = [0_u8; 64];
    if item.len() > 64 {
        let digest = kdf_level(level - 1, path, item);
        block[..32].copy_from_slice(&digest);
    } else {
        block[..item.len()].copy_from_slice(item);
    }
    let mut inner = Vec::with_capacity(64 + message.len());
    let mut outer = Vec::with_capacity(64 + 32);
    for byte in &block {
        inner.push(byte ^ 0x36);
        outer.push(byte ^ 0x5c);
    }
    inner.extend_from_slice(message);
    let inner_digest = kdf_level(level - 1, path, &inner);
    outer.extend_from_slice(&inner_digest);
    kdf_level(level - 1, path, &outer)
}

pub(super) fn header_keys(
    cmd_key: &CmdKey, key_label: &[u8], nonce_label: &[u8], auth_id: &[u8; 16], nonce: &[u8; 8],
) -> ([u8; 16], [u8; 12]) {
    let key_path = [key_label, &auth_id[..], &nonce[..]];
    let nonce_path = [nonce_label, &auth_id[..], &nonce[..]];
    key_and_nonce(
        &kdf(cmd_key.as_bytes(), &key_path),
        &kdf(cmd_key.as_bytes(), &nonce_path),
    )
}

/// Derives the response header and body key/IV from the request material.
///
/// Both peers derive these from the request body key and IV, so the codec
/// exposes the derivation for the stream layer.
#[must_use]
pub fn response_keys(body_key: &[u8; 16], body_iv: &[u8; 16]) -> ([u8; 16], [u8; 16]) {
    let key = Sha256::digest(body_key);
    let iv = Sha256::digest(body_iv);
    let mut key16 = [0_u8; 16];
    let mut iv16 = [0_u8; 16];
    key16.copy_from_slice(&key[..16]);
    iv16.copy_from_slice(&iv[..16]);
    (key16, iv16)
}

pub(super) fn response_header_keys(
    key: &[u8; 16], iv: &[u8; 16], key_label: &[u8], nonce_label: &[u8],
) -> ([u8; 16], [u8; 12]) {
    key_and_nonce(&kdf(key, &[key_label]), &kdf(iv, &[nonce_label]))
}

pub(super) fn key_and_nonce(key: &[u8; 32], nonce: &[u8; 32]) -> ([u8; 16], [u8; 12]) {
    let mut key_out = [0_u8; 16];
    let mut nonce_out = [0_u8; 12];
    key_out.copy_from_slice(&key[..16]);
    nonce_out.copy_from_slice(&nonce[..12]);
    (key_out, nonce_out)
}
