//! VMess auth ID and command key.

use crate::vless::Uuid;
use std::fmt;

use aes::Aes128;
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit as BlockKeyInit};
use sha2::Digest;
use zeroize::Zeroize;

use super::kdf::kdf;

/// Salt used by the UUID-to-command-key derivation.
const CMD_KEY_SALT: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
/// Accepted clock skew for the auth-ID timestamp.
const TIMESTAMP_WINDOW_S: u64 = 120;
/// Label for the auth-ID key.
pub(super) const LABEL_AUTH_ID: &[u8] = b"AES Auth ID Encryption";

/// UUID-derived command key, compared and zeroized as a secret.
#[derive(Clone)]
pub struct CmdKey([u8; 16]);

impl CmdKey {
    /// Derives the command key from a UUID.
    #[must_use]
    pub fn derive(uuid: &Uuid) -> Self {
        let mut hasher = md5::Md5::new();
        hasher.update(uuid.as_bytes());
        hasher.update(CMD_KEY_SALT);
        let digest = hasher.finalize();
        let mut key = [0_u8; 16];
        key.copy_from_slice(&digest);
        Self(key)
    }

    pub(super) fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Debug for CmdKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CmdKey(<redacted>)")
    }
}

impl Drop for CmdKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

pub(super) fn seal_auth_id(cmd_key: &CmdKey, timestamp: u64, rand: &[u8; 4]) -> [u8; 16] {
    let key = auth_id_key(cmd_key);
    let mut block = [0_u8; 16];
    block[..8].copy_from_slice(&timestamp.to_be_bytes());
    block[8..12].copy_from_slice(rand);
    let crc = crc32_ieee(&block[..12]);
    block[12..].copy_from_slice(&crc.to_be_bytes());
    let cipher = Aes128::new_from_slice(&key).expect("16-byte AES key");
    let mut aes_block = aes::Block::from(block);
    cipher.encrypt_block(&mut aes_block);
    let mut out = [0_u8; 16];
    out.copy_from_slice(&aes_block);
    out
}

pub(super) fn open_auth_id(cmd_key: &CmdKey, auth_id: &[u8; 16], now_unix: u64) -> Option<u64> {
    let key = auth_id_key(cmd_key);
    let cipher = Aes128::new_from_slice(&key).expect("16-byte AES key");
    let mut block = aes::Block::from(*auth_id);
    cipher.decrypt_block(&mut block);
    let mut plaintext = [0_u8; 16];
    plaintext.copy_from_slice(&block);
    let crc = u32::from_be_bytes([plaintext[12], plaintext[13], plaintext[14], plaintext[15]]);
    if crc != crc32_ieee(&plaintext[..12]) {
        plaintext.zeroize();
        return None;
    }
    let timestamp = u64::from_be_bytes([
        plaintext[0],
        plaintext[1],
        plaintext[2],
        plaintext[3],
        plaintext[4],
        plaintext[5],
        plaintext[6],
        plaintext[7],
    ]);
    plaintext.zeroize();
    (timestamp.abs_diff(now_unix) <= TIMESTAMP_WINDOW_S).then_some(timestamp)
}

pub(super) fn auth_id_key(cmd_key: &CmdKey) -> [u8; 16] {
    let derived = kdf(cmd_key.as_bytes(), &[LABEL_AUTH_ID]);
    let mut key = [0_u8; 16];
    key.copy_from_slice(&derived[..16]);
    key
}

pub(super) fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}
