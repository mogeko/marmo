//! VMess cryptographic helpers.

use aes::cipher::KeyInit as BlockKeyInit;
use aes_gcm::aead::{AeadInOut, inout::InOutBuf};
use aes_gcm::{Aes128Gcm, Nonce};
use sha2::Digest;
use shake::{ExtendableOutput, Shake128, Shake128Reader};

use super::{TAG_LEN, VmessError};

pub(super) fn shake(iv: &[u8; 16]) -> Shake128Reader {
    let mut hasher = Shake128::default();
    shake::Update::update(&mut hasher, iv);
    hasher.finalize_xof()
}

pub(super) fn chacha_key(key: &[u8; 16]) -> [u8; 32] {
    let first = md5_digest(key);
    let second = md5_digest(&first);
    let mut out = [0_u8; 32];
    out[..16].copy_from_slice(&first);
    out[16..].copy_from_slice(&second);
    out
}

pub(super) fn md5_digest(data: &[u8]) -> [u8; 16] {
    let mut hasher = md5::Md5::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = [0_u8; 16];
    out.copy_from_slice(&digest);
    out
}

pub(super) fn chunk_nonce(counter: u16, iv: &[u8; 16]) -> [u8; 12] {
    let mut nonce = [0_u8; 12];
    nonce[..2].copy_from_slice(&counter.to_be_bytes());
    nonce[2..].copy_from_slice(&iv[2..12]);
    nonce
}

pub(super) fn aes_seal(
    key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8], out: &mut [u8],
) -> Result<(), VmessError> {
    if out.len() < plaintext.len() + TAG_LEN {
        return Err(VmessError::NoSpace);
    }
    let cipher = Aes128Gcm::new_from_slice(key).map_err(|_| VmessError::Crypto)?;
    let nonce = Nonce::try_from(&nonce[..]).map_err(|_| VmessError::Crypto)?;
    let (body, tag_out) = out.split_at_mut(plaintext.len());
    let inout = InOutBuf::new(plaintext, body).map_err(|_| VmessError::NoSpace)?;
    let tag = cipher
        .encrypt_inout_detached(&nonce, aad, inout)
        .map_err(|_| VmessError::Crypto)?;
    tag_out[..TAG_LEN].copy_from_slice(tag.as_slice());
    Ok(())
}

pub(super) fn aes_open(
    key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8], out: &mut [u8],
) -> Result<(), VmessError> {
    if ciphertext.len() < TAG_LEN {
        return Err(VmessError::AuthenticationFailed);
    }
    let split = ciphertext.len() - TAG_LEN;
    let (body, tag) = ciphertext.split_at(split);
    let cipher = Aes128Gcm::new_from_slice(key).map_err(|_| VmessError::Crypto)?;
    let nonce = Nonce::try_from(&nonce[..]).map_err(|_| VmessError::Crypto)?;
    let tag = aes_gcm::Tag::try_from(tag).map_err(|_| VmessError::AuthenticationFailed)?;
    let inout = InOutBuf::new(body, out).map_err(|_| VmessError::NoSpace)?;
    cipher
        .decrypt_inout_detached(&nonce, aad, inout, &tag)
        .map_err(|_| VmessError::AuthenticationFailed)
}
