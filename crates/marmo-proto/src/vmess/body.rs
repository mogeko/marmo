//! VMess chunk body cipher and framing.

use aes_gcm::aead::{AeadInOut, inout::InOutBuf};
use aes_gcm::{Aes128Gcm, KeyInit, Nonce};
use chacha20poly1305::ChaCha20Poly1305;
use shake::{Shake128Reader, XofReader};
use zeroize::Zeroize;

use super::crypto::{chacha_key, chunk_nonce, shake};
use super::{
    CHUNK_LENGTH_MAX, CHUNK_PLAINTEXT_MAX, MAX_CHUNKS, OPTION_MASKING, OPTION_PADDING, Security,
    TAG_LEN, VmessError,
};

/// Progress of one body chunk.
#[derive(Debug)]
pub enum ChunkProgress {
    /// More bytes are needed; `needed` is absolute against the passed slice.
    NeedMore {
        /// Bytes needed to complete the current chunk.
        needed: usize,
    },
    /// One complete chunk.
    Complete {
        /// Bytes consumed.
        consumed: usize,
        /// Decrypted payload.
        data: Vec<u8>,
    },
}

struct Pending {
    total: usize,
    padding: usize,
}

enum BodyCipherKind {
    Aes(Box<Aes128Gcm>),
    ChaCha(Box<ChaCha20Poly1305>),
}

struct BodyCipher {
    kind: BodyCipherKind,
    key: [u8; 16],
}

impl BodyCipher {
    fn new(security: Security, key: &[u8; 16]) -> Self {
        let kind = match security {
            Security::Aes128Gcm => BodyCipherKind::Aes(Box::new(
                Aes128Gcm::new_from_slice(key).expect("16-byte AES-128-GCM key"),
            )),
            Security::ChaCha20Poly1305 => BodyCipherKind::ChaCha(Box::new(
                ChaCha20Poly1305::new_from_slice(&chacha_key(key))
                    .expect("32-byte ChaCha20-Poly1305 key"),
            )),
        };
        Self { kind, key: *key }
    }

    fn seal(
        &self, nonce: &[u8; 12], plaintext: &[u8], out: &mut [u8],
    ) -> Result<[u8; 16], VmessError> {
        let nonce = Nonce::try_from(&nonce[..]).map_err(|_| VmessError::Crypto)?;
        let inout = InOutBuf::new(plaintext, out).map_err(|_| VmessError::NoSpace)?;
        let tag = match &self.kind {
            BodyCipherKind::Aes(cipher) => cipher
                .encrypt_inout_detached(&nonce, b"", inout)
                .map_err(|_| VmessError::Crypto)?,
            BodyCipherKind::ChaCha(cipher) => cipher
                .encrypt_inout_detached(&nonce, b"", inout)
                .map_err(|_| VmessError::Crypto)?,
        };
        let mut bytes = [0_u8; 16];
        bytes.copy_from_slice(tag.as_slice());
        Ok(bytes)
    }

    fn open(
        &self, nonce: &[u8; 12], ciphertext: &[u8], tag: &[u8], out: &mut [u8],
    ) -> Result<(), VmessError> {
        let nonce = Nonce::try_from(&nonce[..]).map_err(|_| VmessError::Crypto)?;
        let tag = aes_gcm::Tag::try_from(tag).map_err(|_| VmessError::AuthenticationFailed)?;
        let inout = InOutBuf::new(ciphertext, out).map_err(|_| VmessError::NoSpace)?;
        match &self.kind {
            BodyCipherKind::Aes(cipher) => cipher
                .decrypt_inout_detached(&nonce, b"", inout, &tag)
                .map_err(|_| VmessError::AuthenticationFailed),
            BodyCipherKind::ChaCha(cipher) => cipher
                .decrypt_inout_detached(&nonce, b"", inout, &tag)
                .map_err(|_| VmessError::AuthenticationFailed),
        }
    }
}

impl Drop for BodyCipher {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

trait Mask {
    fn next_u16(&mut self) -> u16;
}

impl Mask for Shake128Reader {
    fn next_u16(&mut self) -> u16 {
        let mut bytes = [0_u8; 2];
        self.read(&mut bytes);
        u16::from_be_bytes(bytes)
    }
}

/// Decodes body chunks in one direction.
pub struct ChunkDecoder {
    cipher: BodyCipher,
    iv: [u8; 16],
    mask: Option<Shake128Reader>,
    global_padding: bool,
    counter: u16,
    chunks: u32,
    pending: Option<Pending>,
}

impl ChunkDecoder {
    /// Builds a decoder for one direction.
    pub fn new(security: Security, key: &[u8; 16], iv: &[u8; 16], option: u8) -> Self {
        Self {
            cipher: BodyCipher::new(security, key),
            iv: *iv,
            mask: if option & OPTION_MASKING != 0 {
                Some(shake(iv))
            } else {
                None
            },
            global_padding: option & OPTION_PADDING != 0,
            counter: 0,
            chunks: 0,
            pending: None,
        }
    }

    /// Parses as much of the current chunk as `bytes` contains.
    pub fn progress(&mut self, bytes: &[u8]) -> Result<ChunkProgress, VmessError> {
        if self.pending.is_none() {
            if bytes.len() < 2 {
                return Ok(ChunkProgress::NeedMore { needed: 2 });
            }
            if self.chunks >= MAX_CHUNKS {
                return Err(VmessError::ChunkLimit);
            }
            let padding = if self.global_padding {
                let mask = self.mask.as_mut().ok_or(VmessError::InvalidHeader)?;
                usize::from(mask.next_u16() % 64)
            } else {
                0
            };
            let wire = u16::from_be_bytes([bytes[0], bytes[1]]);
            let length = match self.mask.as_mut() {
                Some(mask) => usize::from(wire ^ mask.next_u16()),
                None => usize::from(wire),
            };
            if length > CHUNK_LENGTH_MAX || length < TAG_LEN + padding {
                return Err(VmessError::InvalidHeader);
            }
            self.pending = Some(Pending {
                total: length,
                padding,
            });
        }
        let pending = self.pending.as_ref().ok_or(VmessError::InvalidHeader)?;
        let total = 2 + pending.total;
        if bytes.len() < total {
            return Ok(ChunkProgress::NeedMore { needed: total });
        }
        let ciphertext_len = pending.total - pending.padding;
        let body_len = ciphertext_len - TAG_LEN;
        let nonce = chunk_nonce(self.counter, &self.iv);
        let mut data = vec![0_u8; body_len];
        // Verify the tag even for an empty chunk. Skipping the AEAD call here
        // would accept an arbitrary 16-byte tag and advance the nonce counter.
        self.cipher.open(
            &nonce,
            &bytes[2..2 + body_len],
            &bytes[2 + body_len..2 + ciphertext_len],
            &mut data,
        )?;
        self.pending = None;
        self.chunks += 1;
        self.counter = self.counter.wrapping_add(1);
        Ok(ChunkProgress::Complete {
            consumed: total,
            data,
        })
    }
}

/// Encodes body chunks in one direction.
pub struct ChunkEncoder {
    cipher: BodyCipher,
    iv: [u8; 16],
    mask: Option<Shake128Reader>,
    global_padding: bool,
    counter: u16,
    chunks: u32,
    padding_source: [u8; 64],
    padding_offset: usize,
}

impl ChunkEncoder {
    /// Builds an encoder for one direction; `padding_source` supplies cover
    /// bytes for global padding.
    pub fn new(
        security: Security, key: &[u8; 16], iv: &[u8; 16], option: u8, padding_source: [u8; 64],
    ) -> Self {
        Self {
            cipher: BodyCipher::new(security, key),
            iv: *iv,
            mask: if option & OPTION_MASKING != 0 {
                Some(shake(iv))
            } else {
                None
            },
            global_padding: option & OPTION_PADDING != 0,
            counter: 0,
            chunks: 0,
            padding_source,
            padding_offset: 0,
        }
    }

    /// Encodes one chunk into `out`, replacing any previous contents.
    pub fn encode(&mut self, plaintext: &[u8], out: &mut Vec<u8>) -> Result<(), VmessError> {
        if plaintext.len() > CHUNK_PLAINTEXT_MAX {
            return Err(VmessError::MessageTooBig);
        }
        if self.chunks >= MAX_CHUNKS {
            return Err(VmessError::ChunkLimit);
        }
        let padding = if self.global_padding {
            let mask = self.mask.as_mut().ok_or(VmessError::InvalidHeader)?;
            usize::from(mask.next_u16() % 64)
        } else {
            0
        };
        let length_mask = self.mask.as_mut().map(Mask::next_u16).unwrap_or(0);
        let ciphertext_len = plaintext.len() + TAG_LEN;
        let total = ciphertext_len + padding;
        if total > CHUNK_LENGTH_MAX {
            return Err(VmessError::MessageTooBig);
        }
        out.clear();
        out.reserve(2 + total);
        out.extend_from_slice(&[0, 0]);
        let start = out.len();
        out.resize(start + ciphertext_len, 0);
        let nonce = chunk_nonce(self.counter, &self.iv);
        if !plaintext.is_empty() {
            let tag =
                self.cipher
                    .seal(&nonce, plaintext, &mut out[start..start + plaintext.len()])?;
            out[start + plaintext.len()..start + ciphertext_len].copy_from_slice(&tag);
        } else {
            let tag = self.cipher.seal(&nonce, &[], &mut [])?;
            out[start..start + TAG_LEN].copy_from_slice(&tag);
        }
        for index in 0..padding {
            let byte = self.padding_source[(self.padding_offset + index) % 64];
            out.push(byte);
        }
        self.padding_offset = (self.padding_offset + padding) % 64;
        let wire = (total as u16) ^ length_mask;
        out[0..2].copy_from_slice(&wire.to_be_bytes());
        self.chunks += 1;
        self.counter = self.counter.wrapping_add(1);
        Ok(())
    }
}
