//! Method names and pre-shared keys.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroize;

use super::SsError;

/// Supported Shadowsocks 2022 methods.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Method {
    /// `2022-blake3-aes-128-gcm`.
    Aes128Gcm,
    /// `2022-blake3-aes-256-gcm`.
    Aes256Gcm,
}

impl Method {
    /// Parses the configured method string.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "2022-blake3-aes-128-gcm" => Some(Self::Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Some(Self::Aes256Gcm),
            _ => None,
        }
    }

    /// Returns the PSK and salt length.
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm => 32,
        }
    }

    /// Returns the salt length (equal to the key length).
    #[must_use]
    pub const fn salt_len(self) -> usize {
        self.key_len()
    }

    /// Returns the configured spelling of this method.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "2022-blake3-aes-128-gcm",
            Self::Aes256Gcm => "2022-blake3-aes-256-gcm",
        }
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A decoded PSK.
pub struct Key {
    method: Method,
    bytes: [u8; 32],
    len: u8,
}

impl Key {
    /// Decodes a base64 PSK and checks its length against `method`.
    pub fn parse(method: Method, password: &str) -> Result<Self, SsError> {
        let mut decoded = STANDARD.decode(password).map_err(|_| SsError::InvalidKey)?;
        if decoded.len() != method.key_len() {
            decoded.zeroize();
            return Err(SsError::InvalidKey);
        }
        let mut bytes = [0_u8; 32];
        bytes[..decoded.len()].copy_from_slice(&decoded);
        decoded.zeroize();
        Ok(Self {
            method,
            bytes,
            len: method.key_len() as u8,
        })
    }

    /// Builds a key from raw key bytes.
    pub fn from_bytes(method: Method, bytes: &[u8]) -> Result<Self, SsError> {
        if bytes.len() != method.key_len() {
            return Err(SsError::InvalidKey);
        }
        let mut key = [0_u8; 32];
        key[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            method,
            bytes: key,
            len: method.key_len() as u8,
        })
    }

    /// Returns the method this key was parsed for.
    #[must_use]
    pub fn method(&self) -> Method {
        self.method
    }

    /// Returns the key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key(<redacted>)")
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        self.bytes.zeroize();
        self.len = 0;
    }
}
