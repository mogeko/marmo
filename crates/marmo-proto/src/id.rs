//! Protocol identifiers shared by the wire codecs.

use std::fmt;
use std::hash::{Hash, Hasher};

use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroize;

/// UUID length.
pub const UUID_LEN: usize = 16;

/// Why a protocol identifier was rejected.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum IdError {
    /// The UUID was not 32 hex digits or a canonical hyphenated UUID.
    #[error("invalid UUID")]
    InvalidUuid,
}

/// A parsed UUID, compared in constant time.
#[derive(Clone)]
pub struct Uuid([u8; UUID_LEN]);

impl Uuid {
    /// Parses a canonical `8-4-4-4-12` UUID or 32 hexadecimal digits.
    pub fn parse(text: &str) -> Result<Self, IdError> {
        let bytes = text.as_bytes();
        let mut uuid = [0_u8; UUID_LEN];
        match bytes.len() {
            32 => {
                for index in 0..UUID_LEN {
                    let high = bytes[index * 2];
                    let low = bytes[index * 2 + 1];
                    uuid[index] = (hex_value(high)? << 4) | hex_value(low)?;
                }
            }
            36 => {
                let mut digits = 0;
                let mut high = 0_u8;
                for (index, byte) in bytes.iter().enumerate() {
                    if matches!(index, 8 | 13 | 18 | 23) {
                        if *byte != b'-' {
                            return Err(IdError::InvalidUuid);
                        }
                        continue;
                    }
                    let value = hex_value(*byte)?;
                    if digits % 2 == 0 {
                        high = value;
                    } else {
                        uuid[digits / 2] = (high << 4) | value;
                    }
                    digits += 1;
                }
                if digits != 32 {
                    return Err(IdError::InvalidUuid);
                }
            }
            _ => return Err(IdError::InvalidUuid),
        }
        Ok(Self(uuid))
    }

    /// Builds a UUID from its raw bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; UUID_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the raw UUID bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; UUID_LEN] {
        &self.0
    }

    /// Compares a candidate UUID in constant time.
    #[must_use]
    pub fn matches(&self, candidate: &[u8]) -> bool {
        self.0.as_slice().ct_eq(candidate).into()
    }
}

impl PartialEq for Uuid {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_slice().ct_eq(&other.0).into()
    }
}

impl Eq for Uuid {}

impl Hash for Uuid {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}

impl fmt::Display for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, byte) in self.0.iter().enumerate() {
            if matches!(index, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Uuid(<redacted>)")
    }
}

impl Drop for Uuid {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

fn hex_value(byte: u8) -> Result<u8, IdError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(IdError::InvalidUuid),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uuid() -> Uuid {
        Uuid::parse("00112233-4455-6677-8899-aabbccddeeff").expect("uuid")
    }

    #[test]
    fn formats_uuids_canonically() {
        assert_eq!(uuid().to_string(), "00112233-4455-6677-8899-aabbccddeeff");
        let compact = Uuid::parse("00112233445566778899aabbccddeeff").expect("uuid");
        assert_eq!(compact.to_string(), uuid().to_string());
    }

    #[test]
    fn parses_uuids() {
        let expected = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        assert_eq!(uuid().as_bytes(), &expected);
        let compact = Uuid::parse("00112233445566778899AABBCCDDEEFF").expect("compact");
        assert_eq!(compact.as_bytes(), &expected);
        assert_eq!(Uuid::parse(""), Err(IdError::InvalidUuid));
        assert_eq!(
            Uuid::parse("00112233-4455-6677-8899-aabbccddeef"),
            Err(IdError::InvalidUuid)
        );
        assert_eq!(
            Uuid::parse("00112233-4455-6677-8899-aabbccddeefg"),
            Err(IdError::InvalidUuid)
        );
    }

    #[test]
    fn compares_uuids_in_constant_time() {
        let value = uuid();
        assert!(value.matches(value.as_bytes()));
        let mut other = *value.as_bytes();
        other[15] ^= 1;
        assert!(!value.matches(&other));
        assert!(!value.matches(&other[..15]));
    }

    #[test]
    fn hashes_uuids_consistently_with_equality() {
        let mut set = std::collections::HashSet::new();
        assert!(set.insert(uuid()));
        assert!(!set.insert(uuid()));
        let compact = Uuid::parse("00112233445566778899aabbccddeeff").expect("uuid");
        assert!(set.contains(&compact));
    }
}
