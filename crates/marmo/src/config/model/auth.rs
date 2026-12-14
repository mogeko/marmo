//! Inbound credential and obfuscation values.

use marmo_proto::id::Uuid;

use super::super::secret::SecretString;

/// One TUIC inbound credential.
#[derive(Clone, PartialEq)]
pub struct TuicUser {
    /// Client UUID.
    pub uuid: Uuid,
    /// Authentication password; redacted and zeroized.
    pub password: SecretString,
}

/// One Hysteria2 inbound credential.
#[derive(Clone, PartialEq)]
pub struct Hysteria2User {
    /// Authentication ID, matched ASCII case-insensitively.
    pub id: String,
    /// Authentication password; redacted and zeroized.
    pub password: SecretString,
}

/// Hysteria2 inbound authentication.
#[derive(Clone, PartialEq)]
#[non_exhaustive]
pub enum Hysteria2Auth {
    /// One opaque `Hysteria-Auth` string.
    Password(SecretString),
    /// `id:password` credentials.
    Users(Vec<Hysteria2User>),
}

/// Hysteria2 packet obfuscation.
#[derive(Clone, PartialEq)]
#[non_exhaustive]
pub enum Obfs {
    /// Salamander key/salt packet wrapper.
    Salamander {
        /// Pre-shared key; redacted and zeroized.
        password: SecretString,
    },
}

impl Obfs {
    #[cfg(feature = "http3")]
    pub(crate) fn transport_options(&self) -> marmo_transport::quic::ObfsOptions<'_> {
        match self {
            Self::Salamander { password } => marmo_transport::quic::ObfsOptions::Salamander {
                password: password.expose().as_bytes(),
            },
        }
    }
}
