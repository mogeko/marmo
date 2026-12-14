//! Inbound credential and obfuscation values.

use marmo_proto::vless::Uuid;

use super::super::raw::RawObfs;
use super::super::secret::SecretString;
use super::super::{ConfigError, ObfsKind};
use super::compile::conversion_secret_text;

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
    pub(super) fn from_raw(raw: &RawObfs, path: String) -> Result<Self, ConfigError> {
        match raw.kind {
            ObfsKind::Salamander => Ok(Self::Salamander {
                password: conversion_secret_text(Some(&raw.password), path)?,
            }),
        }
    }

    pub(super) fn to_raw(&self) -> RawObfs {
        match self {
            Self::Salamander { password } => RawObfs {
                kind: ObfsKind::Salamander,
                password: password.expose().to_owned(),
            },
        }
    }

    pub(crate) fn transport_options(&self) -> marmo_transport::quic::ObfsOptions<'_> {
        match self {
            Self::Salamander { password } => marmo_transport::quic::ObfsOptions::Salamander {
                password: password.expose().as_bytes(),
            },
        }
    }
}
