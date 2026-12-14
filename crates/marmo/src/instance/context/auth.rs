//! Compiled inbound and outbound state shared by the lifecycle.

use std::collections::HashMap;

use marmo_proto::hysteria2::auth_matches;
use marmo_proto::vless::Uuid;

use crate::config::{Hysteria2Auth, SecretString};

/// TUIC inbound credentials, keyed by UUID.
pub(crate) struct TuicCredentials {
    entries: HashMap<Uuid, SecretString>,
}

impl TuicCredentials {
    pub(crate) fn new(entries: impl IntoIterator<Item = (Uuid, SecretString)>) -> Self {
        let entries: Vec<_> = entries.into_iter().collect();
        let mut table = HashMap::with_capacity(entries.len());
        for (uuid, password) in entries {
            table.insert(uuid, password);
        }
        Self { entries: table }
    }

    pub(crate) fn lookup(&self, uuid: &Uuid) -> Option<&SecretString> {
        self.entries.get(uuid)
    }
}

/// Hysteria2 inbound authentication state.
pub(crate) enum Hysteria2AuthState {
    Password(SecretString),
    Users(HashMap<String, SecretString>),
}

impl Hysteria2AuthState {
    pub(crate) fn new(auth: &Hysteria2Auth) -> Self {
        match auth {
            Hysteria2Auth::Password(password) => Self::Password(password.clone()),
            Hysteria2Auth::Users(users) => {
                let mut table = HashMap::with_capacity(users.len());
                for user in users {
                    table.insert(user.id.to_ascii_lowercase(), user.password.clone());
                }
                Self::Users(table)
            }
        }
    }

    pub(crate) fn authenticate(&self, auth: &str) -> bool {
        match self {
            Self::Password(password) => auth_matches(password.expose(), auth),
            Self::Users(users) => {
                let Some((id, password)) = auth.split_once(':') else {
                    return false;
                };
                if id.is_empty() {
                    return false;
                }
                let Some(expected) = users.get(&id.to_ascii_lowercase()) else {
                    return false;
                };
                auth_matches(expected.expose(), password)
            }
        }
    }
}
