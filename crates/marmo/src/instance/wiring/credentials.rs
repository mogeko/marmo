//! Credential helpers shared by config compilation.

use std::io;
use std::sync::Arc;

use marmo_proto::shadowsocks::{Key, Method};

/// Resolves a configured method and base64 password into a key.
pub(crate) fn shadowsocks_credentials(
    method: Option<&str>, password: Option<&str>,
) -> io::Result<(Method, Arc<Key>)> {
    let method = method.and_then(Method::parse).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsupported shadowsocks method",
        )
    })?;
    let password = password.ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "missing shadowsocks password")
    })?;
    let key = Key::parse(method, password)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid shadowsocks password"))?;
    Ok((method, Arc::new(key)))
}
