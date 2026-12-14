//! ALPN, certificate, and private-key parsing.

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls_pki_types::pem::PemObject;

use super::error::TlsError;

/// Upper bound on ALPN protocols; mirrors config validation.
const MAX_ALPN_PROTOCOLS: usize = 32;
/// Upper bound on a certificate chain parsed from one config value.
const MAX_CERTIFICATES: usize = 16;

pub(super) fn parse_alpn(protocols: &[String]) -> Result<Vec<Vec<u8>>, TlsError> {
    if protocols.len() > MAX_ALPN_PROTOCOLS {
        return Err(TlsError::AlpnName);
    }
    protocols
        .iter()
        .map(|protocol| {
            if protocol.is_empty() || protocol.len() > 255 {
                return Err(TlsError::AlpnName);
            }
            Ok(protocol.as_bytes().to_vec())
        })
        .collect()
}

pub(super) fn parse_certificates(input: &str) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    if input.contains("-----BEGIN") {
        let certificates: Result<Vec<_>, _> =
            CertificateDer::pem_slice_iter(input.as_bytes()).collect();
        let certificates = certificates.map_err(|_| TlsError::Certificate)?;
        if certificates.is_empty() || certificates.len() > MAX_CERTIFICATES {
            return Err(TlsError::Certificate);
        }
        Ok(certificates)
    } else if input.is_empty() {
        Err(TlsError::Certificate)
    } else {
        Ok(vec![CertificateDer::from(input.as_bytes().to_vec())])
    }
}

pub(super) fn parse_private_key(input: &str) -> Result<PrivateKeyDer<'static>, TlsError> {
    if input.contains("-----BEGIN") {
        PrivateKeyDer::from_pem_slice(input.as_bytes()).map_err(|_| TlsError::PrivateKey)
    } else if input.is_empty() {
        Err(TlsError::PrivateKey)
    } else {
        Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            input.as_bytes().to_vec(),
        )))
    }
}
