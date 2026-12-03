//! Repository test credentials shared by loopback and interop tests.

/// Path to the fixture TLS certificate for external reference processes.
pub const SERVER_CERT_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../marmo-transport/tests/fixtures/tls/server.pem"
);
/// Path to the fixture TLS private key for external reference processes.
pub const SERVER_KEY_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../marmo-transport/tests/fixtures/tls/server.key"
);
/// Fixture TLS certificate for inline marmo configuration.
pub const SERVER_CERT_PEM: &str =
    include_str!("../../../marmo-transport/tests/fixtures/tls/server.pem");
/// Fixture TLS private key for inline marmo configuration.
pub const SERVER_KEY_PEM: &str =
    include_str!("../../../marmo-transport/tests/fixtures/tls/server.key");
