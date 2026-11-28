//! TUIC v5 server, or a SOCKS5 front using TUIC as an outbound.
//!
//! Server:
//! ```sh
//! cargo run -p marmo --example tuic -- server 127.0.0.1:4433 cert.pem key.pem \
//!   123e4567-e89b-12d3-a456-426614174000 secret
//! ```
//! Client (SOCKS5 front, test-only insecure TLS):
//! ```sh
//! cargo run -p marmo --example tuic -- client 127.0.0.1:1080 \
//!   127.0.0.1:4433 123e4567-e89b-12d3-a456-426614174000 secret [native|quic]
//! ```

#[path = "common/mod.rs"]
mod common;

use std::error::Error;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let mode = common::arg(1).unwrap_or_else(|| "server".into());
    match mode.as_str() {
        "server" => {
            let listen = common::arg(2).unwrap_or_else(|| "127.0.0.1:4433".into());
            let certificate = common::read(&common::required(3, "certificate path")?)?;
            let private_key = common::read(&common::required(4, "private key path")?)?;
            let uuid = common::required(5, "uuid")?;
            let password = common::required(6, "password")?;
            let json = format!(
                r#"{{ "inbounds": [ {{ "tag": "tuic", "protocol": "tuic", "listen": {listen},
                                       "uuid": {uuid}, "password": {password},
                                       "tls": {{ "certificate": {certificate}, "private_key": {private_key},
                                                 "alpn": ["h3"] }} }} ],
                      "outbounds": [ {{ "tag": "direct", "protocol": "direct" }} ],
                      "route": {{ "final": "direct" }} }}"#,
                listen = common::json_string(&listen),
                uuid = common::json_string(&uuid),
                password = common::json_string(&password),
                certificate = common::json_string(&certificate),
                private_key = common::json_string(&private_key),
            );
            common::serve(json).await
        }
        "client" => {
            let listen = common::arg(2).unwrap_or_else(|| "127.0.0.1:1080".into());
            let server = common::required(3, "server endpoint")?;
            let uuid = common::required(4, "uuid")?;
            let password = common::required(5, "password")?;
            let mode = common::arg(6).unwrap_or_else(|| "native".into());
            let json = format!(
                r#"{{ "inbounds": [ {{ "tag": "socks", "protocol": "socks5", "listen": {listen} }} ],
                      "outbounds": [ {{ "tag": "tuic", "protocol": "tuic", "server": {server},
                                        "uuid": {uuid}, "password": {password},
                                        "udp_relay_mode": {mode},
                                        "tls": {{ "insecure": true, "alpn": ["h3"] }} }} ],
                      "route": {{ "final": "tuic" }} }}"#,
                listen = common::json_string(&listen),
                server = common::json_string(&server),
                uuid = common::json_string(&uuid),
                password = common::json_string(&password),
                mode = common::json_string(&mode),
            );
            common::serve(json).await
        }
        other => Err(format!("unknown mode '{other}'").into()),
    }
}
