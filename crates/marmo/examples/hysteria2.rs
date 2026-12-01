//! Hysteria2 server, or a SOCKS5 front using Hysteria2 as an outbound.
//!
//! Server:
//! ```sh
//! cargo run -p marmo --example hysteria2 -- server 127.0.0.1:4433 cert.pem key.pem secret
//! ```
//! Client (SOCKS5 front, test-only insecure TLS):
//! ```sh
//! cargo run -p marmo --example hysteria2 -- client 127.0.0.1:1080 127.0.0.1:4433 secret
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
            let password = common::required(5, "password")?;
            let json = format!(
                r#"{{ "inbounds": [ {{ "tag": "hy2", "protocol": "hysteria2", "listen": {listen},
                                       "password": {password}, "congestion": "bbr",
                                       "masquerade": {{ "type": "string", "content": "hello" }},
                                       "tls": {{ "certificate": {certificate}, "private_key": {private_key},
                                                 "alpn": ["h3"] }} }} ],
                      "outbounds": [ {{ "tag": "direct", "protocol": "direct" }} ],
                      "route": {{ "final": "direct" }} }}"#,
                listen = common::json_string(&listen),
                password = common::json_string(&password),
                certificate = common::json_string(&certificate),
                private_key = common::json_string(&private_key),
            );
            common::serve(json).await
        }
        "client" => {
            let listen = common::arg(2).unwrap_or_else(|| "127.0.0.1:1080".into());
            let server = common::required(3, "server endpoint")?;
            let password = common::required(4, "password")?;
            let json = format!(
                r#"{{ "inbounds": [ {{ "tag": "socks", "protocol": "socks5", "listen": {listen} }} ],
                      "outbounds": [ {{ "tag": "hy2", "protocol": "hysteria2", "server": {server},
                                        "password": {password}, "congestion": "bbr",
                                        "tls": {{ "sni": "localhost", "insecure": true, "alpn": ["h3"] }} }} ],
                      "route": {{ "final": "hy2" }} }}"#,
                listen = common::json_string(&listen),
                server = common::json_string(&server),
                password = common::json_string(&password),
            );
            common::serve(json).await
        }
        other => Err(format!("unknown mode '{other}'").into()),
    }
}
