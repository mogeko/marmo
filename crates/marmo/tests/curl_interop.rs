//! HTTP/1 and SOCKS5 interop against curl.
//!
//! Ignored by default; CI has no reference binary. Run with:
//! `cargo test -p marmo --test curl_interop -- --ignored --nocapture`.
//! Override the binary with `MARMO_CURL_BIN`.

mod support;

use std::net::SocketAddr;

use support::*;

fn http_inbound() -> &'static str {
    r#"{
      "limits": { "handshake_timeout_s": 2, "idle_timeout_s": 5 },
      "inbounds": [
        { "tag": "http", "protocol": "http", "listen": "127.0.0.1:0" }
      ],
      "outbounds": [ { "tag": "direct", "protocol": "direct" } ],
      "route": { "final": "direct" }
    }"#
}

fn socks_inbound() -> &'static str {
    r#"{
      "limits": { "handshake_timeout_s": 2, "idle_timeout_s": 5 },
      "inbounds": [
        { "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }
      ],
      "outbounds": [ { "tag": "direct", "protocol": "direct" } ],
      "route": { "final": "direct" }
    }"#
}

fn curl_args(proxy: SocketAddr, target: SocketAddr, mode: &str) -> Vec<String> {
    let target = format!("http://{target}/");
    let proxy = proxy.to_string();
    match mode {
        "connect" => vec![
            "-sS".into(),
            "--max-time".into(),
            "10".into(),
            "--noproxy".into(),
            String::new(),
            "-p".into(),
            "-x".into(),
            format!("http://{proxy}"),
            target,
        ],
        "socks5" => vec![
            "-sS".into(),
            "--max-time".into(),
            "10".into(),
            "--noproxy".into(),
            String::new(),
            "--socks5-hostname".into(),
            proxy,
            target,
        ],
        _ => vec![
            "-sS".into(),
            "--max-time".into(),
            "10".into(),
            "--noproxy".into(),
            String::new(),
            "-x".into(),
            format!("http://{proxy}"),
            target,
        ],
    }
}

#[tokio::test]
#[ignore = "requires a local curl binary"]
async fn curl_forward_proxy() {
    let (target, target_task) = http_server("curl forward").await;
    let instance = MarmoInstance::start(http_inbound()).await;
    let proxy = instance.address();

    let body = curl(curl_args(proxy, target, "forward")).await;

    assert_eq!(body, "curl forward");
    instance.stop().await;
    target_task.shutdown().await;
}

#[tokio::test]
#[ignore = "requires a local curl binary"]
async fn curl_connect_tunnel() {
    let (target, target_task) = http_server("curl connect").await;
    let instance = MarmoInstance::start(http_inbound()).await;
    let proxy = instance.address();

    let body = curl(curl_args(proxy, target, "connect")).await;

    assert_eq!(body, "curl connect");
    instance.stop().await;
    target_task.shutdown().await;
}

#[tokio::test]
#[ignore = "requires a local curl binary"]
async fn curl_socks5_connect() {
    let (target, target_task) = http_server("curl socks5").await;
    let instance = MarmoInstance::start(socks_inbound()).await;
    let proxy = instance.address();

    let body = curl(curl_args(proxy, target, "socks5")).await;

    assert_eq!(body, "curl socks5");
    instance.stop().await;
    target_task.shutdown().await;
}
