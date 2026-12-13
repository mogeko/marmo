//! VLESS Mux.Cool interop against a local Xray client.
//!
//! Ignored by default: CI has no reference binary. Run with
//! `cargo test -p marmo --test interop vless:: -- --ignored --nocapture`.

use crate::support::*;

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::timeout;

const SERVER_CERT: &str = include_str!("../../../marmo-transport/tests/fixtures/tls/server.pem");
const SERVER_KEY: &str = include_str!("../../../marmo-transport/tests/fixtures/tls/server.key");
const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";

#[allow(clippy::zombie_processes)]
async fn start_xray(config: &str, port: u16) -> ReferenceProcess {
    let reference = ReferenceProcess::spawn(
        "xray",
        &binary("xray", "MARMO_XRAY_BIN"),
        &["run", "-c"],
        config,
        "json",
    );
    wait_for_tcp(SocketAddr::from(([127, 0, 0, 1], port))).await;
    reference
}

#[allow(clippy::zombie_processes)]
async fn start_xray_h3(config: &str, port: u16) -> ReferenceProcess {
    let reference = ReferenceProcess::spawn(
        "xray",
        &binary("xray", "MARMO_XRAY_BIN"),
        &["run", "-c"],
        config,
        "json",
    );
    wait_for_quic(SocketAddr::from(([127, 0, 0, 1], port)), &["h3".to_owned()]).await;
    reference
}

async fn tcp_through_socks(proxy: SocketAddr, target: SocketAddr) {
    let client = socks5_connect(proxy, target).await;
    let payload: Vec<u8> = (0..32_000).map(|index| (index % 251) as u8).collect();
    let (mut reader, mut writer) = client.into_split();
    let write = writer.write_all(&payload);
    let read = async {
        let mut received = vec![0_u8; payload.len()];
        reader.read_exact(&mut received).await.expect("read");
        received
    };
    let (written, echoed) = tokio::join!(write, read);
    written.expect("write");
    assert_eq!(echoed, payload);
}

async fn large_tcp_through_socks(proxy: SocketAddr, target: SocketAddr) {
    let client = socks5_connect(proxy, target).await;
    let payload: Vec<u8> = (0..3_000_000).map(|index| (index % 251) as u8).collect();
    let (mut reader, mut writer) = client.into_split();
    let write = writer.write_all(&payload);
    let read = async {
        let mut received = vec![0_u8; payload.len()];
        reader.read_exact(&mut received).await.expect("read");
        received
    };
    let (written, echoed) = tokio::join!(write, read);
    written.expect("write");
    assert_eq!(echoed, payload);
}

async fn udp_through_socks(proxy: SocketAddr, target: SocketAddr) {
    let (control, relay) = socks5_udp_associate(proxy).await;
    let datagram = UdpSocket::bind(("127.0.0.1", 0)).await.expect("udp bind");
    let payload: Vec<u8> = (0..4_000).map(|index| (index % 251) as u8).collect();
    datagram
        .send_to(&socks5_udp_packet(target, &payload), relay)
        .await
        .expect("send");
    let mut reply = vec![0_u8; 65_535];
    let (length, _) = timeout(Duration::from_secs(5), datagram.recv_from(&mut reply))
        .await
        .expect("reply timeout")
        .expect("recv");
    assert_eq!(&reply[10..length], &payload[..]);
    drop(control);
}

fn marmo_inbound() -> String {
    format!(
        r#"{{
  "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
  "inbounds": [{{
    "tag": "vl", "protocol": "vless", "listen": "127.0.0.1:0", "uuid": "{UUID}",
    "tls": {{ "certificate": {}, "private_key": {} }}
  }}],
  "outbounds": [{{ "tag": "direct", "protocol": "direct" }}],
  "route": {{ "final": "direct" }}
}}"#,
        json_string(SERVER_CERT),
        json_string(SERVER_KEY)
    )
}

fn xray_client(socks_port: u16, server: SocketAddr) -> String {
    // SHA-256 of the DER leaf certificate in the TLS test fixture. Xray 26.11.9
    // removed `allowInsecure`, so interop pins the test certificate instead.
    let pin = "ed608c59dc77d50801ed0889fad68623277e400daec375869965a27e90b5ba6f";
    format!(
        r#"{{
  "log": {{ "loglevel": "warning" }},
  "inbounds": [{{
    "listen": "127.0.0.1", "port": {socks_port}, "protocol": "socks",
    "settings": {{ "auth": "noauth", "udp": true }}
  }}],
  "outbounds": [{{
    "protocol": "vless",
    "settings": {{ "vnext": [{{ "address": "127.0.0.1", "port": {server_port},
      "users": [{{ "id": "{UUID}", "encryption": "none" }}] }}] }},
    "streamSettings": {{
      "network": "tcp", "security": "tls",
      "tlsSettings": {{ "serverName": "localhost",
        "pinnedPeerCertSha256": "{pin}" }}
    }},
    "mux": {{ "enabled": true }}
  }}]
}}"#,
        server_port = server.port(),
    )
}

#[test]
#[ignore = "requires a local xray binary"]
fn vless_mux_interop_with_xray() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let (udp_echo, udp_task) = udp_echo().await;
        let instance = MarmoInstance::start(&marmo_inbound()).await;
        let inbound = instance.address();
        let socks_port = free_port();
        let xray = start_xray(&xray_client(socks_port, inbound), socks_port).await;
        let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
        tcp_through_socks(socks, tcp_echo).await;
        udp_through_socks(socks, udp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
        udp_task.shutdown().await;
    });
}

fn xray_vless_server(port: u16) -> String {
    format!(
        r#"{{
  "log": {{ "loglevel": "warning" }},
  "inbounds": [{{
    "listen": "127.0.0.1", "port": {port}, "protocol": "vless",
    "settings": {{ "decryption": "none", "clients": [{{ "id": "{UUID}" }}] }},
    "streamSettings": {{ "network": "tcp", "security": "none" }}
  }}],
  "outbounds": [{{ "protocol": "freedom", "settings": {{ "finalRules": [
    {{ "action": "allow", "ip": ["127.0.0.0/8"] }}
  ] }} }}]
}}"#
    )
}

fn marmo_mux_outbound(server: SocketAddr) -> String {
    format!(
        r#"{{
  "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
  "inbounds": [{{ "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }}],
  "outbounds": [{{ "tag": "vl", "protocol": "vless", "server": "{server}",
    "uuid": "{UUID}", "mux": {{ "mode": "protocol" }} }}],
  "route": {{ "final": "vl" }}
}}"#
    )
}

#[test]
#[ignore = "requires a local xray binary"]
fn vless_outbound_mux_interop_with_xray() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let (udp_echo, udp_task) = udp_echo().await;
        let port = free_port();
        let xray = start_xray(&xray_vless_server(port), port).await;
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        let instance = MarmoInstance::start(&marmo_mux_outbound(server)).await;
        let proxy = instance.address();
        tcp_through_socks(proxy, tcp_echo).await;
        udp_through_socks(proxy, udp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
        udp_task.shutdown().await;
    });
}

fn marmo_xudp_outbound(server: SocketAddr) -> String {
    format!(
        r#"{{
  "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
  "inbounds": [{{ "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }}],
  "outbounds": [{{ "tag": "vl", "protocol": "vless", "server": "{server}",
    "uuid": "{UUID}", "mux": {{ "mode": "off", "udp": "xudp" }} }}],
  "route": {{ "final": "vl" }}
}}"#
    )
}

fn marmo_grpc_inbound() -> String {
    format!(
        r#"{{
  "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
  "inbounds": [{{
    "tag": "vl", "protocol": "vless", "listen": "127.0.0.1:0", "uuid": "{UUID}",
    "tls": {{ "certificate": {}, "private_key": {} }},
    "transport": {{ "network": "grpc", "service_name": "svc" }}
  }}],
  "outbounds": [{{ "tag": "direct", "protocol": "direct" }}],
  "route": {{ "final": "direct" }}
}}"#,
        json_string(SERVER_CERT),
        json_string(SERVER_KEY)
    )
}

fn xray_grpc_client(socks_port: u16, server: SocketAddr) -> String {
    let pin = "ed608c59dc77d50801ed0889fad68623277e400daec375869965a27e90b5ba6f";
    format!(
        r#"{{
  "log": {{ "loglevel": "warning" }},
  "inbounds": [{{
    "listen": "127.0.0.1", "port": {socks_port}, "protocol": "socks",
    "settings": {{ "auth": "noauth", "udp": true }}
  }}],
  "outbounds": [{{
    "protocol": "vless",
    "settings": {{ "vnext": [{{ "address": "127.0.0.1", "port": {server_port},
      "users": [{{ "id": "{UUID}", "encryption": "none" }}] }}] }},
    "streamSettings": {{
      "network": "grpc", "security": "tls",
      "tlsSettings": {{ "serverName": "localhost",
        "pinnedPeerCertSha256": "{pin}" }},
      "grpcSettings": {{ "serviceName": "svc" }}
    }}
  }}]
}}"#,
        server_port = server.port(),
    )
}

fn xray_vless_grpc_server(port: u16) -> String {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../marmo-transport/tests/fixtures/tls");
    format!(
        r#"{{
  "log": {{ "loglevel": "warning" }},
  "inbounds": [{{
    "listen": "127.0.0.1", "port": {port}, "protocol": "vless",
    "settings": {{ "decryption": "none", "clients": [{{ "id": "{UUID}" }}] }},
    "streamSettings": {{
      "network": "grpc", "security": "tls",
      "tlsSettings": {{ "certificates": [{{
        "certificateFile": "{cert}", "keyFile": "{key}" }}] }},
      "grpcSettings": {{ "serviceName": "svc" }}
    }}
  }}],
  "outbounds": [{{ "protocol": "freedom", "settings": {{ "finalRules": [
    {{ "action": "allow", "ip": ["127.0.0.0/8"] }}
  ] }} }}]
}}"#,
        cert = fixtures.join("server.pem").display(),
        key = fixtures.join("server.key").display(),
    )
}

fn marmo_grpc_outbound(server: SocketAddr) -> String {
    format!(
        r#"{{
  "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
  "inbounds": [{{ "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }}],
  "outbounds": [{{ "tag": "vl", "protocol": "vless", "server": "{server}",
    "uuid": "{UUID}", "tls": {{ "insecure": true }},
    "transport": {{ "network": "grpc", "service_name": "svc" }} }}],
  "route": {{ "final": "vl" }}
}}"#
    )
}

fn xray_grpc_multi_client(socks_port: u16, server: SocketAddr) -> String {
    xray_grpc_client(socks_port, server).replace(
        r#""serviceName": "svc""#,
        r#""serviceName": "svc", "multiMode": true"#,
    )
}

fn marmo_grpc_multi_outbound(server: SocketAddr) -> String {
    marmo_grpc_outbound(server).replace(
        r#""service_name": "svc""#,
        r#""service_name": "svc", "multi_mode": true"#,
    )
}

fn marmo_grpc_multi_mux_outbound(server: SocketAddr) -> String {
    format!(
        r#"{{
  "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
  "inbounds": [{{ "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }}],
  "outbounds": [{{ "tag": "vl", "protocol": "vless", "server": "{server}",
    "uuid": "{UUID}", "tls": {{ "insecure": true }},
    "transport": {{ "network": "grpc", "service_name": "svc", "multi_mode": true }},
    "mux": {{ "mode": "protocol" }} }}],
  "route": {{ "final": "vl" }}
}}"#
    )
}

fn marmo_xhttp_inbound() -> String {
    format!(
        r#"{{
  "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
  "inbounds": [{{
    "tag": "vl", "protocol": "vless", "listen": "127.0.0.1:0", "uuid": "{UUID}",
    "tls": {{ "certificate": {}, "private_key": {} }},
    "transport": {{ "network": "xhttp", "mode": "stream-one", "path": "/xhttp" }}
  }}],
  "outbounds": [{{ "tag": "direct", "protocol": "direct" }}],
  "route": {{ "final": "direct" }}
}}"#,
        json_string(SERVER_CERT),
        json_string(SERVER_KEY)
    )
}

fn xray_xhttp_client(socks_port: u16, server: SocketAddr) -> String {
    let pin = "ed608c59dc77d50801ed0889fad68623277e400daec375869965a27e90b5ba6f";
    format!(
        r#"{{
  "log": {{ "loglevel": "warning" }},
  "inbounds": [{{
    "listen": "127.0.0.1", "port": {socks_port}, "protocol": "socks",
    "settings": {{ "auth": "noauth", "udp": true }}
  }}],
  "outbounds": [{{
    "protocol": "vless",
    "settings": {{ "vnext": [{{ "address": "127.0.0.1", "port": {server_port},
      "users": [{{ "id": "{UUID}", "encryption": "none" }}] }}] }},
    "streamSettings": {{
      "network": "xhttp", "security": "tls",
      "tlsSettings": {{ "serverName": "localhost", "alpn": ["h2"],
        "pinnedPeerCertSha256": "{pin}" }},
      "xhttpSettings": {{ "path": "/xhttp", "mode": "stream-one" }}
    }}
  }}]
}}"#,
        server_port = server.port(),
    )
}

fn xray_vless_xhttp_server(port: u16) -> String {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../marmo-transport/tests/fixtures/tls");
    format!(
        r#"{{
  "log": {{ "loglevel": "warning" }},
  "inbounds": [{{
    "listen": "127.0.0.1", "port": {port}, "protocol": "vless",
    "settings": {{ "decryption": "none", "clients": [{{ "id": "{UUID}" }}] }},
    "streamSettings": {{
      "network": "xhttp", "security": "tls",
      "tlsSettings": {{ "alpn": ["h2"], "certificates": [{{
        "certificateFile": "{cert}", "keyFile": "{key}" }}] }},
      "xhttpSettings": {{ "path": "/xhttp", "mode": "stream-one" }}
    }}
  }}],
  "outbounds": [{{ "protocol": "freedom", "settings": {{ "finalRules": [
    {{ "action": "allow", "ip": ["127.0.0.0/8"] }}
  ] }} }}]
}}"#,
        cert = fixtures.join("server.pem").display(),
        key = fixtures.join("server.key").display(),
    )
}

fn marmo_xhttp_outbound(server: SocketAddr) -> String {
    format!(
        r#"{{
  "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
  "inbounds": [{{ "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }}],
  "outbounds": [{{ "tag": "vl", "protocol": "vless", "server": "{server}",
    "uuid": "{UUID}", "tls": {{ "insecure": true }},
    "mux": {{ "mode": "off", "udp": "stream" }},
    "transport": {{ "network": "xhttp", "mode": "stream-one", "path": "/xhttp" }} }}],
  "route": {{ "final": "vl" }}
}}"#
    )
}

fn marmo_xhttp_h3_inbound() -> String {
    format!(
        r#"{{
  "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
  "inbounds": [{{
    "tag": "vl", "protocol": "vless", "listen": "127.0.0.1:0", "uuid": "{UUID}",
    "tls": {{ "certificate": {}, "private_key": {}, "alpn": ["h3"] }},
    "transport": {{ "network": "xhttp", "mode": "stream-one", "path": "/xhttp" }}
  }}],
  "outbounds": [{{ "tag": "direct", "protocol": "direct" }}],
  "route": {{ "final": "direct" }}
}}"#,
        json_string(SERVER_CERT),
        json_string(SERVER_KEY)
    )
}

fn xray_xhttp_h3_client(socks_port: u16, server: SocketAddr) -> String {
    let pin = "ed608c59dc77d50801ed0889fad68623277e400daec375869965a27e90b5ba6f";
    format!(
        r#"{{
  "log": {{ "loglevel": "warning" }},
  "inbounds": [{{
    "listen": "127.0.0.1", "port": {socks_port}, "protocol": "socks",
    "settings": {{ "auth": "noauth", "udp": true }}
  }}],
  "outbounds": [{{
    "protocol": "vless",
    "settings": {{ "vnext": [{{ "address": "127.0.0.1", "port": {server_port},
      "users": [{{ "id": "{UUID}", "encryption": "none" }}] }}] }},
    "streamSettings": {{
      "network": "xhttp", "security": "tls",
      "tlsSettings": {{ "serverName": "localhost", "alpn": ["h3"],
        "pinnedPeerCertSha256": "{pin}" }},
      "xhttpSettings": {{ "path": "/xhttp", "mode": "stream-one" }}
    }}
  }}]
}}"#,
        server_port = server.port(),
    )
}

fn xray_vless_xhttp_h3_server(port: u16) -> String {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../marmo-transport/tests/fixtures/tls");
    format!(
        r#"{{
  "log": {{ "loglevel": "warning" }},
  "inbounds": [{{
    "listen": "127.0.0.1", "port": {port}, "protocol": "vless",
    "settings": {{ "decryption": "none", "clients": [{{ "id": "{UUID}" }}] }},
    "streamSettings": {{
      "network": "xhttp", "security": "tls",
      "tlsSettings": {{ "alpn": ["h3"], "certificates": [{{
        "certificateFile": "{cert}", "keyFile": "{key}" }}] }},
      "xhttpSettings": {{ "path": "/xhttp", "mode": "stream-one" }}
    }}
  }}],
  "outbounds": [{{ "protocol": "freedom", "settings": {{ "finalRules": [
    {{ "action": "allow", "ip": ["127.0.0.0/8"] }}
  ] }} }}]
}}"#,
        cert = fixtures.join("server.pem").display(),
        key = fixtures.join("server.key").display(),
    )
}

fn marmo_xhttp_h3_outbound(server: SocketAddr) -> String {
    format!(
        r#"{{
  "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
  "inbounds": [{{ "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }}],
  "outbounds": [{{ "tag": "vl", "protocol": "vless", "server": "{server}",
    "uuid": "{UUID}", "tls": {{ "insecure": true, "alpn": ["h3"],
    "required_alpn": "h3" }}, "mux": {{ "mode": "off", "udp": "stream" }},
    "transport": {{ "network": "xhttp", "mode": "stream-one", "path": "/xhttp" }} }}],
  "route": {{ "final": "vl" }}
}}"#
    )
}

fn marmo_stream_up(config: String) -> String {
    config.replace(r#""mode": "stream-one""#, r#""mode": "stream-up""#)
}

fn xray_stream_up(config: String) -> String {
    config.replace(r#""mode": "stream-one""#, r#""mode": "stream-up""#)
}

fn marmo_packet_up(config: String) -> String {
    config.replace(r#""mode": "stream-one""#, r#""mode": "packet-up""#)
}

fn xray_packet_up(config: String) -> String {
    config.replace(r#""mode": "stream-one""#, r#""mode": "packet-up""#)
}

fn marmo_auto(config: String) -> String {
    config.replace(r#""mode": "stream-one""#, r#""mode": "auto""#)
}

fn xray_auto(config: String) -> String {
    config.replace(r#""mode": "stream-one""#, r#""mode": "auto""#)
}

#[test]
#[ignore = "requires a local xray binary"]
fn vless_grpc_interop_with_xray_client() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let instance = MarmoInstance::start(&marmo_grpc_inbound()).await;
        let inbound = instance.address();
        let socks_port = free_port();
        let xray = start_xray(&xray_grpc_client(socks_port, inbound), socks_port).await;
        let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
        tcp_through_socks(socks, tcp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vless_grpc_outbound_interop_with_xray() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let port = free_port();
        let xray = start_xray(&xray_vless_grpc_server(port), port).await;
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        let instance = MarmoInstance::start(&marmo_grpc_outbound(server)).await;
        let proxy = instance.address();
        tcp_through_socks(proxy, tcp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vless_grpc_multi_interop_with_xray_client() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let instance = MarmoInstance::start(&marmo_grpc_inbound()).await;
        let inbound = instance.address();
        let socks_port = free_port();
        let xray = start_xray(&xray_grpc_multi_client(socks_port, inbound), socks_port).await;
        let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
        tcp_through_socks(socks, tcp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vless_grpc_multi_outbound_interop_with_xray() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let port = free_port();
        let xray = start_xray(&xray_vless_grpc_server(port), port).await;
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        let instance = MarmoInstance::start(&marmo_grpc_multi_outbound(server)).await;
        let proxy = instance.address();
        tcp_through_socks(proxy, tcp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vless_grpc_multi_mux_outbound_interop_with_xray() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let port = free_port();
        let xray = start_xray(&xray_vless_grpc_server(port), port).await;
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        let instance = MarmoInstance::start(&marmo_grpc_multi_mux_outbound(server)).await;
        let proxy = instance.address();
        tcp_through_socks(proxy, tcp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vless_xhttp_interop_with_xray_client() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let (udp_echo, udp_task) = udp_echo().await;
        let instance = MarmoInstance::start(&marmo_xhttp_inbound()).await;
        let inbound = instance.address();
        let socks_port = free_port();
        let xray = start_xray(&xray_xhttp_client(socks_port, inbound), socks_port).await;
        let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
        tcp_through_socks(socks, tcp_echo).await;
        udp_through_socks(socks, udp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
        udp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vless_xhttp_outbound_interop_with_xray() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let (udp_echo, udp_task) = udp_echo().await;
        let port = free_port();
        let xray = start_xray(&xray_vless_xhttp_server(port), port).await;
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        let instance = MarmoInstance::start(&marmo_xhttp_outbound(server)).await;
        let proxy = instance.address();
        tcp_through_socks(proxy, tcp_echo).await;
        udp_through_socks(proxy, udp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
        udp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vless_xhttp_h3_interop_with_xray_client() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let (udp_echo, udp_task) = udp_echo().await;
        let instance = MarmoInstance::start(&marmo_xhttp_h3_inbound()).await;
        let inbound = instance.address();
        let socks_port = free_port();
        let xray = start_xray(&xray_xhttp_h3_client(socks_port, inbound), socks_port).await;
        let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
        tcp_through_socks(socks, tcp_echo).await;
        udp_through_socks(socks, udp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
        udp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vless_xhttp_h3_outbound_interop_with_xray() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let (udp_echo, udp_task) = udp_echo().await;
        let port = free_port();
        let xray = start_xray_h3(&xray_vless_xhttp_h3_server(port), port).await;
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        let instance = MarmoInstance::start(&marmo_xhttp_h3_outbound(server)).await;
        let proxy = instance.address();
        tcp_through_socks(proxy, tcp_echo).await;
        udp_through_socks(proxy, udp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
        udp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vless_xhttp_auto_interop_with_xray_client() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let (udp_echo, udp_task) = udp_echo().await;
        let instance = MarmoInstance::start(&marmo_auto(marmo_xhttp_inbound())).await;
        let inbound = instance.address();
        let socks_port = free_port();
        let xray = start_xray(
            &xray_auto(xray_xhttp_client(socks_port, inbound)),
            socks_port,
        )
        .await;
        let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
        tcp_through_socks(socks, tcp_echo).await;
        udp_through_socks(socks, udp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
        udp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vless_xhttp_auto_outbound_interop_with_xray() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let (udp_echo, udp_task) = udp_echo().await;
        let port = free_port();
        let xray = start_xray(&xray_auto(xray_vless_xhttp_server(port)), port).await;
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        let instance = MarmoInstance::start(&marmo_auto(marmo_xhttp_outbound(server))).await;
        let proxy = instance.address();
        tcp_through_socks(proxy, tcp_echo).await;
        udp_through_socks(proxy, udp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
        udp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vless_xhttp_auto_h3_interop_with_xray_client() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let (udp_echo, udp_task) = udp_echo().await;
        let instance = MarmoInstance::start(&marmo_auto(marmo_xhttp_h3_inbound())).await;
        let inbound = instance.address();
        let socks_port = free_port();
        let xray = start_xray(
            &xray_auto(xray_xhttp_h3_client(socks_port, inbound)),
            socks_port,
        )
        .await;
        let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
        tcp_through_socks(socks, tcp_echo).await;
        udp_through_socks(socks, udp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
        udp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vless_xhttp_auto_h3_outbound_interop_with_xray() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let (udp_echo, udp_task) = udp_echo().await;
        let port = free_port();
        let xray = start_xray_h3(&xray_auto(xray_vless_xhttp_h3_server(port)), port).await;
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        let instance = MarmoInstance::start(&marmo_auto(marmo_xhttp_h3_outbound(server))).await;
        let proxy = instance.address();
        tcp_through_socks(proxy, tcp_echo).await;
        udp_through_socks(proxy, udp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
        udp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vless_xhttp_stream_up_interop_with_xray_client() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let (udp_echo, udp_task) = udp_echo().await;
        let instance = MarmoInstance::start(&marmo_stream_up(marmo_xhttp_inbound())).await;
        let inbound = instance.address();
        let socks_port = free_port();
        let xray = start_xray(
            &xray_stream_up(xray_xhttp_client(socks_port, inbound)),
            socks_port,
        )
        .await;
        let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
        tcp_through_socks(socks, tcp_echo).await;
        udp_through_socks(socks, udp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
        udp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vless_xhttp_stream_up_outbound_interop_with_xray() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let (udp_echo, udp_task) = udp_echo().await;
        let port = free_port();
        let xray = start_xray(&xray_stream_up(xray_vless_xhttp_server(port)), port).await;
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        let instance = MarmoInstance::start(&marmo_stream_up(marmo_xhttp_outbound(server))).await;
        let proxy = instance.address();
        tcp_through_socks(proxy, tcp_echo).await;
        udp_through_socks(proxy, udp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
        udp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vless_xhttp_stream_up_h3_interop_with_xray_client() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let (udp_echo, udp_task) = udp_echo().await;
        let instance = MarmoInstance::start(&marmo_stream_up(marmo_xhttp_h3_inbound())).await;
        let inbound = instance.address();
        let socks_port = free_port();
        let xray = start_xray(
            &xray_stream_up(xray_xhttp_h3_client(socks_port, inbound)),
            socks_port,
        )
        .await;
        let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
        tcp_through_socks(socks, tcp_echo).await;
        udp_through_socks(socks, udp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
        udp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vless_xhttp_stream_up_h3_outbound_interop_with_xray() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let (udp_echo, udp_task) = udp_echo().await;
        let port = free_port();
        let xray = start_xray_h3(&xray_stream_up(xray_vless_xhttp_h3_server(port)), port).await;
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        let instance =
            MarmoInstance::start(&marmo_stream_up(marmo_xhttp_h3_outbound(server))).await;
        let proxy = instance.address();
        tcp_through_socks(proxy, tcp_echo).await;
        udp_through_socks(proxy, udp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
        udp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vless_xhttp_packet_up_interop_with_xray_client() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let (udp_echo, udp_task) = udp_echo().await;
        let instance = MarmoInstance::start(&marmo_packet_up(marmo_xhttp_inbound())).await;
        let inbound = instance.address();
        let socks_port = free_port();
        let xray = start_xray(
            &xray_packet_up(xray_xhttp_client(socks_port, inbound)),
            socks_port,
        )
        .await;
        let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
        tcp_through_socks(socks, tcp_echo).await;
        udp_through_socks(socks, udp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
        udp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vless_xhttp_packet_up_outbound_interop_with_xray() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let (udp_echo, udp_task) = udp_echo().await;
        let port = free_port();
        let xray = start_xray(&xray_packet_up(xray_vless_xhttp_server(port)), port).await;
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        let instance = MarmoInstance::start(&marmo_packet_up(marmo_xhttp_outbound(server))).await;
        let proxy = instance.address();
        tcp_through_socks(proxy, tcp_echo).await;
        udp_through_socks(proxy, udp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
        udp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vless_xhttp_packet_up_h3_interop_with_xray_client() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let (udp_echo, udp_task) = udp_echo().await;
        let instance = MarmoInstance::start(&marmo_packet_up(marmo_xhttp_h3_inbound())).await;
        let inbound = instance.address();
        let socks_port = free_port();
        let xray = start_xray(
            &xray_packet_up(xray_xhttp_h3_client(socks_port, inbound)),
            socks_port,
        )
        .await;
        let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
        tcp_through_socks(socks, tcp_echo).await;
        udp_through_socks(socks, udp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
        udp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vless_xhttp_packet_up_h3_outbound_interop_with_xray() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let (udp_echo, udp_task) = udp_echo().await;
        let port = free_port();
        let xray = start_xray_h3(&xray_packet_up(xray_vless_xhttp_h3_server(port)), port).await;
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        let instance =
            MarmoInstance::start(&marmo_packet_up(marmo_xhttp_h3_outbound(server))).await;
        let proxy = instance.address();
        tcp_through_socks(proxy, tcp_echo).await;
        udp_through_socks(proxy, udp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
        udp_task.shutdown().await;
    });
}

fn vmess_marmo_inbound() -> String {
    format!(
        r#"{{
  "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
  "inbounds": [{{
    "tag": "vm", "protocol": "vmess", "listen": "127.0.0.1:0", "uuid": "{UUID}",
    "tls": {{ "certificate": {}, "private_key": {} }},
    "transport": {{ "network": "grpc", "service_name": "svc" }}
  }}],
  "outbounds": [{{ "tag": "direct", "protocol": "direct" }}],
  "route": {{ "final": "direct" }}
}}"#,
        json_string(SERVER_CERT),
        json_string(SERVER_KEY)
    )
}

fn xray_vmess_grpc_client(socks_port: u16, server: SocketAddr) -> String {
    let pin = "ed608c59dc77d50801ed0889fad68623277e400daec375869965a27e90b5ba6f";
    format!(
        r#"{{
  "log": {{ "loglevel": "warning" }},
  "inbounds": [{{
    "listen": "127.0.0.1", "port": {socks_port}, "protocol": "socks",
    "settings": {{ "auth": "noauth", "udp": true }}
  }}],
  "outbounds": [{{
    "protocol": "vmess",
    "settings": {{ "vnext": [{{ "address": "127.0.0.1", "port": {server_port},
      "users": [{{ "id": "{UUID}", "security": "auto" }}] }}] }},
    "streamSettings": {{
      "network": "grpc", "security": "tls",
      "tlsSettings": {{ "serverName": "localhost",
        "pinnedPeerCertSha256": "{pin}" }},
      "grpcSettings": {{ "serviceName": "svc" }}
    }}
  }}]
}}"#,
        server_port = server.port(),
    )
}

fn xray_vmess_grpc_server(port: u16) -> String {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../marmo-transport/tests/fixtures/tls");
    format!(
        r#"{{
  "log": {{ "loglevel": "warning" }},
  "inbounds": [{{
    "listen": "127.0.0.1", "port": {port}, "protocol": "vmess",
    "settings": {{ "clients": [{{ "id": "{UUID}", "alterId": 0 }}] }},
    "streamSettings": {{
      "network": "grpc", "security": "tls",
      "tlsSettings": {{ "certificates": [{{
        "certificateFile": "{cert}", "keyFile": "{key}" }}] }},
      "grpcSettings": {{ "serviceName": "svc" }}
    }}
  }}],
  "outbounds": [{{ "protocol": "freedom", "settings": {{ "finalRules": [
    {{ "action": "allow", "ip": ["127.0.0.0/8"] }}
  ] }} }}]
}}"#,
        cert = fixtures.join("server.pem").display(),
        key = fixtures.join("server.key").display(),
    )
}

fn vmess_marmo_outbound(server: SocketAddr) -> String {
    format!(
        r#"{{
  "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
  "inbounds": [{{ "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }}],
  "outbounds": [{{ "tag": "vm", "protocol": "vmess", "server": "{server}",
    "uuid": "{UUID}", "tls": {{ "insecure": true }},
    "transport": {{ "network": "grpc", "service_name": "svc" }} }}],
  "route": {{ "final": "vm" }}
}}"#
    )
}

fn xray_vmess_grpc_multi_client(socks_port: u16, server: SocketAddr) -> String {
    xray_vmess_grpc_client(socks_port, server).replace(
        r#""serviceName": "svc""#,
        r#""serviceName": "svc", "multiMode": true"#,
    )
}

fn vmess_marmo_grpc_multi_outbound(server: SocketAddr) -> String {
    vmess_marmo_outbound(server).replace(
        r#""service_name": "svc""#,
        r#""service_name": "svc", "multi_mode": true"#,
    )
}

#[test]
#[ignore = "requires a local xray binary"]
fn vmess_grpc_multi_interop_with_xray_client() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let instance = MarmoInstance::start(&vmess_marmo_inbound()).await;
        let inbound = instance.address();
        let socks_port = free_port();
        let xray = start_xray(
            &xray_vmess_grpc_multi_client(socks_port, inbound),
            socks_port,
        )
        .await;
        let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
        tcp_through_socks(socks, tcp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vmess_grpc_multi_outbound_interop_with_xray() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let port = free_port();
        let xray = start_xray(&xray_vmess_grpc_server(port), port).await;
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        let instance = MarmoInstance::start(&vmess_marmo_grpc_multi_outbound(server)).await;
        let proxy = instance.address();
        tcp_through_socks(proxy, tcp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vmess_grpc_interop_with_xray_client() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let instance = MarmoInstance::start(&vmess_marmo_inbound()).await;
        let inbound = instance.address();
        let socks_port = free_port();
        let xray = start_xray(&xray_vmess_grpc_client(socks_port, inbound), socks_port).await;
        let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
        tcp_through_socks(socks, tcp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vmess_grpc_outbound_interop_with_xray() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let port = free_port();
        let xray = start_xray(&xray_vmess_grpc_server(port), port).await;
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        let instance = MarmoInstance::start(&vmess_marmo_outbound(server)).await;
        let proxy = instance.address();
        tcp_through_socks(proxy, tcp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

fn vmess_marmo_xhttp_inbound() -> String {
    format!(
        r#"{{
  "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
  "inbounds": [{{
    "tag": "vm", "protocol": "vmess", "listen": "127.0.0.1:0", "uuid": "{UUID}",
    "tls": {{ "certificate": {}, "private_key": {} }},
    "transport": {{ "network": "xhttp", "mode": "stream-one", "path": "/xhttp" }}
  }}],
  "outbounds": [{{ "tag": "direct", "protocol": "direct" }}],
  "route": {{ "final": "direct" }}
}}"#,
        json_string(SERVER_CERT),
        json_string(SERVER_KEY)
    )
}

fn xray_vmess_xhttp_client(socks_port: u16, server: SocketAddr) -> String {
    let pin = "ed608c59dc77d50801ed0889fad68623277e400daec375869965a27e90b5ba6f";
    format!(
        r#"{{
  "log": {{ "loglevel": "warning" }},
  "inbounds": [{{
    "listen": "127.0.0.1", "port": {socks_port}, "protocol": "socks",
    "settings": {{ "auth": "noauth", "udp": true }}
  }}],
  "outbounds": [{{
    "protocol": "vmess",
    "settings": {{ "vnext": [{{ "address": "127.0.0.1", "port": {server_port},
      "users": [{{ "id": "{UUID}", "security": "auto" }}] }}] }},
    "streamSettings": {{
      "network": "xhttp", "security": "tls",
      "tlsSettings": {{ "serverName": "localhost", "alpn": ["h2"],
        "pinnedPeerCertSha256": "{pin}" }},
      "xhttpSettings": {{ "path": "/xhttp", "mode": "stream-one" }}
    }}
  }}]
}}"#,
        server_port = server.port(),
    )
}

fn xray_vmess_xhttp_server(port: u16) -> String {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../marmo-transport/tests/fixtures/tls");
    format!(
        r#"{{
  "log": {{ "loglevel": "warning" }},
  "inbounds": [{{
    "listen": "127.0.0.1", "port": {port}, "protocol": "vmess",
    "settings": {{ "clients": [{{ "id": "{UUID}", "alterId": 0 }}] }},
    "streamSettings": {{
      "network": "xhttp", "security": "tls",
      "tlsSettings": {{ "alpn": ["h2"], "certificates": [{{
        "certificateFile": "{cert}", "keyFile": "{key}" }}] }},
      "xhttpSettings": {{ "path": "/xhttp", "mode": "stream-one" }}
    }}
  }}],
  "outbounds": [{{ "protocol": "freedom", "settings": {{ "finalRules": [
    {{ "action": "allow", "ip": ["127.0.0.0/8"] }}
  ] }} }}]
}}"#,
        cert = fixtures.join("server.pem").display(),
        key = fixtures.join("server.key").display(),
    )
}

fn vmess_marmo_xhttp_outbound(server: SocketAddr) -> String {
    format!(
        r#"{{
  "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
  "inbounds": [{{ "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }}],
  "outbounds": [{{ "tag": "vm", "protocol": "vmess", "server": "{server}",
    "uuid": "{UUID}", "tls": {{ "insecure": true }},
    "transport": {{ "network": "xhttp", "mode": "stream-one", "path": "/xhttp" }} }}],
  "route": {{ "final": "vm" }}
}}"#
    )
}

#[test]
#[ignore = "requires a local xray binary"]
fn vmess_xhttp_interop_with_xray_client() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let instance = MarmoInstance::start(&vmess_marmo_xhttp_inbound()).await;
        let inbound = instance.address();
        let socks_port = free_port();
        let xray = start_xray(&xray_vmess_xhttp_client(socks_port, inbound), socks_port).await;
        let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
        tcp_through_socks(socks, tcp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vmess_xhttp_outbound_interop_with_xray() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let port = free_port();
        let xray = start_xray(&xray_vmess_xhttp_server(port), port).await;
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        let instance = MarmoInstance::start(&vmess_marmo_xhttp_outbound(server)).await;
        let proxy = instance.address();
        tcp_through_socks(proxy, tcp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

fn vmess_marmo_xhttp_h3_inbound() -> String {
    format!(
        r#"{{
  "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
  "inbounds": [{{
    "tag": "vm", "protocol": "vmess", "listen": "127.0.0.1:0", "uuid": "{UUID}",
    "tls": {{ "certificate": {}, "private_key": {}, "alpn": ["h3"] }},
    "transport": {{ "network": "xhttp", "mode": "stream-one", "path": "/xhttp" }}
  }}],
  "outbounds": [{{ "tag": "direct", "protocol": "direct" }}],
  "route": {{ "final": "direct" }}
}}"#,
        json_string(SERVER_CERT),
        json_string(SERVER_KEY)
    )
}

fn xray_vmess_xhttp_h3_client(socks_port: u16, server: SocketAddr) -> String {
    let pin = "ed608c59dc77d50801ed0889fad68623277e400daec375869965a27e90b5ba6f";
    format!(
        r#"{{
  "log": {{ "loglevel": "warning" }},
  "inbounds": [{{
    "listen": "127.0.0.1", "port": {socks_port}, "protocol": "socks",
    "settings": {{ "auth": "noauth", "udp": true }}
  }}],
  "outbounds": [{{
    "protocol": "vmess",
    "settings": {{ "vnext": [{{ "address": "127.0.0.1", "port": {server_port},
      "users": [{{ "id": "{UUID}", "security": "auto" }}] }}] }},
    "streamSettings": {{
      "network": "xhttp", "security": "tls",
      "tlsSettings": {{ "serverName": "localhost", "alpn": ["h3"],
        "pinnedPeerCertSha256": "{pin}" }},
      "xhttpSettings": {{ "path": "/xhttp", "mode": "stream-one" }}
    }}
  }}]
}}"#,
        server_port = server.port(),
    )
}

fn xray_vmess_xhttp_h3_server(port: u16) -> String {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../marmo-transport/tests/fixtures/tls");
    format!(
        r#"{{
  "log": {{ "loglevel": "warning" }},
  "inbounds": [{{
    "listen": "127.0.0.1", "port": {port}, "protocol": "vmess",
    "settings": {{ "clients": [{{ "id": "{UUID}", "alterId": 0 }}] }},
    "streamSettings": {{
      "network": "xhttp", "security": "tls",
      "tlsSettings": {{ "alpn": ["h3"], "certificates": [{{
        "certificateFile": "{cert}", "keyFile": "{key}" }}] }},
      "xhttpSettings": {{ "path": "/xhttp", "mode": "stream-one" }}
    }}
  }}],
  "outbounds": [{{ "protocol": "freedom", "settings": {{ "finalRules": [
    {{ "action": "allow", "ip": ["127.0.0.0/8"] }}
  ] }} }}]
}}"#,
        cert = fixtures.join("server.pem").display(),
        key = fixtures.join("server.key").display(),
    )
}

fn vmess_marmo_xhttp_h3_outbound(server: SocketAddr) -> String {
    format!(
        r#"{{
  "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
  "inbounds": [{{ "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }}],
  "outbounds": [{{ "tag": "vm", "protocol": "vmess", "server": "{server}",
    "uuid": "{UUID}", "tls": {{ "insecure": true, "alpn": ["h3"],
    "required_alpn": "h3" }},
    "transport": {{ "network": "xhttp", "mode": "stream-one", "path": "/xhttp" }} }}],
  "route": {{ "final": "vm" }}
}}"#
    )
}

#[test]
#[ignore = "requires a local xray binary"]
fn vmess_xhttp_h3_interop_with_xray_client() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let instance = MarmoInstance::start(&vmess_marmo_xhttp_h3_inbound()).await;
        let inbound = instance.address();
        let socks_port = free_port();
        let xray = start_xray(&xray_vmess_xhttp_h3_client(socks_port, inbound), socks_port).await;
        let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
        tcp_through_socks(socks, tcp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vmess_xhttp_h3_outbound_interop_with_xray() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let port = free_port();
        let xray = start_xray_h3(&xray_vmess_xhttp_h3_server(port), port).await;
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        let instance = MarmoInstance::start(&vmess_marmo_xhttp_h3_outbound(server)).await;
        let proxy = instance.address();
        tcp_through_socks(proxy, tcp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vmess_xhttp_auto_interop_with_xray_client() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let instance = MarmoInstance::start(&marmo_auto(vmess_marmo_xhttp_inbound())).await;
        let inbound = instance.address();
        let socks_port = free_port();
        let xray = start_xray(
            &xray_auto(xray_vmess_xhttp_client(socks_port, inbound)),
            socks_port,
        )
        .await;
        let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
        tcp_through_socks(socks, tcp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vmess_xhttp_auto_outbound_interop_with_xray() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let port = free_port();
        let xray = start_xray(&xray_auto(xray_vmess_xhttp_server(port)), port).await;
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        let instance = MarmoInstance::start(&marmo_auto(vmess_marmo_xhttp_outbound(server))).await;
        let proxy = instance.address();
        tcp_through_socks(proxy, tcp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vmess_xhttp_auto_h3_interop_with_xray_client() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let instance = MarmoInstance::start(&marmo_auto(vmess_marmo_xhttp_h3_inbound())).await;
        let inbound = instance.address();
        let socks_port = free_port();
        let xray = start_xray(
            &xray_auto(xray_vmess_xhttp_h3_client(socks_port, inbound)),
            socks_port,
        )
        .await;
        let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
        tcp_through_socks(socks, tcp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vmess_xhttp_auto_h3_outbound_interop_with_xray() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let port = free_port();
        let xray = start_xray_h3(&xray_auto(xray_vmess_xhttp_h3_server(port)), port).await;
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        let instance =
            MarmoInstance::start(&marmo_auto(vmess_marmo_xhttp_h3_outbound(server))).await;
        let proxy = instance.address();
        tcp_through_socks(proxy, tcp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vmess_xhttp_stream_up_interop_with_xray_client() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let instance = MarmoInstance::start(&marmo_stream_up(vmess_marmo_xhttp_inbound())).await;
        let inbound = instance.address();
        let socks_port = free_port();
        let xray = start_xray(
            &xray_stream_up(xray_vmess_xhttp_client(socks_port, inbound)),
            socks_port,
        )
        .await;
        let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
        tcp_through_socks(socks, tcp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vmess_xhttp_stream_up_outbound_interop_with_xray() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let port = free_port();
        let xray = start_xray(&xray_stream_up(xray_vmess_xhttp_server(port)), port).await;
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        let instance =
            MarmoInstance::start(&marmo_stream_up(vmess_marmo_xhttp_outbound(server))).await;
        let proxy = instance.address();
        tcp_through_socks(proxy, tcp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vmess_xhttp_stream_up_h3_interop_with_xray_client() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let instance = MarmoInstance::start(&marmo_stream_up(vmess_marmo_xhttp_h3_inbound())).await;
        let inbound = instance.address();
        let socks_port = free_port();
        let xray = start_xray(
            &xray_stream_up(xray_vmess_xhttp_h3_client(socks_port, inbound)),
            socks_port,
        )
        .await;
        let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
        tcp_through_socks(socks, tcp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vmess_xhttp_stream_up_h3_outbound_interop_with_xray() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let port = free_port();
        let xray = start_xray_h3(&xray_stream_up(xray_vmess_xhttp_h3_server(port)), port).await;
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        let instance =
            MarmoInstance::start(&marmo_stream_up(vmess_marmo_xhttp_h3_outbound(server))).await;
        let proxy = instance.address();
        tcp_through_socks(proxy, tcp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vmess_xhttp_packet_up_interop_with_xray_client() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let instance = MarmoInstance::start(&marmo_packet_up(vmess_marmo_xhttp_inbound())).await;
        let inbound = instance.address();
        let socks_port = free_port();
        let xray = start_xray(
            &xray_packet_up(xray_vmess_xhttp_client(socks_port, inbound)),
            socks_port,
        )
        .await;
        let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
        tcp_through_socks(socks, tcp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vmess_xhttp_packet_up_outbound_interop_with_xray() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let port = free_port();
        let xray = start_xray(&xray_packet_up(xray_vmess_xhttp_server(port)), port).await;
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        let instance =
            MarmoInstance::start(&marmo_packet_up(vmess_marmo_xhttp_outbound(server))).await;
        let proxy = instance.address();
        tcp_through_socks(proxy, tcp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vmess_xhttp_packet_up_h3_interop_with_xray_client() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let instance = MarmoInstance::start(&marmo_packet_up(vmess_marmo_xhttp_h3_inbound())).await;
        let inbound = instance.address();
        let socks_port = free_port();
        let xray = start_xray(
            &xray_packet_up(xray_vmess_xhttp_h3_client(socks_port, inbound)),
            socks_port,
        )
        .await;
        let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
        tcp_through_socks(socks, tcp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vmess_xhttp_packet_up_h3_outbound_interop_with_xray() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let port = free_port();
        let xray = start_xray_h3(&xray_packet_up(xray_vmess_xhttp_h3_server(port)), port).await;
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        let instance =
            MarmoInstance::start(&marmo_packet_up(vmess_marmo_xhttp_h3_outbound(server))).await;
        let proxy = instance.address();
        tcp_through_socks(proxy, tcp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vless_xudp_interop_with_xray() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (udp_echo, udp_task) = udp_echo().await;
        let port = free_port();
        let xray = start_xray(&xray_vless_server(port), port).await;
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        let instance = MarmoInstance::start(&marmo_xudp_outbound(server)).await;
        let proxy = instance.address();
        udp_through_socks(proxy, udp_echo).await;
        instance.stop().await;
        drop(xray);
        udp_task.shutdown().await;
    });
}

fn with_xmux(config: String, xmux: &str) -> String {
    config.replace(
        r#""transport": { "network": "xhttp", "mode": "stream-one", "path": "/xhttp" }"#,
        &format!(
            r#""transport": {{ "network": "xhttp", "mode": "stream-one", "path": "/xhttp", "xmux": {xmux} }}"#
        ),
    )
}

fn with_packet_xmux(config: String, xmux: &str) -> String {
    config.replace(
        r#""transport": { "network": "xhttp", "mode": "stream-one", "path": "/xhttp" }"#,
        &format!(
            r#""transport": {{ "network": "xhttp", "mode": "auto", "path": "/xhttp", "xmux": {xmux} }}"#
        ),
    )
}

fn xray_packet_client(config: String) -> String {
    config.replace(
        r#""xhttpSettings": { "path": "/xhttp", "mode": "stream-one" }"#,
        r#""xhttpSettings": { "path": "/xhttp", "mode": "auto", "xmux": { "maxConnections": 1, "hMaxRequestTimes": 2 } }"#,
    )
}

#[test]
#[ignore = "requires a local xray binary"]
fn vless_xhttp_packet_migration_outbound_interop_with_xray() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let port = free_port();
        let xray = start_xray(&xray_auto(xray_vless_xhttp_server(port)), port).await;
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        let instance = MarmoInstance::start(&with_packet_xmux(
            marmo_xhttp_outbound(server),
            r#"{ "maxConnections": 1, "hMaxRequestTimes": 64 }"#,
        ))
        .await;
        large_tcp_through_socks(instance.address(), tcp_echo).await;
        assert!(instance.metrics().xhttp_connections_opened >= 2);
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vless_xhttp_packet_migration_h3_outbound_interop_with_xray() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let port = free_port();
        let xray = start_xray_h3(&xray_auto(xray_vless_xhttp_h3_server(port)), port).await;
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        let instance = MarmoInstance::start(&with_packet_xmux(
            marmo_xhttp_h3_outbound(server),
            r#"{ "maxConnections": 1, "hMaxRequestTimes": 64 }"#,
        ))
        .await;
        large_tcp_through_socks(instance.address(), tcp_echo).await;
        assert!(instance.metrics().xhttp_connections_opened >= 2);
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vless_xhttp_packet_migration_interop_with_xray_client() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let instance = MarmoInstance::start(&marmo_auto(marmo_xhttp_inbound())).await;
        let inbound = instance.address();
        let socks_port = free_port();
        let xray = start_xray(
            &xray_packet_client(xray_xhttp_client(socks_port, inbound)),
            socks_port,
        )
        .await;
        let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
        large_tcp_through_socks(socks, tcp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary; Xray 26.11.9 H3 client closes migration connections"]
fn vless_xhttp_packet_migration_h3_interop_with_xray_client() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let instance = MarmoInstance::start(&marmo_auto(marmo_xhttp_h3_inbound())).await;
        let inbound = instance.address();
        let socks_port = free_port();
        let xray = start_xray(
            &xray_packet_client(xray_xhttp_h3_client(socks_port, inbound)),
            socks_port,
        )
        .await;
        let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
        large_tcp_through_socks(socks, tcp_echo).await;
        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vless_xhttp_xmux_outbound_interop_with_xray() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let port = free_port();
        let xray = start_xray(&xray_vless_xhttp_server(port), port).await;
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        let instance = MarmoInstance::start(&with_xmux(
            marmo_xhttp_outbound(server),
            r#"{ "maxConnections": 1 }"#,
        ))
        .await;
        let proxy = instance.address();

        let mut tasks = Vec::new();
        for _ in 0..8 {
            tasks.push(tokio::spawn(async move {
                tcp_through_socks(proxy, tcp_echo).await;
            }));
        }
        for task in tasks {
            task.await.expect("join");
        }
        assert_eq!(instance.metrics().xhttp_connections_opened, 1);

        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}

#[test]
#[ignore = "requires a local xray binary"]
fn vless_xhttp_h3_xmux_outbound_interop_with_xray() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (tcp_echo, tcp_task) = tcp_echo().await;
        let port = free_port();
        let xray = start_xray_h3(&xray_vless_xhttp_h3_server(port), port).await;
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        let instance = MarmoInstance::start(&with_xmux(
            marmo_xhttp_h3_outbound(server),
            r#"{ "maxConnections": 1 }"#,
        ))
        .await;
        let proxy = instance.address();

        let mut tasks = Vec::new();
        for _ in 0..8 {
            tasks.push(tokio::spawn(async move {
                tcp_through_socks(proxy, tcp_echo).await;
            }));
        }
        for task in tasks {
            task.await.expect("join");
        }
        assert_eq!(instance.metrics().xhttp_connections_opened, 1);

        instance.stop().await;
        drop(xray);
        tcp_task.shutdown().await;
    });
}
