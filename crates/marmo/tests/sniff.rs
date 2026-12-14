//! Sniffing tests: routing on the sniffed domain and byte-exact replay.

mod support;

use support::*;

use std::net::SocketAddr;
use std::time::Duration;

use marmo_transport::stream::Layer;
use marmo_transport::tls::{TlsClient, TlsClientOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const SERVER_CERT: &str = include_str!("../../marmo-transport/tests/fixtures/tls/server.pem");
const SERVER_KEY: &str = include_str!("../../marmo-transport/tests/fixtures/tls/server.key");
const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";

async fn read_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::with_capacity(256);
    loop {
        let mut byte = [0_u8; 1];
        stream.read_exact(&mut byte).await.expect("head byte");
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            return head;
        }
        assert!(head.len() < 8192, "head did not terminate");
    }
}

async fn expect_echo(client: &mut TcpStream, payload: &[u8]) {
    client.write_all(payload).await.expect("payload");
    let mut echoed = vec![0_u8; payload.len()];
    timeout(Duration::from_secs(2), client.read_exact(&mut echoed))
        .await
        .expect("echo timeout")
        .expect("echo");
    assert_eq!(echoed, payload);
}

async fn expect_closed(client: &mut TcpStream) {
    let mut buffer = [0_u8; 32];
    match timeout(Duration::from_secs(2), client.read(&mut buffer)).await {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        Ok(Ok(read)) => panic!("expected close, read {read} bytes"),
        Err(_) => panic!("connection did not close"),
    }
}

fn socks_config(sniffing: &str) -> String {
    format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 2, "idle_timeout_s": 5 }},
          "inbounds": [
            {{
              "tag": "socks",
              "protocol": "socks5",
              "listen": "127.0.0.1:0",
              "sniffing": {sniffing}
            }}
          ],
          "route": {{
            "rules": [
              {{ "domain_suffix": ["blocked.test"], "outbound": "reject" }}
            ],
            "final": "direct"
          }}
        }}"#
    )
}

fn http_config(sniffing: &str) -> String {
    format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 2, "idle_timeout_s": 5 }},
          "inbounds": [
            {{
              "tag": "http",
              "protocol": "http",
              "listen": "127.0.0.1:0",
              "sniffing": {sniffing}
            }}
          ],
          "route": {{
            "rules": [
              {{ "domain_suffix": ["blocked.test"], "outbound": "reject" }}
            ],
            "final": "direct"
          }}
        }}"#
    )
}

fn client_hello(server_name: &str) -> Vec<u8> {
    let name = server_name.as_bytes();
    let mut sni = Vec::new();
    sni.extend_from_slice(&(name.len() as u16 + 3).to_be_bytes());
    sni.push(0);
    sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sni.extend_from_slice(name);

    let mut extensions = Vec::new();
    extensions.extend_from_slice(&0_u16.to_be_bytes());
    extensions.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&sni);

    let mut hello = Vec::new();
    hello.extend_from_slice(&[0x03, 0x03]);
    hello.extend_from_slice(&[0x11; 32]);
    hello.push(0);
    hello.extend_from_slice(&2_u16.to_be_bytes());
    hello.extend_from_slice(&[0x13, 0x01]);
    hello.push(1);
    hello.push(0);
    hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    hello.extend_from_slice(&extensions);

    let mut handshake = Vec::new();
    handshake.push(0x01);
    handshake.extend_from_slice(&(hello.len() as u32).to_be_bytes()[1..]);
    handshake.extend_from_slice(&hello);

    let mut record = Vec::new();
    record.push(0x16);
    record.extend_from_slice(&[0x03, 0x01]);
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

fn h2_frame(kind: u8, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![
        0,
        0,
        u8::try_from(payload.len()).expect("small frame"),
        kind,
        flags,
    ];
    frame.extend_from_slice(&[0, 0, 0, 1]);
    frame.extend_from_slice(payload);
    frame
}

fn h2_request(authority: &str) -> Vec<u8> {
    let mut block = vec![0x82, 0x41];
    block.push(u8::try_from(authority.len()).expect("small authority"));
    block.extend_from_slice(authority.as_bytes());

    let mut input = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    input.extend_from_slice(&h2_frame(0x04, 0, &[]));
    input.extend_from_slice(&h2_frame(0x01, 0x04, &block));
    input
}

#[tokio::test]
async fn replays_unrecognised_bytes_unchanged() {
    let (echo, echo_task) = tcp_echo().await;
    let instance = MarmoInstance::start(&socks_config(r#"{ "enabled": true }"#)).await;
    let address = instance.address();

    let mut client = TcpStream::connect(address).await.expect("connect");
    assert_eq!(socks5_connect_on(&mut client, echo).await, 0);
    expect_echo(&mut client, b"hello").await;

    instance.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test]
async fn routes_on_tls_server_name() {
    let (echo, echo_task) = tcp_echo().await;
    let instance = MarmoInstance::start(&socks_config(r#"{ "enabled": true }"#)).await;
    let address = instance.address();

    let hello = client_hello("blocked.test");
    let mut client = TcpStream::connect(address).await.expect("connect");
    assert_eq!(socks5_connect_on(&mut client, echo).await, 0);
    client.write_all(&hello).await.expect("hello");
    expect_closed(&mut client).await;

    let hello = client_hello("allowed.test");
    let mut client = TcpStream::connect(address).await.expect("connect");
    assert_eq!(socks5_connect_on(&mut client, echo).await, 0);
    expect_echo(&mut client, &hello).await;

    instance.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test]
async fn routes_on_http_host() {
    let (echo, echo_task) = tcp_echo().await;
    let instance = MarmoInstance::start(&socks_config(r#"{ "enabled": true }"#)).await;
    let address = instance.address();

    let blocked = b"GET / HTTP/1.1\r\nHost: blocked.test\r\n\r\n";
    let mut client = TcpStream::connect(address).await.expect("connect");
    assert_eq!(socks5_connect_on(&mut client, echo).await, 0);
    client.write_all(blocked).await.expect("request");
    expect_closed(&mut client).await;

    let allowed = b"GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n";
    let mut client = TcpStream::connect(address).await.expect("connect");
    assert_eq!(socks5_connect_on(&mut client, echo).await, 0);
    expect_echo(&mut client, allowed).await;

    instance.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test]
async fn routes_on_http2_authority() {
    let (echo, echo_task) = tcp_echo().await;
    let instance = MarmoInstance::start(&socks_config(r#"{ "enabled": true }"#)).await;
    let address = instance.address();

    let blocked = h2_request("blocked.test");
    let mut client = TcpStream::connect(address).await.expect("connect");
    assert_eq!(socks5_connect_on(&mut client, echo).await, 0);
    client.write_all(&blocked).await.expect("request");
    expect_closed(&mut client).await;

    let allowed = h2_request("allowed.test");
    let mut client = TcpStream::connect(address).await.expect("connect");
    assert_eq!(socks5_connect_on(&mut client, echo).await, 0);
    expect_echo(&mut client, &allowed).await;

    instance.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test]
async fn http_connect_sniffs_after_the_tunnel_reply() {
    let (echo, echo_task) = tcp_echo().await;
    let instance = MarmoInstance::start(&http_config(r#"{ "enabled": true }"#)).await;
    let address = instance.address();

    let mut client = TcpStream::connect(address).await.expect("connect");
    let request = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        echo.port(),
        echo.port()
    );
    client
        .write_all(request.as_bytes())
        .await
        .expect("connect head");
    let head = read_head(&mut client).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200"),
        "unexpected head: {}",
        String::from_utf8_lossy(&head)
    );

    let blocked = b"GET / HTTP/1.1\r\nHost: blocked.test\r\n\r\n";
    client.write_all(blocked).await.expect("request");
    expect_closed(&mut client).await;

    let mut client = TcpStream::connect(address).await.expect("connect");
    let request = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        echo.port(),
        echo.port()
    );
    client
        .write_all(request.as_bytes())
        .await
        .expect("connect head");
    let head = read_head(&mut client).await;
    assert!(head.starts_with(b"HTTP/1.1 200"));
    let allowed = b"GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n";
    expect_echo(&mut client, allowed).await;

    instance.stop().await;
    echo_task.shutdown().await;
}

fn vless_config() -> String {
    let certificate = serde_json::to_string(SERVER_CERT).expect("certificate");
    let key = serde_json::to_string(SERVER_KEY).expect("key");
    format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 2, "idle_timeout_s": 5 }},
          "inbounds": [
            {{
              "tag": "vless",
              "protocol": "vless",
              "listen": "127.0.0.1:0",
              "uuid": "{UUID}",
              "tls": {{ "certificate": {certificate}, "private_key": {key} }},
              "sniffing": {{ "enabled": true }}
            }}
          ],
          "route": {{
            "rules": [
              {{ "domain_suffix": ["blocked.test"], "outbound": "reject" }}
            ],
            "final": "direct"
          }}
        }}"#
    )
}

#[tokio::test]
async fn vless_pipelined_bytes_are_sniffed_and_replayed() {
    let (echo, echo_task) = tcp_echo().await;
    let instance = MarmoInstance::start(&vless_config()).await;
    let address = instance.address();

    let uuid = marmo_proto::id::Uuid::parse(UUID).expect("uuid");
    let target = marmo::net::Endpoint::from(echo);

    let blocked = b"GET / HTTP/1.1\r\nHost: blocked.test\r\n\r\n";
    let mut header = [0_u8; 64];
    let length = marmo_proto::vless::encode_request(
        &uuid,
        &target,
        marmo_proto::vless::COMMAND_TCP,
        &mut header,
    )
    .expect("request");
    let mut client = vless_client(address).await;
    client.write_all(&header[..length]).await.expect("header");
    client.write_all(blocked).await.expect("request");
    let mut buffer = [0_u8; 32];
    match timeout(Duration::from_secs(2), client.read(&mut buffer)).await {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        Ok(Ok(read)) => panic!("expected close, read {read} bytes"),
        Err(_) => panic!("connection did not close"),
    }

    let allowed = b"GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n";
    let mut client = vless_client(address).await;
    client.write_all(&header[..length]).await.expect("header");
    client.write_all(allowed).await.expect("request");
    let mut response = [0_u8; 2];
    client.read_exact(&mut response).await.expect("response");
    assert_eq!(response, [0, 0]);
    let mut echoed = vec![0_u8; allowed.len()];
    client.read_exact(&mut echoed).await.expect("echo");
    assert_eq!(echoed, allowed);

    instance.stop().await;
    echo_task.shutdown().await;
}

async fn vless_client(address: SocketAddr) -> marmo_transport::stream::BoxStream {
    let stream = TcpStream::connect(address).await.expect("connect");
    let tls = TlsClient::new(&TlsClientOptions {
        server_name: "localhost",
        alpn: &[],
        required_alpn: None,
        insecure: true,
        client_certificate: None,
        client_private_key: None,
        handshake_timeout: Some(Duration::from_secs(2)),
    })
    .expect("tls client");
    tls.wrap(Box::new(stream)).await.expect("tls handshake")
}

#[tokio::test]
async fn inbound_domain_overrides_sniffing() {
    let (echo, echo_task) = tcp_echo().await;
    let instance = MarmoInstance::start(
        r#"{
          "limits": { "handshake_timeout_s": 2 },
          "inbounds": [
            {
              "tag": "socks",
              "protocol": "socks5",
              "listen": "127.0.0.1:0",
              "sniffing": { "enabled": true }
            }
          ],
          "route": {
            "rules": [
              { "domain": ["localhost"], "outbound": "reject" }
            ],
            "final": "direct"
          }
        }"#,
    )
    .await;
    let address = instance.address();

    let target = marmo::net::Endpoint::from_domain("localhost", echo.port()).expect("endpoint");
    let mut client = TcpStream::connect(address).await.expect("connect");
    client.write_all(&[5, 1, 0]).await.expect("greeting");
    let mut method = [0_u8; 2];
    client.read_exact(&mut method).await.expect("method");
    let mut request = Vec::new();
    request.extend_from_slice(&[5, 1, 0, 3]);
    request.push(u8::try_from("localhost".len()).expect("length"));
    request.extend_from_slice(target.domain().expect("domain").as_bytes());
    request.extend_from_slice(&echo.port().to_be_bytes());
    client.write_all(&request).await.expect("request");
    let mut reply = [0_u8; 10];
    client.read_exact(&mut reply).await.expect("reply");
    assert_ne!(reply[1], 0, "inbound domain should have been rejected");

    instance.stop().await;
    echo_task.shutdown().await;
}
