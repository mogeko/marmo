//! Trojan loopback tests through the public `Instance`.

mod support;

use support::*;

use std::net::SocketAddr;
use std::time::Duration;

use marmo_transport::tls::TlsClient;
use marmo_transport::tls::TlsClientOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

const SERVER_CERT: &str = include_str!("../../marmo-transport/tests/fixtures/tls/server.pem");
const SERVER_KEY: &str = include_str!("../../marmo-transport/tests/fixtures/tls/server.key");

fn trojan_inbound(fallback: Option<SocketAddr>) -> String {
    let fallback = fallback
        .map(|address| format!(r#","fallback":"{address}""#))
        .unwrap_or_default();
    format!(
        r#"{{ "tag": "tj", "protocol": "trojan", "listen": "127.0.0.1:0",
             "password": "s3cret"{fallback},
             "tls": {{ "certificate": {}, "private_key": {} }} }}"#,
        json_string(SERVER_CERT),
        json_string(SERVER_KEY)
    )
}

#[tokio::test]
async fn relays_through_trojan_tcp() {
    let (echo, echo_task) = tcp_echo().await;

    let proxy = format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [
            {{ "tag": "tj", "protocol": "trojan", "listen": "127.0.0.1:0",
               "password": "s3cret",
               "tls": {{ "certificate": {}, "private_key": {} }} }}
          ],
          "outbounds": [ {{ "tag": "direct", "protocol": "direct" }} ],
          "route": {{ "final": "direct" }}
        }}"#,
        json_string(SERVER_CERT),
        json_string(SERVER_KEY)
    );
    let proxy_instance = MarmoInstance::start(&proxy).await;
    let proxy_address = proxy_instance.address();

    let front = format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [
            {{ "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }}
          ],
          "outbounds": [
            {{ "tag": "tj", "protocol": "trojan", "server": "{proxy_address}",
               "password": "s3cret", "tls": {{ "insecure": true }} }}
          ],
          "route": {{ "final": "tj" }}
        }}"#
    );
    let front_instance = MarmoInstance::start(&front).await;
    let front_address = front_instance.address();

    let mut client = TcpStream::connect(front_address).await.expect("connect");
    socks5_connect_on(&mut client, echo).await;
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

    front_instance.stop().await;
    proxy_instance.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test]
async fn trojan_fallback_relays_unknown_traffic() {
    let (fallback, fallback_task) = tcp_echo().await;
    let proxy = format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [ {} ],
          "outbounds": [ {{ "tag": "direct", "protocol": "direct" }} ],
          "route": {{ "final": "direct" }}
        }}"#,
        trojan_inbound(Some(fallback))
    );
    let instance = MarmoInstance::start(&proxy).await;
    let address = instance.address();

    let client = TlsClient::new(&TlsClientOptions {
        server_name: "localhost",
        alpn: &[],
        required_alpn: None,
        insecure: true,
        client_certificate: None,
        client_private_key: None,
        handshake_timeout: None,
    })
    .expect("tls client");
    let stream = TcpStream::connect(address).await.expect("connect");
    let mut stream = client.connect(Box::new(stream)).await.expect("handshake");
    let request = b"GET / HTTP/1.1\r\nHost: fallback\r\n\r\n";
    stream.write_all(request).await.expect("write");
    let mut received = vec![0_u8; request.len()];
    timeout(Duration::from_secs(2), stream.read_exact(&mut received))
        .await
        .expect("read timeout")
        .expect("read");
    assert_eq!(&received, request);

    instance.stop().await;
    fallback_task.shutdown().await;
}

#[tokio::test]
async fn trojan_rejects_wrong_password_without_fallback() {
    let proxy = format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [ {} ],
          "outbounds": [ {{ "tag": "direct", "protocol": "direct" }} ],
          "route": {{ "final": "direct" }}
        }}"#,
        trojan_inbound(None)
    );
    let instance = MarmoInstance::start(&proxy).await;
    let address = instance.address();

    let client = TlsClient::new(&TlsClientOptions {
        server_name: "localhost",
        alpn: &[],
        required_alpn: None,
        insecure: true,
        client_certificate: None,
        client_private_key: None,
        handshake_timeout: None,
    })
    .expect("tls client");
    let stream = TcpStream::connect(address).await.expect("connect");
    let mut stream = client.connect(Box::new(stream)).await.expect("handshake");
    stream
        .write_all(b"not-a-trojan-request")
        .await
        .expect("write");
    let mut buffer = [0_u8; 1];
    let read = timeout(Duration::from_secs(2), stream.read(&mut buffer))
        .await
        .expect("read timeout");
    assert!(matches!(read, Ok(0) | Err(_)));

    instance.stop().await;
}

#[tokio::test]
async fn relays_through_trojan_udp() {
    let (echo, echo_task) = udp_echo().await;

    let proxy = format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [ {} ],
          "outbounds": [ {{ "tag": "direct", "protocol": "direct" }} ],
          "route": {{ "final": "direct" }}
        }}"#,
        trojan_inbound(None)
    );
    let proxy_instance = MarmoInstance::start(&proxy).await;
    let proxy_address = proxy_instance.address();

    let front = format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [
            {{ "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }}
          ],
          "outbounds": [
            {{ "tag": "tj", "protocol": "trojan", "server": "{proxy_address}",
               "password": "s3cret", "tls": {{ "insecure": true }} }}
          ],
          "route": {{ "final": "tj" }}
        }}"#
    );
    let front_instance = MarmoInstance::start(&front).await;
    let front_address = front_instance.address();

    let (control, relay) = socks5_udp_associate(front_address).await;
    let datagram = UdpSocket::bind(("127.0.0.1", 0)).await.expect("udp bind");
    let payload: Vec<u8> = (0..8_000).map(|index| (index % 251) as u8).collect();
    datagram
        .send_to(&socks5_udp_packet(echo, &payload), relay)
        .await
        .expect("send");
    let mut reply = vec![0_u8; 65_535];
    let (length, _) = timeout(Duration::from_secs(5), datagram.recv_from(&mut reply))
        .await
        .expect("reply timeout")
        .expect("recv");
    assert!(length >= 10 + payload.len());
    let SocketAddr::V4(echo) = echo else {
        panic!("test echo must be IPv4");
    };
    assert_eq!(&reply[4..8], &echo.ip().octets());
    assert_eq!(u16::from_be_bytes([reply[8], reply[9]]), echo.port());
    assert_eq!(&reply[10..length], &payload[..]);

    drop(control);
    front_instance.stop().await;
    proxy_instance.stop().await;
    echo_task.shutdown().await;
}
