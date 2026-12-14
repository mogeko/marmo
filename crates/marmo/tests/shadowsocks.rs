//! Shadowsocks 2022 TCP loopback tests through the public `Instance`.

mod support;

use support::*;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use marmo::net::Endpoint;
use marmo_proto::shadowsocks::{ClientRequestParams, Key, Method};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::timeout;

const KEY_128: &str = "AAECAwQFBgcICQoLDA0ODw==";
const KEY_256: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const METHOD_128: &str = "2022-blake3-aes-128-gcm";
const METHOD_256: &str = "2022-blake3-aes-256-gcm";

async fn relay_round_trip(method: &str, key: &str) {
    let (echo, echo_task) = tcp_echo().await;

    let server = format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 2, "idle_timeout_s": 5 }},
          "inbounds": [
            {{ "tag": "ss", "protocol": "shadowsocks", "listen": "127.0.0.1:0",
               "method": "{method}", "password": "{key}" }}
          ],
          "outbounds": [ {{ "tag": "direct", "protocol": "direct" }} ],
          "route": {{ "final": "direct" }}
        }}"#
    );
    let proxy_instance = MarmoInstance::start(&server).await;
    let proxy = proxy_instance.address();

    let client = format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 2, "idle_timeout_s": 5 }},
          "inbounds": [
            {{ "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }}
          ],
          "outbounds": [
            {{ "tag": "ss", "protocol": "shadowsocks", "server": "{proxy}",
               "method": "{method}", "password": "{key}" }}
          ],
          "route": {{ "final": "ss" }}
        }}"#
    );
    let front_instance = MarmoInstance::start(&client).await;
    let front = front_instance.address();

    let stream = socks5_connect(front, echo).await;

    // Larger than one chunk in both directions.
    let payload: Vec<u8> = (0..100_000).map(|index| (index % 251) as u8).collect();
    let (mut reader, mut writer) = stream.into_split();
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
async fn relays_through_shadowsocks_2022_tcp() {
    relay_round_trip(METHOD_128, KEY_128).await;
    relay_round_trip(METHOD_256, KEY_256).await;
}

#[tokio::test]
async fn rejects_a_replayed_tcp_request_salt() {
    let target = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let target_addr = target.local_addr().expect("target addr");
    let (accepted_tx, mut accepted_rx) = mpsc::unbounded_channel();
    let target_task = TestTask::spawn("target", async move {
        loop {
            let Ok((stream, _)) = target.accept().await else {
                break;
            };
            let _ = accepted_tx.send(());
            drop(stream);
        }
    });

    let json = format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 2, "idle_timeout_s": 5 }},
          "inbounds": [
            {{ "tag": "ss", "protocol": "shadowsocks", "listen": "127.0.0.1:0",
               "method": "{METHOD_128}", "password": "{KEY_128}" }}
          ],
          "route": {{ "final": "direct" }}
        }}"#
    );
    let instance = MarmoInstance::start(&json).await;
    let proxy = instance.address();

    let method = Method::Aes128Gcm;
    let key = Key::parse(method, KEY_128).expect("key");
    let destination = Endpoint::from(target_addr);
    let salt = [7_u8; 16];
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    let mut request = [0_u8; 512];
    let length = key
        .encode_client_request(
            ClientRequestParams {
                salt: &salt,
                target: &destination,
                timestamp: now,
                padding: b"padding",
                initial_payload: b"",
            },
            &mut request,
        )
        .expect("encode");

    let mut first = TcpStream::connect(proxy).await.expect("connect");
    first
        .write_all(&request[..length])
        .await
        .expect("first request");
    timeout(Duration::from_secs(2), accepted_rx.recv())
        .await
        .expect("first target timeout")
        .expect("first target");

    let mut replay = TcpStream::connect(proxy).await.expect("connect");
    replay
        .write_all(&request[..length])
        .await
        .expect("replay request");
    assert!(
        timeout(Duration::from_millis(300), accepted_rx.recv())
            .await
            .is_err(),
        "replayed request salt was accepted"
    );

    drop(first);
    drop(replay);
    instance.stop().await;
    target_task.shutdown().await;
}
