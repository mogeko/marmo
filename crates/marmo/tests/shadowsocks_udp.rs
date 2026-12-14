//! Shadowsocks 2022 UDP loopback tests through the public `Instance`.

mod support;

use support::*;

use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use marmo::net::{Endpoint, Network};
use marmo_proto::shadowsocks::{
    Direction, Key, Method, UdpPacket, decode_udp_packet, encode_udp_packet,
};
use tokio::net::UdpSocket;
use tokio::time::timeout;

const KEY_128: &str = "AAECAwQFBgcICQoLDA0ODw==";
const KEY_256: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const METHOD_128: &str = "2022-blake3-aes-128-gcm";
const METHOD_256: &str = "2022-blake3-aes-256-gcm";

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

#[tokio::test]
async fn binds_udp_beside_tcp_for_shadowsocks() {
    let instance = MarmoInstance::start(&format!(
        r#"{{
          "inbounds": [
            {{ "tag": "ss", "protocol": "shadowsocks", "listen": "127.0.0.1:0",
               "method": "{METHOD_128}", "password": "{KEY_128}" }}
          ],
          "route": {{ "final": "direct" }}
        }}"#
    ))
    .await;
    assert_eq!(instance.addrs.len(), 2);
    let tcp = instance.address_for(Network::Tcp).expect("tcp");
    let udp = instance.address_for(Network::Udp).expect("udp");
    assert_eq!(tcp.port(), udp.port());
    instance.stop().await;
}

async fn relay_datagram(method: &str, key: &str) {
    let (echo, echo_task) = udp_echo().await;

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

    let client_config = format!(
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
    let front_instance = MarmoInstance::start(&client_config).await;
    let front = front_instance.address();

    let (control, relay) = socks5_udp_associate(front).await;
    let datagram = UdpSocket::bind(("127.0.0.1", 0)).await.expect("udp bind");

    let payload: Vec<u8> = (0..8_000).map(|index| (index % 251) as u8).collect();
    let request = socks5_udp_packet(echo, &payload);
    datagram.send_to(&request, relay).await.expect("send");
    let mut reply = vec![0_u8; 65_535];
    let (length, _) = timeout(Duration::from_secs(2), datagram.recv_from(&mut reply))
        .await
        .expect("reply timeout")
        .expect("recv");
    assert!(length >= 10 + payload.len());
    assert_eq!(&reply[3], &1);
    assert_eq!(
        &reply[4..8],
        &echo
            .ip()
            .to_string()
            .parse::<Ipv4Addr>()
            .expect("ip")
            .octets()
    );
    assert_eq!(u16::from_be_bytes([reply[8], reply[9]]), echo.port());
    assert_eq!(&reply[10..length], &payload[..]);

    drop(control);
    front_instance.stop().await;
    proxy_instance.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test]
async fn relays_shadowsocks_2022_udp() {
    relay_datagram(METHOD_128, KEY_128).await;
    relay_datagram(METHOD_256, KEY_256).await;
}

#[tokio::test]
async fn rejects_a_stale_udp_packet() {
    let (echo, echo_task) = udp_echo().await;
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
    let udp = instance.address_for(Network::Udp).expect("udp");

    let method = Method::Aes128Gcm;
    let key = Key::parse(method, KEY_128).expect("key");
    let destination = Endpoint::from(echo);
    let session_id = *b"stale-01";
    let mut encoded = vec![0_u8; 1024];
    let stale = UdpPacket {
        direction: Direction::ClientToServer,
        session_id,
        packet_id: 1,
        client_session_id: None,
        destination: &destination,
        payload: b"stale",
        padding_len: 0,
        timestamp: unix_now().saturating_sub(31),
    };
    let length = encode_udp_packet(method, key.as_bytes(), &stale, &mut encoded).expect("encode");
    let socket = UdpSocket::bind(("127.0.0.1", 0)).await.expect("bind");
    socket.send_to(&encoded[..length], udp).await.expect("send");

    let mut buffer = [0_u8; 256];
    assert!(
        timeout(Duration::from_millis(300), socket.recv_from(&mut buffer))
            .await
            .is_err(),
        "stale UDP packet was accepted"
    );

    // The same session with a fresh timestamp must still work.
    let fresh = UdpPacket {
        timestamp: unix_now(),
        packet_id: 2,
        ..stale
    };
    let length = encode_udp_packet(method, key.as_bytes(), &fresh, &mut encoded).expect("encode");
    socket.send_to(&encoded[..length], udp).await.expect("send");
    let (length, _) = timeout(Duration::from_secs(2), socket.recv_from(&mut buffer))
        .await
        .expect("fresh timeout")
        .expect("fresh recv");
    let mut plain = [0_u8; 256];
    let decoded = decode_udp_packet(
        method,
        key.as_bytes(),
        &buffer[..length],
        Direction::ServerToClient,
        Some(session_id),
        &mut plain,
    )
    .expect("reply");
    assert_eq!(decoded.payload, b"stale");

    instance.stop().await;
    echo_task.shutdown().await;
}
