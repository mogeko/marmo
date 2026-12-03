//! SOCKS5 UDP ASSOCIATE tests over loopback.

mod support;

use support::*;

use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::UdpSocket;
use tokio::time::timeout;

const DIRECT: &str = r#"{
  "limits": { "handshake_timeout_s": 2, "idle_timeout_s": 5 },
  "inbounds": [
    { "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }
  ],
  "outbounds": [ { "tag": "proxy", "protocol": "direct" } ],
  "route": { "final": "direct" }
}"#;

#[tokio::test]
async fn udp_associate_relays_datagrams() {
    let (echo_address, echo_task) = udp_echo().await;

    let instance = MarmoInstance::start(DIRECT).await;
    let (mut control, relay) = socks5_udp_associate(instance.address()).await;
    let client = UdpSocket::bind(("127.0.0.1", 0)).await.expect("client udp");
    let packet = socks5_udp_packet_frag(echo_address, 0, b"hello");
    client.send_to(&packet, relay).await.expect("send");

    let mut buffer = [0_u8; 1024];
    let (length, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
        .await
        .expect("reply timeout")
        .expect("reply");
    assert!(length > 10);
    assert_eq!(&buffer[..3], &[0, 0, 0]);
    assert_eq!(buffer[3], 1);
    assert_eq!(&buffer[10..length], b"hello");

    let _ = control.shutdown().await;
    instance.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test]
async fn unknown_reply_sources_do_not_close_the_association() {
    let target = UdpSocket::bind(("127.0.0.1", 0)).await.expect("bind");
    let target_address = target.local_addr().expect("addr");

    let instance = MarmoInstance::start(DIRECT).await;
    let (mut control, relay) = socks5_udp_associate(instance.address()).await;
    let client = UdpSocket::bind(("127.0.0.1", 0)).await.expect("client udp");
    let packet = socks5_udp_packet_frag(target_address, 0, b"ping");
    client.send_to(&packet, relay).await.expect("send");

    let mut buffer = [0_u8; 65_535];
    let (length, upstream) = timeout(Duration::from_secs(2), target.recv_from(&mut buffer))
        .await
        .expect("target timeout")
        .expect("target recv");
    assert_eq!(&buffer[..length], b"ping");

    // More unrelated packets than one receive attempt tolerates. The direct
    // datagram must report NoReply and the relay must keep waiting.
    let injector = UdpSocket::bind(("127.0.0.1", 0)).await.expect("injector");
    for _ in 0..2 * 32 {
        injector
            .send_to(b"injected", upstream)
            .await
            .expect("inject");
    }
    target
        .send_to(b"still-alive", upstream)
        .await
        .expect("reply");

    let (length, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
        .await
        .expect("reply timeout")
        .expect("reply");
    assert_eq!(&buffer[10..length], b"still-alive");

    let _ = control.shutdown().await;
    instance.stop().await;
}

#[tokio::test]
async fn fragmented_datagrams_are_dropped() {
    let (echo_address, echo_task) = udp_echo().await;

    let instance = MarmoInstance::start(DIRECT).await;
    let (mut control, relay) = socks5_udp_associate(instance.address()).await;
    let client = UdpSocket::bind(("127.0.0.1", 0)).await.expect("client udp");
    let fragmented = socks5_udp_packet_frag(echo_address, 1, b"drop");
    client.send_to(&fragmented, relay).await.expect("send");

    let mut buffer = [0_u8; 1024];
    let result = timeout(Duration::from_millis(200), client.recv_from(&mut buffer)).await;
    assert!(result.is_err(), "fragmented datagram was forwarded");

    let packet = socks5_udp_packet_frag(echo_address, 0, b"ok");
    client.send_to(&packet, relay).await.expect("send");
    let (length, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
        .await
        .expect("reply timeout")
        .expect("reply");
    assert_eq!(&buffer[10..length], b"ok");

    let _ = control.shutdown().await;
    instance.stop().await;
    echo_task.shutdown().await;
}
