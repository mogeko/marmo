//! SOCKS5 test-client helpers.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

/// Negotiates a SOCKS5 CONNECT tunnel on an existing stream and returns its reply status.
pub async fn socks5_connect_on(stream: &mut TcpStream, target: SocketAddr) -> u8 {
    stream.write_all(&[5, 1, 0]).await.expect("greeting");
    let mut method = [0_u8; 2];
    stream.read_exact(&mut method).await.expect("method");
    assert_eq!(method, [5, 0]);

    let SocketAddr::V4(target) = target else {
        panic!("test target must be IPv4");
    };
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&target.ip().octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).await.expect("request");
    let mut reply = [0_u8; 10];
    stream.read_exact(&mut reply).await.expect("reply");
    assert_eq!(reply[0], 5);
    reply[1]
}

/// Opens a SOCKS5 CONNECT tunnel and returns its reply status.
pub async fn socks5_connect_status(proxy: SocketAddr, target: SocketAddr) -> (TcpStream, u8) {
    let mut stream = TcpStream::connect(proxy).await.expect("socks connect");
    let status = socks5_connect_on(&mut stream, target).await;
    (stream, status)
}

/// Negotiates a SOCKS5 CONNECT tunnel to a domain on an existing stream.
pub async fn socks5_connect_domain_on(stream: &mut TcpStream, domain: &str, port: u16) -> u8 {
    stream.write_all(&[5, 1, 0]).await.expect("greeting");
    let mut method = [0_u8; 2];
    stream.read_exact(&mut method).await.expect("method");
    assert_eq!(method, [5, 0]);

    let length = u8::try_from(domain.len()).expect("domain length");
    let mut request = vec![5, 1, 0, 3, length];
    request.extend_from_slice(domain.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await.expect("request");
    let mut reply = [0_u8; 10];
    stream.read_exact(&mut reply).await.expect("reply");
    assert_eq!(reply[0], 5);
    reply[1]
}

/// Opens a SOCKS5 CONNECT tunnel to a domain and returns its reply status.
pub async fn socks5_connect_domain_status(
    proxy: SocketAddr, domain: &str, port: u16,
) -> (TcpStream, u8) {
    let mut stream = TcpStream::connect(proxy).await.expect("socks connect");
    let status = socks5_connect_domain_on(&mut stream, domain, port).await;
    (stream, status)
}

/// Opens a SOCKS5 CONNECT tunnel to a domain and asserts success.
pub async fn socks5_connect_domain(proxy: SocketAddr, domain: &str, port: u16) -> TcpStream {
    let (stream, status) = socks5_connect_domain_status(proxy, domain, port).await;
    assert_eq!(status, 0, "SOCKS5 CONNECT failed");
    stream
}

/// Negotiates a SOCKS5 CONNECT tunnel to a `host:port` string on an existing stream.
pub async fn socks5_connect_host_on(stream: &mut TcpStream, target: &str) -> u8 {
    let (domain, port) = target.rsplit_once(':').expect("host:port target");
    let port = port.parse().expect("target port");
    socks5_connect_domain_on(stream, domain, port).await
}

/// Opens a SOCKS5 CONNECT tunnel and asserts success.
pub async fn socks5_connect(proxy: SocketAddr, target: SocketAddr) -> TcpStream {
    let (stream, status) = socks5_connect_status(proxy, target).await;
    assert_eq!(status, 0, "SOCKS5 CONNECT failed");
    stream
}

/// Opens a SOCKS5 UDP association and returns its relay address.
pub async fn socks5_udp_associate(proxy: SocketAddr) -> (TcpStream, SocketAddr) {
    let mut control = TcpStream::connect(proxy).await.expect("socks connect");
    control.write_all(&[5, 1, 0]).await.expect("greeting");
    let mut method = [0_u8; 2];
    control.read_exact(&mut method).await.expect("method");
    assert_eq!(method, [5, 0]);
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .expect("associate");
    let mut reply = [0_u8; 10];
    control.read_exact(&mut reply).await.expect("reply");
    assert_eq!(reply[1], 0, "SOCKS5 UDP ASSOCIATE failed");
    let relay = SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            reply[4], reply[5], reply[6], reply[7],
        )),
        u16::from_be_bytes([reply[8], reply[9]]),
    );
    (control, relay)
}

/// Encodes one SOCKS5 UDP request with an explicit fragment byte.
pub fn socks5_udp_packet_frag(target: SocketAddr, frag: u8, payload: &[u8]) -> Vec<u8> {
    let SocketAddr::V4(target) = target else {
        panic!("test target must be IPv4");
    };
    let mut packet = vec![0, 0, frag, 1];
    packet.extend_from_slice(&target.ip().octets());
    packet.extend_from_slice(&target.port().to_be_bytes());
    packet.extend_from_slice(payload);
    packet
}

/// Encodes one unfragmented SOCKS5 UDP request.
pub fn socks5_udp_packet(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    socks5_udp_packet_frag(target, 0, payload)
}

/// Encodes one SOCKS5 UDP request carrying a domain target.
pub fn socks5_udp_packet_domain(domain: &str, port: u16, payload: &[u8]) -> Vec<u8> {
    let length = u8::try_from(domain.len()).expect("domain length");
    let mut packet = vec![0, 0, 0, 3, length];
    packet.extend_from_slice(domain.as_bytes());
    packet.extend_from_slice(&port.to_be_bytes());
    packet.extend_from_slice(payload);
    packet
}

/// Round-trips one payload through a SOCKS5 UDP association.
pub async fn socks5_udp_echo(proxy: SocketAddr, target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let (_control, relay) = socks5_udp_associate(proxy).await;
    let socket = UdpSocket::bind(("127.0.0.1", 0)).await.expect("udp bind");
    socket
        .send_to(&socks5_udp_packet(target, payload), relay)
        .await
        .expect("udp send");
    let mut buffer = vec![0_u8; 65_535 + 262];
    let (length, _) = timeout(Duration::from_secs(5), socket.recv_from(&mut buffer))
        .await
        .expect("udp reply timeout")
        .expect("udp reply");
    let head = 4 + 4 + 2;
    assert!(length >= head, "short SOCKS5 UDP reply");
    buffer[head..length].to_vec()
}
