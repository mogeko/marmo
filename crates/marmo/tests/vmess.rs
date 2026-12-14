//! VMess loopback tests through the public `Instance`, plus Mux.Cool.

mod support;

use support::*;

use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use marmo_net::Endpoint;
use marmo_proto::id::Uuid;
use marmo_proto::mux::{
    KEEPALIVE_META, NETWORK_TCP, NETWORK_UDP, STATUS_END, STATUS_KEEP, encode_header,
    encode_new_meta, parse_meta,
};
use marmo_proto::vmess::{
    CHUNK_WIRE_MAX, COMMAND_MUX, COMMAND_TCP, ChunkDecoder, ChunkEncoder, ChunkProgress, CmdKey,
    OPTION_MASKING, OPTION_PADDING, OPTION_STREAM, REQUEST_HEADER_MAX, Request, RequestProgress,
    RequestSecrets, RequestSpec, ResponseProgress, Security, encode_request, request_progress,
    response_keys, response_progress,
};
use marmo_transport::h2::{H2Client, H2ClientOptions};
use marmo_transport::stream::Layer;
use marmo_transport::tls::{TlsClient, TlsClientOptions};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

const SERVER_CERT: &str = include_str!("../../marmo-transport/tests/fixtures/tls/server.pem");
const SERVER_KEY: &str = include_str!("../../marmo-transport/tests/fixtures/tls/server.key");
const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const OPTION: u8 = OPTION_STREAM | OPTION_MASKING | OPTION_PADDING;

fn vmess_inbound(tls: bool, transport: &str) -> String {
    let tls = if tls {
        let alpn = if transport.ends_with("-h3") {
            r#", "alpn": ["h3"]"#
        } else {
            ""
        };
        format!(
            r#", "tls": {{ "certificate": {}, "private_key": {}{alpn} }}"#,
            json_string(SERVER_CERT),
            json_string(SERVER_KEY)
        )
    } else {
        String::new()
    };
    let transport = match transport {
        "ws" => r#", "transport": { "network": "ws", "path": "/ws", "subprotocols": ["marmo"] }"#,
        "h2" => r#", "transport": { "network": "h2", "path": "/h2" }"#,
        "grpc" => r#", "transport": { "network": "grpc", "service_name": "svc" }"#,
        "grpc-multi" => {
            r#", "transport": { "network": "grpc", "service_name": "svc", "multi_mode": true }"#
        }
        "xhttp" | "xhttp-h3" => {
            r#", "transport": { "network": "xhttp", "mode": "stream-one", "path": "/xhttp" }"#
        }
        "xhttp-auto" | "xhttp-auto-h3" => {
            r#", "transport": { "network": "xhttp", "mode": "auto", "path": "/xhttp" }"#
        }
        "xhttp-up" | "xhttp-up-h3" => {
            r#", "transport": { "network": "xhttp", "mode": "stream-up", "path": "/xhttp" }"#
        }
        "xhttp-packet" | "xhttp-packet-h3" => {
            r#", "transport": { "network": "xhttp", "mode": "packet-up", "path": "/xhttp" }"#
        }
        _ => "",
    };
    format!(
        r#"{{ "tag": "vm", "protocol": "vmess", "listen": "127.0.0.1:0",
             "uuid": "{UUID}"{tls}{transport} }}"#
    )
}

fn vmess_outbound(server: SocketAddr, tls: bool, transport: &str) -> String {
    let tls = if tls {
        if transport.ends_with("-h3") {
            r#", "tls": { "insecure": true, "alpn": ["h3"], "required_alpn": "h3" }"#
        } else {
            r#", "tls": { "insecure": true }"#
        }
    } else {
        ""
    };
    let transport = match transport {
        "ws" => r#", "transport": { "network": "ws", "path": "/ws", "subprotocols": ["marmo"] }"#,
        "h2" => r#", "transport": { "network": "h2", "path": "/h2" }"#,
        "grpc" => r#", "transport": { "network": "grpc", "service_name": "svc" }"#,
        "grpc-multi" => {
            r#", "transport": { "network": "grpc", "service_name": "svc", "multi_mode": true }"#
        }
        "xhttp" | "xhttp-h3" => {
            r#", "transport": { "network": "xhttp", "mode": "stream-one", "path": "/xhttp" }"#
        }
        "xhttp-auto" | "xhttp-auto-h3" => {
            r#", "transport": { "network": "xhttp", "mode": "auto", "path": "/xhttp" }"#
        }
        "xhttp-up" | "xhttp-up-h3" => {
            r#", "transport": { "network": "xhttp", "mode": "stream-up", "path": "/xhttp" }"#
        }
        "xhttp-packet" | "xhttp-packet-h3" => {
            r#", "transport": { "network": "xhttp", "mode": "packet-up", "path": "/xhttp" }"#
        }
        _ => "",
    };
    format!(
        r#"{{ "tag": "vm", "protocol": "vmess", "server": "{server}",
             "uuid": "{UUID}"{tls}{transport} }}"#
    )
}

async fn tcp_round_trip(tls: bool, transport: &str, security: &str, mux: bool) {
    let (echo, echo_task) = tcp_echo().await;
    let proxy = format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [ {} ],
          "outbounds": [ {{ "tag": "direct", "protocol": "direct" }} ],
          "route": {{ "final": "direct" }}
        }}"#,
        vmess_inbound(tls, transport)
    );
    let proxy_instance = MarmoInstance::start(&proxy).await;
    let proxy_address = proxy_instance.address();

    let mux = if mux {
        r#""mux": { "mode": "protocol" }, "#
    } else {
        ""
    };
    let outbound = vmess_outbound(proxy_address, tls, transport).replace(
        r#""uuid": "#,
        &format!(r#""security": "{security}", {mux}"uuid": "#),
    );
    let front = format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [
            {{ "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }}
          ],
          "outbounds": [ {outbound} ],
          "route": {{ "final": "vm" }}
        }}"#
    );
    let front_instance = MarmoInstance::start(&front).await;
    let front_address = front_instance.address();

    let mut client = TcpStream::connect(front_address).await.expect("connect");
    socks5_connect_on(&mut client, echo).await;
    let payload: Vec<u8> = (0..64_000).map(|index| (index % 251) as u8).collect();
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
async fn relays_through_vmess_tcp() {
    tcp_round_trip(false, "tcp", "aes-128-gcm", false).await;
}

#[tokio::test]
async fn relays_through_vmess_tcp_chacha() {
    tcp_round_trip(false, "tcp", "chacha20-poly1305", false).await;
}

#[tokio::test]
async fn relays_through_vmess_tls() {
    tcp_round_trip(true, "tcp", "aes-128-gcm", false).await;
}

#[tokio::test]
async fn relays_through_vmess_ws() {
    tcp_round_trip(true, "ws", "aes-128-gcm", false).await;
}

#[tokio::test]
async fn relays_through_vmess_h2() {
    tcp_round_trip(true, "h2", "aes-128-gcm", false).await;
}

#[tokio::test]
async fn relays_through_vmess_grpc() {
    tcp_round_trip(true, "grpc", "aes-128-gcm", false).await;
}

#[tokio::test]
async fn relays_through_vmess_grpc_multi() {
    tcp_round_trip(true, "grpc-multi", "aes-128-gcm", false).await;
}

#[tokio::test]
async fn relays_through_vmess_xhttp() {
    tcp_round_trip(true, "xhttp", "aes-128-gcm", false).await;
}

#[tokio::test]
async fn relays_through_vmess_xhttp_h3() {
    tcp_round_trip(true, "xhttp-h3", "aes-128-gcm", false).await;
}

#[tokio::test]
async fn relays_through_vmess_xhttp_auto() {
    tcp_round_trip(true, "xhttp-auto", "aes-128-gcm", false).await;
}

#[tokio::test]
async fn relays_through_vmess_xhttp_auto_h3() {
    tcp_round_trip(true, "xhttp-auto-h3", "aes-128-gcm", false).await;
}

#[tokio::test]
async fn relays_through_vmess_xhttp_stream_up() {
    tcp_round_trip(true, "xhttp-up", "aes-128-gcm", false).await;
}

#[tokio::test]
async fn relays_through_vmess_xhttp_stream_up_h3() {
    tcp_round_trip(true, "xhttp-up-h3", "aes-128-gcm", false).await;
}

#[tokio::test]
async fn relays_through_vmess_xhttp_packet_up() {
    tcp_round_trip(true, "xhttp-packet", "aes-128-gcm", false).await;
}

#[tokio::test]
async fn relays_through_vmess_xhttp_packet_up_h3() {
    tcp_round_trip(true, "xhttp-packet-h3", "aes-128-gcm", false).await;
}

async fn xhttp_udp_round_trip(transport: &str) {
    let (echo, echo_task) = udp_echo().await;
    let proxy = format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [ {} ],
          "outbounds": [ {{ "tag": "direct", "protocol": "direct" }} ],
          "route": {{ "final": "direct" }}
        }}"#,
        vmess_inbound(true, transport)
    );
    let proxy_instance = MarmoInstance::start(&proxy).await;
    let proxy_address = proxy_instance.address();
    let front = format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [
            {{ "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }}
          ],
          "outbounds": [ {} ],
          "route": {{ "final": "vm" }}
        }}"#,
        vmess_outbound(proxy_address, true, transport)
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
    assert_eq!(&reply[10..length], &payload[..]);

    drop(control);
    front_instance.stop().await;
    proxy_instance.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test]
async fn relays_through_vmess_xhttp_stream_up_udp() {
    xhttp_udp_round_trip("xhttp-up").await;
}

#[tokio::test]
async fn relays_through_vmess_xhttp_stream_up_h3_udp() {
    xhttp_udp_round_trip("xhttp-up-h3").await;
}

#[tokio::test]
async fn relays_through_vmess_xhttp_packet_up_udp() {
    xhttp_udp_round_trip("xhttp-packet").await;
}

#[tokio::test]
async fn relays_through_vmess_xhttp_packet_up_h3_udp() {
    xhttp_udp_round_trip("xhttp-packet-h3").await;
}

#[tokio::test]
async fn relays_through_vmess_grpc_mux() {
    tcp_round_trip(true, "grpc", "aes-128-gcm", true).await;
}

#[tokio::test]
async fn relays_through_vmess_tcp_mux() {
    tcp_round_trip(false, "tcp", "aes-128-gcm", true).await;
}

#[tokio::test]
async fn relays_through_vmess_udp() {
    let (echo, echo_task) = udp_echo().await;
    let proxy = format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [ {} ],
          "outbounds": [ {{ "tag": "direct", "protocol": "direct" }} ],
          "route": {{ "final": "direct" }}
        }}"#,
        vmess_inbound(false, "tcp")
    );
    let proxy_instance = MarmoInstance::start(&proxy).await;
    let proxy_address = proxy_instance.address();
    let front = format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [
            {{ "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }}
          ],
          "outbounds": [ {} ],
          "route": {{ "final": "vm" }}
        }}"#,
        vmess_outbound(proxy_address, false, "tcp")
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
    assert_eq!(&reply[10..length], &payload[..]);

    drop(control);
    front_instance.stop().await;
    proxy_instance.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test]
async fn relays_through_vmess_xhttp_udp() {
    let (echo, echo_task) = udp_echo().await;
    let proxy = format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [ {} ],
          "outbounds": [ {{ "tag": "direct", "protocol": "direct" }} ],
          "route": {{ "final": "direct" }}
        }}"#,
        vmess_inbound(true, "xhttp")
    );
    let proxy_instance = MarmoInstance::start(&proxy).await;
    let proxy_address = proxy_instance.address();
    let front = format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [
            {{ "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }}
          ],
          "outbounds": [ {} ],
          "route": {{ "final": "vm" }}
        }}"#,
        vmess_outbound(proxy_address, true, "xhttp")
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
    assert_eq!(&reply[10..length], &payload[..]);

    drop(control);
    front_instance.stop().await;
    proxy_instance.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test]
async fn relays_through_vmess_xhttp_h3_udp() {
    let (echo, echo_task) = udp_echo().await;
    let proxy = format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [ {} ],
          "outbounds": [ {{ "tag": "direct", "protocol": "direct" }} ],
          "route": {{ "final": "direct" }}
        }}"#,
        vmess_inbound(true, "xhttp-h3")
    );
    let proxy_instance = MarmoInstance::start(&proxy).await;
    let proxy_address = proxy_instance.address();
    let front = format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [
            {{ "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }}
          ],
          "outbounds": [ {} ],
          "route": {{ "final": "vm" }}
        }}"#,
        vmess_outbound(proxy_address, true, "xhttp-h3")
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
    assert_eq!(&reply[10..length], &payload[..]);

    drop(control);
    front_instance.stop().await;
    proxy_instance.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test]
async fn relays_through_vmess_udp_mux() {
    let (echo, echo_task) = udp_echo().await;
    let proxy = format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [ {} ],
          "outbounds": [ {{ "tag": "direct", "protocol": "direct" }} ],
          "route": {{ "final": "direct" }}
        }}"#,
        vmess_inbound(false, "tcp")
    );
    let proxy_instance = MarmoInstance::start(&proxy).await;
    let proxy_address = proxy_instance.address();
    let outbound = vmess_outbound(proxy_address, false, "tcp")
        .replace(r#""uuid": "#, r#""mux": { "mode": "protocol" }, "uuid": "#);
    let front = format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [
            {{ "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }}
          ],
          "outbounds": [ {outbound} ],
          "route": {{ "final": "vm" }}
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
    assert_eq!(&reply[10..length], &payload[..]);

    drop(control);
    front_instance.stop().await;
    proxy_instance.stop().await;
    echo_task.shutdown().await;
}

#[derive(Default)]
struct ResponseReader {
    buffer: Vec<u8>,
}

impl ResponseReader {
    async fn read<S>(&mut self, stream: &mut S, request: &Request) -> Vec<u8>
    where
        S: AsyncRead + Unpin,
    {
        loop {
            match response_progress(&self.buffer, request) {
                ResponseProgress::Complete { consumed } => {
                    self.buffer.drain(..consumed);
                    return std::mem::take(&mut self.buffer);
                }
                ResponseProgress::Invalid => panic!("invalid response header"),
                ResponseProgress::NeedMore { .. } => {
                    let mut extra = [0_u8; 256];
                    let read = stream.read(&mut extra).await.expect("read");
                    assert!(read > 0, "eof before response header");
                    self.buffer.extend_from_slice(&extra[..read]);
                }
            }
        }
    }
}

#[derive(Default)]
struct ChunkReader {
    buffer: Vec<u8>,
}

impl ChunkReader {
    async fn next<S>(&mut self, stream: &mut S, decoder: &mut ChunkDecoder) -> Vec<u8>
    where
        S: AsyncRead + Unpin,
    {
        loop {
            match decoder.progress(&self.buffer) {
                Ok(ChunkProgress::Complete { consumed, data }) => {
                    self.buffer.drain(..consumed);
                    return data;
                }
                Ok(ChunkProgress::NeedMore { .. }) => {
                    let mut extra = vec![0_u8; 8192];
                    let read = stream.read(&mut extra).await.expect("read");
                    assert!(read > 0, "eof before chunk");
                    self.buffer.extend_from_slice(&extra[..read]);
                    assert!(self.buffer.len() <= CHUNK_WIRE_MAX + 8192);
                }
                Err(error) => panic!("chunk decode: {error}"),
            }
        }
    }
}

struct VmessClient<S> {
    stream: S,
    encoder: ChunkEncoder,
    decoder: ChunkDecoder,
    chunks: ChunkReader,
}

impl<S> VmessClient<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    async fn connect(server: SocketAddr, target: &Endpoint, command: u8) -> VmessClient<TcpStream> {
        let stream = TcpStream::connect(server).await.expect("connect");
        VmessClient::from_stream(stream, target, command).await
    }

    async fn from_stream(mut stream: S, target: &Endpoint, command: u8) -> Self {
        let uuid = Uuid::parse(UUID).expect("uuid");
        let key = CmdKey::derive(&uuid);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        let mut secrets = RequestSecrets {
            body_iv: [0; 16],
            body_key: [0; 16],
            response_auth: 0,
            auth_rand: [0; 4],
            connection_nonce: [0; 8],
        };
        getrandom::fill(&mut secrets.body_iv).expect("random");
        getrandom::fill(&mut secrets.body_key).expect("random");
        getrandom::fill(&mut secrets.auth_rand).expect("random");
        getrandom::fill(&mut secrets.connection_nonce).expect("random");
        getrandom::fill(std::slice::from_mut(&mut secrets.response_auth)).expect("random");
        let mut header = [0_u8; REQUEST_HEADER_MAX];
        let length = encode_request(
            &key,
            &RequestSpec {
                target,
                command,
                security: Security::Aes128Gcm,
                timestamp: now,
                padding: &[],
                secrets: &secrets,
            },
            &mut header,
        )
        .expect("encode");
        stream.write_all(&header[..length]).await.expect("header");
        let RequestProgress::Complete(request) = request_progress(&header[..length], &key, now)
        else {
            panic!("request");
        };
        let encoder = ChunkEncoder::new(
            Security::Aes128Gcm,
            &request.body_key,
            &request.body_iv,
            OPTION,
            [0x5a; 64],
        );
        let (response_key, response_iv) = response_keys(&request.body_key, &request.body_iv);
        let decoder = ChunkDecoder::new(Security::Aes128Gcm, &response_key, &response_iv, OPTION);
        let mut response = ResponseReader::default();
        let leftover = response.read(&mut stream, &request).await;
        Self {
            stream,
            encoder,
            decoder,
            chunks: ChunkReader { buffer: leftover },
        }
    }

    async fn send_chunk(&mut self, payload: &[u8]) {
        let mut wire = Vec::new();
        self.encoder.encode(payload, &mut wire).expect("chunk");
        self.stream.write_all(&wire).await.expect("write");
    }

    async fn recv_chunk(&mut self) -> Vec<u8> {
        self.chunks.next(&mut self.stream, &mut self.decoder).await
    }
}

fn mux_frame(meta: &[u8], data: &[u8]) -> Vec<u8> {
    if meta[3] & marmo_proto::mux::OPTION_DATA == 0 {
        let mut frame = (meta.len() as u16).to_be_bytes().to_vec();
        frame.extend_from_slice(meta);
        return frame;
    }
    let mut header = [0_u8; 2 + 512 + 2];
    let length = encode_header(meta, data.len(), &mut header).expect("header");
    let mut frame = header[..length].to_vec();
    frame.extend_from_slice(data);
    frame
}

fn mux_new(session: u16, target: &Endpoint, network: u8, data: &[u8]) -> Vec<u8> {
    let mut meta = [0_u8; 512];
    let length = encode_new_meta(session, target, network, &mut meta).expect("new");
    mux_frame(&meta[..length], data)
}

fn mux_end(session: u16) -> Vec<u8> {
    let meta = [
        session.to_be_bytes()[0],
        session.to_be_bytes()[1],
        STATUS_END,
        0,
    ];
    mux_frame(&meta, &[])
}

fn take_mux_frame(buffer: &mut Vec<u8>) -> Option<(marmo_proto::mux::Meta, Vec<u8>)> {
    if buffer.len() < 2 {
        return None;
    }
    let meta_len = usize::from(u16::from_be_bytes([buffer[0], buffer[1]]));
    if buffer.len() < 2 + meta_len {
        return None;
    }
    let meta = parse_meta(&buffer[2..2 + meta_len]).ok()?;
    let offset = 2 + meta_len;
    let data_len = if meta.option & marmo_proto::mux::OPTION_DATA != 0 {
        if buffer.len() < offset + 2 {
            return None;
        }
        let length = usize::from(u16::from_be_bytes([buffer[offset], buffer[offset + 1]]));
        if buffer.len() < offset + 2 + length {
            return None;
        }
        length
    } else {
        0
    };
    let data = if data_len == 0 {
        Vec::new()
    } else {
        buffer[offset + 2..offset + 2 + data_len].to_vec()
    };
    buffer.drain(..offset + 2 + data_len);
    Some((meta, data))
}

#[tokio::test]
async fn terminates_mux_tcp_and_udp_sessions() {
    let (tcp_echo, tcp_task) = tcp_echo().await;
    let (udp_echo, udp_task) = udp_echo().await;
    let proxy = format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [ {} ],
          "outbounds": [ {{ "tag": "direct", "protocol": "direct" }} ],
          "route": {{ "final": "direct" }}
        }}"#,
        vmess_inbound(false, "tcp")
    );
    let proxy_instance = MarmoInstance::start(&proxy).await;
    let proxy_address = proxy_instance.address();

    let mux_target = Endpoint::from_domain("v1.mux.cool", 0).expect("mux target");
    let mut client =
        VmessClient::<TcpStream>::connect(proxy_address, &mux_target, COMMAND_MUX).await;
    let mut mux = Vec::new();

    // TCP session: New carries the payload, the echo reply comes back as Keep.
    let tcp_target = Endpoint::from(tcp_echo);
    let frame = mux_new(7, &tcp_target, NETWORK_TCP, b"hello mux");
    client.send_chunk(&frame).await;
    let (meta, data) = loop {
        mux.extend_from_slice(&client.recv_chunk().await);
        if let Some(frame) = take_mux_frame(&mut mux) {
            break frame;
        }
    };
    assert_eq!(meta.session, 7);
    assert_eq!(meta.status, STATUS_KEEP);
    assert_eq!(data, b"hello mux");
    client.send_chunk(&mux_end(7)).await;

    // UDP session: one datagram per Keep frame.
    let udp_target = Endpoint::from(udp_echo);
    let frame = mux_new(9, &udp_target, NETWORK_UDP, b"datagram");
    client.send_chunk(&frame).await;
    let (meta, data) = loop {
        mux.extend_from_slice(&client.recv_chunk().await);
        if let Some(frame) = take_mux_frame(&mut mux) {
            break frame;
        }
    };
    assert_eq!(meta.session, 9);
    assert_eq!(meta.status, STATUS_KEEP);
    assert_eq!(data, b"datagram");
    client.send_chunk(&mux_end(9)).await;

    // The physical connection stays usable after both sessions close.
    client.send_chunk(&mux_frame(&KEEPALIVE_META, &[])).await;

    drop(client);
    proxy_instance.stop().await;
    tcp_task.shutdown().await;
    udp_task.shutdown().await;
}

#[tokio::test]
async fn rejects_an_invalid_uuid() {
    let proxy = format!(
        r#"{{
          "inbounds": [ {} ],
          "outbounds": [ {{ "tag": "direct", "protocol": "direct" }} ],
          "route": {{ "final": "direct" }}
        }}"#,
        vmess_inbound(false, "tcp")
    );
    let proxy_instance = MarmoInstance::start(&proxy).await;
    let proxy_address = proxy_instance.address();
    let uuid = Uuid::parse("ffffffff-ffff-ffff-ffff-ffffffffffff").expect("uuid");
    let key = CmdKey::derive(&uuid);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let secrets = RequestSecrets {
        body_iv: [1; 16],
        body_key: [2; 16],
        response_auth: 3,
        auth_rand: [4; 4],
        connection_nonce: [5; 8],
    };
    let target = Endpoint::from_domain("example.com", 80).expect("target");
    let mut header = [0_u8; REQUEST_HEADER_MAX];
    let length = encode_request(
        &key,
        &RequestSpec {
            target: &target,
            command: COMMAND_TCP,
            security: Security::Aes128Gcm,
            timestamp: now,
            padding: &[],
            secrets: &secrets,
        },
        &mut header,
    )
    .expect("encode");
    let mut stream = TcpStream::connect(proxy_address).await.expect("connect");
    stream.write_all(&header[..length]).await.expect("header");
    let mut buffer = [0_u8; 1];
    let read = timeout(Duration::from_secs(2), stream.read(&mut buffer)).await;
    assert!(matches!(read, Ok(Ok(0)) | Ok(Err(_))));

    proxy_instance.stop().await;
}

#[tokio::test]
async fn rejects_a_replayed_auth_id() {
    let (echo, echo_task) = tcp_echo().await;
    let proxy = format!(
        r#"{{
          "inbounds": [ {} ],
          "outbounds": [ {{ "tag": "direct", "protocol": "direct" }} ],
          "route": {{ "final": "direct" }}
        }}"#,
        vmess_inbound(false, "tcp")
    );
    let proxy_instance = MarmoInstance::start(&proxy).await;
    let proxy_address = proxy_instance.address();

    let uuid = Uuid::parse(UUID).expect("uuid");
    let key = CmdKey::derive(&uuid);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let secrets = RequestSecrets {
        body_iv: [0x11; 16],
        body_key: [0x22; 16],
        response_auth: 0x33,
        auth_rand: [0x44; 4],
        connection_nonce: [0x55; 8],
    };
    let target = Endpoint::from(echo);
    let mut header = [0_u8; REQUEST_HEADER_MAX];
    let length = encode_request(
        &key,
        &RequestSpec {
            target: &target,
            command: COMMAND_TCP,
            security: Security::Aes128Gcm,
            timestamp: now,
            padding: &[],
            secrets: &secrets,
        },
        &mut header,
    )
    .expect("encode");
    let RequestProgress::Complete(request) = request_progress(&header[..length], &key, now) else {
        panic!("request");
    };

    let mut first = TcpStream::connect(proxy_address).await.expect("connect");
    first.write_all(&header[..length]).await.expect("header");
    let mut response = ResponseReader::default();
    response.read(&mut first, &request).await;
    drop(first);

    let mut replay = TcpStream::connect(proxy_address).await.expect("connect");
    replay.write_all(&header[..length]).await.expect("header");
    let mut buffer = [0_u8; 1];
    let read = timeout(Duration::from_secs(2), replay.read(&mut buffer)).await;
    assert!(matches!(read, Ok(Ok(0)) | Ok(Err(_))));

    proxy_instance.stop().await;
    echo_task.shutdown().await;
}

async fn h2_client(server: SocketAddr) -> marmo_transport::h2::H2ClientConnection {
    let tcp = TcpStream::connect(server).await.expect("connect");
    let tls = TlsClient::new(&TlsClientOptions {
        server_name: "localhost",
        alpn: &["h2".to_owned()],
        required_alpn: Some("h2"),
        insecure: true,
        client_certificate: None,
        client_private_key: None,
        handshake_timeout: Some(Duration::from_secs(5)),
    })
    .expect("tls client");
    let stream = tls.wrap(Box::new(tcp)).await.expect("tls handshake");
    H2Client::new(H2ClientOptions {
        host: "localhost".into(),
        path: "/h2".into(),
        tls: true,
        mode: marmo_transport::h2::H2Mode::Tunnel,
        keep_alive: None,
    })
    .handshake(stream)
    .await
    .expect("h2 handshake")
}

#[tokio::test]
async fn serves_multiple_vmess_streams_on_one_http2_connection() {
    let (echo, echo_task) = tcp_echo().await;
    let proxy = format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [ {} ],
          "outbounds": [ {{ "tag": "direct", "protocol": "direct" }} ],
          "route": {{ "final": "direct" }}
        }}"#,
        vmess_inbound(true, "h2")
    );
    let proxy_instance = MarmoInstance::start(&proxy).await;
    let proxy_address = proxy_instance.address();
    let connection = h2_client(proxy_address).await;
    let target = Endpoint::from(echo);

    let mut clients = Vec::new();
    for _ in 0..4 {
        let stream = connection.open_stream().await.expect("open stream");
        clients.push(VmessClient::from_stream(stream, &target, COMMAND_TCP).await);
    }

    for (index, client) in clients.iter_mut().enumerate() {
        let payload = format!("stream-{index}");
        client.send_chunk(payload.as_bytes()).await;
        let echoed = client.recv_chunk().await;
        assert_eq!(echoed, payload.as_bytes());
    }

    let metrics = proxy_instance.metrics();
    assert_eq!(metrics.connections_accepted, 1);
    assert_eq!(metrics.h2_streams_accepted, 4);
    assert_eq!(metrics.h2_streams_rejected, 0);

    drop(clients);
    drop(connection);
    proxy_instance.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test]
async fn pools_vmess_http2_connections() {
    let (echo, echo_task) = tcp_echo().await;
    let proxy = format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [ {} ],
          "outbounds": [ {{ "tag": "direct", "protocol": "direct" }} ],
          "route": {{ "final": "direct" }}
        }}"#,
        vmess_inbound(true, "h2")
    );
    let proxy_instance = MarmoInstance::start(&proxy).await;
    let proxy_address = proxy_instance.address();

    let front = format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [
            {{ "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }}
          ],
          "outbounds": [ {} ],
          "route": {{ "final": "vm" }}
        }}"#,
        vmess_outbound(proxy_address, true, "h2")
    );
    let front_instance = MarmoInstance::start(&front).await;
    let front_address = front_instance.address();

    let mut clients = Vec::new();
    for _ in 0..4 {
        let mut client = TcpStream::connect(front_address).await.expect("connect");
        socks5_connect_on(&mut client, echo).await;
        clients.push(client);
    }

    for (index, client) in clients.iter_mut().enumerate() {
        let payload = format!("pooled-{index}");
        client.write_all(payload.as_bytes()).await.expect("write");
        let mut echoed = vec![0_u8; payload.len()];
        client.read_exact(&mut echoed).await.expect("read");
        assert_eq!(echoed, payload.as_bytes());
    }

    let metrics = proxy_instance.metrics();
    assert_eq!(metrics.connections_accepted, 1);
    assert!(metrics.h2_streams_accepted >= 4);

    front_instance.stop().await;
    proxy_instance.stop().await;
    echo_task.shutdown().await;
}
