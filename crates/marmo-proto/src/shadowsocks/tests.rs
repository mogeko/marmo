use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use marmo_net::Endpoint;

use super::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[test]
fn formats_methods() {
    assert_eq!(Method::Aes128Gcm.to_string(), "2022-blake3-aes-128-gcm");
    assert_eq!(Method::Aes256Gcm.to_string(), "2022-blake3-aes-256-gcm");
}

fn key(method: Method) -> Vec<u8> {
    (0..method.key_len()).map(|value| value as u8).collect()
}

#[test]
fn parses_methods_and_keys() {
    assert_eq!(
        Method::parse("2022-blake3-aes-128-gcm"),
        Some(Method::Aes128Gcm)
    );
    assert_eq!(
        Method::parse("2022-blake3-aes-256-gcm"),
        Some(Method::Aes256Gcm)
    );
    assert_eq!(Method::parse("aes-128-gcm"), None);

    let short = STANDARD.encode([1_u8; 16]);
    let key = Key::parse(Method::Aes128Gcm, &short).expect("key");
    assert_eq!(key.as_bytes().len(), 16);
    assert!(Key::parse(Method::Aes256Gcm, &short).is_err());
    assert!(Key::parse(Method::Aes128Gcm, "not base64!").is_err());
}

#[test]
fn subkeys_have_method_lengths() {
    let salt = [7_u8; 16];
    let subkey = derive_subkey(Method::Aes128Gcm, &[1_u8; 16], &salt);
    assert!(subkey[..16].iter().any(|byte| *byte != 0));
    let subkey = derive_subkey(Method::Aes256Gcm, &[1_u8; 32], &salt);
    assert!(subkey.iter().any(|byte| *byte != 0));
}

#[test]
fn seals_and_opens_both_methods() {
    for method in [Method::Aes128Gcm, Method::Aes256Gcm] {
        let key = key(method);
        let nonce = nonce_from_counter(3);
        let plaintext = b"marmo shadowsocks 2022";
        let mut ciphertext = [0_u8; 64];
        let length = seal(method, &key, nonce, plaintext, &mut ciphertext).expect("seal");
        let mut opened = [0_u8; 64];
        let opened_len =
            open(method, &key, nonce, &ciphertext[..length], &mut opened).expect("open");
        assert_eq!(&opened[..opened_len], plaintext);

        ciphertext[0] ^= 1;
        assert_eq!(
            open(method, &key, nonce, &ciphertext[..length], &mut opened),
            Err(SsError::AuthenticationFailed)
        );
    }
}

#[test]
fn addresses_round_trip() {
    let endpoints = [
        Endpoint::from_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 80),
        Endpoint::from_ip(IpAddr::V6(Ipv6Addr::LOCALHOST), 443),
        Endpoint::from_domain("example.com", 443).expect("domain"),
    ];
    for endpoint in endpoints {
        let mut buffer = [0_u8; 300];
        let length = encode_address(&endpoint, &mut buffer).expect("encode");
        let (decoded, next) = decode_address(&buffer[..length], 0).expect("decode");
        assert_eq!(decoded, endpoint);
        assert_eq!(next, length);
    }
}

#[test]
fn udp_packets_round_trip() {
    let method = Method::Aes128Gcm;
    let key = key(method);
    let destination = Endpoint::from_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 53);
    let session_id = *b"session1";
    let packet = UdpPacket {
        direction: Direction::ClientToServer,
        session_id,
        packet_id: 42,
        client_session_id: None,
        destination: &destination,
        payload: b"query",
        padding_len: 3,
        timestamp: 100,
    };
    let mut encoded = [0_u8; 256];
    let length = packet
        .encode(&Key::from_bytes(method, &key).expect("key"), &mut encoded)
        .expect("encode");
    let mut plaintext = [0_u8; 256];
    let decoded = decode_udp_packet(
        method,
        &key,
        &encoded[..length],
        Direction::ClientToServer,
        None,
        &mut plaintext,
    )
    .expect("decode");
    assert_eq!(decoded.destination, destination);
    assert_eq!(decoded.payload, b"query");
    assert_eq!(decoded.packet_id, 42);
    assert_eq!(decoded.timestamp, 100);

    let server = UdpPacket {
        direction: Direction::ServerToClient,
        session_id: *b"server01",
        packet_id: 43,
        client_session_id: Some(session_id),
        destination: &destination,
        payload: b"answer",
        padding_len: 0,
        timestamp: 101,
    };
    let length = server
        .encode(&Key::from_bytes(method, &key).expect("key"), &mut encoded)
        .expect("encode server");
    let decoded = decode_udp_packet(
        method,
        &key,
        &encoded[..length],
        Direction::ServerToClient,
        Some(session_id),
        &mut plaintext,
    )
    .expect("decode server");
    assert_eq!(decoded.client_session_id, Some(session_id));
    assert_eq!(decoded.payload, b"answer");
}

#[test]
fn udp_rejects_a_server_session_equal_to_the_client_session() {
    let method = Method::Aes128Gcm;
    let key = key(method);
    let destination = Endpoint::from_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 53);
    let session_id = *b"session1";
    let packet = UdpPacket {
        direction: Direction::ServerToClient,
        session_id,
        packet_id: 1,
        client_session_id: Some(session_id),
        destination: &destination,
        payload: b"x",
        padding_len: 0,
        timestamp: 100,
    };
    let mut encoded = [0_u8; 256];
    assert_eq!(
        packet.encode(&Key::from_bytes(method, &key).expect("key"), &mut encoded),
        Err(SsError::ProtocolViolation)
    );
}

#[test]
fn udp_packets_reject_tampering() {
    let method = Method::Aes128Gcm;
    let key = key(method);
    let destination = Endpoint::from_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 53);
    let packet = UdpPacket {
        direction: Direction::ClientToServer,
        session_id: *b"session1",
        packet_id: 1,
        client_session_id: None,
        destination: &destination,
        payload: b"x",
        padding_len: 0,
        timestamp: 1,
    };
    let mut encoded = [0_u8; 256];
    let length = packet
        .encode(&Key::from_bytes(method, &key).expect("key"), &mut encoded)
        .expect("encode");
    encoded[length - 1] ^= 1;
    let mut plaintext = [0_u8; 256];
    assert_eq!(
        decode_udp_packet(
            method,
            &key,
            &encoded[..length],
            Direction::ClientToServer,
            None,
            &mut plaintext,
        ),
        Err(SsError::AuthenticationFailed)
    );
}

#[test]
fn debug_redacts_shadowsocks_keys_and_payloads() {
    let target = Endpoint::from_domain("example.com", 443).expect("domain");
    let fixed = ClientRequestFixed {
        salt: [1; 32],
        salt_len: 16,
        recv_key: [0x41; 32],
        variable_len: 8,
    };
    let text = format!("{fixed:?}");
    assert!(text.contains("<redacted>"));
    assert!(!text.contains("recv_key: ["));

    let request = ClientRequest {
        salt: [1; 32],
        salt_len: 16,
        recv_key: [0x41; 32],
        target,
        initial_payload: b"secret-payload",
        consumed: 32,
    };
    let text = format!("{request:?}");
    assert!(text.contains("<redacted>"));
    assert!(!text.contains("secret-payload"));

    let fixed = ServerResponseFixed {
        salt: [1; 32],
        salt_len: 16,
        send_key: [0x42; 32],
        first_len: 4,
    };
    let text = format!("{fixed:?}");
    assert!(text.contains("<redacted>"));
    assert!(!text.contains("send_key: ["));

    let response = ServerResponse {
        salt: [1; 32],
        salt_len: 16,
        send_key: [0x42; 32],
        first_payload: b"secret-response",
        consumed: 32,
    };
    let text = format!("{response:?}");
    assert!(text.contains("<redacted>"));
    assert!(!text.contains("secret-response"));
}

#[test]
fn timestamps_and_windows() {
    assert!(validate_timestamp(100, 130));
    assert!(!validate_timestamp(100, 131));

    let mut window = Window::default();
    assert!(window.accept(10));
    assert!(window.accept(11));
    assert!(!window.accept(11));
    assert!(window.accept(9));
    assert!(!window.accept(9));
    assert!(window.accept(100));
    assert!(!window.accept(20));
}
#[test]
fn tcp_requests_round_trip() {
    for method in [Method::Aes128Gcm, Method::Aes256Gcm] {
        let psk = key(method);
        let salt = vec![9_u8; method.salt_len()];
        let target = Endpoint::from_domain("example.com", 443).expect("domain");
        let mut encoded = [0_u8; 1024];
        let length = Key::from_bytes(method, &psk)
            .expect("key")
            .encode_client_request(
                ClientRequestParams {
                    salt: &salt,
                    target: &target,
                    timestamp: 1_000,
                    padding: b"pad",
                    initial_payload: b"hello",
                },
                &mut encoded,
            )
            .expect("encode");
        let mut plaintext = [0_u8; 1024];
        let request =
            decode_client_request(method, &psk, &encoded[..length], &mut plaintext, 1_000)
                .expect("decode");
        assert_eq!(request.target, target);
        assert_eq!(request.initial_payload, b"hello");
        assert_eq!(request.consumed, length);
        assert_eq!(&request.salt[..method.salt_len()], &salt[..]);
        drop(request);

        encoded[length - 1] ^= 1;
        assert_eq!(
            decode_client_request(method, &psk, &encoded[..length], &mut plaintext, 1_000,),
            Err(SsError::AuthenticationFailed)
        );
    }
}

#[test]
fn tcp_request_headers_decode_in_two_steps() {
    let method = Method::Aes256Gcm;
    let psk = key(method);
    let salt = [7_u8; 32];
    let target = Endpoint::from_domain("two-step.example", 80).expect("domain");
    let mut encoded = [0_u8; 1024];
    let length = Key::from_bytes(method, &psk)
        .expect("key")
        .encode_client_request(
            ClientRequestParams {
                salt: &salt,
                target: &target,
                timestamp: 1_000,
                padding: b"pad",
                initial_payload: b"payload",
            },
            &mut encoded,
        )
        .expect("encode");

    let fixed_len = salt.len() + 11 + TAG_LENGTH;
    let fixed = decode_client_fixed(method, &psk, &encoded[..fixed_len], 1_000).expect("fixed");
    assert_eq!(fixed.variable_len, length - fixed_len - TAG_LENGTH);
    assert_eq!(&fixed.salt[..32], &salt[..]);

    let mut plaintext = [0_u8; 1024];
    let (decoded_target, payload) =
        decode_client_variable(method, &fixed, &encoded[fixed_len..length], &mut plaintext)
            .expect("variable");
    assert_eq!(decoded_target, target);
    assert_eq!(payload, b"payload");

    let response_salt = [3_u8; 32];
    let mut response = [0_u8; 512];
    let response_len = Key::from_bytes(method, &psk)
        .expect("key")
        .encode_server_response(
            ServerResponseParams {
                request_salt: &salt,
                salt: &response_salt,
                timestamp: 1_000,
                first_payload: b"first",
            },
            &mut response,
        )
        .expect("encode response");
    let response_fixed_len = salt.len() + 11 + 32 + TAG_LENGTH;
    let fixed = decode_server_fixed(method, &psk, &salt, &response[..response_fixed_len], 1_000)
        .expect("response fixed");
    assert_eq!(fixed.first_len, 5);
    let mut plaintext = [0_u8; 64];
    let first = decode_server_variable(
        method,
        &fixed,
        &response[response_fixed_len..response_len],
        &mut plaintext,
    )
    .expect("response variable");
    assert_eq!(first, b"first");
}

#[test]
fn tcp_requests_reject_stale_timestamps() {
    let method = Method::Aes128Gcm;
    let psk = key(method);
    let salt = [8_u8; 16];
    let target = Endpoint::from_ip(IpAddr::V4(Ipv4Addr::LOCALHOST), 80);
    let mut encoded = [0_u8; 512];
    let length = Key::from_bytes(method, &psk)
        .expect("key")
        .encode_client_request(
            ClientRequestParams {
                salt: &salt,
                target: &target,
                timestamp: 1_000,
                padding: b"x",
                initial_payload: b"",
            },
            &mut encoded,
        )
        .expect("encode");
    let mut plaintext = [0_u8; 512];
    assert_eq!(
        decode_client_request(method, &psk, &encoded[..length], &mut plaintext, 1_031,),
        Err(SsError::ProtocolViolation)
    );
}

#[test]
fn tcp_responses_round_trip() {
    let method = Method::Aes128Gcm;
    let psk = key(method);
    let request_salt = [1_u8; 16];
    let salt = [2_u8; 16];
    let mut encoded = [0_u8; 512];
    let length = Key::from_bytes(method, &psk)
        .expect("key")
        .encode_server_response(
            ServerResponseParams {
                request_salt: &request_salt,
                salt: &salt,
                timestamp: 1_000,
                first_payload: b"first",
            },
            &mut encoded,
        )
        .expect("encode");
    let mut plaintext = [0_u8; 512];
    let response = decode_server_response(
        method,
        &psk,
        &request_salt,
        &encoded[..length],
        &mut plaintext,
        1_000,
    )
    .expect("decode");
    assert_eq!(response.first_payload, b"first");
    assert_eq!(response.consumed, length);
    drop(response);

    assert_eq!(
        decode_server_response(
            method,
            &psk,
            &[3_u8; 16],
            &encoded[..length],
            &mut plaintext,
            1_000,
        ),
        Err(SsError::ProtocolViolation)
    );
}

#[test]
fn tcp_response_salt_must_differ_from_the_request_salt() {
    let method = Method::Aes128Gcm;
    let psk = key(method);
    let salt = [4_u8; 16];
    let mut encoded = [0_u8; 512];
    assert_eq!(
        Key::from_bytes(method, &psk)
            .expect("key")
            .encode_server_response(
                ServerResponseParams {
                    request_salt: &salt,
                    salt: &salt,
                    timestamp: 1_000,
                    first_payload: b"first"
                },
                &mut encoded
            ),
        Err(SsError::ProtocolViolation)
    );
}

#[test]
fn tcp_chunks_round_trip() {
    let method = Method::Aes128Gcm;
    let psk = key(method);
    let mut send_counter = 2;
    let mut sealed = [0_u8; 256];
    let length = seal_chunk(method, &psk, &mut send_counter, b"data", &mut sealed).expect("seal");
    assert_eq!(send_counter, 4);

    let mut recv_counter = 2;
    let mut plaintext = [0_u8; 64];
    let (length_plain, consumed) = open_chunk(
        method,
        &psk,
        &mut recv_counter,
        &sealed[..length],
        &mut plaintext,
    )
    .expect("open");
    assert_eq!(length_plain, 4);
    assert_eq!(consumed, length);
    assert_eq!(&plaintext[..length_plain], b"data");
    assert_eq!(recv_counter, 4);

    sealed[length - 1] ^= 1;
    let mut recv_counter = 2;
    assert_eq!(
        open_chunk(
            method,
            &psk,
            &mut recv_counter,
            &sealed[..length],
            &mut plaintext,
        ),
        Err(SsError::AuthenticationFailed)
    );

    let mut counter = 0;
    assert_eq!(
        seal_chunk(method, &psk, &mut counter, b"", &mut sealed),
        Err(SsError::ProtocolViolation)
    );
}
