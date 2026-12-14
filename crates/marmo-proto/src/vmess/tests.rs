use crate::vless::Uuid;

use marmo_net::Endpoint;

use super::auth::{LABEL_AUTH_ID, crc32_ieee};
use super::kdf::{LABEL_LENGTH_KEY, LABEL_RESPONSE_KEY, kdf};
use super::request::fnv1a;
use super::*;

const UUID_TEXT: &str = "00112233-4455-6677-8899-aabbccddeeff";

fn cmd_key() -> CmdKey {
    CmdKey::derive(&Uuid::parse(UUID_TEXT).expect("uuid"))
}

fn secrets() -> RequestSecrets {
    RequestSecrets {
        body_iv: [0x11; 16],
        body_key: [0x22; 16],
        response_auth: 0x5a,
        auth_rand: [0x33; 4],
        connection_nonce: [0x44; 8],
    }
}

fn request(command: u8, security: Security) -> Request {
    let target = Endpoint::from_domain("example.com", 443).expect("target");
    let mut header = [0_u8; REQUEST_HEADER_MAX];
    let length = encode_request(
        &cmd_key(),
        &RequestSpec {
            target: &target,
            command,
            security,
            timestamp: 1_700_000_000,
            padding: &[0xaa, 0xbb],
            secrets: &secrets(),
        },
        &mut header,
    )
    .expect("encode");
    let RequestProgress::Complete(request) =
        request_progress(&header[..length], &cmd_key(), 1_700_000_000)
    else {
        panic!("expected a complete request");
    };
    assert_eq!(request.consumed, length);
    request
}

#[test]
fn round_trips_requests() {
    for security in [Security::Aes128Gcm, Security::ChaCha20Poly1305] {
        for command in [COMMAND_TCP, COMMAND_UDP] {
            let request = request(command, security);
            assert_eq!(request.command, command);
            assert_eq!(request.security, security);
            assert_eq!(request.target.domain(), Some("example.com"));
            assert_eq!(request.target.port(), 443);
            assert_eq!(request.response_auth, 0x5a);
        }
    }
    let mux = request(COMMAND_MUX, Security::Aes128Gcm);
    assert_eq!(mux.target.domain(), Some(MUX_DOMAIN));
    assert!(is_mux_target(&mux.target));
}

#[test]
fn rejects_bad_timestamps_and_tampering() {
    let target = Endpoint::from_domain("example.com", 80).expect("target");
    let mut header = [0_u8; REQUEST_HEADER_MAX];
    let length = encode_request(
        &cmd_key(),
        &RequestSpec {
            target: &target,
            command: COMMAND_TCP,
            security: Security::Aes128Gcm,
            timestamp: 1_700_000_000,
            padding: &[],
            secrets: &secrets(),
        },
        &mut header,
    )
    .expect("encode");
    assert!(matches!(
        request_progress(
            &header[..length],
            &cmd_key(),
            1_700_000_000 + TIMESTAMP_WINDOW_S + 1
        ),
        RequestProgress::Unauthorized
    ));
    let mut tampered = header;
    tampered[length - 1] ^= 1;
    assert!(matches!(
        request_progress(&tampered[..length], &cmd_key(), 1_700_000_000),
        RequestProgress::Invalid
    ));
    for split in 0..length {
        assert!(matches!(
            request_progress(&header[..split], &cmd_key(), 1_700_000_000),
            RequestProgress::NeedMore | RequestProgress::Unauthorized
        ));
    }
}

#[test]
fn response_round_trips() {
    let request = request(COMMAND_TCP, Security::Aes128Gcm);
    let mut response = [0_u8; 128];
    let length = encode_response(&request, &mut response).expect("encode");
    assert_eq!(
        response_progress(&response[..length], &request),
        ResponseProgress::Complete { consumed: length }
    );
    let mut wrong = response;
    wrong[length - 1] ^= 1;
    assert_eq!(
        response_progress(&wrong[..length], &request),
        ResponseProgress::Invalid
    );
}

#[test]
fn chunk_round_trips_and_rejects_tampering() {
    let key = [0x22_u8; 16];
    let iv = [0x11_u8; 16];
    let option = OPTION_STREAM | OPTION_MASKING | OPTION_PADDING;
    for security in [Security::Aes128Gcm, Security::ChaCha20Poly1305] {
        let mut encoder = ChunkEncoder::new(security, &key, &iv, option, [0x7f; 64]);
        let mut decoder = ChunkDecoder::new(security, &key, &iv, option);
        let mut wire = Vec::new();
        for payload in [b"first".as_slice(), b"second chunk".as_slice()] {
            encoder.encode(payload, &mut wire).expect("encode");
            let ChunkProgress::Complete { consumed, data } =
                decoder.progress(&wire).expect("decode")
            else {
                panic!("expected a chunk");
            };
            assert_eq!(data, payload);
            assert_eq!(consumed, wire.len());
        }

        encoder.encode(b"tamper", &mut wire).expect("encode");
        wire[2] ^= 1;
        assert!(decoder.progress(&wire).is_err());
    }
}

#[test]
fn empty_chunk_still_verifies_the_tag() {
    let key = [0x22_u8; 16];
    let iv = [0x11_u8; 16];
    let option = OPTION_STREAM;
    let mut encoder = ChunkEncoder::new(Security::Aes128Gcm, &key, &iv, option, [0; 64]);
    let mut decoder = ChunkDecoder::new(Security::Aes128Gcm, &key, &iv, option);
    let mut wire = Vec::new();
    encoder.encode(&[], &mut wire).expect("encode");
    let mut valid = ChunkDecoder::new(Security::Aes128Gcm, &key, &iv, option);
    let ChunkProgress::Complete { data, .. } = valid.progress(&wire).expect("empty chunk") else {
        panic!("expected an empty chunk");
    };
    assert!(data.is_empty());
    wire[2] ^= 1;
    assert!(decoder.progress(&wire).is_err());
}

#[test]
fn chunk_handles_every_split() {
    let key = [0x22_u8; 16];
    let iv = [0x11_u8; 16];
    let option = OPTION_STREAM | OPTION_MASKING | OPTION_PADDING;
    let mut encoder = ChunkEncoder::new(Security::Aes128Gcm, &key, &iv, option, [0; 64]);
    let mut wire = Vec::new();
    encoder.encode(&[0x55; 1000], &mut wire).expect("encode");
    let mut decoder = ChunkDecoder::new(Security::Aes128Gcm, &key, &iv, option);
    for split in 0..wire.len() {
        let empty: &[u8] = &[];
        let _ = decoder.progress(empty);
        match decoder.progress(&wire[..split]) {
            Ok(ChunkProgress::NeedMore { needed }) => assert!(needed > split || split == 0),
            other => panic!("unexpected result at split {split}: {other:?}"),
        }
    }
    let ChunkProgress::Complete { data, .. } = decoder.progress(&wire).expect("decode") else {
        panic!("expected a chunk");
    };
    assert_eq!(data, vec![0x55; 1000]);
}

#[test]
fn checksum_vectors() {
    assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    assert_eq!(fnv1a(b""), 0x811C_9DC5);
}

#[test]
fn kdf_matches_the_spec_vectors() {
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    let key = CmdKey::derive(&Uuid::parse(UUID_TEXT).expect("uuid"));
    assert_eq!(
        hex(&kdf(key.as_bytes(), &[LABEL_AUTH_ID])),
        "870e934a0d8e955ec8df4c2ee2390b5d4e44e24acacff61a7c9b53425d5a8974"
    );
    assert_eq!(
        hex(&kdf(
            key.as_bytes(),
            &[LABEL_LENGTH_KEY, &[0x11; 16], &[0x22; 8]],
        )),
        "9af7a347279d6b2986737eee8d5957c38b6a2a07b4ae360f4c5375142164d5cf"
    );
    assert_eq!(
        hex(&kdf(&[0x33; 16], &[LABEL_RESPONSE_KEY])),
        "c92ac826ca67227abb0908a6ca97c4b4497584a578a57d3291d0055aebfe7a2b"
    );
}
