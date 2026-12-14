#![no_main]

use libfuzzer_sys::fuzz_target;
use marmo_net::Endpoint;
use marmo_proto::shadowsocks::{
    Direction, Key, Method, NONCE_LENGTH, UdpPacket, decode_udp_packet, derive_subkey, seal,
};

const PSK: [u8; 32] = [0x22; 32];
const NOW: u64 = 1_700_000_000;
const MAX_INPUT: usize = 4096;

fn method(selector: u8) -> Method {
    if selector & 1 == 0 {
        Method::Aes128Gcm
    } else {
        Method::Aes256Gcm
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let method = method(data[0]);
    let input = &data[1..data.len().min(MAX_INPUT + 1)];
    let session_id = *b"fuzz-udp";
    let packet_id = 1_u64;
    let destination = Endpoint::from_ip("127.0.0.1".parse().expect("static ip"), 53);

    // Obtain a valid separate header from the public encoder, then replace the
    // authenticated body with arbitrary bytes.
    let dummy = UdpPacket {
        direction: Direction::ClientToServer,
        session_id,
        packet_id,
        client_session_id: None,
        destination: &destination,
        payload: b"x",
        padding_len: 0,
        timestamp: NOW,
    };
    let mut dummy_wire = [0_u8; 256];
    let Ok(dummy_len) = dummy.encode(&Key::from_bytes(method, &PSK[..method.key_len()]).expect("key"), &mut dummy_wire) else {
        return;
    };

    let mut separate_plain = [0_u8; 16];
    separate_plain[..8].copy_from_slice(&session_id);
    separate_plain[8..].copy_from_slice(&packet_id.to_be_bytes());
    let subkey = derive_subkey(method, &PSK, &session_id);
    let key = &subkey[..method.key_len()];
    let mut nonce = [0_u8; NONCE_LENGTH];
    nonce.copy_from_slice(&separate_plain[4..]);

    let mut body = [0_u8; MAX_INPUT + 11];
    body[0] = 0;
    body[1..9].copy_from_slice(&NOW.to_be_bytes());
    body[9..11].copy_from_slice(&0_u16.to_be_bytes());
    body[11..11 + input.len()].copy_from_slice(input);
    let body_len = 11 + input.len();

    let mut wire = vec![0_u8; dummy_len + body_len + 32];
    wire[..16].copy_from_slice(&dummy_wire[..16]);
    let Ok(sealed) = seal(method, key, nonce, &body[..body_len], &mut wire[16..]) else {
        return;
    };

    let mut plaintext = [0_u8; 65_535];
    let _ = decode_udp_packet(
        method,
        &PSK,
        &wire[..16 + sealed],
        Direction::ClientToServer,
        None,
        &mut plaintext,
    );
});
