#![no_main]

use libfuzzer_sys::fuzz_target;
use marmo_proto::shadowsocks::{
    Method, TAG_LENGTH, decode_client_request, decode_server_response, derive_subkey,
    nonce_from_counter, open_chunk, seal, seal_chunk,
};

const PSK: [u8; 32] = [0x11; 32];
const NOW: u64 = 1_700_000_000;
const MAX_INPUT: usize = 4096;

fn method(selector: u8) -> Method {
    if selector & 1 == 0 {
        Method::Aes128Gcm
    } else {
        Method::Aes256Gcm
    }
}

fn seal_frame(
    method: Method, salt: &[u8], fixed: &[u8], variable: &[u8], out: &mut [u8],
) -> Option<usize> {
    if out.len() < salt.len() + fixed.len() + TAG_LENGTH + variable.len() + TAG_LENGTH {
        return None;
    }
    let subkey = derive_subkey(method, &PSK, salt);
    let key = &subkey[..method.key_len()];
    out[..salt.len()].copy_from_slice(salt);
    let mut position = salt.len();
    position += seal(
        method,
        key,
        nonce_from_counter(0),
        fixed,
        &mut out[position..],
    )
    .ok()?;
    position += seal(
        method,
        key,
        nonce_from_counter(1),
        variable,
        &mut out[position..],
    )
    .ok()?;
    Some(position)
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let method = method(data[0]);
    let input = &data[1..data.len().min(MAX_INPUT + 1)];
    let salt = [0x22_u8; 32];
    let salt = &salt[..method.salt_len()];

    // Construct an authenticated client request whose variable header is
    // arbitrary: this reaches address, padding, and payload parsing.
    let mut fixed = [0_u8; 11];
    fixed[0] = 0;
    fixed[1..9].copy_from_slice(&NOW.to_be_bytes());
    fixed[9..11].copy_from_slice(&(input.len() as u16).to_be_bytes());
    let mut wire = [0_u8; MAX_INPUT + 128];
    if let Some(length) = seal_frame(method, salt, &fixed, input, &mut wire) {
        let mut plaintext = [0_u8; 65_535];
        let _ = decode_client_request(method, &PSK, &wire[..length], &mut plaintext, NOW);
    }

    // Construct an authenticated server response with an arbitrary first
    // payload.
    let request_salt = [0x33_u8; 32];
    let request_salt = &request_salt[..method.salt_len()];
    let response_salt = [0x44_u8; 32];
    let response_salt = &response_salt[..method.salt_len()];
    let mut response_fixed = [0_u8; 43];
    let response_fixed_len = 11 + request_salt.len();
    response_fixed[0] = 1;
    response_fixed[1..9].copy_from_slice(&NOW.to_be_bytes());
    response_fixed[9..9 + request_salt.len()].copy_from_slice(request_salt);
    let first_len = input.len().max(1);
    response_fixed[9 + request_salt.len()..response_fixed_len]
        .copy_from_slice(&(first_len as u16).to_be_bytes());
    let first_payload = if input.is_empty() { &b"x"[..] } else { input };
    if let Some(length) = seal_frame(
        method,
        response_salt,
        &response_fixed[..response_fixed_len],
        first_payload,
        &mut wire,
    ) {
        let mut plaintext = [0_u8; 65_535];
        let _ = decode_server_response(
            method,
            &PSK,
            request_salt,
            &wire[..length],
            &mut plaintext,
            NOW,
        );
    }

    // Authenticated chunks: arbitrary plaintext, valid length and tag.
    if !input.is_empty() {
        let mut seal_counter = 2_u64;
        let mut chunk = [0_u8; MAX_INPUT + 1 + 2 * TAG_LENGTH + 2];
        if let Ok(length) = seal_chunk(method, &PSK, &mut seal_counter, input, &mut chunk) {
            let mut open_counter = 2_u64;
            let mut plaintext = [0_u8; 65_535];
            let _ = open_chunk(
                method,
                &PSK,
                &mut open_counter,
                &chunk[..length],
                &mut plaintext,
            );
        }
    }
});
