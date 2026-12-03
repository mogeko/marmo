#![no_main]

use libfuzzer_sys::fuzz_target;
use marmo_net::Endpoint;
use marmo_proto::vless::Uuid;
use marmo_proto::vmess::{
    COMMAND_MUX, COMMAND_TCP, COMMAND_UDP, ChunkDecoder, ChunkEncoder, ChunkProgress, CmdKey,
    OPTION_MASKING, OPTION_PADDING, OPTION_STREAM, REQUEST_HEADER_MAX, RequestProgress,
    RequestSecrets, RequestSpec, Security, encode_request, encode_response, request_progress,
    response_progress,
};

const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const NOW: u64 = 1_700_000_000;
const OPTION: u8 = OPTION_STREAM | OPTION_MASKING | OPTION_PADDING;
const MAX_INPUT: usize = 4096;

fn security(selector: u8) -> Security {
    if selector & 1 == 0 {
        Security::Aes128Gcm
    } else {
        Security::ChaCha20Poly1305
    }
}

fn command(selector: u8) -> u8 {
    match selector % 3 {
        0 => COMMAND_TCP,
        1 => COMMAND_UDP,
        _ => COMMAND_MUX,
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let security = security(data[0]);
    let input = &data[1..data.len().min(MAX_INPUT + 1)];
    let padding = &input[..input.len().min(15)];
    let target = Endpoint::from_ip("127.0.0.1".parse().expect("static ip"), 443);
    let uuid = Uuid::parse(UUID).expect("static uuid");
    let cmd_key = CmdKey::derive(&uuid);
    let body_key = [0x11_u8; 16];
    let body_iv = [0x22_u8; 16];
    let secrets = RequestSecrets {
        body_iv,
        body_key,
        response_auth: 0x5a,
        auth_rand: [0x33; 4],
        connection_nonce: [0x44; 8],
    };
    let spec = RequestSpec {
        target: &target,
        command: command(data[0]),
        security,
        timestamp: NOW,
        padding,
        secrets: &secrets,
    };

    let mut header = [0_u8; REQUEST_HEADER_MAX];
    let Ok(header_len) = encode_request(&cmd_key, &spec, &mut header) else {
        return;
    };
    let RequestProgress::Complete(request) = request_progress(&header[..header_len], &cmd_key, NOW)
    else {
        return;
    };

    let mut encoder = ChunkEncoder::new(security, &body_key, &body_iv, OPTION, [0x5a; 64]);
    let mut chunk = Vec::new();
    if let Ok(()) = encoder.encode(input, &mut chunk) {
        let mut decoder = ChunkDecoder::new(security, &body_key, &body_iv, OPTION);
        if let Ok(ChunkProgress::Complete { .. }) = decoder.progress(&chunk) {
            // Authenticated chunk body reached the post-auth parser.
        }
    }

    let mut response = [0_u8; 256];
    if let Ok(response_len) = encode_response(&request, &mut response) {
        let _ = response_progress(&response[..response_len], &request);
    }
});
