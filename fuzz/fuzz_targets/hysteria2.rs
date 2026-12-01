#![no_main]

use libfuzzer_sys::fuzz_target;
use marmo_proto::hysteria2::{
    decode_tcp_request, decode_tcp_response, decode_udp_message, decode_varint,
};

fuzz_target!(|data: &[u8]| {
    let _ = decode_varint(data);
    let _ = decode_tcp_request(data);
    let _ = decode_tcp_response(data);
    let _ = decode_udp_message(data);
});
