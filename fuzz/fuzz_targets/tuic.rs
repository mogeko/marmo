#![no_main]

use libfuzzer_sys::fuzz_target;
use marmo_proto::tuic::{
    decode_address, decode_authenticate, decode_command, decode_connect, decode_dissociate,
    decode_packet,
};

fuzz_target!(|data: &[u8]| {
    let _ = decode_command(data);
    let _ = decode_authenticate(data);
    let _ = decode_connect(data);
    let _ = decode_packet(data);
    let _ = decode_dissociate(data);
    let _ = decode_address(data, 0);
});
