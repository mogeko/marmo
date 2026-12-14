#![no_main]

use libfuzzer_sys::fuzz_target;
use marmo_proto::sniff::{SniffPolicy, detect};

fuzz_target!(|data: &[u8]| {
    let (flags, input) = data.split_first().map_or((0, &[][..]), |(flag, rest)| (*flag, rest));
    let policy = SniffPolicy {
        tls: flags & 0x01 != 0,
        http: flags & 0x02 != 0,
        http2: flags & 0x04 != 0,
    };
    let _ = detect(input, policy);
});
