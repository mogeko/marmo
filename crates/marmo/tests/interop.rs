//! Ignored reference-interop tests.
//!
//! These tests require local reference binaries and are `#[ignore]`d by
//! default. Run them explicitly with:
//!
//! ```sh
//! cargo test -p marmo --test interop -- --ignored --nocapture
//! ```
//!
//! Each module names the binary it needs; set the matching `MARMO_*_BIN`
//! variable to override the program name.

mod support;

#[path = "interop/curl.rs"]
mod curl;
#[path = "interop/hysteria2.rs"]
mod hysteria2;
#[path = "interop/shadowsocks.rs"]
mod shadowsocks;
#[path = "interop/trojan.rs"]
mod trojan;
#[path = "interop/trojan_gfw.rs"]
mod trojan_gfw;
#[path = "interop/tuic.rs"]
mod tuic;
#[path = "interop/v2ray.rs"]
mod v2ray;
#[path = "interop/vless.rs"]
mod vless;
#[path = "interop/vmess.rs"]
mod vmess;
