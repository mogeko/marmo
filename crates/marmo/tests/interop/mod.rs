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

#[path = "../support/mod.rs"]
mod support;

mod curl;
mod hysteria2;
mod shadowsocks;
mod trojan;
mod trojan_gfw;
mod tuic;
mod v2ray;
mod vless;
mod vmess;
