//! Shared fixtures for the `xray-bin` integration tests.
//!
//! Declaring the modules once here lets each test file say `mod common;`
//! instead of repeating the submodule list. This is the `tests/common/mod.rs`
//! layout Cargo recommends for shared test code.

pub mod cert;
pub mod config;
pub mod dns;
pub mod guard;
pub mod inbound;
pub mod net;
pub mod pattern;
pub mod proc;
pub mod reality;
pub mod socks;
pub mod spawn;
pub mod spawn_logged;
pub mod spawn_xray;
pub mod tls;
pub mod tmpdir;
pub mod tmpfile;
pub mod vless;
pub mod xray_core_bin;
pub mod xray_core_bin_str;
pub mod xray_rs_bin;
