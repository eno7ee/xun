//! Binary discovery for the built `xun`.

#![allow(dead_code)]

/// Path of the `xun` binary built for this test run.
pub fn xray_rs_bin() -> &'static str {
    env!("CARGO_BIN_EXE_xun")
}
