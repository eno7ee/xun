//! Reference-binary discovery.

#![allow(dead_code)]

use std::path::PathBuf;

/// Path of the reference `xray-core` binary.
///
/// `XRAY_CORE_BIN` overrides the project-local copy (which is gitignored).
pub fn xray_core_bin() -> PathBuf {
    if let Some(path) = std::env::var_os("XRAY_CORE_BIN") {
        return PathBuf::from(path);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../xray-core-bin/xray")
}
