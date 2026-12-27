//! Per-binary temporary directories.

#![allow(dead_code)]

use std::path::PathBuf;

/// Directory holding one test binary's temporary files.
pub fn temp_scope_dir(scope: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("xun-{scope}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create config dir");
    dir
}
