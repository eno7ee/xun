//! Temp files the spawned processes read.

#![allow(dead_code)]

use std::path::PathBuf;

/// Write `content` to `<temp>/<scope>/<name>` and return the path.
/// Deliberately self-contained (no sibling-module dependency) so a binary
/// can include it alone; the scope dir matches [`super::tmpdir`] if that
/// module is also in scope.
pub fn temp_file_path(scope: &str, name: &str, content: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("xun-{scope}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create config dir");
    let path = dir.join(name);
    std::fs::write(&path, content).expect("write temp file");
    path
}
