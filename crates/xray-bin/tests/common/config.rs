//! Temp `<scope>/<name>.json` config files for spawned xray processes.

#![allow(dead_code)]

/// Write `content` to `<temp>/<scope>/<name>.json` and return its path.
///
/// `scope` keeps concurrently running test binaries from clobbering each
/// other's config files (cargo runs test binaries in parallel).
/// Deliberately self-contained (no sibling-module dependency) so a binary
/// can include it alone.
pub fn temp_config(scope: &str, name: &str, content: &str) -> String {
    let dir = std::env::temp_dir().join(format!("xun-{scope}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create config dir");
    let path = dir.join(format!("{name}.json"));
    std::fs::write(&path, content).expect("write temp file");
    path.to_string_lossy().into_owned()
}
