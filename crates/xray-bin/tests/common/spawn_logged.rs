//! Spawn a child with its output appended to a log file.

#![allow(dead_code)]

use std::path::Path;
use std::process::Command;

use super::guard::ProcessGuard;
use super::tmpdir::temp_scope_dir;

/// Spawn `command` with both streams appended to `log`.
///
/// Used where the child's output is needed to triage a failure; the file
/// also keeps the pipes from filling up and stalling the child.
pub fn logged(mut command: Command, log: impl AsRef<Path>) -> ProcessGuard {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log.as_ref())
        .expect("open process log");
    let stderr = file.try_clone().expect("clone log file");
    command.stdout(file).stderr(stderr);
    ProcessGuard::from_child(command.spawn().expect("spawn process"))
}

/// Spawn `bin args` with both streams appended to `<scope dir>/<tag>.log`.
pub fn spawn_tagged(scope: &str, tag: &str, bin: &str, args: &[&str]) -> ProcessGuard {
    let log = temp_scope_dir(scope).join(format!("{tag}.log"));
    let mut command = Command::new(bin);
    command.args(args);
    logged(command, log)
}

/// Spawn `bin args` with both streams appended to `<scope dir>/<pid>.log`
/// (one log per test-binary run rather than per process tag).
pub fn spawn_pid_named(scope: &str, bin: &str, args: &[&str]) -> ProcessGuard {
    let log = temp_scope_dir(scope).join(format!("{}.log", std::process::id()));
    let mut command = Command::new(bin);
    command.args(args);
    logged(command, log)
}
