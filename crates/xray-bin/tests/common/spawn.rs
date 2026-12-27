//! Spawn a child with both output pipes drained in background threads.

#![allow(dead_code)]

use std::process::Command;

use super::guard::ProcessGuard;

/// Spawn `command`, draining stdout/stderr in background threads.
///
/// An undrained pipe fills up (64 KiB) and blocks the server
/// mid-handshake, which shows up as an unrelated timeout in the test.
pub fn drained(mut command: Command) -> ProcessGuard {
    let mut child = command.spawn().expect("spawn process");
    drain(child.stdout.take());
    drain(child.stderr.take());
    ProcessGuard::from_child(child)
}

fn drain<R: std::io::Read + Send + 'static>(pipe: Option<R>) {
    if let Some(mut pipe) = pipe {
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut pipe, &mut std::io::sink());
        });
    }
}
