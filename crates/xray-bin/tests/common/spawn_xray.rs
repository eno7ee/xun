//! Spawn the two proxy implementations under test with drained output pipes.

#![allow(dead_code)]

use std::process::{Command, Stdio};

use super::guard::ProcessGuard;
use super::spawn::drained;
use super::xray_core_bin::xray_core_bin;
use super::xray_rs_bin::xray_rs_bin;

/// Spawn `xun -c <config> run`.
pub fn spawn_xray_rs(config_path: &str) -> ProcessGuard {
    let mut c = Command::new(xray_rs_bin());
    c.args(["-c", config_path, "run"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    drained(c)
}

/// Spawn `xray-core run -c <config>`.
pub fn spawn_xray_core(config_path: &str) -> ProcessGuard {
    let mut c = Command::new(xray_core_bin());
    c.args(["run", "-c", config_path])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    drained(c)
}
