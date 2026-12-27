//! Process lifetime: kill and reap a spawned child on drop.
//!
//! Deliberately minimal: the constructors live in [`super::spawn`] and
//! [`super::spawn_logged`] so each test binary compiles only the spawn
//! style it uses, and single-consumer helpers (exit polling, pid sampling)
//! live as inherent impls in their only consumer. The `#![allow(dead_code)]`
//! below is the shared-scaffolding convention every `common/` module carries
//! (see README), not a signal about this module's usage.

#![allow(dead_code)]

use std::process::Child;

/// Kills and reaps a child process when dropped.
pub struct ProcessGuard {
    /// The spawned child; visible to the test binary so single-consumer
    /// extensions (e.g. exit polling in `vision_interop`) can reach it.
    pub(crate) child: Child,
}

impl ProcessGuard {
    /// Take ownership of an already-spawned `child`.
    pub(crate) fn from_child(child: Child) -> Self {
        Self { child }
    }
}

impl Drop for ProcessGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
