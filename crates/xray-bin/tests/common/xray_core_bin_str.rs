//! Owned-string convenience over [`super::xray_core_bin`].

#![allow(dead_code)]

use super::xray_core_bin::xray_core_bin;

/// [`xray_core_bin`] as an owned string, for helpers that take `&str`.
pub fn xray_core_bin_str() -> String {
    xray_core_bin().to_string_lossy().into_owned()
}
