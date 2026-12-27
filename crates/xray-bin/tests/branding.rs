use std::process::Command;

#[path = "common/config.rs"]
mod config;
#[path = "common/xray_rs_bin.rs"]
mod xray_rs_bin;

use xray_rs_bin::xray_rs_bin;

#[test]
fn standalone_binary_includes_the_mit_license() {
    let output = Command::new(xray_rs_bin())
        .arg("--license")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(env!("CARGO_PKG_LICENSE"), "MIT");
    assert_eq!(output.stdout, include_bytes!("../../../LICENSE").as_slice());
}

#[test]
fn xun_version_and_help_identify_the_executable() {
    let version = Command::new(xray_rs_bin())
        .arg("--version")
        .output()
        .unwrap();
    assert!(version.status.success());
    assert_eq!(
        version.stdout,
        concat!("xun ", env!("CARGO_PKG_VERSION"), "\n").as_bytes()
    );

    let help = Command::new(xray_rs_bin()).arg("--help").output().unwrap();
    assert!(help.status.success());
    let text = String::from_utf8(help.stdout).unwrap();
    let usage = format!("Usage: xun{} ", std::env::consts::EXE_SUFFIX);
    assert!(text.contains("XUN") && text.contains(&usage), "{text}");
}

#[test]
fn geo_asset_directory_prefers_config_then_xun_then_legacy() {
    for (explicit, current, expected) in [
        (Some("explicit"), true, "explicit"),
        (None, true, "current"),
        (None, false, "legacy"),
    ] {
        let cfg = serde_json::json!({
            "inbounds": [{"protocol": "socks", "port": 1080}],
            "outbounds": [{"protocol": "freedom", "tag": "direct"}],
            "routing": {
                "geoAssetDir": explicit,
                "rules": [{"type": "field", "ip": ["geoip:cn"], "outboundTag": "direct"}]
            }
        });
        let path = config::temp_config("branding", expected, &cfg.to_string());
        let mut cmd = Command::new(xray_rs_bin());
        cmd.env("XRAY_LOCATION_ASSET", "legacy")
            .env_remove("XUN_LOCATION_ASSET");
        if current {
            cmd.env("XUN_LOCATION_ASSET", "current");
        }
        let output = cmd
            .args(["-c", &path, "explain", "--to", "192.0.2.1:80"])
            .output()
            .unwrap();
        assert!(!output.status.success());
        let error = String::from_utf8(output.stderr).unwrap();
        let missing = std::path::Path::new(expected).join("geoip.dat");
        assert!(error.contains(missing.to_str().unwrap()), "{error}");
    }
}
