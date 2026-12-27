//! Server-side inbound fixtures shared by the `xray-bin` integration tests.

#![allow(dead_code)]

use serde_json::Value;

/// A VLESS+REALITY inbound object in the shape both XUN and xray-core
/// accept. `max_time_diff` adds the millisecond timestamp window; `None`
/// leaves the stock default.
pub fn reality_inbound(
    port: u16,
    target: &str,
    uuid: &str,
    server_name: &str,
    private_key: &str,
    short_id: &str,
    max_time_diff: Option<u32>,
) -> Value {
    let mut reality = serde_json::json!({
        "target": target,
        "serverNames": [server_name],
        "privateKey": private_key,
        "shortIds": [short_id],
    });
    if let Some(max_time_diff) = max_time_diff {
        reality["maxTimeDiff"] = max_time_diff.into();
    }
    serde_json::json!({
        "listen": "127.0.0.1",
        "port": port,
        "protocol": "vless",
        "settings": {
            "clients": [{"id": uuid}],
            "decryption": "none",
        },
        "streamSettings": {
            "network": "tcp",
            "security": "reality",
            "realitySettings": reality,
        },
        "tag": "vless-reality-in",
    })
}
