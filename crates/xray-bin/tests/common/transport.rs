use std::net::SocketAddr;
use std::thread;
use std::time::Duration;

use crate::common::guard::ProcessGuard;
use crate::common::net::round_trip;
use crate::common::pattern::pattern_byte;
use crate::common::socks::{connect, round_trip_burst};
use crate::common::spawn_xray::{spawn_xray_core, spawn_xray_rs};

pub const UUID: &str = "12345678-1234-1234-1234-123456789abc";

#[derive(Clone, Copy)]
pub enum Direction {
    CoreClientToRsServer,
    RsClientToCoreServer,
}

impl Direction {
    pub fn spawn_server(self, config: &str) -> ProcessGuard {
        match self {
            Self::CoreClientToRsServer => spawn_xray_rs(config),
            Self::RsClientToCoreServer => spawn_xray_core(config),
        }
    }

    pub fn spawn_client(self, config: &str) -> ProcessGuard {
        match self {
            Self::CoreClientToRsServer => spawn_xray_core(config),
            Self::RsClientToCoreServer => spawn_xray_rs(config),
        }
    }
}

pub fn server_config(port: u16, stream_settings: &serde_json::Value, flow: &str) -> String {
    serde_json::json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "vless",
            "settings": {
                "clients": [{"id": UUID, "flow": flow}],
                "decryption": "none"
            },
            "streamSettings": stream_settings,
            "tag": "vless-in"
        }],
        "outbounds": [{
            "protocol": "freedom",
            "settings": {
                "finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]
            }
        }]
    })
    .to_string()
}

pub fn client_config(
    socks_port: u16,
    server_port: u16,
    stream_settings: &serde_json::Value,
    flow: &str,
) -> String {
    serde_json::json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": {"udp": false},
            "tag": "socks-in"
        }],
        "outbounds": [{
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "127.0.0.1",
                    "port": server_port,
                    "users": [{"id": UUID, "encryption": "none", "flow": flow}]
                }]
            },
            "streamSettings": stream_settings,
            "tag": "vless-out"
        }]
    })
    .to_string()
}

pub fn assert_echo_data(
    socks_addr: SocketAddr,
    echo_addr: SocketAddr,
    label: &str,
    workers: usize,
) {
    let mut handles = Vec::new();
    for worker in 0..workers {
        let worker_label = format!("{label} worker-{worker}");
        handles.push(thread::spawn(move || {
            round_trip_burst(socks_addr, echo_addr, &worker_label, 3);
        }));
    }
    for handle in handles {
        handle.join().expect("echo worker failed");
    }

    let mut tunnel = connect(socks_addr, echo_addr).expect("socks5 connect");
    tunnel
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let payload: Vec<u8> = (0..16 * 1024).map(pattern_byte).collect();
    round_trip(&mut tunnel, &payload);
}
