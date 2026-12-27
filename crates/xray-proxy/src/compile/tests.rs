use serde_json::{Value, json};

use super::*;
use crate::config::Config;

fn config(inbounds: Value) -> Config {
    serde_json::from_value(json!({
        "inbounds": inbounds,
        "outbounds": [{"protocol": "freedom", "tag": "direct"}]
    }))
    .unwrap()
}

fn assert_conflict(config_value: &Config, first: &str, second: &str, transport: &str) {
    let compile_error = config_value.compile().unwrap_err().to_string();
    assert!(compile_error.contains(first), "{compile_error}");
    assert!(compile_error.contains(second), "{compile_error}");
    assert!(compile_error.contains(transport), "{compile_error}");
    let issues = config_value.validate_detailed();
    let expected = if cfg!(not(unix)) && transport == "unix" {
        3
    } else {
        1
    };
    assert_eq!(issues.len(), expected, "{issues:?}");
    assert_eq!(issues[0].path, "config");
    assert_eq!(issues[0].message, compile_error);
    for (issue, tag) in issues[1..].iter().zip(["u1", "u2"]) {
        assert_eq!(issue.path, format!("inbounds[{tag}]"));
        assert!(issue.message.contains("require a unix platform"));
    }
}

fn dokodemo(network: &str, port: u16) -> Value {
    json!({
        "tag": format!("doko-{network}"),
        "listen": "127.0.0.1",
        "port": port,
        "protocol": "dokodemo-door",
        "settings": {
            "network": network,
            "rewriteAddress": "127.0.0.1",
            "rewritePort": 8080
        }
    })
}

fn vless_client(flow: Value) -> Value {
    let mut client = json!({"id": "12345678-1234-1234-1234-123456789abc"});
    if !flow.is_null() {
        client["flow"] = flow;
    } else {
        client["flow"] = Value::Null;
    }
    client
}

fn plain_vless(flow: Value) -> Config {
    config(json!([{
        "tag": "v",
        "listen": "127.0.0.1",
        "port": 0,
        "protocol": "vless",
        "settings": {
            "clients": [vless_client(flow)],
            "decryption": "none"
        }
    }]))
}

fn reality_vless(stream: Value, flow: Value) -> Config {
    config(json!([{
        "tag": "v",
        "listen": "127.0.0.1",
        "port": 0,
        "protocol": "vless",
        "settings": {
            "clients": [vless_client(flow)],
            "decryption": "none"
        },
        "streamSettings": {
            "network": stream["network"],
            "security": "reality",
            "xhttpSettings": stream.get("xhttpSettings").cloned(),
            "realitySettings": {
                "dest": "www.microsoft.com:443",
                "serverNames": ["www.microsoft.com"],
                "privateKey": "4A7MbVgIOmE1OlGbZF7mhw6Sdp7t2lSBSpbFKm4R9mE",
                "shortIds": [""]
            }
        }
    }]))
}

#[test]
fn duplicate_listen_targets_fail_compile_and_detailed_with_indices() {
    let tcp = config(json!([
        {
            "tag": "a",
            "listen": "127.0.0.1",
            "port": 12001,
            "protocol": "socks",
            "settings": {}
        },
        {
            "tag": "b",
            "listen": "127.0.0.1",
            "port": 12001,
            "protocol": "http",
            "settings": {}
        }
    ]));
    assert_conflict(&tcp, "inbounds[0]", "inbounds[1]", "TCP");

    let udp = config(json!([
        dokodemo("udp", 12002),
        {
            "tag": "doko-udp-2",
            "listen": "127.0.0.1",
            "port": 12002,
            "protocol": "dokodemo-door",
            "settings": {
                "network": "udp",
                "rewriteAddress": "127.0.0.1",
                "rewritePort": 8081
            }
        }
    ]));
    assert_conflict(&udp, "inbounds[0]", "inbounds[1]", "UDP");

    let unix = config(json!([
        {
            "tag": "u1",
            "listen": "/tmp/xun-duplicate-listen.sock",
            "protocol": "socks",
            "settings": {}
        },
        {
            "tag": "u2",
            "listen": "/tmp/xun-duplicate-listen.sock",
            "protocol": "socks",
            "settings": {}
        }
    ]));
    assert_conflict(&unix, "inbounds[0]", "inbounds[1]", "unix");

    let api = config(json!([{
        "tag": "a",
        "listen": "127.0.0.1",
        "port": 12003,
        "protocol": "socks",
        "settings": {}
    }]));
    let mut api = api;
    api.api = Some(serde_json::from_value(json!({"listen": "127.0.0.1:12003"})).unwrap());
    assert_conflict(&api, "api.listen", "inbounds[0]", "TCP");
}

#[test]
fn listen_conflict_rules_allow_port_zero_transports_and_distinct_ips() {
    let port_zero = config(json!([
        {
            "tag": "a",
            "listen": "127.0.0.1",
            "port": 0,
            "protocol": "socks",
            "settings": {}
        },
        {
            "tag": "b",
            "listen": "127.0.0.1",
            "port": 0,
            "protocol": "http",
            "settings": {}
        }
    ]));
    assert!(port_zero.compile().is_ok());
    assert!(port_zero.validate_detailed().is_empty());

    let separate_transports = config(json!([
        {
            "tag": "tcp",
            "listen": "127.0.0.1",
            "port": 12010,
            "protocol": "socks",
            "settings": {}
        },
        dokodemo("udp", 12010)
    ]));
    assert!(separate_transports.compile().is_ok());
    assert!(separate_transports.validate_detailed().is_empty());

    let distinct_ips = config(json!([
        {
            "tag": "a",
            "listen": "127.0.0.1",
            "port": 12011,
            "protocol": "socks",
            "settings": {}
        },
        {
            "tag": "b",
            "listen": "127.0.0.2",
            "port": 12011,
            "protocol": "http",
            "settings": {}
        }
    ]));
    assert!(distinct_ips.compile().is_ok());
    assert!(distinct_ips.validate_detailed().is_empty());

    let both_transports = config(json!([dokodemo("tcp,udp", 12012)]));
    assert!(both_transports.compile().is_ok());
    assert!(both_transports.validate_detailed().is_empty());

    let mut api_udp = config(json!([dokodemo("udp", 12013)]));
    api_udp.api = Some(serde_json::from_value(json!({"listen": "127.0.0.1:12013"})).unwrap());
    assert!(api_udp.compile().is_ok());
    assert!(api_udp.validate_detailed().is_empty());

    let mut api_port_zero = config(json!([{
        "tag": "a",
        "listen": "127.0.0.1",
        "port": 0,
        "protocol": "socks",
        "settings": {}
    }]));
    api_port_zero.api = Some(serde_json::from_value(json!({"listen": "127.0.0.1:0"})).unwrap());
    assert!(api_port_zero.compile().is_ok());
    assert!(api_port_zero.validate_detailed().is_empty());
}

#[test]
fn vless_flow_matrix_matches_carriers() {
    for flow in [json!(null), json!(""), json!("none")] {
        let plain = plain_vless(flow.clone());
        assert!(plain.compile().is_ok(), "{flow}");
        assert!(plain.validate_detailed().is_empty(), "{flow}");
        let reality = reality_vless(json!({"network": "tcp"}), flow.clone());
        assert!(reality.compile().is_ok(), "{flow}");
        assert!(reality.validate_detailed().is_empty(), "{flow}");
        let xhttp = reality_vless(json!({"network": "xhttp", "xhttpSettings": {}}), flow);
        assert!(xhttp.compile().is_ok());
        assert!(xhttp.validate_detailed().is_empty());
    }

    let reality_vision = reality_vless(json!({"network": "tcp"}), json!(FLOW_VISION));
    assert!(reality_vision.compile().is_ok());
    assert!(reality_vision.validate_detailed().is_empty());

    let plain_vision = plain_vless(json!(FLOW_VISION));
    let error = plain_vision.compile().unwrap_err().to_string();
    assert!(error.contains("clients[1]"), "{error}");
    assert!(error.contains(FLOW_VISION), "{error}");
    assert!(error.contains("not supported"), "{error}");

    let xhttp_vision = reality_vless(
        json!({"network": "xhttp", "xhttpSettings": {}}),
        json!(FLOW_VISION),
    );
    let error = xhttp_vision.compile().unwrap_err().to_string();
    assert!(error.contains("clients[1]"), "{error}");
    assert!(error.contains(FLOW_VISION), "{error}");
    assert!(error.contains("not supported"), "{error}");

    for flow in [json!("xtls-rprx-vision-udp443"), json!("bad-flow")] {
        for value in [
            plain_vless(flow.clone()),
            reality_vless(json!({"network": "tcp"}), flow.clone()),
        ] {
            let error = value.compile().unwrap_err().to_string();
            assert!(error.contains("clients[1]"), "{error}");
            assert!(error.contains("flow"), "{error}");
        }
    }

    for flow in [json!(42), json!(true), json!([])] {
        let error = plain_vless(flow).compile().unwrap_err().to_string();
        assert!(error.contains("clients[1]"), "{error}");
        assert!(error.contains("string or null"), "{error}");
    }
}

#[test]
fn duplicate_vless_uuid_after_parsing_reports_indices_without_id() {
    let hyphenated = "12345678-1234-1234-1234-123456789abc";
    let compact = "12345678123412341234123456789abc";
    let value = config(json!([{
        "tag": "v",
        "listen": "127.0.0.1",
        "port": 0,
        "protocol": "vless",
        "settings": {
            "clients": [
                {"id": hyphenated},
                {"id": compact}
            ],
            "decryption": "none"
        }
    }]));
    let error = value.compile().unwrap_err().to_string();
    assert!(error.contains("clients[1]"), "{error}");
    assert!(error.contains("clients[2]"), "{error}");
    assert!(error.contains("same UUID"), "{error}");
    assert!(!error.contains(hyphenated), "{error}");
    assert!(!error.contains(compact), "{error}");
    let issues = value.validate_detailed();
    assert_eq!(issues.len(), 1, "{issues:?}");
    assert_eq!(issues[0].message, error);
}
