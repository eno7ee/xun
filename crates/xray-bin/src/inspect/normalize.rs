//! Configuration normalization and field-source tracking.

use std::collections::BTreeMap;

use anyhow::Result;
use serde_json::{Map, Value, json};
use xray_proxy::config::{Config, parse_security};

use super::join_path;

pub(super) fn normalize_config(
    config: &Config,
    raw: &Value,
) -> Result<(Value, BTreeMap<String, String>)> {
    let mut normalized = serde_json::to_value(config)?;
    if !normalized.is_object() {
        return Ok((normalized, BTreeMap::new()));
    }
    if let Some(root) = normalized.as_object_mut() {
        if matches!(root.get("shutdownGracePeriod"), None | Some(Value::Null)) {
            root.insert("shutdownGracePeriod".to_string(), json!(15));
        }
        if let Some(log) = root.get_mut("log").and_then(Value::as_object_mut) {
            let loglevel_default = matches!(log.get("loglevel"), None | Some(Value::Null))
                || log
                    .get("loglevel")
                    .and_then(Value::as_str)
                    .is_some_and(|value| value.is_empty());
            if loglevel_default {
                log.insert("loglevel".to_string(), json!("warning"));
            }
        }
        if let Some(dns) = root.get_mut("dns").and_then(Value::as_object_mut)
            && (matches!(dns.get("queryStrategy"), None | Some(Value::Null))
                || dns
                    .get("queryStrategy")
                    .and_then(Value::as_str)
                    .is_some_and(|value| value.is_empty()))
        {
            dns.insert("queryStrategy".to_string(), json!("UseIP"));
        }
        if let Some(routing) = root.get_mut("routing").and_then(Value::as_object_mut) {
            if matches!(routing.get("domainStrategy"), None | Some(Value::Null)) {
                routing.insert("domainStrategy".to_string(), json!("AsIs"));
            }
            if let Some(balancers) = routing.get_mut("balancers").and_then(Value::as_array_mut) {
                for balancer in balancers {
                    let Some(balancer) = balancer.as_object_mut() else {
                        continue;
                    };
                    let strategy = balancer
                        .entry("strategy".to_string())
                        .or_insert_with(|| Value::Object(Map::new()));
                    if !strategy.is_object() {
                        *strategy = Value::Object(Map::new());
                    }
                    if let Some(strategy) = strategy.as_object_mut()
                        && !strategy.contains_key("type")
                    {
                        strategy.insert("type".to_string(), json!("random"));
                    }
                }
            }
        }
        if let Some(inbounds) = root.get_mut("inbounds").and_then(Value::as_array_mut) {
            for inbound in inbounds {
                normalize_inbound(inbound);
            }
        }
        if let Some(outbounds) = root.get_mut("outbounds").and_then(Value::as_array_mut) {
            for outbound in outbounds {
                normalize_outbound(outbound);
            }
        }
    }
    let mut sources = BTreeMap::new();
    if let Some(root_object) = normalized.as_object() {
        let raw_object = raw.as_object();
        for (key, value) in root_object {
            let child_path = key.clone();
            let (raw_child, alias_used) = raw_object
                .map(|raw_object| raw_lookup(raw_object, key, ""))
                .unwrap_or((None, false));
            fill_sources(raw_child, value, &child_path, alias_used, &mut sources);
        }
    }
    Ok((normalized, sources))
}

fn normalize_inbound(value: &mut Value) {
    let Some(object) = value.as_object_mut() else {
        return;
    };
    if matches!(object.get("settings"), None | Some(Value::Null)) {
        object.insert("settings".to_string(), Value::Object(Map::new()));
    }
    if matches!(object.get("streamSettings"), None | Some(Value::Null)) {
        object.insert(
            "streamSettings".to_string(),
            json!({
                "network": "tcp",
                "security": "none",
            }),
        );
    } else if let Some(stream) = object.get_mut("streamSettings") {
        normalize_stream(stream);
    }
    if matches!(object.get("sniffing"), None | Some(Value::Null)) {
        object.insert(
            "sniffing".to_string(),
            json!({
                "enabled": false,
                "destOverride": [],
                "routeOnly": false,
                "domainsExcluded": [],
            }),
        );
    }
    let protocol = object
        .get("protocol")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    if let Some(settings) = object.get_mut("settings").and_then(Value::as_object_mut) {
        match protocol.as_str() {
            "dokodemo-door" => normalize_dokodemo_settings(settings),
            "socks" => {
                settings
                    .entry("auth".to_string())
                    .or_insert_with(|| json!("noauth"));
                settings
                    .entry("udp".to_string())
                    .or_insert_with(|| json!(false));
            }
            "http" => {
                settings
                    .entry("allowTransparent".to_string())
                    .or_insert_with(|| json!(false));
            }
            _ => {}
        }
    }
}

fn normalize_dokodemo_settings(settings: &mut Map<String, Value>) {
    if let Some(value) = settings.remove("network")
        && !settings.contains_key("allowedNetwork")
    {
        settings.insert("allowedNetwork".to_string(), value);
    }
    if let Some(value) = settings.remove("address")
        && !settings.contains_key("rewriteAddress")
    {
        settings.insert("rewriteAddress".to_string(), value);
    }
    if let Some(value) = settings.remove("port")
        && !settings.contains_key("rewritePort")
    {
        settings.insert("rewritePort".to_string(), value);
    }
    let normalized_network = match settings.get("allowedNetwork") {
        None | Some(Value::Null) => Some("tcp".to_string()),
        Some(Value::String(raw)) => Some(
            raw.split(',')
                .map(|entry| entry.trim().to_ascii_lowercase())
                .filter(|entry| !entry.is_empty())
                .collect::<Vec<_>>()
                .join(","),
        ),
        Some(Value::Array(items)) => Some(
            items
                .iter()
                .filter_map(Value::as_str)
                .map(|entry| entry.trim().to_ascii_lowercase())
                .filter(|entry| !entry.is_empty())
                .collect::<Vec<_>>()
                .join(","),
        ),
        Some(_) => None,
    };
    if let Some(network) = normalized_network {
        let network = if network.is_empty() {
            "tcp".to_string()
        } else {
            network
        };
        settings.insert("allowedNetwork".to_string(), Value::String(network));
    }
    settings
        .entry("rewritePort".to_string())
        .or_insert_with(|| json!(0));
    settings
        .entry("portMap".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    settings
        .entry("followRedirect".to_string())
        .or_insert_with(|| json!(false));
    let tproxy = settings
        .get("tproxy")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase);
    if let Some(tproxy) = tproxy {
        settings.insert("tproxy".to_string(), Value::String(tproxy));
    } else {
        settings.insert("tproxy".to_string(), json!("off"));
    }
}

fn normalize_outbound(value: &mut Value) {
    let Some(object) = value.as_object_mut() else {
        return;
    };
    if matches!(object.get("settings"), None | Some(Value::Null)) {
        object.insert("settings".to_string(), Value::Object(Map::new()));
    }
    if matches!(object.get("streamSettings"), None | Some(Value::Null)) {
        object.insert(
            "streamSettings".to_string(),
            json!({
                "network": "tcp",
                "security": "none",
            }),
        );
    } else if let Some(stream) = object.get_mut("streamSettings") {
        normalize_stream(stream);
    }
    let protocol = object
        .get("protocol")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    if protocol == "freedom"
        && let Some(settings) = object.get_mut("settings").and_then(Value::as_object_mut)
        && !settings.contains_key("domainStrategy")
        && !settings.contains_key("targetStrategy")
    {
        settings.insert("domainStrategy".to_string(), json!("AsIs"));
    }
    if let Some(mux) = object.get_mut("mux").and_then(Value::as_object_mut) {
        mux.entry("enabled".to_string())
            .or_insert_with(|| json!(false));
        let concurrency = mux.get("concurrency").and_then(Value::as_i64).unwrap_or(0);
        if concurrency == 0 {
            mux.insert("concurrency".to_string(), json!(8));
        }
    }
}

fn normalize_stream(value: &mut Value) {
    let Some(object) = value.as_object_mut() else {
        return;
    };
    object.retain(|_, value| !value.is_null());
    if let Some(security) = object.get("security").and_then(Value::as_str)
        && let Ok(kind) = parse_security(security)
    {
        let canonical = kind.as_str();
        if canonical != security {
            object.insert("security".to_string(), json!(canonical));
        }
    }
    if let Some(reality) = object
        .get_mut("realitySettings")
        .and_then(Value::as_object_mut)
    {
        if matches!(reality.get("dest"), None | Some(Value::Null)) {
            reality.insert(
                "dest".to_string(),
                json!(xray_reality::DEFAULT_REALITY_DEST),
            );
        }
        if matches!(reality.get("maxTimeDiff"), None | Some(Value::Null)) {
            reality.insert("maxTimeDiff".to_string(), json!(0));
        }
        let cipher_lower = reality
            .get("cipherPreference")
            .and_then(Value::as_str)
            .map(|value| value.to_ascii_lowercase());
        if let Some(lower) = cipher_lower
            && reality
                .get("cipherPreference")
                .and_then(Value::as_str)
                .is_some_and(|value| value != lower.as_str())
        {
            reality.insert("cipherPreference".to_string(), json!(lower));
        }
    }
    if let Some(tls) = object.get_mut("tlsSettings").and_then(Value::as_object_mut) {
        let alpn_empty = tls
            .get("alpn")
            .and_then(Value::as_array)
            .is_none_or(|alpn| alpn.is_empty());
        if alpn_empty {
            tls.insert("alpn".to_string(), json!(["h2", "http/1.1"]));
        }
        if let Some(certificates) = tls.get_mut("certificates").and_then(Value::as_array_mut) {
            for certificate in certificates {
                if let Some(certificate) = certificate.as_object_mut() {
                    let usage_empty = certificate
                        .get("usage")
                        .and_then(Value::as_str)
                        .is_none_or(|usage| usage.trim().is_empty());
                    if usage_empty {
                        certificate.insert("usage".to_string(), json!("encipherment"));
                    }
                }
            }
        }
    }
    if let Some(xhttp) = object
        .get_mut("xhttpSettings")
        .and_then(Value::as_object_mut)
    {
        normalize_xhttp(xhttp);
    }
}

fn normalize_xhttp(settings: &mut Map<String, Value>) {
    let mode_empty = settings
        .get("mode")
        .and_then(Value::as_str)
        .is_none_or(|mode| mode.is_empty());
    if mode_empty {
        settings.insert("mode".to_string(), json!("auto"));
    }
    ensure_xhttp_range(settings, "xPaddingBytes", 100, 1000);
    ensure_xhttp_range(settings, "scMaxEachPostBytes", 1_000_000, 1_000_000);
    ensure_xhttp_range(settings, "scMinPostsIntervalMs", 30, 30);
    let buffered = settings
        .get("scMaxBufferedPosts")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    if buffered <= 0 {
        settings.insert("scMaxBufferedPosts".to_string(), json!(30));
    }
    ensure_xhttp_range(settings, "scStreamUpServerSecs", 20, 80);
    if let Some(download) = settings.get_mut("downloadSettings") {
        normalize_stream(download);
    }
}

fn ensure_xhttp_range(
    settings: &mut Map<String, Value>,
    key: &str,
    default_from: i64,
    default_to: i64,
) {
    let needs_default = match settings.get(key) {
        None | Some(Value::Null) => true,
        Some(Value::Number(number)) => {
            let value = number.as_i64().unwrap_or(0);
            value <= 0
        }
        Some(Value::String(raw)) => parse_range_upper(raw).is_none_or(|upper| upper <= 0),
        Some(_) => false,
    };
    if needs_default {
        let value = if default_from == default_to {
            json!(default_from)
        } else {
            json!(format!("{default_from}-{default_to}"))
        };
        settings.insert(key.to_string(), value);
    }
}

fn parse_range_upper(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Some(0);
    }
    if let Ok(value) = trimmed.parse::<i64>() {
        return Some(value);
    }
    if trimmed.starts_with('-') {
        let parts = trimmed.splitn(3, '-').collect::<Vec<_>>();
        if parts.len() < 3 {
            return None;
        }
        let from = format!("{}-{}", parts[0], parts[1]);
        if from.parse::<i64>().is_err() {
            return None;
        }
        return parts[2].parse::<i64>().ok();
    }
    let (_, upper) = trimmed.split_once('-')?;
    upper.parse::<i64>().ok()
}

fn raw_lookup<'a>(
    raw_object: &'a Map<String, Value>,
    key: &str,
    parent_path: &str,
) -> (Option<&'a Value>, bool) {
    if let Some(value) = raw_object.get(key) {
        return (Some(value), false);
    }
    let alias = match key {
        "dest" if parent_path.ends_with("realitySettings") => Some("target"),
        "xhttpSettings" if parent_path.ends_with("streamSettings") => Some("splithttpSettings"),
        "allowedNetwork" if parent_path.ends_with("settings") => Some("network"),
        "rewriteAddress" if parent_path.ends_with("settings") => Some("address"),
        "rewritePort" if parent_path.ends_with("settings") => Some("port"),
        _ => None,
    };
    match alias.and_then(|alias| raw_object.get(alias)) {
        Some(value) => (Some(value), true),
        None => (None, false),
    }
}

fn fill_sources(
    raw: Option<&Value>,
    normalized: &Value,
    path: &str,
    alias_used: bool,
    sources: &mut BTreeMap<String, String>,
) {
    let source = match raw {
        None => "default",
        Some(Value::Null) if !matches!(normalized, Value::Null) => "default",
        Some(raw_value) => {
            let composite = matches!(raw_value, Value::Object(_) | Value::Array(_))
                && matches!(normalized, Value::Object(_) | Value::Array(_));
            if !alias_used && (raw_value == normalized || composite) {
                "config"
            } else {
                "normalized"
            }
        }
    };
    sources.insert(path.to_string(), source.to_string());
    match normalized {
        Value::Object(object) => {
            let raw_object = raw.and_then(Value::as_object);
            for (key, value) in object {
                let child_path = join_path(path, key);
                let (raw_child, child_alias) = raw_object
                    .map(|object| raw_lookup(object, key, path))
                    .unwrap_or((None, false));
                fill_sources(raw_child, value, &child_path, child_alias, sources);
            }
        }
        Value::Array(array) => {
            let raw_array = raw.and_then(Value::as_array);
            for (index, value) in array.iter().enumerate() {
                let child_path = format!("{path}[{index}]");
                let raw_child = raw_array.and_then(|array| array.get(index));
                fill_sources(raw_child, value, &child_path, false, sources);
            }
        }
        _ => {}
    }
}
