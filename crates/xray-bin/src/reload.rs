//! Configuration snapshot tracking shared by startup, routing reload and
//! status.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use serde_json::Value;
#[cfg(unix)]
use xray_proxy::ProxyError;
use xray_proxy::ProxyServer;
use xray_proxy::status::ConfigState;

fn same_without_routing(old: &Value, new: &Value) -> bool {
    match (old.as_object(), new.as_object()) {
        (Some(old), Some(new)) => {
            let old_len = old.len() - usize::from(old.contains_key("routing"));
            let new_len = new.len() - usize::from(new.contains_key("routing"));
            old_len == new_len
                && old
                    .iter()
                    .filter(|(key, _)| key.as_str() != "routing")
                    .all(|(key, value)| new.get(key).is_some_and(|other| other == value))
        }
        _ => old == new,
    }
}

fn geo_asset_dir(value: &Value) -> Option<&str> {
    value
        .get("routing")
        .and_then(|routing| routing.get("geoAssetDir"))
        .and_then(Value::as_str)
}

/// Whether moving from `old` to `new` requires a process restart: any change
/// outside `routing`, or a change to `routing.geoAssetDir`.
pub(crate) fn requires_restart(old: &Value, new: &Value) -> bool {
    !same_without_routing(old, new) || geo_asset_dir(old) != geo_asset_dir(new)
}

fn disk_state(path: &Path, baseline: &Mutex<Value>, reload_enabled: bool) -> ConfigState {
    let (disk_matches_runtime, restart_required) = match crate::config::load_snapshot_regular(path)
    {
        Ok((_, disk)) => {
            let baseline = baseline.lock().unwrap_or_else(|error| error.into_inner());
            let matches = disk == *baseline;
            let restart = if matches {
                false
            } else if reload_enabled {
                requires_restart(&baseline, &disk)
            } else {
                true
            };
            (Some(matches), Some(restart))
        }
        Err(_) => (None, None),
    };
    ConfigState {
        disk_matches_runtime,
        reload_enabled: Some(reload_enabled),
        last_reload: None,
        last_applied_at: None,
        restart_required,
    }
}

fn initial_config_state(reload_enabled: bool, tracked: bool) -> ConfigState {
    ConfigState {
        disk_matches_runtime: tracked.then_some(true),
        reload_enabled: Some(reload_enabled),
        last_reload: None,
        last_applied_at: None,
        restart_required: tracked.then_some(false),
    }
}

pub(crate) fn load_config(
    path: &Path,
    reload: bool,
) -> Result<(crate::config::Config, Option<Value>)> {
    #[cfg(not(unix))]
    if reload {
        anyhow::bail!("SIGHUP is unavailable on this platform");
    }

    let context = if reload {
        "Failed to load configuration for reload"
    } else {
        "Failed to load configuration"
    };
    crate::config::load_server(path, reload).context(context)
}

pub(crate) fn server(
    path: &Path,
    reload: bool,
    config: crate::config::Config,
    raw: Option<Value>,
) -> (ProxyServer, Duration) {
    let grace = config.shutdown_grace();
    let server =
        ProxyServer::new(config).with_config_state(initial_config_state(reload, raw.is_some()));

    let Some(raw) = raw else {
        return (server, grace);
    };
    let baseline = Arc::new(Mutex::new(raw));

    let probe_path = path.to_owned();
    let probe_tracker = Arc::clone(&baseline);
    let probe = move || disk_state(&probe_path, &probe_tracker, reload);
    let server = server.with_config_probe(probe);

    #[cfg(unix)]
    let server = if reload {
        let loader_path = path.to_owned();
        server.with_routing_candidate(move || {
            let (next_config, next_raw) =
                crate::config::load_snapshot(&loader_path).map_err(|_| {
                    ProxyError::Config(
                        "cannot read or parse configuration; run xun validate".into(),
                    )
                })?;
            let current = baseline.lock().unwrap_or_else(|error| error.into_inner());
            if requires_restart(&current, &next_raw) {
                return Err(ProxyError::Config(
                    "changes outside routing or to geoAssetDir require restart".into(),
                ));
            }
            let baseline = Arc::clone(&baseline);
            Ok((next_config.routing, move || {
                *baseline.lock().unwrap_or_else(|error| error.into_inner()) = next_raw;
            }))
        })
    } else {
        server
    };

    (server, grace)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn routing_only_change_does_not_require_restart() {
        let old = json!({
            "inbounds": [{"port": 1080}],
            "routing": {"rules": [{"type": "field", "outboundTag": "direct"}]}
        });
        let new = json!({
            "inbounds": [{"port": 1080}],
            "routing": {"rules": [{"type": "field", "outboundTag": "block"}]}
        });
        assert!(!requires_restart(&old, &new));
        assert!(!requires_restart(
            &old,
            &json!({"inbounds": [{"port": 1080}]})
        ));
        assert!(!requires_restart(&json!({"routing": null}), &json!({})));
    }

    #[test]
    fn geo_asset_dir_change_requires_restart() {
        let old = json!({"routing": {"geoAssetDir": "/a"}});
        let new = json!({"routing": {"geoAssetDir": "/b"}});
        assert!(requires_restart(&old, &new));
        let absent = json!({"routing": {}});
        let null = json!({"routing": {"geoAssetDir": null}});
        assert!(!requires_restart(&absent, &null));
    }

    #[test]
    fn changes_outside_routing_require_restart() {
        let old = json!({
            "inbounds": [{"port": 1080}],
            "outbounds": [{"protocol": "freedom"}],
            "routing": {"rules": []}
        });
        let new = json!({
            "inbounds": [{"port": 1081}],
            "outbounds": [{"protocol": "freedom"}],
            "routing": {"rules": []}
        });
        assert!(requires_restart(&old, &new));

        let extra = json!({
            "inbounds": [{"port": 1080}],
            "outbounds": [{"protocol": "freedom"}],
            "routing": {"rules": []},
            "log": {"loglevel": "debug"}
        });
        assert!(requires_restart(&old, &extra));

        let nested = json!({
            "inbounds": [{"port": 1080}],
            "outbounds": [{"protocol": "freedom"}],
            "routing": {"nested": {"value": 2}, "geoAssetDir": "/a"}
        });
        let nested_changed = json!({
            "inbounds": [{"port": 1080}],
            "outbounds": [{"protocol": "freedom"}],
            "routing": {"nested": {"value": 1}, "geoAssetDir": "/a"}
        });
        assert!(!requires_restart(&nested, &nested_changed));
    }
}
