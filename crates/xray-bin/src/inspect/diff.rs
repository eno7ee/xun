//! Semantic diffing and change-impact classification.

use std::collections::BTreeSet;

use serde_json::Value;

use super::join_path;

pub(super) fn change_impact(path: &str) -> &'static str {
    if path.is_empty() || path.starts_with('[') {
        return "unknown";
    }
    if path == "routing" || path.starts_with("routing.") || path.starts_with("routing[") {
        if path == "routing.geoAssetDir" || path.starts_with("routing.geoAssetDir.") {
            return "restart_required";
        }
        if cfg!(unix) {
            return "reloadable";
        }
        return "restart_required";
    }
    "restart_required"
}

pub(super) fn overall_impact(
    equal: bool,
    requires_restart: bool,
    impacts: &[&str],
) -> &'static str {
    let any_restart = requires_restart || impacts.contains(&"restart_required");
    let any_unknown = impacts.contains(&"unknown");
    let any_reloadable = impacts.contains(&"reloadable");
    if any_restart {
        "restart_required"
    } else if any_unknown {
        "unknown"
    } else if any_reloadable {
        "reloadable"
    } else if equal {
        "unchanged"
    } else {
        "unknown"
    }
}

pub(super) fn impact_note(impact: &str) -> &'static str {
    match impact {
        "unchanged" => "configurations are semantically identical",
        "reloadable" => {
            "reloadable changes require running with `xun run --reload-on-hup` on Unix; existing connections are preserved"
        }
        "restart_required" if !cfg!(unix) => {
            "routing hot reload is unavailable on this platform; restart required"
        }
        "restart_required" => {
            "changes outside routing or to routing.geoAssetDir require a restart; existing connections are not migrated"
        }
        "invalid" => "configuration is invalid; fix it before applying changes",
        _ => "impact could not be classified; check the configuration before applying changes",
    }
}

pub(super) struct Change {
    pub(super) path: String,
    pub(super) kind: &'static str,
    pub(super) old: Option<Value>,
    pub(super) new: Option<Value>,
}

pub(super) fn diff_values(old: &Value, new: &Value, path: &str, changes: &mut Vec<Change>) {
    if old == new {
        return;
    }
    match (old, new) {
        (Value::Object(old_object), Value::Object(new_object)) => {
            let mut keys = BTreeSet::new();
            keys.extend(old_object.keys().cloned());
            keys.extend(new_object.keys().cloned());
            for key in keys {
                let child_path = join_path(path, &key);
                diff_child(
                    old_object.get(&key),
                    new_object.get(&key),
                    child_path,
                    changes,
                );
            }
        }
        (Value::Array(old_array), Value::Array(new_array)) => {
            let max = old_array.len().max(new_array.len());
            for index in 0..max {
                let child_path = format!("{path}[{index}]");
                diff_child(
                    old_array.get(index),
                    new_array.get(index),
                    child_path,
                    changes,
                );
            }
        }
        _ => changes.push(Change {
            path: path.to_string(),
            kind: "changed",
            old: Some(old.clone()),
            new: Some(new.clone()),
        }),
    }
}

fn diff_child(old: Option<&Value>, new: Option<&Value>, path: String, changes: &mut Vec<Change>) {
    match (old, new) {
        (None, Some(value)) => changes.push(Change {
            path,
            kind: "added",
            old: None,
            new: Some(value.clone()),
        }),
        (Some(value), None) => changes.push(Change {
            path,
            kind: "removed",
            old: Some(value.clone()),
            new: None,
        }),
        (Some(old_value), Some(new_value)) => {
            diff_values(old_value, new_value, &path, changes);
        }
        (None, None) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn diff_reports_added_removed_and_changed_children() {
        let old = json!({
            "kept": 1,
            "removed": {"nested": true},
            "array": [1, 2, 3],
            "object": {"old": "a", "same": true},
        });
        let new = json!({
            "kept": 1,
            "added": {"nested": true},
            "array": [1, 4],
            "object": {"same": true, "new": "b"},
        });
        let mut changes = Vec::new();
        diff_values(&old, &new, "", &mut changes);
        let summary = changes
            .iter()
            .map(|change| (change.path.as_str(), change.kind))
            .collect::<Vec<_>>();
        assert_eq!(
            summary,
            vec![
                ("added", "added"),
                ("array[1]", "changed"),
                ("array[2]", "removed"),
                ("object.new", "added"),
                ("object.old", "removed"),
                ("removed", "removed"),
            ]
        );
    }
}
