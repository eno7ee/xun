use schemars::{Schema, SchemaGenerator, json_schema};
use serde_json::{Value, json};

use super::{Config, OutboundProtocol, Transport};
use crate::INBOUND_PROTOCOLS;
use crate::handler::vless_outbound::OUTBOUND_FLOWS;
use xray_vless::addons::FLOW_VISION;

impl Config {
    /// Generate the input JSON Schema. Protocol-specific `settings` and
    /// cross-field constraints still require [`Config::compile`].
    pub fn json_schema() -> Value {
        let mut schema = schemars::schema_for!(Config).to_value();
        add_fallback_limit_aliases(&mut schema);
        schema
    }
}

pub(super) fn transport(_: &mut SchemaGenerator) -> Schema {
    let mut names = Transport::ALL.map(Transport::as_str).to_vec();
    names.push("raw");
    json_schema!({"type": "string", "enum": names})
}

pub(super) fn security(_: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": "string",
        "pattern": ci_pattern_optional(&["none", "tls", "reality"])
    })
}

pub(super) fn xhttp_range(_: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": ["integer", "string"],
        "pattern": "^([+-]?[0-9]+(-[+-]?[0-9]+)?)?$"
    })
}

pub(super) fn stream_alias(schema: &mut Schema) {
    {
        let properties = schema.as_object_mut().unwrap()["properties"]
            .as_object_mut()
            .unwrap();
        let xhttp = properties["xhttpSettings"].clone();
        properties.insert("splithttpSettings".into(), xhttp);
    }
    schema.insert(
        "not".into(),
        json!({
            "required": ["xhttpSettings", "splithttpSettings"]
        }),
    );
    schema.insert(
        "allOf".into(),
        json!([
            when(
                json!({"properties": {"network": {"const": "ws"}}, "required": ["network"]}),
                json!({"required": ["wsSettings"]}),
            ),
            when(
                json!({"properties": {"network": {"const": "httpupgrade"}}, "required": ["network"]}),
                json!({"required": ["httpupgradeSettings"]}),
            ),
            when(
                json!({"properties": {"network": {"const": "xhttp"}}, "required": ["network"]}),
                json!({
                    "anyOf": [
                        {"required": ["xhttpSettings"]},
                        {"required": ["splithttpSettings"]}
                    ]
                }),
            ),
            when(
                json!({
                    "properties": {
                        "security": {
                            "type": "string",
                            "pattern": ci_pattern(&["reality"])
                        }
                    },
                    "required": ["security"]
                }),
                json!({
                    "properties": {"network": {"enum": ["tcp", "raw", "xhttp"]}}
                }),
            ),
        ]),
    );
}

pub(super) fn inbound_schema(schema: &mut Schema) {
    {
        let properties = schema.as_object_mut().unwrap()["properties"]
            .as_object_mut()
            .unwrap();
        properties.insert(
            "protocol".into(),
            json!({
                "type": "string",
                "pattern": ci_pattern(&INBOUND_PROTOCOLS)
            }),
        );
    }
    schema.insert(
        "allOf".into(),
        json!([
            when(
                inbound_protocol_if(&["vless"]),
                json!({"properties": {"settings": vless_inbound_settings_schema()}}),
            ),
            when(
                inbound_protocol_if(&["socks"]),
                json!({"properties": {"settings": socks_settings_schema()}}),
            ),
            when(
                inbound_protocol_if(&["http"]),
                json!({"properties": {"settings": http_settings_schema()}}),
            ),
            when(
                inbound_protocol_if(&["dokodemo-door"]),
                json!({
                    "required": ["settings"],
                    "properties": {"settings": dokodemo_settings_schema()}
                }),
            ),
            when(
                json!({
                    "allOf": [
                        inbound_protocol_if(&["vless"]),
                        {"not": vision_capable_vless_inbound()}
                    ]
                }),
                json!({
                    "properties": {
                        "settings": {
                            "properties": {
                                "clients": {
                                    "items": {
                                        "properties": {
                                            "flow": {
                                                "type": ["string", "null"],
                                                "enum": ["", "none", null]
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }),
            ),
        ]),
    );
}

fn vision_capable_vless_inbound() -> Value {
    json!({
        "properties": {
            "protocol": {"type": "string", "pattern": ci_pattern(&["vless"])},
            "streamSettings": {
                "type": "object",
                "required": ["security"],
                "properties": {
                    "security": {"type": "string", "pattern": ci_pattern(&["reality"])},
                    "network": {"type": "string", "enum": ["tcp", "raw"]}
                }
            }
        },
        "required": ["protocol", "streamSettings"]
    })
}

pub(super) fn outbound_schema(schema: &mut Schema) {
    {
        let properties = schema.as_object_mut().unwrap()["properties"]
            .as_object_mut()
            .unwrap();
        properties.insert(
            "protocol".into(),
            json!({
                "type": "string",
                "enum": OutboundProtocol::ALL.map(OutboundProtocol::as_str)
            }),
        );
    }
    schema.insert(
        "allOf".into(),
        json!([
            when(
                outbound_protocol_if("freedom"),
                json!({"properties": {"settings": freedom_settings_schema()}}),
            ),
            when(
                outbound_protocol_if("vless"),
                json!({
                    "required": ["settings"],
                    "properties": {"settings": vless_outbound_settings_schema()}
                }),
            ),
            when(
                outbound_protocol_if("socks"),
                json!({
                    "required": ["settings"],
                    "properties": {"settings": upstream_settings_schema()}
                }),
            ),
            when(
                outbound_protocol_if("http"),
                json!({
                    "required": ["settings"],
                    "properties": {"settings": upstream_settings_schema()}
                }),
            ),
            when(
                outbound_protocol_if("dns"),
                json!({"properties": {"settings": dns_outbound_settings_schema()}}),
            ),
        ]),
    );
}

pub(super) fn reality_alias(schema: &mut Schema) {
    let root = schema.as_object_mut().unwrap();
    {
        let properties = root["properties"].as_object_mut().unwrap();
        let dest = properties["dest"].clone();
        properties.insert("target".into(), dest);
        let short_id = json!({
            "type": ["string", "null"],
            "pattern": "^([0-9a-fA-F]{2}){0,8}$"
        });
        properties.insert("shortId".into(), short_id);
        properties.insert(
            "shortIds".into(),
            json!({
                "type": ["array", "null"],
                "items": {
                    "type": "string",
                    "pattern": "^([0-9a-fA-F]{2}){0,8}$"
                }
            }),
        );
    }
    root.insert("not".into(), json!({"required": ["dest", "target"]}));
}

fn when(condition: Value, consequence: Value) -> Value {
    json!({"if": condition, "then": consequence})
}

fn inbound_protocol_if(protocols: &[&str]) -> Value {
    json!({
        "properties": {"protocol": {"type": "string", "pattern": ci_pattern(protocols)}},
        "required": ["protocol"]
    })
}

fn outbound_protocol_if(protocol: &str) -> Value {
    json!({
        "properties": {"protocol": {"const": protocol}},
        "required": ["protocol"]
    })
}

fn ci_word(word: &str) -> String {
    let mut out = String::new();
    for c in word.chars() {
        if c.is_ascii_alphabetic() {
            out.push('[');
            out.push(c.to_ascii_lowercase());
            out.push(c.to_ascii_uppercase());
            out.push(']');
        } else if matches!(
            c,
            '\\' | '.' | '^' | '$' | '|' | '?' | '*' | '+' | '(' | ')' | '[' | ']' | '{' | '}'
        ) {
            out.push('\\');
            out.push(c);
        } else {
            out.push(c);
        }
    }
    out
}

fn ci_alternation(words: &[&str]) -> String {
    words
        .iter()
        .map(|word| ci_word(word))
        .collect::<Vec<_>>()
        .join("|")
}

fn ci_pattern(words: &[&str]) -> String {
    format!("^({})$", ci_alternation(words))
}

fn ci_pattern_optional(words: &[&str]) -> String {
    format!("^({})?$", ci_alternation(words))
}

fn positive_limit_schema() -> Value {
    json!({"type": ["integer", "null"], "minimum": 1})
}

fn id_schema() -> Value {
    json!({"type": "string", "minLength": 1, "maxLength": 36})
}

fn account_pair_schema() -> Value {
    json!({
        "type": "object",
        "required": ["user", "pass"],
        "properties": {
            "user": {"type": "string"},
            "pass": {"type": "string"}
        }
    })
}

fn accounts_schema() -> Value {
    json!({
        "anyOf": [
            {"type": "array", "items": account_pair_schema()},
            {"type": "object", "additionalProperties": {"type": "string"}},
            {"type": "null"}
        ]
    })
}

fn nonempty_accounts_schema() -> Value {
    json!({
        "anyOf": [
            {"type": "array", "minItems": 1},
            {"type": "object", "minProperties": 1}
        ]
    })
}

fn accounts_provided_elsewhere(accounts_key: &str, other_key: &str) -> Value {
    json!({
        "required": [other_key],
        "properties": {other_key: nonempty_accounts_schema()},
        "not": {
            "required": [accounts_key],
            "properties": {accounts_key: {"not": {"type": "null"}}}
        }
    })
}

fn socks_settings_schema() -> Value {
    let effective_nonempty = json!({
        "anyOf": [
            {
                "required": ["accounts"],
                "properties": {"accounts": nonempty_accounts_schema()}
            },
            accounts_provided_elsewhere("accounts", "users")
        ]
    });
    let invalid_without_password = json!({
        "anyOf": [
            {
                "required": ["accounts"],
                "properties": {"accounts": nonempty_accounts_schema()}
            },
            accounts_provided_elsewhere("accounts", "users")
        ]
    });
    json!({
        "type": ["object", "null"],
        "properties": {
            "auth": {
                "type": ["string", "null"],
                "enum": ["noauth", "password", null]
            },
            "accounts": accounts_schema(),
            "users": accounts_schema(),
            "udp": {"type": ["boolean", "null"]},
            "ip": {"type": ["string", "null"]},
            "maxConnections": positive_limit_schema()
        },
        "allOf": [
            when(
                json!({
                    "required": ["auth"],
                    "properties": {"auth": {"const": "password"}}
                }),
                effective_nonempty,
            ),
            when(
                json!({
                    "not": {
                        "required": ["auth"],
                        "properties": {"auth": {"const": "password"}}
                    }
                }),
                json!({"not": invalid_without_password}),
            )
        ]
    })
}

fn http_settings_schema() -> Value {
    json!({
        "type": ["object", "null"],
        "properties": {
            "accounts": accounts_schema(),
            "users": accounts_schema(),
            "allowTransparent": {"type": ["boolean", "null"]},
            "maxConnections": positive_limit_schema()
        }
    })
}

fn fallback_schema() -> Value {
    json!({
        "type": "object",
        "required": ["dest"],
        "properties": {
            "name": {"type": ["string", "null"]},
            "alpn": {"type": ["string", "null"]},
            "path": {"type": ["string", "null"]},
            "dest": {
                "anyOf": [
                    {"type": "integer", "minimum": 0, "maximum": 65535},
                    {"type": "string"}
                ]
            },
            "type": {"type": ["string", "null"], "enum": ["tcp", null]},
            "xver": {"type": ["integer", "null"], "minimum": 0, "maximum": 2},
            "from": {"type": "null"}
        }
    })
}

fn vless_inbound_flow_schema() -> Value {
    json!({
        "type": ["string", "null"],
        "enum": ["", "none", FLOW_VISION, null]
    })
}

fn vless_inbound_settings_schema() -> Value {
    json!({
        "type": ["object", "null"],
        "properties": {
            "clients": {
                "type": ["array", "null"],
                "items": {
                    "type": "object",
                    "required": ["id"],
                    "properties": {
                        "id": id_schema(),
                        "email": {"type": ["string", "null"]},
                        "flow": vless_inbound_flow_schema()
                    }
                }
            },
            "fallbacks": {
                "type": ["array", "null"],
                "items": fallback_schema()
            },
            "decryption": {"type": ["string", "null"]},
            "maxConnections": positive_limit_schema()
        }
    })
}

fn dokodemo_settings_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "allowedNetwork": {"anyOf": [{"type": "string"}, {"type": "array", "items": {"type": "string"}}]},
            "network": {"anyOf": [{"type": "string"}, {"type": "array", "items": {"type": "string"}}]},
            "rewriteAddress": {"type": ["string", "null"]},
            "address": {"type": ["string", "null"]},
            "rewritePort": {"type": "integer", "minimum": 0, "maximum": 65535},
            "port": {"type": "integer", "minimum": 0, "maximum": 65535},
            "portMap": {"type": "object", "additionalProperties": {"type": "string"}},
            "followRedirect": {"type": "boolean"},
            "tproxy": {"type": "string", "enum": ["off", "redirect", "tproxy"]}
        },
        "not": {
            "anyOf": [
                {"required": ["allowedNetwork", "network"]},
                {"required": ["rewriteAddress", "address"]},
                {"required": ["rewritePort", "port"]}
            ]
        }
    })
}

fn network_spec_schema() -> Value {
    json!({
        "anyOf": [
            {"type": "string"},
            {"type": "array", "items": {"type": "string"}},
            {"type": "null"}
        ]
    })
}

fn delay_range_schema() -> Value {
    json!({
        "anyOf": [
            {"type": "integer", "minimum": 0},
            {"type": "string"},
            {"type": "null"}
        ]
    })
}

fn strategy_schema() -> Value {
    json!({
        "type": ["string", "null"],
        "pattern": ci_pattern_optional(&[
            "asis",
            "useip",
            "useipv4",
            "useipv6",
            "useipv4v6",
            "useipv6v4",
            "forceip",
            "forceipv4",
            "forceipv6",
            "forceipv4v6",
            "forceipv6v4"
        ])
    })
}

fn final_rule_schema() -> Value {
    json!({
        "type": "object",
        "required": ["action"],
        "properties": {
            "action": {"type": "string", "pattern": ci_pattern(&["allow", "block"])},
            "network": network_spec_schema(),
            "port": {"type": ["string", "null"]},
            "ip": {"type": ["array", "null"], "items": {"type": "string"}},
            "blockDelay": delay_range_schema()
        }
    })
}

fn freedom_settings_schema() -> Value {
    json!({
        "type": ["object", "null"],
        "properties": {
            "finalRules": {"type": "array", "items": final_rule_schema()},
            "domainStrategy": strategy_schema(),
            "targetStrategy": strategy_schema()
        }
    })
}

fn vless_outbound_flow_schema() -> Value {
    let mut values = OUTBOUND_FLOWS
        .iter()
        .map(|flow| Value::String((*flow).to_string()))
        .collect::<Vec<_>>();
    values.push(Value::Null);
    json!({
        "type": ["string", "null"],
        "enum": values
    })
}

fn vless_outbound_settings_schema() -> Value {
    json!({
        "type": "object",
        "required": ["vnext"],
        "properties": {
            "vnext": {
                "type": "array",
                "minItems": 1,
                "maxItems": 1,
                "items": {
                    "type": "object",
                    "required": ["address", "port", "users"],
                    "properties": {
                        "address": {"type": "string"},
                        "port": {"type": "integer", "minimum": 0, "maximum": 65535},
                        "users": {
                            "type": "array",
                            "minItems": 1,
                            "maxItems": 1,
                            "items": {
                                "type": "object",
                                "required": ["id"],
                                "properties": {
                                    "id": id_schema(),
                                    "flow": vless_outbound_flow_schema()
                                }
                            }
                        }
                    }
                }
            }
        }
    })
}

fn upstream_settings_schema() -> Value {
    let direct = json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["address", "port"],
        "properties": {
            "address": {"type": "string", "minLength": 1, "maxLength": 255},
            "port": {"type": "integer", "minimum": 1, "maximum": 65535},
            "user": {"type": "string", "minLength": 1},
            "pass": {"type": "string", "minLength": 1},
            "level": {"type": "integer", "minimum": 0, "maximum": 4294967295_u64},
            "email": {"type": ["string", "null"]}
        },
        "dependentRequired": {
            "user": ["pass"],
            "pass": ["user"]
        }
    });
    let legacy = json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["servers"],
        "properties": {
            "servers": {
                "type": "array",
                "minItems": 1,
                "maxItems": 1,
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["address", "port"],
                    "properties": {
                        "address": {"type": "string", "minLength": 1, "maxLength": 255},
                        "port": {"type": "integer", "minimum": 1, "maximum": 65535},
                        "users": {
                            "type": "array",
                            "maxItems": 1,
                            "items": {
                                "type": "object",
                                "additionalProperties": false,
                                "required": ["user", "pass"],
                                "properties": {
                                    "user": {"type": "string", "minLength": 1},
                                    "pass": {"type": "string", "minLength": 1},
                                    "level": {
                                        "type": "integer",
                                        "minimum": 0,
                                        "maximum": 4294967295_u64
                                    },
                                    "email": {"type": ["string", "null"]}
                                }
                            }
                        }
                    }
                }
            }
        }
    });
    json!({"anyOf": [direct, legacy]})
}

fn dns_rule_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["action"],
        "properties": {
            "action": {
                "type": "string",
                "pattern": ci_pattern(&["hijack", "return", "drop", "direct"])
            },
            "qType": {
                "anyOf": [
                    {"type": "integer", "minimum": 0, "maximum": 65535},
                    {"type": "string"},
                    {"type": "null"}
                ]
            },
            "domain": {"type": "array", "items": {"type": "string"}},
            "rCode": {"type": "integer", "minimum": 0, "maximum": 65535}
        }
    })
}

fn dns_outbound_settings_schema() -> Value {
    let network_schema = json!({
        "type": ["string", "null"],
        "pattern": ci_pattern_optional(&["tcp", "udp"])
    });
    json!({
        "type": ["object", "null"],
        "additionalProperties": false,
        "properties": {
            "rewriteNetwork": network_schema.clone(),
            "network": network_schema,
            "rewriteAddress": {"type": ["string", "null"]},
            "address": {"type": ["string", "null"]},
            "rewritePort": {"type": ["integer", "null"], "minimum": 0, "maximum": 65535},
            "port": {"type": ["integer", "null"], "minimum": 0, "maximum": 65535},
            "userLevel": {"type": ["integer", "null"], "minimum": 0, "maximum": 4294967295_u64},
            "rules": {"type": "array", "items": dns_rule_schema()},
            "nonIPQuery": {"type": "null"},
            "blockTypes": {"type": "null"}
        }
    })
}

fn add_fallback_limit_aliases(value: &mut Value) {
    match value {
        Value::Object(map) => {
            let is_fallback_limit = map
                .get("properties")
                .and_then(Value::as_object)
                .is_some_and(|properties| properties.contains_key("afterBytes"));
            if is_fallback_limit {
                let properties = map["properties"].as_object_mut().unwrap();
                for (lower, upper) in [
                    ("afterBytes", "AfterBytes"),
                    ("bytesPerSec", "BytesPerSec"),
                    ("burstBytesPerSec", "BurstBytesPerSec"),
                ] {
                    let schema = properties[lower].clone();
                    properties.insert(upper.into(), schema);
                }
                map.insert(
                    "not".into(),
                    json!({
                        "anyOf": [
                            {"required": ["afterBytes", "AfterBytes"]},
                            {"required": ["bytesPerSec", "BytesPerSec"]},
                            {"required": ["burstBytesPerSec", "BurstBytesPerSec"]}
                        ]
                    }),
                );
            }
            for child in map.values_mut() {
                add_fallback_limit_aliases(child);
            }
        }
        Value::Array(items) => {
            for child in items {
                add_fallback_limit_aliases(child);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, path::Path};

    use serde_json::json;

    use super::*;

    fn validator() -> jsonschema::Validator {
        jsonschema::validator_for(&Config::json_schema()).unwrap()
    }

    fn config(inbounds: Value, outbounds: Value) -> Value {
        json!({"inbounds": inbounds, "outbounds": outbounds})
    }

    fn valid_config(config: &Value) -> bool {
        serde_json::from_value::<Config>(config.clone()).is_ok()
            && Config::validate_detailed(&serde_json::from_value::<Config>(config.clone()).unwrap())
                .is_empty()
    }

    #[test]
    fn schema_validates_shipped_examples() {
        let schema = Config::json_schema();
        jsonschema::meta::validate(&schema).unwrap();
        let validator = jsonschema::validator_for(&schema).unwrap();
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../configs");
        for group in ["client", "examples", "gateway", "server"] {
            let mut count = 0;
            for entry in fs::read_dir(root.join(group)).unwrap() {
                let path = entry.unwrap().path();
                if !path.extension().is_some_and(|ext| ext == "json") {
                    continue;
                }
                let value: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
                validator.validate(&value).unwrap_or_else(|err| {
                    panic!("{}: {}: {err}", path.display(), err.instance_path())
                });
                let config: Config = serde_json::from_value(value).unwrap();
                let issues = config.validate_detailed();
                let transparent = path
                    .file_name()
                    .is_some_and(|name| name == "tproxy-minimal.json");
                if cfg!(target_os = "linux") || !transparent {
                    assert!(issues.is_empty(), "{}: {issues:?}", path.display());
                } else {
                    assert!(
                        issues.iter().any(|issue| issue.message.contains("Linux")),
                        "{}: {issues:?}",
                        path.display()
                    );
                }
                count += 1;
            }
            assert!(count > 0, "no examples in {group}");
        }
    }

    #[test]
    fn schema_requires_nonempty_endpoints_and_typed_fields() {
        let validator = jsonschema::validator_for(&Config::json_schema()).unwrap();
        for invalid in [
            json!({}),
            json!({"inbounds": [], "outbounds": [{"protocol":"freedom"}]}),
            json!({"inbounds": [{"protocol":"socks"}], "outbounds": []}),
            json!({"inbounds": [{"protocol":"socks","port":65536}], "outbounds":[{"protocol":"freedom"}]}),
            json!({"inbounds": [{"protocol":"socks"}], "outbounds":[{"streamSettings":{}}]}),
        ] {
            assert!(!validator.is_valid(&invalid), "{invalid}");
        }
    }

    #[test]
    fn stream_schema_matches_custom_input_forms() {
        let validator = jsonschema::validator_for(&Config::json_schema()).unwrap();
        for (stream, expected) in [
            (
                json!({"network":"raw","tlsSettings":{"certificates":[{"certificate":["a","b"],"key":"c"}]}}),
                true,
            ),
            (
                json!({"network":"xhttp","splithttpSettings":{"xPaddingBytes":"1-10","scMaxEachPostBytes":5,"downloadSettings":{"network":"tcp"}}}),
                true,
            ),
            (json!({"network":"unknown"}), false),
            (json!({"xhttpSettings":{}, "splithttpSettings":{}}), false),
            (json!({"tlsSettings":{"unknown":true}}), false),
            (json!({"realitySettings":{"privateKey":42}}), false),
        ] {
            let value = json!({
                "inbounds": [{"protocol":"socks"}],
                "outbounds": [{"protocol":"freedom","streamSettings":stream}]
            });
            assert_eq!(
                serde_json::from_value::<Config>(value.clone()).is_ok(),
                expected,
                "{value}"
            );
            assert_eq!(validator.is_valid(&value), expected, "{value}");
        }
        for (stream, expected) in [
            (json!({"network":"ws"}), false),
            (json!({"network":"httpupgrade"}), false),
            (json!({"network":"xhttp"}), false),
            (json!({"network":"ws","wsSettings":{}}), true),
            (json!({"security":"TLS"}), true),
            (json!({"security":""}), true),
            (json!({"security":"xtls"}), false),
            (
                json!({"network":"ws","wsSettings":{},"security":"reality"}),
                false,
            ),
        ] {
            let value = json!({
                "inbounds": [{"protocol":"socks"}],
                "outbounds": [{"protocol":"freedom","streamSettings":stream}]
            });
            assert_eq!(validator.is_valid(&value), expected, "{value}");
        }
    }

    #[test]
    fn protocol_vocabularies_match_parser_case_rules() {
        let validator = validator();
        for protocol in [
            "vless",
            "VLESS",
            "VlEsS",
            "socks",
            "SOCKS",
            "http",
            "HTTP",
            "dokodemo-door",
            "DOKODEMO-DOOR",
        ] {
            let value = config(
                json!([{"protocol": protocol, "settings": {}}]),
                json!([{"protocol": "freedom"}]),
            );
            assert!(validator.is_valid(&value), "{value}");
        }
        for protocol in ["vmess", "trojan", "vless ", ""] {
            let value = config(
                json!([{"protocol": protocol, "settings": {}}]),
                json!([{"protocol": "freedom"}]),
            );
            assert!(!validator.is_valid(&value), "{value}");
        }
        for protocol in ["freedom", "blackhole"] {
            let value = config(
                json!([{"protocol": "socks", "settings": {}}]),
                json!([{"protocol": protocol, "settings": {}}]),
            );
            assert!(validator.is_valid(&value), "{value}");
        }
        for protocol in ["FREEDOM", "Vless", "VMESS", "trojan"] {
            let value = config(
                json!([{"protocol": "socks", "settings": {}}]),
                json!([{"protocol": protocol}]),
            );
            assert!(!validator.is_valid(&value), "{value}");
        }
    }

    #[test]
    fn vless_inbound_settings_schema_and_compiler_agree() {
        let validator = validator();
        let base = |settings: Value| {
            config(
                json!([{
                    "listen": "127.0.0.1",
                    "port": 10086,
                    "protocol": "vless",
                    "settings": settings
                }]),
                json!([{"protocol": "freedom"}]),
            )
        };
        for settings in [
            json!({}),
            json!({"clients": null}),
            json!({"decryption": "none"}),
            json!({
                "clients": [{
                    "id": "12345678-1234-1234-1234-123456789abc",
                    "email": "a@example.com",
                    "flow": "none"
                }],
                "decryption": "none",
                "maxConnections": 10
            }),
            json!({"clients": [{"id": "hello"}]}),
            json!({"clients": [{"id": "12345678123412341234123456789abc"}]}),
        ] {
            let value = base(settings);
            assert!(validator.is_valid(&value), "{value}");
            assert!(valid_config(&value), "{value}");
        }
        for settings in [
            json!({"clients": {}}),
            json!({"clients": [{}]}),
            json!({"clients": [{"id": ""}]}),
            json!({"clients": [{"id": "1234567890123456789012345678901234567"}]}),
            json!({"clients": [{"id": 42}]}),
            json!({"clients": [{"id": "12345678-1234-1234-1234-123456789abc", "flow": "xtls-rprx-vision"}]}),
            json!({"clients": [{"id": "12345678-1234-1234-1234-123456789abc", "flow": "xtls-rprx-vision-udp443"}]}),
            json!({"clients": [{"id": "12345678-1234-1234-1234-123456789abc", "flow": "bad-flow"}]}),
            json!({"clients": [{"id": "12345678-1234-1234-1234-123456789abc", "flow": 42}]}),
            json!({"maxConnections": 0}),
            json!({"maxConnections": "10"}),
        ] {
            let value = base(settings);
            assert!(!validator.is_valid(&value), "{value}");
            assert!(!valid_config(&value), "{value}");
        }
    }

    #[test]
    fn vless_inbound_flow_matrix_matches_compiler() {
        let validator = validator();
        let base = |stream: Option<Value>, clients: Value| {
            let mut inbound = json!({
                "listen": "127.0.0.1",
                "port": 10443,
                "protocol": "vless",
                "settings": {
                    "clients": clients,
                    "decryption": "none"
                }
            });
            if let Some(stream) = stream {
                inbound["streamSettings"] = stream;
            }
            config(json!([inbound]), json!([{"protocol": "freedom"}]))
        };
        let reality_tcp = json!({
            "network": "tcp",
            "security": "reality",
            "realitySettings": {
                "dest": "www.microsoft.com:443",
                "serverNames": ["www.microsoft.com"],
                "privateKey": "4A7MbVgIOmE1OlGbZF7mhw6Sdp7t2lSBSpbFKm4R9mE",
                "shortIds": [""]
            }
        });
        let reality_xhttp = json!({
            "network": "xhttp",
            "security": "reality",
            "xhttpSettings": {},
            "realitySettings": {
                "dest": "www.microsoft.com:443",
                "serverNames": ["www.microsoft.com"],
                "privateKey": "4A7MbVgIOmE1OlGbZF7mhw6Sdp7t2lSBSpbFKm4R9mE",
                "shortIds": [""]
            }
        });
        let client =
            |flow: Value| json!([{"id": "12345678-1234-1234-1234-123456789abc", "flow": flow}]);
        for flow in [json!(null), json!(""), json!("none")] {
            for stream in [
                None,
                Some(json!({"network":"tcp","security":"none"})),
                Some(reality_tcp.clone()),
                Some(reality_xhttp.clone()),
            ] {
                let value = base(stream, client(flow.clone()));
                assert!(validator.is_valid(&value), "{value}");
                assert!(valid_config(&value), "{value}");
            }
        }
        let vision = base(Some(reality_tcp.clone()), client(json!("xtls-rprx-vision")));
        assert!(validator.is_valid(&vision), "{vision}");
        assert!(valid_config(&vision), "{vision}");
        for stream in [
            None,
            Some(json!({"network":"tcp","security":"none"})),
            Some(reality_xhttp.clone()),
        ] {
            let value = base(stream, client(json!("xtls-rprx-vision")));
            assert!(!validator.is_valid(&value), "{value}");
            assert!(!valid_config(&value), "{value}");
        }
        for flow in [
            json!("xtls-rprx-vision-udp443"),
            json!("bad-flow"),
            json!(42),
        ] {
            let value = base(Some(reality_tcp.clone()), client(flow));
            assert!(!validator.is_valid(&value), "{value}");
            assert!(!valid_config(&value), "{value}");
        }
    }

    #[test]
    fn vless_fallbacks_schema_matches_compiler() {
        let validator = validator();
        let base = |fallbacks: Value| {
            config(
                json!([{
                    "listen": "127.0.0.1",
                    "port": 10443,
                    "protocol": "vless",
                    "settings": {
                        "clients": [{"id": "12345678-1234-1234-1234-123456789abc"}],
                        "decryption": "none",
                        "fallbacks": fallbacks
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "reality",
                        "realitySettings": {
                            "dest": "addons.mozilla.org:443",
                            "serverNames": ["addons.mozilla.org"],
                            "privateKey": "4A7MbVgIOmE1OlGbZF7mhw6Sdp7t2lSBSpbFKm4R9mE",
                            "shortIds": [""]
                        }
                    }
                }]),
                json!([{"protocol": "freedom"}]),
            )
        };
        for fallbacks in [
            json!(null),
            json!([]),
            json!([{"dest": 443}]),
            json!([{"dest": "443"}]),
            json!([{"dest": "example.com:8443", "name": "www.example.com", "alpn": "h2", "path": "/ws", "type": "tcp", "xver": 2}]),
        ] {
            let value = base(fallbacks);
            assert!(validator.is_valid(&value), "{value}");
            assert!(valid_config(&value), "{value}");
        }
        for fallbacks in [
            json!([{}]),
            json!([{"dest": 70000}]),
            json!([{"dest": "example.com:443", "path": 5}]),
            json!([{"dest": "example.com:443", "type": "udp"}]),
            json!([{"dest": "example.com:443", "xver": 3}]),
            json!([{"dest": "example.com:443", "from": 80}]),
        ] {
            let value = base(fallbacks);
            assert!(!validator.is_valid(&value), "{value}");
            assert!(!valid_config(&value), "{value}");
        }
    }

    #[test]
    fn socks_http_inbound_settings_schema_and_compiler_agree() {
        let validator = validator();
        let socks = |settings: Value| {
            config(
                json!([{
                    "listen": "127.0.0.1",
                    "port": 10808,
                    "protocol": "socks",
                    "settings": settings
                }]),
                json!([{"protocol": "freedom"}]),
            )
        };
        for settings in [
            json!({}),
            json!({"udp": true, "ip": "127.0.0.1", "maxConnections": 5}),
            json!({"auth": "password", "accounts": [{"user": "u", "pass": "p"}]}),
            json!({"auth": "password", "users": {"u": "p"}}),
            json!({"auth": "noauth", "accounts": []}),
        ] {
            let value = socks(settings);
            assert!(validator.is_valid(&value), "{value}");
            assert!(valid_config(&value), "{value}");
        }
        for settings in [
            json!({"auth": "PASSWORD", "accounts": []}),
            json!({"auth": "password"}),
            json!({"auth": "noauth", "accounts": [{"user": "u", "pass": "p"}]}),
            json!({"accounts": [{"user": "u", "pass": "p"}]}),
            json!({"auth": "password", "accounts": [{"user": "u"}]}),
            json!({"udp": "yes"}),
            json!({"maxConnections": 0}),
        ] {
            let value = socks(settings);
            assert!(!validator.is_valid(&value), "{value}");
            assert!(!valid_config(&value), "{value}");
        }

        let http = |settings: Value| {
            config(
                json!([{
                    "listen": "127.0.0.1",
                    "port": 10810,
                    "protocol": "http",
                    "settings": settings
                }]),
                json!([{"protocol": "freedom"}]),
            )
        };
        for settings in [
            json!({}),
            json!({"accounts": [{"user": "u", "pass": "p"}], "allowTransparent": true}),
            json!({"users": {"u": "p"}, "maxConnections": 2}),
        ] {
            let value = http(settings);
            assert!(validator.is_valid(&value), "{value}");
            assert!(valid_config(&value), "{value}");
        }
        for settings in [
            json!({"accounts": [{"user": "u"}]}),
            json!({"accounts": {"u": 42}}),
            json!({"allowTransparent": "yes"}),
            json!({"maxConnections": 0}),
        ] {
            let value = http(settings);
            assert!(!validator.is_valid(&value), "{value}");
            assert!(!valid_config(&value), "{value}");
        }
    }

    #[test]
    fn dokodemo_settings_schema_aliases_and_compiler_agree() {
        let validator = validator();
        let base = |settings: Value| {
            config(
                json!([{
                    "listen": "127.0.0.1",
                    "port": 12345,
                    "protocol": "dokodemo-door",
                    "settings": settings
                }]),
                json!([{"protocol": "freedom"}]),
            )
        };
        for settings in [
            json!({}),
            json!({"allowedNetwork": "tcp,udp", "rewriteAddress": "127.0.0.1", "rewritePort": 8080}),
            json!({"network": ["TCP", "udp"], "address": "example.com", "port": 443}),
            json!({"portMap": {"8080": "127.0.0.1:80", "8081": "[::1]:443", "8082": ":8443"}}),
            json!({"tproxy": "off"}),
        ] {
            let value = base(settings);
            assert!(validator.is_valid(&value), "{value}");
            assert!(valid_config(&value), "{value}");
        }
        for settings in [
            json!({"unknown": true}),
            json!({"allowedNetwork": 42}),
            json!({"portMap": {"80": 81}}),
            json!({"tproxy": "TPROXY"}),
            json!({"allowedNetwork": "tcp", "network": "udp"}),
            json!({"followRedirect": "yes"}),
            json!({"rewritePort": 70000}),
        ] {
            let value = base(settings);
            assert!(!validator.is_valid(&value), "{value}");
            assert!(!valid_config(&value), "{value}");
        }
    }

    #[test]
    fn outbound_settings_schema_and_compiler_agree() {
        let validator = validator();
        let base = |outbounds: Value| {
            config(
                json!([{"listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": {}}]),
                outbounds,
            )
        };
        for outbound in [
            json!({"protocol": "freedom", "settings": {"domainStrategy": "UseIPv4", "targetStrategy": "ForceIP"}}),
            json!({"protocol": "freedom", "settings": {"finalRules": [{"action": "Allow", "network": "TCP,udp", "port": "80,443-445", "ip": ["127.0.0.0/8"], "blockDelay": "30-90"}]}}),
            json!({"protocol": "freedom", "settings": {"finalRules": [{"action": "block", "blockDelay": 5}]}}),
            json!({"protocol": "blackhole", "settings": {}}),
            json!({"protocol": "vless", "streamSettings": {"network": "tcp", "security": "none"}, "settings": {"vnext": [{"address": "127.0.0.1", "port": 443, "users": [{"id": "12345678-1234-1234-1234-123456789abc", "flow": ""}]}]}}),
            json!({"protocol": "vless", "streamSettings": {"network": "tcp", "security": "none"}, "settings": {"vnext": [{"address": "127.0.0.1", "port": 443, "users": [{"id": "12345678-1234-1234-1234-123456789abc", "flow": null}]}]}}),
            json!({"protocol": "vless", "streamSettings": {"network": "tcp", "security": "none"}, "settings": {"vnext": [{"address": "127.0.0.1", "port": 443, "users": [{"id": "12345678-1234-1234-1234-123456789abc", "flow": "none"}]}]}}),
            json!({"protocol": "socks", "settings": {"address": "127.0.0.1", "port": 1080, "user": "u", "pass": "p"}}),
            json!({"protocol": "http", "settings": {"servers": [{"address": "127.0.0.1", "port": 8080, "users": [{"user": "u", "pass": "p"}]}]}}),
        ] {
            let value = base(json!([outbound]));
            assert!(validator.is_valid(&value), "{value}");
            assert!(valid_config(&value), "{value}");
        }
        for outbound in [
            json!({"protocol": "vless", "settings": {}}),
            json!({"protocol": "vless", "settings": {"vnext": []}}),
            json!({"protocol": "vless", "settings": {"vnext": [{"address": "127.0.0.1", "port": 443, "users": []}]}}),
            json!({"protocol": "vless", "streamSettings": {"network": "tcp", "security": "none"}, "settings": {"vnext": [
                {"address": "127.0.0.1", "port": 443, "users": [{"id": "12345678-1234-1234-1234-123456789abc"}]},
                {"address": "127.0.0.1", "port": 444, "users": [{"id": "12345678-1234-1234-1234-123456789abd"}]}
            ]}}),
            json!({"protocol": "vless", "streamSettings": {"network": "tcp", "security": "none"}, "settings": {"vnext": [
                {"address": "127.0.0.1", "port": 443, "users": [
                    {"id": "12345678-1234-1234-1234-123456789abc"},
                    {"id": "12345678-1234-1234-1234-123456789abd"}
                ]}
            ]}}),
            json!({"protocol": "vless", "settings": {"vnext": [{"address": "127.0.0.1", "port": 70000, "users": [{"id": "12345678-1234-1234-1234-123456789abc"}]}]}}),
            json!({"protocol": "vless", "settings": {"vnext": [{"address": "127.0.0.1", "port": 443, "users": [{"id": "12345678-1234-1234-1234-123456789abc", "flow": "bad-flow"}]}]}}),
            json!({"protocol": "vless", "streamSettings": {"network": "tcp", "security": "none"}, "settings": {"vnext": [{"address": "127.0.0.1", "port": 443, "users": [{"id": "12345678-1234-1234-1234-123456789abc", "flow": 42}]}]}}),
            json!({"protocol": "socks", "settings": {"address": "127.0.0.1", "port": 1080, "unknown": 1}}),
            json!({"protocol": "socks", "settings": {"address": "127.0.0.1", "port": 1080, "user": "u"}}),
            json!({"protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 1080, "users": [{"user": "a", "pass": "b"}, {"user": "c", "pass": "d"}]}]}}),
            json!({"protocol": "freedom", "settings": {"finalRules": [{}]}}),
            json!({"protocol": "freedom", "settings": {"finalRules": [{"action": "deny"}]}}),
            json!({"protocol": "freedom", "settings": {"domainStrategy": "UseSys"}}),
        ] {
            let value = base(json!([outbound]));
            assert!(!validator.is_valid(&value), "{value}");
            assert!(!valid_config(&value), "{value}");
        }
    }

    #[test]
    fn dns_outbound_schema_and_compiler_agree() {
        let validator = validator();
        let base = |settings: Value| {
            json!({
                "inbounds": [{"listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": {}}],
                "outbounds": [{"protocol": "dns", "settings": settings}],
                "dns": {"servers": ["1.1.1.1"]}
            })
        };
        for settings in [
            json!({}),
            json!({
                "rewriteNetwork": "tcp",
                "rewriteAddress": "1.1.1.1",
                "rewritePort": 53,
                "rules": [
                    {"action": "hijack", "qType": 1, "domain": ["example.com"]},
                    {"action": "return", "qType": "28,53-55", "rCode": 3},
                    {"action": "drop"},
                    {"action": "direct"}
                ]
            }),
        ] {
            let value = base(settings);
            assert!(validator.is_valid(&value), "{value}");
            assert!(valid_config(&value), "{value}");
        }
        for settings in [
            json!({"unknown": true}),
            json!({"rewriteNetwork": "icmp"}),
            json!({"nonIPQuery": "drop"}),
            json!({"rules": [{"action": "unknown"}]}),
            json!({"rules": [{"action": "return", "rCode": 70000}]}),
            json!({"rules": [{"action": "return", "qType": 70000}]}),
        ] {
            let value = base(settings);
            assert!(!validator.is_valid(&value), "{value}");
            assert!(!valid_config(&value), "{value}");
        }
    }

    #[test]
    fn schema_aliases_are_accepted_without_rejecting_valid_configs() {
        let validator = validator();
        let base = |stream: Value| {
            config(
                json!([{"listen": "127.0.0.1", "port": 10443, "protocol": "vless", "settings": {"clients": [{"id": "12345678-1234-1234-1234-123456789abc"}]}, "streamSettings": stream}]),
                json!([{"protocol": "freedom"}]),
            )
        };
        for stream in [
            json!({
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "target": "addons.mozilla.org:443",
                    "serverNames": ["addons.mozilla.org"],
                    "privateKey": "4A7MbVgIOmE1OlGbZF7mhw6Sdp7t2lSBSpbFKm4R9mE",
                    "shortIds": ["", "abcd1234"],
                    "xver": 0,
                    "limitFallbackUpload": {"AfterBytes": 1, "BytesPerSec": 2, "BurstBytesPerSec": 4},
                    "limitFallbackDownload": {"afterBytes": 1, "bytesPerSec": 2, "burstBytesPerSec": 4}
                }
            }),
            json!({
                "network": "xhttp",
                "splithttpSettings": {"xPaddingBytes": "1-10"}
            }),
        ] {
            let value = base(stream);
            assert!(validator.is_valid(&value), "{value}");
        }
        let both = base(
            json!({"network": "tcp", "security": "reality", "realitySettings": {"dest": "a:1", "target": "b:2"}}),
        );
        assert!(!validator.is_valid(&both), "{both}");
        let bad_short = base(
            json!({"network": "tcp", "security": "reality", "realitySettings": {"shortId": "xyz"}}),
        );
        assert!(!validator.is_valid(&bad_short), "{bad_short}");
        let both_alias = base(json!({
            "network": "tcp",
            "security": "reality",
            "realitySettings": {
                "limitFallbackUpload": {"afterBytes": 1, "AfterBytes": 2}
            }
        }));
        assert!(!validator.is_valid(&both_alias), "{both_alias}");
    }
}
