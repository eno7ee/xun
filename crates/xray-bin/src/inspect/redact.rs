//! Sensitive-value collection and structural redaction.

use std::collections::BTreeSet;

use serde_json::{Map, Value};

use super::{join_path, normalize_key};

#[derive(Default)]
pub(super) struct Redactor {
    secrets: BTreeSet<String>,
}

impl Redactor {
    pub(super) fn from_value(value: &Value) -> Self {
        let mut redactor = Self::default();
        redactor.collect_value(value);
        redactor
    }

    pub(super) fn extend_value(&mut self, value: &Value) {
        self.collect_value(value);
    }

    fn collect_value(&mut self, value: &Value) {
        collect_secrets(value, false, &mut self.secrets);
    }

    pub(super) fn scrub_error(&self, text: &str) -> String {
        let mut out = redact_structural(text);
        let mut secrets = self.secrets.iter().collect::<Vec<_>>();
        secrets.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
        for secret in secrets {
            if secret.is_empty() {
                continue;
            }
            let debug_form = format!("{secret:?}");
            out = out.replace(debug_form.as_str(), "\"[redacted]\"");
            let double_quoted = format!("\"{secret}\"");
            out = out.replace(double_quoted.as_str(), "\"[redacted]\"");
            let single_quoted = format!("'{secret}'");
            out = out.replace(single_quoted.as_str(), "'[redacted]'");
            if secret.len() >= 12 {
                out = out.replace(secret.as_str(), "[redacted]");
            }
        }
        out
    }

    pub(super) fn scrub_path(&self, path: &str) -> String {
        let mut out = String::new();
        let mut token = String::new();
        for character in path.chars() {
            if matches!(character, '.' | '[' | ']') {
                if !token.is_empty() {
                    if self.secrets.contains(&token) {
                        out.push_str("[redacted]");
                    } else {
                        out.push_str(&token);
                    }
                    token.clear();
                }
                out.push(character);
            } else {
                token.push(character);
            }
        }
        if !token.is_empty() {
            if self.secrets.contains(&token) {
                out.push_str("[redacted]");
            } else {
                out.push_str(&token);
            }
        }
        out
    }
}

fn is_sensitive_key(key: &str) -> bool {
    let normalized = normalize_key(key);
    if normalized.is_empty() {
        return false;
    }
    if matches!(
        normalized.as_str(),
        "privatekey"
            | "mldsa65seed"
            | "mldsa65verify"
            | "shortid"
            | "shortids"
            | "password"
            | "passwd"
            | "pass"
            | "pwd"
            | "token"
            | "apikey"
            | "secret"
            | "clientsecret"
            | "authorization"
            | "proxyauthorization"
            | "cookie"
            | "setcookie"
            | "user"
            | "username"
            | "id"
            | "uuid"
            | "email"
            | "key"
    ) {
        return true;
    }
    normalized.contains("token")
        || normalized.contains("secret")
        || normalized.contains("password")
        || normalized.contains("passwd")
        || normalized.contains("authorization")
        || normalized.contains("cookie")
        || normalized.contains("privatekey")
        || normalized.contains("apikey")
        || normalized.contains("shortid")
}

fn collect_secrets(value: &Value, collect_all: bool, out: &mut BTreeSet<String>) {
    match value {
        Value::Object(object) => {
            for (key, child) in object {
                let normalized = normalize_key(key);
                if matches!(normalized.as_str(), "accounts" | "users") {
                    match child {
                        Value::Object(_) => collect_sensitive_subtree(child, true, out),
                        Value::Array(array) => {
                            for entry in array {
                                collect_secrets(entry, false, out);
                            }
                        }
                        _ => collect_sensitive_subtree(child, false, out),
                    }
                } else if collect_all || is_sensitive_key(key) {
                    collect_sensitive_subtree(child, false, out);
                } else {
                    collect_secrets(child, false, out);
                }
            }
        }
        Value::Array(array) => {
            for child in array {
                collect_secrets(child, collect_all, out);
            }
        }
        Value::String(text) => {
            if collect_all {
                if !text.is_empty() {
                    out.insert(text.clone());
                }
            } else {
                if looks_like_uuid(text) {
                    out.insert(text.clone());
                }
                if text.contains("PRIVATE KEY") {
                    out.insert(text.clone());
                }
                collect_url_credentials(text, out);
            }
        }
        _ => {}
    }
}

fn collect_sensitive_subtree(value: &Value, collect_keys: bool, out: &mut BTreeSet<String>) {
    match value {
        Value::Object(object) => {
            for (key, child) in object {
                if collect_keys && !key.is_empty() {
                    out.insert(key.clone());
                }
                collect_sensitive_subtree(child, false, out);
            }
        }
        Value::Array(array) => {
            for child in array {
                collect_sensitive_subtree(child, false, out);
            }
        }
        Value::String(text) => {
            if !text.is_empty() {
                out.insert(text.clone());
            }
            if text.contains("PRIVATE KEY") {
                out.insert(text.clone());
            }
            collect_url_credentials(text, out);
        }
        _ => {}
    }
}

fn collect_url_credentials(text: &str, out: &mut BTreeSet<String>) {
    let mut rest = text;
    while let Some(position) = rest.find("://") {
        let scheme_end = position + 3;
        let after = &rest[scheme_end..];
        let authority_len = after
            .find(|character: char| {
                character == '/'
                    || character == '?'
                    || character == '#'
                    || character.is_whitespace()
                    || character == '"'
                    || character == '\''
                    || character == '<'
                    || character == '>'
                    || character == ','
                    || character == ')'
            })
            .unwrap_or(after.len());
        let authority = &after[..authority_len];
        if let Some(at) = authority.rfind('@') {
            for part in authority[..at].split(':') {
                if !part.is_empty() {
                    out.insert(part.to_string());
                }
            }
        }
        rest = &after[authority_len..];
    }
}

fn looks_like_uuid(text: &str) -> bool {
    let compact = text.replace('-', "");
    compact.len() == 32
        && compact
            .chars()
            .all(|character| character.is_ascii_hexdigit())
}

fn redact_url_userinfo(input: &str) -> String {
    let mut out = String::new();
    let mut rest = input;
    while let Some(position) = rest.find("://") {
        let scheme_end = position + 3;
        out.push_str(&rest[..scheme_end]);
        let after = &rest[scheme_end..];
        let authority_len = after
            .find(|character: char| {
                character == '/'
                    || character == '?'
                    || character == '#'
                    || character.is_whitespace()
                    || character == '"'
                    || character == '\''
                    || character == '<'
                    || character == '>'
                    || character == ','
                    || character == ')'
            })
            .unwrap_or(after.len());
        let authority = &after[..authority_len];
        if let Some(at) = authority.rfind('@') {
            out.push_str("[redacted]");
            out.push_str(&authority[at..]);
        } else {
            out.push_str(authority);
        }
        rest = &after[authority_len..];
    }
    out.push_str(rest);
    out
}

fn redact_bearer(input: &str) -> String {
    let mut out = String::new();
    let mut rest = input;
    loop {
        let lower = rest.to_ascii_lowercase();
        let Some(position) = lower.find("bearer ") else {
            out.push_str(rest);
            break;
        };
        let token_start = position + "bearer ".len();
        out.push_str(&rest[..token_start]);
        let token_end = rest[token_start..]
            .find(|character: char| {
                character.is_whitespace()
                    || character == '"'
                    || character == '\''
                    || character == ','
                    || character == ')'
            })
            .map(|offset| token_start + offset)
            .unwrap_or(rest.len());
        out.push_str("[redacted]");
        rest = &rest[token_end..];
    }
    out
}

pub(super) fn sanitize_value(value: &Value, path: &str) -> Value {
    if path_is_sensitive(path) {
        return redact_sensitive_value(value, true);
    }
    match value {
        Value::Object(object) => {
            let mut out = Map::new();
            for (key, child) in object {
                let child_path = join_path(path, key);
                let normalized = normalize_key(key);
                if matches!(normalized.as_str(), "accounts" | "users") {
                    out.insert(
                        key.clone(),
                        redact_sensitive_value(child, child.is_object()),
                    );
                } else if is_sensitive_key(key) {
                    out.insert(key.clone(), redact_sensitive_value(child, false));
                } else {
                    out.insert(key.clone(), sanitize_value(child, &child_path));
                }
            }
            Value::Object(out)
        }
        Value::Array(array) => Value::Array(
            array
                .iter()
                .enumerate()
                .map(|(index, item)| sanitize_value(item, &format!("{path}[{index}]")))
                .collect(),
        ),
        Value::String(text) => Value::String(redact_structural(text)),
        other => other.clone(),
    }
}

fn path_is_sensitive(path: &str) -> bool {
    path.split(['.', '[', ']'])
        .filter(|token| !token.is_empty() && token.chars().any(|c| c.is_ascii_alphabetic()))
        .any(|token| {
            let normalized = normalize_key(token);
            normalized == "accounts" || normalized == "users" || is_sensitive_key(token)
        })
}

pub(crate) fn redact_structural(text: &str) -> String {
    redact_bearer(&redact_url_userinfo(text))
}

fn redact_sensitive_value(value: &Value, redact_keys: bool) -> Value {
    match value {
        Value::Object(object) => {
            let mut out = Map::new();
            for (key, child) in object {
                let output_key = if redact_keys {
                    "[redacted]".to_string()
                } else {
                    key.clone()
                };
                out.insert(output_key, redact_sensitive_value(child, redact_keys));
            }
            Value::Object(out)
        }
        Value::Array(array) => Value::Array(
            array
                .iter()
                .map(|item| redact_sensitive_value(item, false))
                .collect(),
        ),
        _ => Value::String("[redacted]".to_string()),
    }
}
