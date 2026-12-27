//! Versioned management command output.

use std::sync::OnceLock;

use serde_json::{Value, json};

pub const SCHEMA_VERSION: u32 = 1;
pub const CONFIG_READ: &str = "config_read";
pub const CONFIG_PARSE: &str = "config_parse";
pub const CONFIG_INVALID: &str = "config_invalid";
pub const CONFIG_VALID: &str = "config_valid";
pub const CONFIG_STRICT: &str = "config_strict";
pub const UNKNOWN_COMMAND: &str = "unknown_command";
pub const INVALID_ARGUMENTS: &str = "invalid_arguments";
pub const UNSUPPORTED_OUTPUT: &str = "unsupported_output";
pub const COMMAND_FAILED: &str = "command_failed";
pub const DOCTOR_FAILED: &str = "doctor_failed";

static VERSIONED: OnceLock<bool> = OnceLock::new();

pub fn set_versioned(enabled: bool) {
    VERSIONED.set(enabled).expect("output mode already set");
}

pub fn versioned() -> bool {
    VERSIONED.get().copied().unwrap_or(false)
}

pub fn enabled(json: bool) -> bool {
    json || versioned()
}

pub fn report(command: &str, mut payload: Value, error_code: Option<&str>) -> Value {
    if versioned() {
        payload["schema_version"] = json!(SCHEMA_VERSION);
        payload["command"] = json!(command);
        payload["ok"] = json!(error_code.is_none());
        if let Some(code) = error_code {
            payload["error_code"] = json!(code);
        }
    }
    payload
}

pub fn failure_summary(error: &anyhow::Error) -> (&'static str, String) {
    if let Some(parse) = error.downcast_ref::<serde_json::Error>()
        && parse.line() > 0
    {
        return (
            CONFIG_PARSE,
            format!(
                "failed to parse configuration JSON at line {} column {}",
                parse.line(),
                parse.column()
            ),
        );
    }
    if let Some(io) = error.downcast_ref::<std::io::Error>() {
        let reason = match io.kind() {
            std::io::ErrorKind::NotFound => "not found",
            std::io::ErrorKind::PermissionDenied => "permission denied",
            std::io::ErrorKind::InvalidInput => "invalid input",
            std::io::ErrorKind::TimedOut => "timed out",
            _ => "I/O error",
        };
        return (
            CONFIG_READ,
            format!("failed to read configuration: {reason}"),
        );
    }
    (COMMAND_FAILED, "management command failed".to_string())
}

pub struct Failure {
    pub code: &'static str,
    pub error: anyhow::Error,
}

impl Failure {
    pub fn new(code: &'static str, error: anyhow::Error) -> Self {
        Self { code, error }
    }

    pub fn load(error: anyhow::Error) -> Self {
        if let Some(parse) = error.downcast_ref::<serde_json::Error>() {
            let context = crate::inspect::redact_structural(&error.to_string());
            return Self::new(
                CONFIG_PARSE,
                anyhow::anyhow!(
                    "Failed to load configuration: {context} at line {} column {}",
                    parse.line(),
                    parse.column()
                ),
            );
        }
        let context = crate::inspect::redact_structural(&error.to_string());
        let root = error
            .chain()
            .last()
            .map(|cause| crate::inspect::redact_structural(&cause.to_string()))
            .filter(|root| !root.is_empty() && root != &context);
        let detail = match root {
            Some(root) => format!("{context}: {root}"),
            None => context,
        };
        let message = if detail.starts_with("Failed to load configuration") {
            detail
        } else {
            format!("Failed to load configuration: {detail}")
        };
        Self::new(CONFIG_READ, anyhow::anyhow!(message))
    }

    pub fn message(&self) -> String {
        crate::inspect::redact_structural(&self.error.to_string())
    }

    pub fn payload(&self) -> Value {
        json!({"error": self.message()})
    }

    pub fn print(&self, command: &str) {
        println!("{}", report(command, self.payload(), Some(self.code)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_summary_classifies_typed_errors_without_echoing_messages() {
        let parse = serde_json::from_str::<Value>("{").expect_err("malformed JSON");
        let (code, message) = failure_summary(&anyhow::Error::new(parse));
        assert_eq!(code, CONFIG_PARSE);
        assert!(
            message.contains("line") && message.contains("column"),
            "{message}"
        );

        let io = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "sensitive-io-detail");
        let (code, message) = failure_summary(&anyhow::Error::new(io));
        assert_eq!(code, CONFIG_READ);
        assert!(message.contains("permission denied"), "{message}");
        assert!(!message.contains("sensitive-io-detail"), "{message}");

        let arbitrary = anyhow::anyhow!("configuration file not found: sensitive-path");
        let (code, message) = failure_summary(&arbitrary);
        assert_eq!(code, COMMAND_FAILED);
        assert_eq!(message, "management command failed");
    }

    #[test]
    fn load_uses_typed_parse_category_and_retains_safe_read_root() {
        let parse = serde_json::from_str::<Value>("{").expect_err("malformed JSON");
        let failure = Failure::load(anyhow::Error::new(parse));
        assert_eq!(failure.code, CONFIG_PARSE);
        let message = failure.message();
        assert!(
            message.contains("line") && message.contains("column"),
            "{message}"
        );

        let io = std::io::Error::new(std::io::ErrorKind::NotFound, "missing-file");
        let failure = Failure::load(anyhow::anyhow!("failed to read configuration: {io}"));
        assert_eq!(failure.code, CONFIG_READ);
        let message = failure.message();
        assert!(
            message.contains("Failed to load configuration"),
            "{message}"
        );
        assert!(message.contains("missing-file"), "{message}");
    }
}
