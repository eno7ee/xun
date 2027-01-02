//! Capability discovery and Clap-derived command introspection.

use std::any::TypeId;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Arg, ArgAction, Command, CommandFactory};
use serde_json::{Value, json};
use xray_proxy::INBOUND_PROTOCOLS;
use xray_proxy::config::{OutboundProtocol, Transport};

use crate::machine;

pub(crate) fn reload_capability() -> Value {
    let supported = cfg!(unix);
    json!({
        "supported": supported,
        "mechanism": if supported { "sighup" } else { "none" },
        "requires_opt_in": true,
        "reloadable_sections": ["routing"],
        "restart_required_paths": ["routing.geoAssetDir"],
        "preserves_existing_connections": true
    })
}

fn command_effects(path: &[&str]) -> Value {
    let reads_config = matches!(
        path,
        ["run"]
            | ["validate"]
            | ["explain"]
            | ["config", "show"]
            | ["config", "diff"]
            | ["doctor"]
            | ["status"]
    );
    let writes_files = matches!(path, ["init"] | ["genconfig"] | ["import"]);
    let requires_running_instance = matches!(path, ["status"]);
    let long_running = matches!(path, ["run"]);
    let interactive = matches!(path, ["init"] | ["genconfig"]);
    let sensitive_output = matches!(path, ["genkey"] | ["genconfig"] | ["import"]);
    json!({
        "reads_config": reads_config,
        "writes_files": writes_files,
        "requires_running_instance": requires_running_instance,
        "long_running": long_running,
        "interactive": interactive,
        "sensitive_output": sensitive_output
    })
}

fn command_exit_codes(path: &[&str]) -> Value {
    match path {
        ["run"] => json!({
            "0": "clean shutdown",
            "1": "startup or runtime failure",
            "2": "forced or aborted shutdown or invalid arguments"
        }),
        ["config", "diff"] => json!({
            "0": "configurations are semantically identical",
            "1": "configurations differ",
            "2": "read, parse, validation, or argument failure"
        }),
        ["capabilities"] => json!({
            "0": "success",
            "2": "unknown command or invalid arguments"
        }),
        ["validate"] => json!({
            "0": "configuration is valid",
            "1": "configuration is invalid or cannot be read",
            "2": "invalid arguments"
        }),
        ["doctor"] => json!({
            "0": "healthy",
            "1": "problem found or configuration cannot be inspected",
            "2": "invalid arguments"
        }),
        ["explain"] => json!({
            "0": "explanation produced",
            "1": "configuration or argument failure",
            "2": "invalid arguments"
        }),
        ["status"] => json!({
            "0": "status retrieved",
            "1": "configuration or query failure",
            "2": "invalid arguments"
        }),
        ["config", "show"] => json!({
            "0": "static preview produced; inspect valid and findings",
            "1": "configuration read, parse, or output failure",
            "2": "invalid arguments"
        }),
        ["config", "schema"] | ["version"] | ["config"] => json!({
            "0": "success",
            "2": "invalid arguments"
        }),
        _ => json!({
            "0": "success",
            "1": "operation failed",
            "2": "invalid arguments"
        }),
    }
}

/// List compiled capabilities or introspect one CLI command.
pub(crate) fn run(json_output: bool, command: Option<&str>) -> ExitCode {
    let mut root = crate::Cli::command();
    root.build();
    match command {
        None => list_capabilities(json_output, &root),
        Some(path) => match resolve_command(&root, path) {
            Ok(cmd) => show_command(json_output, cmd, path.split_whitespace().collect()),
            Err(message) => report_error(json_output, &message),
        },
    }
}

fn list_capabilities(json_output: bool, root: &Command) -> ExitCode {
    let commands: Vec<_> = command_names(root).collect();
    let outbounds = OutboundProtocol::ALL.map(OutboundProtocol::as_str);
    let inbounds = INBOUND_PROTOCOLS;
    let transports = Transport::ALL.map(Transport::as_str);
    if machine::enabled(json_output) {
        let data = json!({
            "version": env!("CARGO_PKG_VERSION"),
            "platform": {"os": std::env::consts::OS, "arch": std::env::consts::ARCH},
            "commands": commands,
            "outbounds": outbounds,
            "inbounds": inbounds,
            "transports": transports,
            "features": {
                "routing_reload_on_hup": cfg!(unix),
                "runtime_status": true,
                "config_schema": true
            },
            "reload": reload_capability(),
            "machine_versions": [machine::SCHEMA_VERSION]
        });
        println!("{}", machine::report("capabilities", data, None));
    } else {
        crate::print_banner();
        println!("Commands: {}", commands.join(", "));
        println!("Outbounds: {}", outbounds.join(", "));
        println!("Inbounds: {}", inbounds.join(", "));
        println!("Transports: {}", transports.join(", "));
        println!("SIGHUP routing reload supported: {}", cfg!(unix));
        let reload = reload_capability();
        println!(
            "Reload: supported={} mechanism={} requires_opt_in={} sections={} restart_required_paths={} preserves_existing_connections={}",
            reload["supported"],
            reload["mechanism"].as_str().unwrap_or("none"),
            reload["requires_opt_in"],
            reload["reloadable_sections"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(","),
            reload["restart_required_paths"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(","),
            reload["preserves_existing_connections"]
        );
    }
    ExitCode::SUCCESS
}

fn show_command(json_output: bool, cmd: &Command, path: Vec<&str>) -> ExitCode {
    if machine::enabled(json_output) {
        let definition = command_definition(cmd, &path);
        println!("{}", machine::report("capabilities", definition, None));
    } else {
        crate::print_banner();
        let mut help_cmd = cmd.clone();
        if !crate::supports_versioned_output(&path) {
            help_cmd = help_cmd.mut_arg("json_v1", |arg| arg.hide(true));
        }
        print!("{}", help_cmd.render_long_help());
        let effects = command_effects(&path);
        if let Some(effects) = effects.as_object() {
            println!("\nEffects:");
            for (name, value) in effects {
                println!("  {name}: {value}");
            }
        }
        let exit_codes = command_exit_codes(&path);
        if let Some(exit_codes) = exit_codes.as_object() {
            println!("Exit codes:");
            for (code, meaning) in exit_codes {
                println!("  {code}: {}", meaning.as_str().unwrap_or(""));
            }
        }
    }
    ExitCode::SUCCESS
}

fn report_error(json_output: bool, message: &str) -> ExitCode {
    if machine::enabled(json_output) {
        println!(
            "{}",
            machine::report(
                "capabilities",
                json!({"error": message}),
                Some(machine::UNKNOWN_COMMAND)
            )
        );
    } else {
        eprintln!("Error: {message}");
    }
    ExitCode::from(2)
}

fn command_names(cmd: &Command) -> impl Iterator<Item = &str> {
    cmd.get_subcommands()
        .filter(|sub| sub.get_name() != "help" && !sub.is_hide_set())
        .map(Command::get_name)
}

pub(crate) fn resolve_command<'a>(root: &'a Command, path: &str) -> Result<&'a Command, String> {
    let segments: Vec<&str> = path.split_whitespace().collect();
    if segments.is_empty() {
        return Err("command path must not be empty".to_string());
    }
    let mut cmd = root;
    for segment in &segments {
        let next = cmd.get_subcommands().find(|sub| {
            sub.get_name() == *segment && sub.get_name() != "help" && !sub.is_hide_set()
        });
        match next {
            Some(sub) => cmd = sub,
            None => {
                let available: Vec<&str> = command_names(cmd).collect();
                return Err(format!(
                    "unknown command {segment:?} in {:?} (available: {})",
                    segments.join(" "),
                    available.join(", ")
                ));
            }
        }
    }
    Ok(cmd)
}

fn command_definition(cmd: &Command, path: &[&str]) -> Value {
    let supports_versioned = crate::supports_versioned_output(path);
    let arguments: Vec<Value> = cmd
        .get_arguments()
        .filter(|arg| {
            !arg.is_hide_set() && (supports_versioned || arg.get_id().as_str() != "json_v1")
        })
        .map(argument_definition)
        .collect();
    let subcommands: Vec<Value> = cmd
        .get_subcommands()
        .filter(|sub| sub.get_name() != "help" && !sub.is_hide_set())
        .map(|sub| {
            let mut child_path = path.to_vec();
            child_path.push(sub.get_name());
            command_definition(sub, &child_path)
        })
        .collect();
    json!({
        "name": cmd.get_name(),
        "path": path.join(" "),
        "about": cmd.get_about().map(ToString::to_string),
        "supports_json_v1": supports_versioned,
        "effects": command_effects(path),
        "exit_codes": command_exit_codes(path),
        "arguments": arguments,
        "subcommands": subcommands,
    })
}

fn argument_definition(arg: &Arg) -> Value {
    let action = arg.get_action();
    let takes_values = arg
        .get_num_args()
        .map(|range| range.takes_values())
        .unwrap_or_else(|| action.takes_values());
    let arg_type = if takes_values {
        value_parser_type(arg)
    } else if matches!(action, ArgAction::Count) {
        "integer"
    } else {
        "boolean"
    };
    let mut possible_values = Vec::new();
    for value in arg.get_possible_values() {
        if value.is_hide_set() {
            continue;
        }
        for name in value.get_name_and_aliases() {
            if !possible_values.iter().any(|existing| existing == name) {
                possible_values.push(name.to_string());
            }
        }
    }
    if possible_values.is_empty() && arg.get_id().as_str() == "log_level" {
        possible_values.extend(crate::LOG_LEVELS.iter().map(|level| (*level).to_string()));
        possible_values.push("warn".to_string());
    }
    let default = default_value(arg, action, arg_type);
    json!({
        "id": arg.get_id().as_str(),
        "long": arg.get_long().map(|name| format!("--{name}")),
        "short": arg.get_short().map(|c| format!("-{c}")),
        "type": arg_type,
        "action": action_name(action),
        "required": arg.is_required_set(),
        "global": arg.is_global_set(),
        "positional": arg.is_positional(),
        "multiple": arg.get_num_args().is_some_and(|range| range.max_values() > 1),
        "default": default,
        "possible_values": possible_values,
        "value_name": arg.get_value_names().map(|names| {
            names
                .iter()
                .map(|name| name.as_str())
                .collect::<Vec<_>>()
                .join(",")
        }),
        "help": arg.get_help().map(ToString::to_string),
    })
}

fn value_parser_type(arg: &Arg) -> &'static str {
    let id = arg.get_value_parser().type_id();
    if id == TypeId::of::<bool>() {
        "boolean"
    } else if id == TypeId::of::<PathBuf>() {
        "path"
    } else if id == TypeId::of::<u8>()
        || id == TypeId::of::<u16>()
        || id == TypeId::of::<u32>()
        || id == TypeId::of::<u64>()
        || id == TypeId::of::<usize>()
        || id == TypeId::of::<i8>()
        || id == TypeId::of::<i16>()
        || id == TypeId::of::<i32>()
        || id == TypeId::of::<i64>()
        || id == TypeId::of::<isize>()
    {
        "integer"
    } else if id == TypeId::of::<f32>() || id == TypeId::of::<f64>() {
        "number"
    } else {
        "string"
    }
}

fn default_value(arg: &Arg, action: &ArgAction, arg_type: &str) -> Value {
    let values = arg.get_default_values();
    match values {
        [] => match action {
            ArgAction::SetTrue
            | ArgAction::Help
            | ArgAction::HelpShort
            | ArgAction::HelpLong
            | ArgAction::Version => json!(false),
            ArgAction::SetFalse => json!(true),
            ArgAction::Count => json!(0),
            _ => Value::Null,
        },
        [value] => typed_default_value(&value.to_string_lossy(), arg_type),
        many => json!(
            many.iter()
                .map(|value| typed_default_value(&value.to_string_lossy(), arg_type))
                .collect::<Vec<_>>()
        ),
    }
}

fn typed_default_value(raw: &str, arg_type: &str) -> Value {
    match arg_type {
        "integer" => {
            if let Ok(value) = raw.parse::<i64>() {
                json!(value)
            } else if let Ok(value) = raw.parse::<u64>() {
                json!(value)
            } else {
                json!(raw)
            }
        }
        "number" => raw
            .parse::<f64>()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number)
            .unwrap_or_else(|| json!(raw)),
        "boolean" => match raw {
            "true" => json!(true),
            "false" => json!(false),
            _ => json!(raw),
        },
        _ => json!(raw),
    }
}

fn action_name(action: &ArgAction) -> &'static str {
    match action {
        ArgAction::Set => "set",
        ArgAction::Append => "append",
        ArgAction::SetTrue => "set_true",
        ArgAction::SetFalse => "set_false",
        ArgAction::Count => "count",
        ArgAction::Help => "help",
        ArgAction::HelpShort => "help_short",
        ArgAction::HelpLong => "help_long",
        ArgAction::Version => "version",
        _ => "other",
    }
}
