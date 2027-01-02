//! Entry point for the XUN proxy.

use std::future::Future;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use tracing::info;
use tracing_subscriber::FmtSubscriber;

mod capabilities;
mod config;
#[cfg(test)]
mod doc_examples;
mod doctor;
mod explain;
mod genconfig;
mod import;
mod init;
mod inspect;
mod machine;
mod output;
mod reload;
mod share;
mod status;

use genconfig::GenConfigOptions;

/// XUN - A Rust proxy compatible with Xray.
#[derive(Parser, Debug)]
#[command(name = "xun")]
#[command(author, version, about, long_about = None)]
struct Cli {
    /// Emit versioned JSON for read-only management commands
    #[arg(long, global = true)]
    json_v1: bool,

    /// Print the XUN license and exit
    #[arg(long)]
    license: bool,

    /// Configuration file path
    #[arg(short, long, global = true, default_value = "config.json")]
    config: PathBuf,

    /// Log level (trace, debug, info, warn, warning, error, none). Defaults to the
    /// config's `log.loglevel`, else `warning` (xray-core `DefaultLogConfig`).
    #[arg(short, long, global = true, value_name = "LEVEL", value_parser = parse_log_level)]
    log_level: Option<String>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run the proxy server
    Run {
        /// Reload routing rules and balancers on SIGHUP (Unix only)
        #[cfg(unix)]
        #[arg(long)]
        reload_on_hup: bool,
    },

    /// Interactively create and check a new configuration at -c
    Init,

    /// List capabilities compiled into this executable
    Capabilities {
        /// Emit one JSON object
        #[arg(long)]
        json: bool,

        /// Inspect one command definition (for example `validate` or
        /// `config diff`)
        #[arg(long, value_name = "COMMAND")]
        command: Option<String>,
    },

    /// Validate configuration file
    Validate {
        /// Print the machine-readable verdict as one JSON object on stdout:
        /// `{"valid":true,"inbounds":N,"outbounds":M}` or
        /// `{"valid":false,"issues":[{path,message,hint}...]}`
        #[arg(long)]
        json: bool,

        /// Treat configuration warnings as validation failures
        #[arg(long)]
        strict: bool,

        /// Also check xray-core compatibility differences
        #[arg(long)]
        compat: bool,
    },

    /// Generate a new keypair for REALITY
    Genkey {
        /// Import an existing private key (any base64 variant) and derive the
        /// public key, mirroring `xray x25519 -i`. Passing the key on the
        /// command line leaves it in the shell history and the process list;
        /// prefer `--input-file`.
        #[arg(short, long)]
        input: Option<String>,

        /// Read the existing private key from a file (`-` for stdin)
        #[arg(long, value_name = "PATH", conflicts_with = "input")]
        input_file: Option<PathBuf>,

        /// Output keys in padded standard base64 instead of URL-safe no-pad
        /// (mirrors `xray x25519 --std-encoding`)
        #[arg(long)]
        std_encoding: bool,
    },

    /// Generate server configuration (one-click setup)
    Genconfig {
        #[command(flatten)]
        options: Box<GenConfigOptions>,
    },

    /// Import a VLESS share link into a client configuration
    Import {
        #[command(flatten)]
        args: Box<import::ImportArgs>,
    },

    /// Explain which outbound a connection would pick (local decision
    /// replay on the given config; no running server is queried)
    Explain {
        #[command(flatten)]
        args: Box<explain::ExplainArgs>,
    },

    /// Inspect or compare configuration files
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },

    /// Diagnose the environment, permissions, dependencies and configuration
    Doctor {
        /// Emit the diagnostic report as one JSON object
        #[arg(long)]
        json: bool,
    },

    /// Show the runtime status of the configured service
    Status {
        /// Emit the status as one JSON object
        #[arg(long)]
        json: bool,
    },

    /// Show version information
    Version {
        /// Emit one JSON object
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum ConfigCommand {
    /// Print the configuration JSON Schema to stdout
    Schema,

    /// Print the configuration with secrets redacted
    Show {
        /// Emit one JSON object
        #[arg(long)]
        json: bool,
    },

    /// Compare two configuration files
    Diff {
        /// Older configuration file
        old: PathBuf,

        /// Newer configuration file
        new: PathBuf,

        /// Emit one JSON object
        #[arg(long)]
        json: bool,

        /// Classify each change as reloadable or requiring a restart
        #[arg(long)]
        impact: bool,
    },
}

impl Commands {
    fn path(&self) -> &'static [&'static str] {
        match self {
            Self::Run { .. } => &["run"],
            Self::Init => &["init"],
            Self::Capabilities { .. } => &["capabilities"],
            Self::Validate { .. } => &["validate"],
            Self::Genkey { .. } => &["genkey"],
            Self::Genconfig { .. } => &["genconfig"],
            Self::Import { .. } => &["import"],
            Self::Explain { .. } => &["explain"],
            Self::Config { command } => command.path(),
            Self::Doctor { .. } => &["doctor"],
            Self::Status { .. } => &["status"],
            Self::Version { .. } => &["version"],
        }
    }
}

impl ConfigCommand {
    fn path(&self) -> &'static [&'static str] {
        match self {
            Self::Schema => &["config", "schema"],
            Self::Show { .. } => &["config", "show"],
            Self::Diff { .. } => &["config", "diff"],
        }
    }
}

const VERSIONED_OUTPUT_COMMANDS: &[&[&str]] = &[
    &["validate"],
    &["doctor"],
    &["explain"],
    &["status"],
    &["capabilities"],
    &["version"],
    &["config", "show"],
    &["config", "diff"],
];

pub(crate) fn supports_versioned_output(path: &[&str]) -> bool {
    VERSIONED_OUTPUT_COMMANDS.contains(&path)
}

/// Log levels accepted by `--log-level` and offered by the config generator
/// (`warning` is the config spelling; `warn` is the `tracing` alias).
pub(crate) const LOG_LEVELS: &[&str] = xray_proxy::config::LOG_LEVELS;

fn parse_log_level(raw: &str) -> std::result::Result<String, String> {
    xray_proxy::config::normalize_log_level(raw)
        .map(str::to_owned)
        .map_err(|_| {
            format!(
                "invalid log level; possible values: {}, warn",
                LOG_LEVELS.join(", ")
            )
        })
}

fn parse_runtime_log_level(raw: &str) -> Result<tracing_subscriber::filter::LevelFilter> {
    let normalized = xray_proxy::config::normalize_log_level(raw).map_err(anyhow::Error::msg)?;
    match normalized {
        "trace" => Ok(tracing_subscriber::filter::LevelFilter::TRACE),
        "debug" => Ok(tracing_subscriber::filter::LevelFilter::DEBUG),
        "info" => Ok(tracing_subscriber::filter::LevelFilter::INFO),
        "warning" => Ok(tracing_subscriber::filter::LevelFilter::WARN),
        "error" => Ok(tracing_subscriber::filter::LevelFilter::ERROR),
        "none" => Ok(tracing_subscriber::filter::LevelFilter::OFF),
        _ => unreachable!("normalize_log_level returned an unknown level"),
    }
}

fn setup_logging(level: &str) -> Result<()> {
    let level = parse_runtime_log_level(level)?;

    let ansi = std::io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let subscriber = FmtSubscriber::builder()
        .with_max_level(level)
        .with_target(true)
        .with_thread_ids(false)
        .with_file(false)
        .with_line_number(false)
        .with_ansi(ansi)
        .with_writer(std::io::stderr)
        .finish();

    tracing::subscriber::set_global_default(subscriber)
        .context("Failed to set tracing subscriber")?;

    Ok(())
}

/// Effective log level for the subscriber: explicit `--log-level` wins;
/// otherwise the loaded config's `log.loglevel`; otherwise the
/// shared `warning` default.
fn resolve_log_level<'a>(
    cli_level: Option<&'a str>,
    config: Option<&'a config::Config>,
) -> &'a str {
    cli_level
        .or_else(|| config.map(|config| config.log.loglevel.as_str()))
        .unwrap_or(xray_proxy::config::DEFAULT_LOG_LEVEL)
}

fn print_banner() {
    println!("XUN v{} — Be the wind.", env!("CARGO_PKG_VERSION"));
}

fn generate_keypair(
    input: Option<&str>,
    input_file: Option<&Path>,
    std_encoding: bool,
) -> Result<()> {
    use base64::Engine;

    let out = |value: &str| -> Result<String> {
        if std_encoding {
            let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(value)
                .context("failed to re-encode key")?;
            Ok(base64::engine::general_purpose::STANDARD.encode(bytes))
        } else {
            Ok(value.to_string())
        }
    };

    let supplied_key =
        genconfig::secret_from_cli_or_file(input, input_file, "--input", "--input-file", "key")?;

    let (private_key, public_key) = match supplied_key.as_deref() {
        Some(key) => {
            if key.trim().is_empty() {
                bail!("private key input must not be empty; pass a key to --input or --input-file");
            }
            genconfig::import_keypair(key)?
        }
        None => genconfig::generate_keypair(),
    };
    let (private_key, public_key) = (out(&private_key)?, out(&public_key)?);

    println!("REALITY Keypair Generated:");
    println!("─────────────────────────────────────────────");
    println!("Private Key: {private_key}");
    println!("Public Key:  {public_key}");
    println!("─────────────────────────────────────────────");
    println!("\nUse the private key in server config (realitySettings.privateKey)");
    println!("Use the public key in client config");
    Ok(())
}

async fn run_server(
    config_path: &Path,
    reload: bool,
    loaded: Result<(config::Config, Option<serde_json::Value>)>,
) -> Result<ExitCode> {
    info!("Loading configuration from: {}", config_path.display());

    let (config, raw) = loaded?;
    let (server, grace) = reload::server(config_path, reload, config, raw);

    info!("Configuration loaded successfully");
    info!("Starting XUN server...");

    let outcome = server
        .run_until_signal(grace)
        .await
        .map_err(|e| anyhow::anyhow!("server error: {e}"))?;

    match outcome {
        xray_proxy::ShutdownOutcome::Clean => Ok(ExitCode::SUCCESS),
        xray_proxy::ShutdownOutcome::Forced | xray_proxy::ShutdownOutcome::Aborted => {
            std::process::exit(2)
        }
    }
}

fn block_on<T, F>(multi_thread: bool, future: F) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    let mut builder = if multi_thread {
        tokio::runtime::Builder::new_multi_thread()
    } else {
        tokio::runtime::Builder::new_current_thread()
    };
    let runtime = builder
        .enable_all()
        .build()
        .context("failed to start Tokio runtime")?;
    runtime.block_on(future)
}

fn argument_diagnostic(error: &clap::Error) -> serde_json::Value {
    use clap::CommandFactory;
    use clap::error::{ContextKind, ContextValue};
    let mut help = String::from("xun");
    if let Some(ContextValue::StyledStr(usage)) = error.get(ContextKind::Usage) {
        let root = Cli::command();
        let mut command = &root;
        for word in usage.to_string().split_whitespace().skip(2) {
            let Some(child) = command.find_subcommand(word) else {
                break;
            };
            help.push(' ');
            help.push_str(child.get_name());
            command = child;
        }
    }
    let mut report = serde_json::json!({
        "error": format!("invalid arguments; see {help} --help"),
        "help_command": format!("{help} --help")
    });
    if let Some(ContextValue::String(flag)) = error.get(ContextKind::SuggestedArg)
        && flag.starts_with("--")
        && flag[2..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        report["hint"] = format!("Try {flag}").into();
    }
    report
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error)
            if error.use_stderr()
                && std::env::args_os()
                    .take_while(|arg| arg != "--")
                    .any(|arg| arg == "--json-v1") =>
        {
            machine::set_versioned(true);
            println!(
                "{}",
                machine::report(
                    "cli",
                    argument_diagnostic(&error),
                    Some(machine::INVALID_ARGUMENTS)
                )
            );
            return ExitCode::from(2);
        }
        Err(error) => error.exit(),
    };
    machine::set_versioned(cli.json_v1);
    if cli.json_v1
        && (cli.license
            || !cli
                .command
                .as_ref()
                .is_some_and(|command| supports_versioned_output(command.path())))
    {
        let command = cli
            .command
            .as_ref()
            .map(|command| command.path().join(" "))
            .unwrap_or_else(|| "cli".to_string());
        println!(
            "{}",
            machine::report(
                &command,
                serde_json::json!({"error":"--json-v1 requires a management command"}),
                Some(machine::UNSUPPORTED_OUTPUT)
            )
        );
        return ExitCode::from(2);
    }
    if cli.license {
        print!(include_str!("../../../LICENSE"));
        return ExitCode::SUCCESS;
    }

    #[cfg(unix)]
    let reload = matches!(
        cli.command.as_ref(),
        Some(Commands::Run {
            reload_on_hup: true
        })
    );
    #[cfg(not(unix))]
    let reload = false;

    let command_name = cli
        .command
        .as_ref()
        .map(|command| command.path().join(" "))
        .unwrap_or_else(|| "run".to_string());
    let result = match cli.command {
        Some(Commands::Run { .. }) | None => {
            let loaded = reload::load_config(&cli.config, reload);
            let level = resolve_log_level(
                cli.log_level.as_deref(),
                loaded.as_ref().ok().map(|(config, _)| config),
            );
            if let Err(e) = setup_logging(level) {
                eprintln!("Error: {e:#}");
                return ExitCode::FAILURE;
            }
            print_banner();
            block_on(true, run_server(&cli.config, reload, loaded))
        }
        Some(Commands::Init) => {
            init::run(&cli.config, cli.log_level.as_deref()).map(|_| ExitCode::SUCCESS)
        }
        Some(Commands::Capabilities { json, command }) => {
            Ok(capabilities::run(json, command.as_deref()))
        }
        Some(Commands::Validate {
            json,
            strict,
            compat,
        }) => inspect::validate(&cli.config, json, strict, compat),
        Some(Commands::Genkey {
            input,
            input_file,
            std_encoding,
        }) => generate_keypair(input.as_deref(), input_file.as_deref(), std_encoding)
            .map(|_| ExitCode::SUCCESS),
        Some(Commands::Genconfig { mut options }) => {
            if options.log_level.is_none() {
                options.log_level = cli.log_level.clone();
            }
            genconfig::run(*options).map(|_| ExitCode::SUCCESS)
        }
        Some(Commands::Import { args }) => import::run(*args).map(|_| ExitCode::SUCCESS),
        Some(Commands::Explain { args }) => block_on(false, explain::run(*args, &cli.config)),
        Some(Commands::Config { command }) => match command {
            ConfigCommand::Schema => {
                println!("{:#}", config::Config::json_schema());
                Ok(ExitCode::SUCCESS)
            }
            ConfigCommand::Show { json } => inspect::show(&cli.config, json),
            ConfigCommand::Diff {
                old,
                new,
                json,
                impact,
            } => inspect::diff(&old, &new, json, impact),
        },
        Some(Commands::Doctor { json }) => doctor::run(&cli.config, json),
        Some(Commands::Status { json }) => block_on(false, status::run(&cli.config, json)),
        Some(Commands::Version { json }) => {
            if machine::enabled(json) {
                println!(
                    "{}",
                    machine::report(
                        "version",
                        serde_json::json!({"version":env!("CARGO_PKG_VERSION")}),
                        None
                    )
                );
            } else {
                print_banner();
            }
            Ok(ExitCode::SUCCESS)
        }
    };

    match result {
        Ok(code) => code,
        Err(error) if cli.json_v1 => {
            let (code, message) = machine::failure_summary(&error);
            println!(
                "{}",
                machine::report(
                    &command_name,
                    serde_json::json!({"error": message}),
                    Some(code)
                )
            );
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("Error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_with_level(level: &str) -> config::Config {
        config::Config::from_json(&format!(r#"{{"log":{{"loglevel":"{level}"}}}}"#))
            .expect("parse config")
    }

    #[test]
    fn resolve_log_level_prefers_cli_then_config_then_warning() {
        let configured = config_with_level("debug");
        assert_eq!(resolve_log_level(Some("trace"), Some(&configured)), "trace");
        assert_eq!(resolve_log_level(None, Some(&configured)), "debug");
        assert_eq!(resolve_log_level(None, None), "warning");
        let default = config::Config::from_json("{}").expect("parse default config");
        assert_eq!(resolve_log_level(None, Some(&default)), "warning");
    }

    #[test]
    fn log_level_parsing_aligns_cli_config_and_runtime() {
        for raw in ["trace", "debug", "info", "warning", "warn", "error", "none"] {
            let normalized = parse_log_level(raw).expect("valid level");
            assert_eq!(
                parse_runtime_log_level(raw).unwrap(),
                parse_runtime_log_level(&normalized).unwrap()
            );
        }
        assert_eq!(parse_log_level("NONE").unwrap(), "none");
        assert_eq!(
            parse_runtime_log_level("none").unwrap(),
            tracing_subscriber::filter::LevelFilter::OFF
        );
        assert_eq!(
            parse_runtime_log_level("warning").unwrap(),
            tracing_subscriber::filter::LevelFilter::WARN
        );
        assert!(parse_log_level("verbose").is_err());
        assert!(parse_runtime_log_level("verbose").is_err());
    }
}
