use std::{
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::{CommandFactory, Parser, error::ErrorKind};

use crate::{Cli, Commands, ConfigCommand};

const DOC_FILES: [&str; 5] = [
    "README.md",
    "README.zh-CN.md",
    "INSTALL.md",
    "configs/README.md",
    "docs/00-overview.md",
];

fn doc_commands() -> Vec<(&'static str, usize, String, Vec<String>)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut commands = Vec::new();
    for file in DOC_FILES {
        let text = fs::read_to_string(root.join(file)).unwrap();
        let mut shell = false;
        for (index, line) in text.lines().enumerate() {
            let trimmed = line.trim_start();
            if let Some(info) = trimmed.strip_prefix("```") {
                shell = !shell && matches!(info.trim(), "sh" | "bash" | "shell");
                continue;
            }
            let raw = line.trim();
            if !shell || raw.is_empty() || raw.starts_with('#') {
                continue;
            }
            let mut tokens: Vec<String> = shlex::split(raw)
                .unwrap_or_else(|| panic!("{file}:{}: invalid shell syntax: {raw}", index + 1))
                .into_iter()
                .take_while(|token| {
                    let rest = token.trim_start_matches(|c: char| c.is_ascii_digit());
                    !(rest.starts_with('>') || rest.starts_with('<') || rest.starts_with("&>"))
                })
                .collect();
            let name = tokens
                .first()
                .and_then(|token| Path::new(token).file_name())
                .and_then(|name| name.to_str());
            if matches!(name, Some("xun" | "xun.exe")) {
                tokens[0] = "xun".into();
                commands.push((file, index + 1, raw.to_string(), tokens));
            }
        }
    }
    commands
}

fn registered_template(path: &Path) -> bool {
    path.components()
        .next()
        .is_some_and(|component| component.as_os_str() == "configs")
}

fn template_paths(cli: &Cli) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if registered_template(&cli.config) {
        paths.push(cli.config.clone());
    }
    if let Some(Commands::Config {
        command: ConfigCommand::Diff { old, new, .. },
    }) = &cli.command
    {
        for path in [old, new] {
            if registered_template(path) {
                paths.push(path.clone());
            }
        }
    }
    paths
}

#[test]
fn documentation_examples_parse_and_introspect() {
    let commands = doc_commands();
    let root = Cli::command();
    let (mut quoted, mut redirected, mut versioned, mut nested) = (false, false, 0, 0);
    for (file, line, raw, tokens) in &commands {
        quoted |= tokens.iter().any(|token| token.contains(' '));
        redirected |= raw.contains('>');
        let cli = match Cli::try_parse_from(tokens) {
            Ok(cli) => cli,
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::DisplayVersion | ErrorKind::DisplayHelp
                ) =>
            {
                continue;
            }
            Err(error) => panic!("{file}:{line} `{raw}`: {error}"),
        };
        if cli.json_v1 {
            let supported = cli
                .command
                .as_ref()
                .is_some_and(|command| crate::supports_versioned_output(command.path()));
            assert!(
                supported,
                "{file}:{line} `{raw}`: --json-v1 is not supported"
            );
            versioned += 1;
        }
        if let Some(Commands::Capabilities {
            command: Some(path),
            ..
        }) = &cli.command
        {
            crate::capabilities::resolve_command(&root, path)
                .unwrap_or_else(|error| panic!("{file}:{line} `{raw}`: {error}"));
            nested += 1;
        }
    }
    for file in DOC_FILES {
        assert!(
            commands.iter().any(|(f, ..)| *f == file),
            "no xun commands in {file}"
        );
    }
    assert!(quoted && redirected && versioned > 0 && nested >= 2);
}

#[test]
fn documentation_cli_examples_run_offline_against_registered_templates() {
    let commands = doc_commands();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let (mut validated, mut explained, mut status_checked) = (0, 0, 0);
    for (file, line, raw, tokens) in &commands {
        let cli = match Cli::try_parse_from(tokens) {
            Ok(cli) => cli,
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::DisplayVersion | ErrorKind::DisplayHelp
                ) =>
            {
                continue;
            }
            Err(error) => panic!("{file}:{line} `{raw}`: {error}"),
        };
        let configs_root = root.join("configs").canonicalize().unwrap();
        let paths = template_paths(&cli);
        let mut config_path = None;
        for path in &paths {
            let absolute = root.join(path);
            assert!(
                absolute.is_file(),
                "{file}:{line} `{raw}`: missing registered template {}",
                path.display()
            );
            let canonical = absolute.canonicalize().unwrap();
            assert!(
                canonical.starts_with(&configs_root),
                "{file}:{line} `{raw}`: registered template {} escapes configs/",
                path.display()
            );
            if *path == cli.config {
                config_path = Some(canonical.clone());
            }
            let config = crate::config::load(&canonical).unwrap_or_else(|error| {
                panic!("{file}:{line} `{raw}`: {}: {error}", path.display())
            });
            config.compile().unwrap_or_else(|error| {
                panic!("{file}:{line} `{raw}`: {}: {error}", path.display())
            });
        }
        let Some(config_path) = config_path else {
            continue;
        };
        match cli.command {
            Some(Commands::Validate { strict, compat, .. }) => {
                let code = crate::inspect::validate(&config_path, true, strict, compat)
                    .unwrap_or_else(|error| panic!("{file}:{line} `{raw}`: {error}"));
                assert_eq!(
                    code,
                    ExitCode::SUCCESS,
                    "{file}:{line} `{raw}`: validate failed"
                );
                validated += 1;
            }
            Some(Commands::Explain { args }) => {
                if tokens.iter().any(|token| token == "--resolve") {
                    explained += 1;
                    continue;
                }
                let config = crate::config::load(&config_path).unwrap();
                if let Some(inbound) = &args.inbound {
                    assert!(
                        config.inbounds.iter().any(|entry| entry.tag == *inbound),
                        "{file}:{line} `{raw}`: inbound {inbound:?} is not configured"
                    );
                }
                let code = crate::block_on(false, crate::explain::run(*args, &config_path))
                    .unwrap_or_else(|error| panic!("{file}:{line} `{raw}`: {error}"));
                assert_eq!(
                    code,
                    ExitCode::SUCCESS,
                    "{file}:{line} `{raw}`: explain failed"
                );
                explained += 1;
            }
            Some(Commands::Status { .. }) => {
                let config = crate::config::load(&config_path).unwrap();
                if config.api.is_none() {
                    let error = crate::block_on(false, crate::status::run(&config_path, false))
                        .expect_err("documented status example should report missing api.listen");
                    assert!(
                        error.to_string().contains("api.listen"),
                        "{file}:{line} `{raw}`: unexpected status error: {error}"
                    );
                    let source = fs::read_to_string(root.join(file)).unwrap();
                    let context = source
                        .lines()
                        .skip(line.saturating_sub(4))
                        .take(6)
                        .collect::<Vec<_>>()
                        .join("\n");
                    assert!(
                        context.contains("api_not_configured"),
                        "{file}:{line} `{raw}`: status example must note the expected api_not_configured diagnostic"
                    );
                }
                status_checked += 1;
            }
            _ => {}
        }
    }
    assert!(validated > 0 && explained > 0 && status_checked > 0);
}
