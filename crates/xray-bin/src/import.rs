//! The import command: turn a `vless://` share link into a runnable client
//! configuration.
//!
//! Runs without the tracing subscriber: its stdout output is the product (the
//! JSON must stay machine-parseable), matching `genconfig` and `explain`.

use std::io::Read;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::Args;

use crate::config::Config;
use crate::output::{OutputFile, write_files};
use crate::share::VlessLink;

/// Arguments for the import subcommand.
#[derive(Args, Debug)]
pub struct ImportArgs {
    /// Share link to import (`-` reads it from stdin)
    pub link: String,

    /// Write the client config here instead of stdout
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Local SOCKS inbound port of the generated config
    #[arg(long, default_value = "10808")]
    pub socks_port: u16,

    /// Replace an existing output file
    #[arg(long)]
    pub force: bool,
}

/// Parse the link, expand it into a client config, validate it with the same
/// authority startup uses, then print or write it.
pub fn run(args: ImportArgs) -> Result<()> {
    if args.force && args.output.is_none() {
        bail!("--force requires --output");
    }

    let raw = if args.link == "-" {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .context("failed to read the share link from stdin")?;
        buf
    } else {
        args.link.clone()
    };

    let config = client_config(&raw, args.socks_port)?;
    // `Config::compile` is the single validation authority: an imported
    // config that would not boot fails here, not on the user's first
    // connection.
    config
        .compile()
        .map_err(|e| anyhow::anyhow!("generated configuration is invalid: {e}"))?;

    let json = serde_json::to_string_pretty(&config).context("failed to serialize config")?;
    match &args.output {
        Some(path) => {
            write_files(vec![OutputFile::new(path.clone(), json)], args.force)?;
            eprintln!("wrote client configuration to {}", path.display());
        }
        None => println!("{json}"),
    }
    Ok(())
}

pub(crate) fn client_config(raw: &str, socks_port: u16) -> Result<Config> {
    let link = VlessLink::parse(raw).context("invalid share link")?;
    if let Some(fingerprint) = link.fingerprint.as_deref() {
        crate::genconfig::validate_fingerprint(fingerprint)?;
    }
    link.to_client_config(socks_port)
}
