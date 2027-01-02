//! The explain command: replay a routing decision for a simulated
//! connection on the same compiled config and decision code the server
//! uses, then print the explanation (human text or JSON).
//!
//! Runs without the tracing subscriber: its stdout output is the product
//! (the JSON form must stay machine-parseable).

use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::Args;
use xray_proxy::dispatcher::{ExplainCertainty, ExplainInput, RouteExplanation};
use xray_proxy::outbound::Destination;
use xray_proxy::router::Network;

use crate::machine::{self, Failure};

/// Arguments for the explain subcommand.
#[derive(Args, Debug)]
pub struct ExplainArgs {
    /// Destination to route, as host:port (domain or IP literal; bracket
    /// IPv6 like `[::1]:443`)
    #[arg(long)]
    to: String,

    /// Inbound tag to route from (default: the first configured inbound)
    #[arg(long)]
    pub(crate) inbound: Option<String>,

    /// Network to simulate (tcp or udp)
    #[arg(long, default_value = "tcp")]
    network: String,

    /// Source address as ip:port (feeds the sourcePort dimension)
    #[arg(long)]
    source: Option<String>,

    /// Assume this protocol was sniffed (feeds the protocol dimension)
    #[arg(long)]
    protocol: Option<String>,

    /// Assume the sniffer rewrote the routing view to this domain
    #[arg(long)]
    sniff_domain: Option<String>,

    /// Resolve domains through the DNS module (performs real DNS queries)
    #[arg(long)]
    resolve: bool,

    /// Emit machine-readable JSON
    #[arg(long)]
    json: bool,
}

/// Load and compile the config, replay the decision, print the result.
pub async fn run(args: ExplainArgs, config_path: &Path) -> Result<ExitCode> {
    let explanation = match explain(&args, config_path).await {
        Ok(explanation) => explanation,
        Err(failure) if machine::enabled(args.json) => {
            failure.print("explain");
            return Ok(ExitCode::FAILURE);
        }
        Err(failure) => return Err(failure.error),
    };

    if machine::versioned() {
        let value = machine::report("explain", serde_json::to_value(&explanation)?, None);
        println!("{value}");
    } else if args.json {
        println!("{}", serde_json::to_string_pretty(&explanation)?);
    } else {
        println!("{}", render_text(&explanation));
    }
    Ok(ExitCode::SUCCESS)
}

async fn explain(args: &ExplainArgs, config_path: &Path) -> Result<RouteExplanation, Failure> {
    let config = crate::config::load(config_path).map_err(Failure::load)?;
    let compiled = config.compile().map_err(|e| {
        crate::inspect::config_failure(&config, &format!("Invalid configuration: {e}"))
    })?;

    let inbound = args
        .inbound
        .clone()
        .or_else(|| config.inbounds.first().map(|i| i.tag.clone()))
        .unwrap_or_default();

    let invalid = |error| Failure::new("invalid_argument", error);
    let (host, port) = parse_to(&args.to).map_err(invalid)?;
    let network = parse_network(&args.network).map_err(invalid)?;
    let source = match &args.source {
        Some(spec) => Some(
            spec.parse::<SocketAddr>()
                .with_context(|| format!("invalid --source {spec:?} (expected ip:port)"))
                .map_err(invalid)?,
        ),
        None => None,
    };

    let input = ExplainInput {
        inbound_tag: inbound,
        destination: Destination::from_host(&host, port),
        source,
        network,
        assumed_protocol: args.protocol.clone(),
        assumed_sniff_domain: args.sniff_domain.clone(),
        resolve: args.resolve,
    };

    compiled
        .dispatcher
        .explain_route(input)
        .await
        .map_err(|e| Failure::new("explain_failed", anyhow::anyhow!("{e}")))
}

/// Human-readable rendering: input echo, premises, the rule table, the
/// decision, and the notes.
fn render_text(out: &RouteExplanation) -> String {
    let mut text = String::new();
    text.push_str("Route explanation\n");
    text.push_str(&format!("  inbound: {}\n", out.input.inbound));
    text.push_str(&format!(
        "  target:  {} ({})\n",
        out.input.to, out.input.network
    ));
    if let Some(source) = &out.input.source {
        text.push_str(&format!("  source:  {source}\n"));
    }
    if let Some(protocol) = &out.input.protocol {
        text.push_str(&format!("  protocol assumption: {protocol}\n"));
    }
    if let Some(domain) = &out.input.sniff_domain {
        text.push_str(&format!("  sniff-domain assumption: {domain}\n"));
    }

    text.push_str("\nPremises\n");
    text.push_str(&format!(
        "  domainStrategy: {}\n",
        out.premises.domain_strategy
    ));
    let dns = match &out.premises.dns.resolved {
        Some(ips) if ips.is_empty() => format!("{} (no addresses)", out.premises.dns.mode),
        Some(ips) => format!(
            "{} ({})",
            out.premises.dns.mode,
            ips.iter()
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ),
        None => out.premises.dns.mode.to_string(),
    };
    if let Some(error) = &out.premises.dns.error {
        text.push_str(&format!("  dns: {} ({error})\n", out.premises.dns.mode));
    } else {
        text.push_str(&format!("  dns: {dns}\n"));
    }
    let sniffing = &out.premises.sniffing;
    if sniffing.enabled {
        let overrides = if sniffing.dest_override.is_empty() {
            "metadata only".to_string()
        } else {
            sniffing.dest_override.join(",")
        };
        text.push_str(&format!(
            "  sniffing: enabled (destOverride: {overrides}; routeOnly: {})\n",
            sniffing.route_only
        ));
    } else {
        text.push_str("  sniffing: disabled\n");
    }

    text.push_str("\nRules\n");
    for rule in &out.rules {
        let verdict = if !rule.evaluated {
            "not reached".to_string()
        } else if rule.matched {
            "MATCH".to_string()
        } else {
            match rule.first_miss_dimension {
                Some(dim) => format!("miss ({dim})"),
                None => "miss".to_string(),
            }
        };
        text.push_str(&format!(
            "  #{:<3} {:<50} {}\n",
            rule.index, rule.summary, verdict
        ));
    }

    text.push_str("\nDecision\n");
    if out.decision.outbound.is_empty() {
        text.push_str("  outbound: <none>\n");
    } else {
        let ty = out
            .decision
            .outbound_type
            .map(|ty| format!(" ({ty})"))
            .unwrap_or_default();
        text.push_str(&format!("  outbound: {}{ty}\n", out.decision.outbound));
    }
    if let Some(balancer) = &out.decision.balancer {
        text.push_str(&format!(
            "  balancer: {} strategy={} candidates=[{}]\n",
            balancer.name,
            balancer.strategy,
            balancer.candidates.join(",")
        ));
        match &balancer.picked {
            Some(picked) => text.push_str(&format!("  pick: {picked} (reproducible)\n")),
            None => text.push_str("  pick: any candidate at runtime (not reproducible)\n"),
        }
    }
    text.push_str(&format!(
        "  certainty: {}\n",
        match out.certainty {
            ExplainCertainty::Definitive => "definitive",
            ExplainCertainty::Assumption => "assumption (see notes)",
        }
    ));

    if !out.notes.is_empty() {
        text.push_str("\nNotes\n");
        for note in &out.notes {
            text.push_str(&format!("  - {note}\n"));
        }
    }
    text
}

/// Parse `host:port` (bracket IPv6 like `[::1]:443` supported).
fn parse_to(spec: &str) -> Result<(String, u16)> {
    if let Some(rest) = spec.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .context("bracketed IPv6 target needs a closing ']'")?;
        let port = tail
            .strip_prefix(':')
            .context("bracketed IPv6 target needs a port")?;
        let port: u16 = port.parse().context("invalid port")?;
        Ok((host.to_string(), port))
    } else {
        let (host, port) = spec.rsplit_once(':').context("target must be host:port")?;
        let port: u16 = port.parse().context("invalid port")?;
        Ok((host.to_string(), port))
    }
}

fn parse_network(spec: &str) -> Result<Network> {
    Network::parse(spec).ok_or_else(|| anyhow::anyhow!("invalid --network {spec:?} (tcp or udp)"))
}
