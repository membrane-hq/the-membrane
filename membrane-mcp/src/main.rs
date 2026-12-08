//! `membrane-mcp` — serve the adapter, generate a reviewed config, or check
//! a config against the live gate before startup.

use clap::{Parser, Subcommand};
use membrane_mcp::config::{mode_problems, AdapterConfig};
use membrane_mcp::gate::GateClient;
use membrane_mcp::oauth::TokenValidator;
use membrane_mcp::server::{router, AdapterState};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "membrane-mcp",
    about = "OAuth-protected MCP adapter that routes tool calls through a Membrane gate"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, clap::Args)]
struct GenConfigArgs {
    #[arg(long, default_value = "127.0.0.1:8790")]
    listen: String,
    #[arg(long)]
    public_base_url: String,
    #[arg(long, default_value = "http://127.0.0.1:8787")]
    gate_url: String,
    #[arg(long)]
    gate_pubkey: String,
    #[arg(long)]
    iac_path: PathBuf,
    #[arg(long)]
    caller_key_path: PathBuf,
    #[arg(long)]
    issuer: String,
    #[arg(long)]
    resource: String,
    #[arg(long)]
    subject: String,
    #[arg(long)]
    scope: String,
    #[arg(long)]
    jwks_path: PathBuf,
    #[arg(long, default_value = "chatgpt")]
    model: String,
    #[arg(long = "tool", default_values = ["github_issue_read"])]
    tools: Vec<String>,
    #[arg(long)]
    out: PathBuf,
    /// Overwrite an existing file.
    #[arg(long)]
    force: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the adapter. Fails fast if the config, credentials, pinned JWKS or
    /// the live gate handoff do not check out.
    Serve {
        #[arg(long)]
        config: PathBuf,
    },
    /// Write a config file for operator review. Every trust-affecting value
    /// is explicit; nothing is guessed.
    GenConfig(Box<GenConfigArgs>),
    /// Re-validate a config and its files against the live gate. Prints every
    /// problem found; exits non-zero if there are any.
    Check {
        #[arg(long)]
        config: PathBuf,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "membrane_mcp=info".into()),
        )
        .init();
    match Cli::parse().command {
        Commands::Serve { config } => serve(&config).await,
        Commands::GenConfig(args) => gen_config(*args),
        Commands::Check { config } => check(&config).await,
    }
}

fn load_validated(path: &PathBuf) -> anyhow::Result<AdapterConfig> {
    let cfg = AdapterConfig::load(path)?;
    let problems = cfg.validate();
    if !problems.is_empty() {
        anyhow::bail!("config problems:\n - {}", problems.join("\n - "));
    }
    Ok(cfg)
}

async fn build_state(cfg: AdapterConfig) -> anyhow::Result<AdapterState> {
    let validator = TokenValidator::from_jwks_file(
        &cfg.oauth.jwks_path,
        &cfg.oauth.issuer,
        &cfg.oauth.resource,
        &cfg.oauth.subject,
        &cfg.oauth.scope,
    )?;
    let gate = GateClient::connect(&cfg.gate).await?;
    Ok(AdapterState {
        config: cfg,
        validator,
        gate,
    })
}

async fn serve(path: &PathBuf) -> anyhow::Result<()> {
    let cfg = load_validated(path)?;
    for problem in mode_problems(&cfg.gate.caller_key_path, "caller key") {
        tracing::warn!("{problem}");
    }
    let listen = cfg.listen.clone();
    let state = Arc::new(build_state(cfg).await?);
    let listener = tokio::net::TcpListener::bind(&listen).await?;
    tracing::info!(%listen, "membrane-mcp listening; expose only this port through the operator ingress");
    axum::serve(listener, router(state)).await?;
    Ok(())
}

fn gen_config(args: GenConfigArgs) -> anyhow::Result<()> {
    if args.out.exists() && !args.force {
        anyhow::bail!("{} exists; pass --force to overwrite", args.out.display());
    }
    let text = format!(
        "listen: \"{}\"\npublic_base_url: \"{}\"\ngate:\n  url: \"{}\"\n  pubkey: \"{}\"\n  iac_path: \"{}\"\n  caller_key_path: \"{}\"\n  model: \"{}\"\noauth:\n  issuer: \"{}\"\n  resource: \"{}\"\n  subject: \"{}\"\n  scope: \"{}\"\n  jwks_path: \"{}\"\ntools:\n{}",
        args.listen,
        args.public_base_url,
        args.gate_url,
        args.gate_pubkey,
        args.iac_path.display(),
        args.caller_key_path.display(),
        args.model,
        args.issuer,
        args.resource,
        args.subject,
        args.scope,
        args.jwks_path.display(),
        args.tools
            .iter()
            .map(|t| format!("  - \"{t}\"\n"))
            .collect::<String>(),
    );
    let cfg: AdapterConfig = serde_yaml::from_str(&text)?;
    let problems = cfg.validate();
    if !problems.is_empty() {
        anyhow::bail!(
            "refusing to write an invalid config:\n - {}",
            problems.join("\n - ")
        );
    }
    std::fs::write(&args.out, text)?;
    println!("wrote {}", args.out.display());
    Ok(())
}

async fn check(path: &PathBuf) -> anyhow::Result<()> {
    let mut problems = Vec::new();
    let cfg = match AdapterConfig::load(path) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("config unreadable: {e}");
            std::process::exit(1);
        }
    };
    problems.extend(cfg.validate());
    problems.extend(mode_problems(&cfg.gate.caller_key_path, "caller key"));
    problems.extend(mode_problems(&cfg.oauth.jwks_path, "pinned JWKS"));
    if TokenValidator::from_jwks_file(
        &cfg.oauth.jwks_path,
        &cfg.oauth.issuer,
        &cfg.oauth.resource,
        &cfg.oauth.subject,
        &cfg.oauth.scope,
    )
    .is_err()
    {
        problems.push("pinned JWKS has no usable verification keys".into());
    }
    if problems.is_empty() {
        // Only now touch the network: the live gate handoff.
        match GateClient::connect(&cfg.gate).await {
            Ok(_) => println!(
                "ok: config valid, IAC signature and caller binding verified, live gate audience pinned to gate.pubkey"
            ),
            Err(e) => problems.push(format!("live gate check failed: {e:#}")),
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        eprintln!("problems:\n - {}", problems.join("\n - "));
        std::process::exit(1);
    }
}
