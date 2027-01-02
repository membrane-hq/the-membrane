use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use chrono::Duration;
use clap::{Parser, Subcommand, ValueEnum};
#[cfg(feature = "demo")]
use membrane_core::SessionChainState;
use membrane_core::{
    build_ocsf_inspired_pack, fetch_membrane_bus_events, fetch_membrane_events,
    fetch_session_chain_bootstrap, membrane_kind_for, npub_from_keys, render_jsonl,
    subscribe_and_compute_bus_root, BusPublisher, BusPublisherConfig, EventType,
    IntentAuthorizationCredential, MembraneEvent, MembranePayload, SiemEvent, SiemWebhookShipper,
    ENV_WEBHOOK_URL,
};
#[cfg(feature = "ots")]
use membrane_core::{
    build_rollup_bundle, day_bounds_utc, validate_rollup_bundle, HttpOtsStamper, MockOtsStamper,
    OtsStamper, RollupBundle, SignedRollupBundle,
};
use membrane_gate::policy::{diff_registries, validate_registry_text, ValidationReport};
#[cfg(feature = "demo")]
use membrane_gate::{demo_registry, run_demo_dashboard, DemoRuntime, DemoServerState};
use membrane_gate::{
    run_gate_server, ChannelRegistry, Gate, GateServerState, GitHubConnector,
    GitHubConnectorConfig, LlmProxy, RouterSessionRequest, ENV_TOKEN_FALLBACK, ENV_TOKEN_FILE,
    ENV_TOKEN_PRIMARY,
};

use membrane_cli::signing_key::SigningKeyArgs;
use membrane_core::anchor::{self, Anchor};
use membrane_core::log_tree::{InclusionProof, InclusionProofJson, OrderedLogTree, SignedTreeHead};

mod chat;
mod config;

use chat::ChatClient;
use config::{config_path, write_example_config, MembraneConfig};

#[derive(Parser)]
#[command(
    name = "membrane",
    about = "The Membrane Phase 0 prototype — Nostr attestation bus"
)]
struct Cli {
    /// Run without an attestation-bus relay: events are signed locally and
    /// nothing is published or fetched (same as MEMBRANE_NO_RELAY=1 or
    /// --relay local://). Without this flag, an unreachable default
    /// localhost relay is detected in about a second and local mode is
    /// used automatically, with a notice.
    #[arg(long, global = true, env = "MEMBRANE_NO_RELAY")]
    no_relay: bool,
    /// ML-DSA-65 signing key file (seed hex from `keygen pqc --scheme
    /// ml-dsa-65`). When set, bus events, IACs, tree heads and rollups this
    /// command signs also carry an ML-DSA-65 signature over the same digest
    /// (hybrid). The Schnorr signature is unchanged.
    #[arg(
        long,
        global = true,
        env = "MEMBRANE_PQC_KEY_FILE",
        value_name = "PATH"
    )]
    pqc_key_file: Option<PathBuf>,
    /// Operator ML-DSA-65 verifying key (hex). When set, verify commands
    /// also check the ML-DSA-65 signature and fail if it is absent.
    #[arg(long, global = true, env = "MEMBRANE_PQC_PUBKEY")]
    pqc_pubkey: Option<String>,
    #[command(subcommand)]
    command: Commands,
}

static NO_RELAY: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
const DEFAULT_LOCAL_RELAY: &str = "ws://127.0.0.1:7777";

/// Pick the relay URL a command should actually use. `--no-relay` (or
/// `MEMBRANE_NO_RELAY`) forces the local bus. Otherwise, only the built-in
/// default loopback relay is probed: if nothing listens there, say so and
/// run local-only instead of stalling 10-20s on connection errors. A relay
/// the operator named explicitly is never silently swapped out.
async fn effective_relay(relay: &str) -> String {
    if NO_RELAY.get().copied().unwrap_or(false) {
        eprintln!("relay: --no-relay set; running local-only (no receipts published to a bus)");
        return "local://".to_string();
    }
    if relay == DEFAULT_LOCAL_RELAY
        && !membrane_core::nostr_bus::relay_reachable(relay, std::time::Duration::from_millis(1000))
            .await
    {
        eprintln!(
            "relay: no relay listening at {relay}; running local-only (no receipts published to a bus). \
             Start a relay or pass --relay <url> to publish; pass --no-relay to silence this notice."
        );
        return "local://".to_string();
    }
    relay.to_string()
}

static PQC_SEED_HEX: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
static PQC_PUBKEY: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();

/// The operator ML-DSA-65 signing key: the explicit `--pqc-key-file` seed, or
/// the key provisioned beside the Schnorr key so hybrid signing is the default.
static PQC_PROVISIONED: std::sync::OnceLock<ml_dsa::SigningKey<ml_dsa::MlDsa65>> =
    std::sync::OnceLock::new();

fn pqc_signing_key() -> Option<ml_dsa::SigningKey<ml_dsa::MlDsa65>> {
    if let Some(hex) = PQC_SEED_HEX.get().and_then(|seed| seed.as_deref()) {
        // Validated at startup; cannot fail here.
        return membrane_core::signature::ml_dsa_signing_key_from_seed_hex(hex).ok();
    }
    PQC_PROVISIONED.get().cloned()
}

/// Where the operator's ML-DSA-65 seed lives when it is not passed explicitly:
/// beside the Schnorr key, same directory, `.pqc` appended to the filename.
fn pqc_key_path(nsec_path: &std::path::Path) -> std::path::PathBuf {
    let mut name = nsec_path.file_name().unwrap_or_default().to_os_string();
    name.push(".pqc");
    nsec_path.with_file_name(name)
}

/// Hybrid signing is the default for new receipts. An explicit `--pqc-key-file`
/// or `MEMBRANE_PQC_KEY_FILE` wins; otherwise the operator's sibling key is
/// used, and if there is none one is generated and written beside the Schnorr
/// key with mode 0600. `MEMBRANE_PQC_SIGN=off` keeps classical signing for an
/// operator who needs it.
///
/// Returns the ML-DSA-65 verifying key (hex) when hybrid signing is on, so the
/// caller can print the key an operator must publish in the bundle.
fn provision_pqc_signing(nsec_path: Option<&std::path::Path>) -> Result<Option<String>> {
    use membrane_core::signature as sig;
    if let Some(key) = pqc_signing_key() {
        return Ok(Some(sig::ml_dsa_verifying_key_hex(&key)));
    }
    let off = std::env::var("MEMBRANE_PQC_SIGN")
        .map(|v| v.eq_ignore_ascii_case("off"))
        .unwrap_or(false);
    if off {
        return Ok(None);
    }
    let Some(nsec_path) = nsec_path else {
        return Ok(None);
    };
    let path = pqc_key_path(nsec_path);
    let key = if path.exists() {
        let text =
            std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        sig::ml_dsa_signing_key_from_seed_hex(&text)
            .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?
    } else {
        let (key, _) = sig::generate_ml_dsa_keypair();
        let seed = sig::ml_dsa_seed_hex(&key);
        // A read-only config directory (containers, mounted secrets) must not
        // stop the gate. A key that cannot be persisted cannot be published in
        // the operator bundle either, so signing hybrid with it would add a
        // second signature nobody can pin: fall back to classical and say so.
        if let Err(err) = write_secret(&path, &seed) {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                "no ML-DSA-65 key could be provisioned; signing classical receipts until one is configured"
            );
            return Ok(None);
        }
        key
    };
    let pubkey = sig::ml_dsa_verifying_key_hex(&key);
    let _ = PQC_PROVISIONED.set(key);
    Ok(Some(pubkey))
}

fn write_secret(path: &std::path::Path, contents: &str) -> Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(contents.as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

/// The operator ML-DSA-65 verifying key, when `--pqc-pubkey` is set.
fn pqc_verifying_key() -> Result<Option<ml_dsa::VerifyingKey<ml_dsa::MlDsa65>>> {
    match PQC_PUBKEY.get().and_then(|o| o.as_deref()) {
        Some(h) => Ok(Some(
            membrane_core::signature::ml_dsa_verifying_key_from_hex(h)
                .map_err(|e| anyhow::anyhow!("--pqc-pubkey: {e}"))?,
        )),
        None => Ok(None),
    }
}

/// Every CLI publisher goes through here so `--pqc-key-file` hybrid-signs
/// every event it publishes.
fn new_publisher(config: BusPublisherConfig) -> BusPublisher {
    let publisher = BusPublisher::new(config);
    match pqc_signing_key() {
        Some(k) => publisher.with_pqc_key(k),
        None => publisher,
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Attestation bus operations
    Bus {
        #[command(subcommand)]
        command: BusCommands,
    },
    /// IAC gate and pluggable model API proxy
    Gate {
        #[command(subcommand)]
        command: GateCommands,
    },
    /// Daily rollup export, sign, and OTS stamp
    #[cfg(feature = "ots")]
    Rollup {
        #[command(subcommand)]
        command: RollupCommands,
    },
    /// Key ceremonies (operator keys, PQC keys)
    Keygen {
        #[command(subcommand)]
        command: KeygenCommands,
    },
    /// Evidence and SIEM/SOC export operations
    Evidence {
        #[command(subcommand)]
        command: EvidenceCommands,
    },
    /// Intent Authorization Credential tools
    Iac {
        #[command(subcommand)]
        command: IacCommands,
    },
    /// Invoke an allowlisted tool through the production gate
    Tools {
        #[command(subcommand)]
        command: ToolsCommands,
    },
    /// Local LLM chat through the gate (auto IAC + receipts)
    Chat {
        #[arg(long)]
        message: Option<String>,
        #[command(flatten)]
        nsec: SigningKeyArgs,
        #[arg(long)]
        gate_url: Option<String>,
        #[arg(long, env = "MEMBRANE_RELAY_URL")]
        relay_url: Option<String>,
        #[arg(long)]
        model: Option<String>,
    },
    /// Session chain status and bus receipts
    Session {
        #[command(subcommand)]
        command: SessionCommands,
    },
    /// Sever the active session (publish degraded alert, invalidate IAC)
    Sever {
        #[command(flatten)]
        nsec: SigningKeyArgs,
        #[arg(long, env = "MEMBRANE_RELAY_URL")]
        relay_url: Option<String>,
        #[arg(long)]
        scope_id: Option<String>,
    },
    /// Ordered receipt log tree operations (RFC 6962-style, membrane-log/v1)
    Log {
        #[command(subcommand)]
        command: LogCommands,
    },
    /// Channel registry policy operations (validate, diff, apply)
    Registry {
        #[command(subcommand)]
        command: RegistryCommands,
    },
    /// Write default config to ~/.config/membrane/config.yaml. With
    /// --local-eval, one command sets up a throwaway local evaluation
    /// directory instead: operator and caller keys, an exact grant for the
    /// caller, registry migrate, and a signed scope (no relay, mock model).
    Init {
        /// Create a LOCAL-EVAL profile (generated test keys, mock model,
        /// local bus). Not for production: see LOCAL-EVAL-ONLY.txt in the
        /// output directory.
        #[arg(long)]
        local_eval: bool,
        /// Output directory for --local-eval (default ./membrane-local-eval)
        #[arg(long, requires = "local_eval")]
        dir: Option<PathBuf>,
        /// Also allow this GitHub repo (owner/name) for the caller's
        /// github.* tools
        #[arg(long, requires = "local_eval")]
        repo: Option<String>,
    },
    /// Launch the local interactive dashboard (no secrets or relay required)
    #[cfg(feature = "demo")]
    Demo {
        #[arg(long, default_value = "127.0.0.1:8790")]
        listen: String,
    },
    /// Technical IAC/relay smoke test for operators
    IacSmoke {
        #[arg(
            long,
            env = "MEMBRANE_RELAY_URL",
            default_value = "ws://127.0.0.1:7777"
        )]
        relay: String,
        #[command(flatten)]
        nsec: SigningKeyArgs,
        #[arg(long, default_value = "tools/channel-registry.example.yaml")]
        registry: PathBuf,
    },
}

#[derive(Subcommand)]
enum BusCommands {
    /// Publish a test MembraneEvent (kind 31990)
    PublishTest {
        #[arg(
            long,
            env = "MEMBRANE_RELAY_URL",
            default_value = "ws://127.0.0.1:7777"
        )]
        relay: String,
        #[command(flatten)]
        nsec: SigningKeyArgs,
    },
    /// Subscribe to bus events and recompute bus_root
    Subscribe {
        #[arg(
            long,
            env = "MEMBRANE_RELAY_URL",
            default_value = "ws://127.0.0.1:7777"
        )]
        relay: String,
        #[arg(long)]
        since: Option<i64>,
    },
}

#[derive(Subcommand)]
enum GateCommands {
    /// Start gate HTTP server (validates IAC before proxying to the model API)
    Start {
        #[arg(
            long,
            env = "MEMBRANE_RELAY_URL",
            default_value = "ws://127.0.0.1:7777"
        )]
        relay: String,
        #[command(flatten)]
        nsec: SigningKeyArgs,
        #[arg(long, default_value = "tools/channel-registry.example.yaml")]
        registry: PathBuf,
        #[arg(long, default_value = "tools/demo-iac.json")]
        iac: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8787")]
        listen: String,
    },
}

#[derive(Subcommand)]
enum RegistryCommands {
    /// Validate a channel registry offline; exits non-zero on errors
    Validate {
        /// Registry file to validate
        file: PathBuf,
        /// Emit the report as JSON
        #[arg(long)]
        json: bool,
        /// Treat warnings as errors
        #[arg(long)]
        strict: bool,
    },
    /// Show the changes between two channel registries
    Diff {
        /// Registry file currently in force
        old: PathBuf,
        /// Candidate registry file
        new: PathBuf,
        /// Emit the diff as JSON
        #[arg(long)]
        json: bool,
    },
    /// Record the current live registry as the accepted generation under a
    /// fresh policy epoch. This is the upgrade bootstrap and the explicit
    /// trust reset: the fresh epoch is bound into every policy digest, so
    /// approvals granted before the reset never match again.
    Migrate {
        /// Live registry file to record
        #[arg(long)]
        to: PathBuf,
    },
    /// Validate a candidate registry and atomically install it over the live file
    Apply {
        /// Candidate registry file
        candidate: PathBuf,
        /// Live registry file the gate reads
        #[arg(long)]
        to: PathBuf,
    },
}

#[derive(Subcommand)]
enum KeygenCommands {
    /// Bind the operator's ML-DSA-65 key (--pqc-key-file) to its Schnorr
    /// identity (--nsec-file): both keys sign one domain-separated digest.
    /// Publish the bundle so verifiers learn the PQC key; pin the Schnorr
    /// pubkey you already trust with `bundle-verify --pubkey`.
    OperatorBundle {
        #[command(flatten)]
        nsec: SigningKeyArgs,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify an operator key bundle and print the bound ML-DSA-65 pubkey
    BundleVerify {
        #[arg(long)]
        input: PathBuf,
        /// Schnorr operator pubkey (64 hex) the bundle must be bound to
        #[arg(long)]
        pubkey: String,
    },
    /// Generate a post-quantum keypair; the secret key lands in a mode-0600
    /// file, the public key prints to stdout and to <out>.pub
    Pqc {
        /// ml-dsa-65 (receipt signing) or slh-dsa-shake-128s (archive anchors)
        #[arg(long)]
        scheme: String,
        /// Secret key output path (hex, mode 0600)
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Subcommand)]
enum LogCommands {
    /// Compute the ordered log root over a receipt file (one entry per line;
    /// each line's raw bytes are one log entry, e.g. canonical receipt JSON)
    Root {
        #[arg(long)]
        input: PathBuf,
    },
    /// Produce an RFC 6962 inclusion proof for the entry at --index
    Prove {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        index: u64,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify an inclusion proof (JSON) for --entry-file against --root
    Verify {
        #[arg(long)]
        proof: PathBuf,
        /// File holding the single receipt entry (trailing newline ignored)
        #[arg(long)]
        entry_file: PathBuf,
        /// Expected tree root (64 hex chars)
        #[arg(long)]
        root: String,
    },
    /// Sign a tree head (STH) over the receipt file's root and size
    Sth {
        #[command(flatten)]
        nsec: SigningKeyArgs,
        #[arg(long)]
        input: PathBuf,
        /// Unix seconds; defaults to now
        #[arg(long)]
        timestamp: Option<u64>,
    },
    /// Anchor the receipt log: sign the current root with the operator's
    /// SLH-DSA key and append the anchor to the chain file (JSONL)
    Anchor {
        #[arg(long)]
        input: PathBuf,
        /// SLH-DSA secret key file (hex, mode 0600)
        #[arg(long)]
        key_file: PathBuf,
        /// Anchor chain file (one anchor JSON per line, oldest first)
        #[arg(long)]
        chain: PathBuf,
        /// Unix seconds; defaults to now
        #[arg(long)]
        timestamp: Option<u64>,
    },
    /// Walk an anchor chain: signatures, hash links, monotone sizes, and an
    /// optional pinned operator pubkey. This is the outsider evidence check:
    /// it needs nothing but the chain file.
    AnchorVerify {
        #[arg(long)]
        chain: PathBuf,
        /// Expected SLH-DSA public key (hex); anchors from any other key fail
        #[arg(long)]
        pubkey: Option<String>,
    },
    /// Verify a signed tree head JSON against the operator --pubkey
    SthVerify {
        #[arg(long)]
        input: PathBuf,
        /// Operator pubkey (64 hex chars)
        #[arg(long)]
        pubkey: String,
    },
}

#[cfg(feature = "ots")]
#[derive(Subcommand)]
enum RollupCommands {
    /// Export RollupBundle for a UTC day from the attestation bus
    Export {
        #[arg(
            long,
            env = "MEMBRANE_RELAY_URL",
            default_value = "ws://127.0.0.1:7777"
        )]
        relay: String,
        #[command(flatten)]
        nsec: SigningKeyArgs,
        #[arg(long, value_name = "YYYY-MM-DD")]
        day: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Sign a RollupBundle and write signed JSON
    Sign {
        #[command(flatten)]
        nsec: SigningKeyArgs,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Stamp ots_digest with OpenTimestamps and publish membrane.anchor.ots
    Stamp {
        #[arg(
            long,
            env = "MEMBRANE_RELAY_URL",
            default_value = "ws://127.0.0.1:7777"
        )]
        relay: String,
        #[command(flatten)]
        nsec: SigningKeyArgs,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        ots_out: PathBuf,
        #[arg(long)]
        mock: bool,
    },
    /// Export, sign, and stamp rollup for a UTC day (default: yesterday)
    Daily {
        #[arg(
            long,
            env = "MEMBRANE_RELAY_URL",
            default_value = "ws://127.0.0.1:7777"
        )]
        relay: String,
        #[command(flatten)]
        nsec: SigningKeyArgs,
        #[arg(long, value_name = "YYYY-MM-DD")]
        day: Option<String>,
        #[arg(long, default_value = "/var/lib/membrane/rollup")]
        work_dir: PathBuf,
        #[arg(long)]
        mock: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SiemFormat {
    /// OCSF-inspired JSON pack (no certified class identifiers claimed)
    Ocsf,
    /// Newline-delimited vendor-neutral Membrane records
    Jsonl,
}

#[derive(Subcommand)]
enum EvidenceCommands {
    /// Export attestation-bus receipts and alerts for SIEM file or HTTP ingestion
    Export {
        #[arg(
            long,
            env = "MEMBRANE_RELAY_URL",
            default_value = "ws://127.0.0.1:7777"
        )]
        relay: String,
        #[arg(long, value_enum, default_value = "jsonl")]
        format: SiemFormat,
        #[arg(long, default_value = "86400")]
        since_secs: i64,
        /// Restrict export to one public agent/subject identifier
        #[arg(long)]
        subject_pubkey: Option<String>,
        #[arg(long)]
        out: PathBuf,
        /// Also write the full signed Membrane events (domain signature
        /// retained) as JSON lines, so a verifier can check receipt
        /// signatures after the relay is gone
        #[arg(long)]
        signed_events_out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum SessionCommands {
    /// Show chain head, active IAC, and recent activity
    Status {
        #[command(flatten)]
        nsec: SigningKeyArgs,
        #[arg(long, env = "MEMBRANE_RELAY_URL")]
        relay_url: Option<String>,
        #[arg(long)]
        gate_url: Option<String>,
    },
    /// List router CP events from the attestation bus
    Receipts {
        #[command(flatten)]
        nsec: SigningKeyArgs,
        #[arg(long, env = "MEMBRANE_RELAY_URL")]
        relay_url: Option<String>,
        #[arg(long, default_value = "86400")]
        since_secs: i64,
    },
}

#[derive(Subcommand)]
enum IacCommands {
    /// Issue a short-lived session IAC bound to the current CP chain head
    Issue {
        #[arg(
            long,
            env = "MEMBRANE_RELAY_URL",
            default_value = "ws://127.0.0.1:7777"
        )]
        relay: String,
        #[command(flatten)]
        nsec: SigningKeyArgs,
        #[arg(long)]
        model: String,
        #[arg(long)]
        scope_id: Option<String>,
        #[arg(long, default_value = "3600")]
        ttl_secs: i64,
        #[arg(long)]
        parent_cp_hash: Option<String>,
        #[arg(long, default_value = "local-llm")]
        channel: Vec<String>,
        /// Public key of caller this operator-issued IAC is bound to.
        #[arg(long)]
        caller_pubkey: String,
        /// Allowed tool ids (repeatable), e.g. `--tool github.comment`
        #[arg(long = "tool")]
        tools: Vec<String>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Re-issue an expired or mismatched IAC under the same operator key. Copies the
    /// previous credential, changes only expiry and chain head, lists every difference.
    Reissue {
        #[arg(
            long,
            env = "MEMBRANE_RELAY_URL",
            default_value = "ws://127.0.0.1:7777"
        )]
        relay: String,
        #[command(flatten)]
        nsec: SigningKeyArgs,
        /// Previous operator-signed IAC (may be expired)
        #[arg(long)]
        previous: PathBuf,
        #[arg(long, default_value = "3600")]
        ttl_secs: i64,
        #[arg(long)]
        parent_cp_hash: Option<String>,
        /// Only needed when the previous IAC has no caller binding
        #[arg(long)]
        caller_pubkey: Option<String>,
        /// Add one model id (repeatable). Nothing is added unless named here.
        #[arg(long = "add-model")]
        add_models: Vec<String>,
        /// Add one tool id (repeatable)
        #[arg(long = "add-tool")]
        add_tools: Vec<String>,
        /// Add one channel (repeatable)
        #[arg(long = "add-channel")]
        add_channels: Vec<String>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Sign an IAC JSON file (signing key from NOSTR_NSEC_FILE / --nsec-file)
    Sign {
        #[command(flatten)]
        nsec: SigningKeyArgs,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify IAC signature against a subject pubkey
    Verify {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        pubkey: String,
    },
}

#[derive(Subcommand)]
enum ToolsCommands {
    /// POST /v1/tools/invoke on a running gate (connector execution; separate from the demo)
    Invoke {
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        gate_url: String,
        #[arg(long)]
        iac: PathBuf,
        /// Caller signing key (not the operator issuing key).
        #[command(flatten)]
        nsec: SigningKeyArgs,
        #[arg(long)]
        gate_pubkey: String,
        #[arg(long)]
        tool: String,
        /// Stable write ID. Reuse on retry; reconcile an uncertain result first.
        #[arg(long)]
        operation_id: Option<String>,
        #[arg(long)]
        model: String,
        #[arg(long)]
        owner: String,
        #[arg(long)]
        repo: String,
        #[arg(long)]
        issue_number: Option<u64>,
        #[arg(long)]
        pull_number: Option<u64>,
        #[arg(long)]
        body: Option<String>,
        #[arg(long)]
        commit_title: Option<String>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    membrane_core::tls::install_default_provider();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("membrane=info".parse()?),
        )
        .init();

    let cli = Cli::parse();
    let _ = NO_RELAY.set(cli.no_relay);
    let seed_hex = match &cli.pqc_key_file {
        Some(path) => {
            let text = std::fs::read_to_string(path).context("read --pqc-key-file")?;
            membrane_core::signature::ml_dsa_signing_key_from_seed_hex(&text)
                .map_err(|e| anyhow::anyhow!("--pqc-key-file: {e}"))?;
            Some(text.trim().to_string())
        }
        None => None,
    };
    let _ = PQC_SEED_HEX.set(seed_hex);
    let _ = PQC_PUBKEY.set(cli.pqc_pubkey.clone());
    match cli.command {
        Commands::Bus { command } => match command {
            BusCommands::PublishTest { relay, nsec } => bus_publish_test(&relay, nsec).await,
            BusCommands::Subscribe { relay, since } => bus_subscribe(&relay, since).await,
        },
        Commands::Gate { command } => match command {
            GateCommands::Start {
                relay,
                nsec,
                registry,
                iac,
                listen,
            } => gate_start(&relay, nsec, &registry, &iac, &listen).await,
        },
        #[cfg(feature = "ots")]
        Commands::Rollup { command } => match command {
            RollupCommands::Export {
                relay,
                nsec,
                day,
                out,
            } => rollup_export(&relay, nsec, &day, &out).await,
            RollupCommands::Sign { nsec, input, out } => rollup_sign(nsec, &input, &out),
            RollupCommands::Stamp {
                relay,
                nsec,
                input,
                ots_out,
                mock,
            } => rollup_stamp(&relay, nsec, &input, &ots_out, mock).await,
            RollupCommands::Daily {
                relay,
                nsec,
                day,
                work_dir,
                mock,
            } => rollup_daily(&relay, nsec, day.as_deref(), &work_dir, mock).await,
        },
        Commands::Log { command } => match command {
            LogCommands::Root { input } => log_root(&input),
            LogCommands::Prove { input, index, out } => log_prove(&input, index, out.as_ref()),
            LogCommands::Verify {
                proof,
                entry_file,
                root,
            } => log_verify(&proof, &entry_file, &root),
            LogCommands::Sth {
                nsec,
                input,
                timestamp,
            } => log_sth(nsec, &input, timestamp),
            LogCommands::Anchor {
                input,
                key_file,
                chain,
                timestamp,
            } => log_anchor(&input, &key_file, &chain, timestamp),
            LogCommands::AnchorVerify { chain, pubkey } => {
                log_anchor_verify(&chain, pubkey.as_deref())
            }
            LogCommands::SthVerify { input, pubkey } => log_sth_verify(&input, &pubkey),
        },
        Commands::Keygen { command } => match command {
            KeygenCommands::Pqc { scheme, out } => keygen_pqc(&scheme, &out),
            KeygenCommands::OperatorBundle { nsec, out } => keygen_operator_bundle(nsec, &out),
            KeygenCommands::BundleVerify { input, pubkey } => keygen_bundle_verify(&input, &pubkey),
        },
        Commands::Evidence { command } => match command {
            EvidenceCommands::Export {
                relay,
                format,
                since_secs,
                subject_pubkey,
                out,
                signed_events_out,
            } => {
                evidence_export(
                    &relay,
                    format,
                    since_secs,
                    subject_pubkey.as_deref(),
                    &out,
                    signed_events_out.as_ref(),
                )
                .await
            }
        },
        Commands::Iac { command } => match command {
            IacCommands::Issue {
                relay,
                nsec,
                model,
                scope_id,
                ttl_secs,
                parent_cp_hash,
                channel,
                tools,
                caller_pubkey,
                out,
            } => {
                iac_issue(IacIssueArgs {
                    relay: &relay,
                    nsec,
                    model: &model,
                    scope_id: scope_id.as_deref(),
                    ttl_secs,
                    parent_cp_hash: parent_cp_hash.as_deref(),
                    channels: &channel,
                    tools: &tools,
                    caller_pubkey: &caller_pubkey,
                    out: &out,
                })
                .await
            }
            IacCommands::Reissue {
                relay,
                nsec,
                previous,
                ttl_secs,
                parent_cp_hash,
                caller_pubkey,
                add_models,
                add_tools,
                add_channels,
                out,
            } => {
                iac_reissue(
                    &relay,
                    nsec,
                    &previous,
                    ttl_secs,
                    parent_cp_hash.as_deref(),
                    caller_pubkey,
                    add_models,
                    add_tools,
                    add_channels,
                    &out,
                )
                .await
            }
            IacCommands::Sign { nsec, input, out } => iac_sign(nsec, &input, &out),
            IacCommands::Verify { input, pubkey } => iac_verify(&input, &pubkey),
        },
        Commands::Tools { command } => match command {
            ToolsCommands::Invoke {
                gate_url,
                iac,
                nsec,
                gate_pubkey,
                tool,
                operation_id,
                model,
                owner,
                repo,
                issue_number,
                pull_number,
                body,
                commit_title,
            } => {
                tools_invoke(ToolsInvokeArgs {
                    gate_url: &gate_url,
                    iac_path: &iac,
                    nsec,
                    gate_pubkey: &gate_pubkey,
                    tool: &tool,
                    operation_id: operation_id.as_deref(),
                    model: &model,
                    owner: &owner,
                    repo: &repo,
                    issue_number,
                    pull_number,
                    body: body.as_deref(),
                    commit_title: commit_title.as_deref(),
                })
                .await
            }
        },
        #[cfg(feature = "demo")]
        Commands::Demo { listen } => run_local_demo(&listen).await,
        Commands::IacSmoke {
            relay,
            nsec,
            registry,
        } => run_iac_smoke(&relay, nsec, &registry).await,
        Commands::Chat {
            message,
            nsec,
            gate_url,
            relay_url,
            model,
        } => run_chat(nsec, gate_url, relay_url, model, message).await,
        Commands::Session { command } => match command {
            SessionCommands::Status {
                nsec,
                relay_url,
                gate_url,
            } => run_session_status(nsec, relay_url, gate_url).await,
            SessionCommands::Receipts {
                nsec,
                relay_url,
                since_secs,
            } => run_session_receipts(nsec, relay_url, since_secs).await,
        },
        Commands::Sever {
            nsec,
            relay_url,
            scope_id,
        } => run_sever(nsec, relay_url, scope_id).await,
        Commands::Registry { command } => match command {
            RegistryCommands::Validate { file, json, strict } => {
                registry_validate(&file, json, strict)
            }
            RegistryCommands::Diff { old, new, json } => registry_diff(&old, &new, json),
            RegistryCommands::Apply { candidate, to } => registry_apply(&candidate, &to),
            RegistryCommands::Migrate { to } => registry_migrate(&to),
        },
        Commands::Init {
            local_eval,
            dir,
            repo,
        } => {
            if local_eval {
                run_init_local_eval(dir, repo).await
            } else {
                run_init()
            }
        }
    }
}

async fn run_chat(
    nsec: SigningKeyArgs,
    gate_url: Option<String>,
    relay_url: Option<String>,
    model: Option<String>,
    message: Option<String>,
) -> Result<()> {
    let keys = load_keys(nsec)?;
    let mut cfg = MembraneConfig::load()?;
    if let Some(u) = gate_url {
        cfg.gate_url = u;
    }
    if let Some(u) = relay_url {
        cfg.relay_url = u;
    }
    if let Some(m) = model {
        cfg.model = m;
    }

    let mut client = ChatClient::new(cfg, keys).await?;
    if let Some(msg) = message {
        let reply = client.send_once(&msg).await?;
        println!("{reply}");
    } else {
        client.run_repl().await?;
    }
    Ok(())
}

async fn run_session_status(
    nsec: SigningKeyArgs,
    relay_url: Option<String>,
    gate_url: Option<String>,
) -> Result<()> {
    let keys = load_keys(nsec)?;
    let mut cfg = MembraneConfig::load()?;
    if let Some(u) = relay_url {
        cfg.relay_url = u;
    }
    if let Some(u) = gate_url {
        cfg.gate_url = u;
    }
    chat::session_status(&cfg, &keys).await
}

async fn run_session_receipts(
    nsec: SigningKeyArgs,
    relay_url: Option<String>,
    since_secs: i64,
) -> Result<()> {
    let keys = load_keys(nsec)?;
    let mut cfg = MembraneConfig::load()?;
    if let Some(u) = relay_url {
        cfg.relay_url = u;
    }
    chat::list_receipts(&cfg, &keys, since_secs).await
}

async fn run_sever(
    nsec: SigningKeyArgs,
    relay_url: Option<String>,
    scope_id: Option<String>,
) -> Result<()> {
    let keys = load_keys(nsec)?;
    let mut cfg = MembraneConfig::load()?;
    if let Some(u) = relay_url {
        cfg.relay_url = u;
    }
    chat::sever_session(&cfg, &keys, scope_id.as_deref()).await
}

fn run_init() -> Result<()> {
    let path = config_path().context("HOME not set")?;
    if path.exists() {
        println!("config already exists: {}", path.display());
        return Ok(());
    }
    write_example_config(&path)?;
    println!("wrote {}", path.display());
    println!("edit gate_url / relay_url / model for your setup");
    Ok(())
}

fn write_new_key_file(path: &Path, keys: &nostr::Keys) -> Result<()> {
    use nostr::ToBech32;
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    file.write_all(keys.secret_key().to_bech32()?.as_bytes())?;
    Ok(())
}

/// One-command local evaluation setup. Everything it creates is generated
/// test material for a throwaway directory: keys, an exact grant for one
/// caller, a freshly migrated registry, and a 15-minute signed scope.
async fn run_init_local_eval(dir: Option<PathBuf>, repo: Option<String>) -> Result<()> {
    let dir = dir.unwrap_or_else(|| PathBuf::from("membrane-local-eval"));
    std::fs::create_dir_all(&dir).context("create output directory")?;
    anyhow::ensure!(
        !dir.join("operator.nsec").exists(),
        "{} already holds a local-eval setup; pick another --dir or remove it",
        dir.display()
    );
    let operator = nostr::Keys::generate();
    let caller = nostr::Keys::generate();
    write_new_key_file(&dir.join("operator.nsec"), &operator)?;
    write_new_key_file(&dir.join("caller.nsec"), &caller)?;
    let caller_pk = caller.public_key().to_hex();
    let operator_pk = operator.public_key().to_hex();
    let repos: Vec<String> = repo.into_iter().collect();
    let registry = serde_json::json!({
        "permitted_channels": ["local-llm"],
        "forbidden_exports": ["cloud-telemetry", "training-retention"],
        "model_allowlist": ["sha256:demo-model"],
        "delta_t_secs": 300,
        "model_api_url": "http://127.0.0.1:8080",
        "github_repo_allowlist": repos,
        "identities": { caller_pk.clone(): {
            "revoked": false,
            "scopes": ["pilot-scope"], "permitted_channels": ["local-llm"],
            "model_allowlist": ["sha256:demo-model"],
            "tool_allowlist": ["github.comment", "github.issue.read"],
            "github_repo_allowlist": repos
        }}
    });
    let registry_path = dir.join("registry.yaml");
    std::fs::write(
        &registry_path,
        format!(
            "# LOCAL-EVAL profile: generated test registry. Not for production.\n{}",
            serde_yaml::to_string(&registry)?
        ),
    )?;
    std::fs::write(
        dir.join("LOCAL-EVAL-ONLY.txt"),
        "LOCAL-EVAL profile created by `membrane init --local-eval`.\n\
         Keys here are generated test keys, the model is a mock, and the bus is\n\
         local-only (no receipts published). The registry migrate step was an\n\
         explicit trust reset for this throwaway registry. Do not reuse any of\n\
         this for production; generate real keys and use `registry apply`.\n",
    )?;
    registry_migrate(&registry_path)?;
    let iac_path = dir.join("iac.json");
    iac_issue(IacIssueArgs {
        relay: "local://",
        nsec: SigningKeyArgs {
            nsec_file: Some(dir.join("operator.nsec")),
        },
        model: "sha256:demo-model",
        scope_id: Some("pilot-scope"),
        ttl_secs: 900,
        parent_cp_hash: None,
        channels: &["local-llm".to_string()],
        tools: &[],
        caller_pubkey: &caller_pk,
        out: &iac_path,
    })
    .await?;
    let d = dir.display();
    println!();
    println!("=== LOCAL-EVAL profile ready in {d} (test keys, mock model, local bus; not for production) ===");
    println!("operator pubkey: {operator_pk}");
    println!("caller pubkey:   {caller_pk}");
    println!("scope valid 15 min; start the gate (mock model):");
    println!(
        "  NOSTR_NSEC_FILE={d}/operator.nsec MEMBRANE_DEV_MOCK_MODEL=1 membrane --no-relay gate start --registry {d}/registry.yaml --iac {d}/iac.json"
    );
    println!("then follow docs/quickstart.md step 4 to sign and send a call as the caller.");
    Ok(())
}

fn load_keys(nsec: SigningKeyArgs) -> Result<nostr::Keys> {
    nsec.load_keys()
}

async fn bus_publish_test(relay: &str, nsec: SigningKeyArgs) -> Result<()> {
    let keys = load_keys(nsec)?;
    let publisher = new_publisher(BusPublisherConfig {
        relay_url: relay.to_string(),
        keys: keys.clone(),
    });

    let now = now_secs();
    let mut event = MembraneEvent::new(
        EventType::CpLiveness,
        keys.public_key().to_hex(),
        "0".repeat(64),
        now,
        MembranePayload::Generic(serde_json::json!({
            "note": "phase-0 publish-test",
            "bus_probe": true
        })),
    );

    let id = publisher.publish(&mut event, None).await?;
    println!(
        "published kind {} event {}",
        membrane_kind_for(event.event_type),
        id.to_hex()
    );
    println!("npub: {}", npub_from_keys(&keys)?);
    Ok(())
}

async fn bus_subscribe(relay: &str, since: Option<i64>) -> Result<()> {
    let (events, root) = subscribe_and_compute_bus_root(relay, since).await?;
    println!("events: {}", events.len());
    for event in &events {
        println!(
            "  {} @ {} type={}",
            event.timestamp,
            event.subject_pubkey,
            event.event_type.as_str()
        );
    }
    println!("bus_root: {}", root.unwrap_or_else(|| "<empty>".into()));
    Ok(())
}

async fn gate_start(
    relay: &str,
    nsec: SigningKeyArgs,
    registry_path: &PathBuf,
    iac_path: &PathBuf,
    listen: &str,
) -> Result<()> {
    let relay_owned = effective_relay(relay).await;
    let relay = relay_owned.as_str();
    let nsec_path = nsec.nsec_file.clone();
    let keys = load_keys(nsec)?;
    // Hybrid signing is the default for new receipts. With no key anywhere and
    // no opt-out, one is generated beside the Schnorr key so a fresh install
    // signs Schnorr + ML-DSA-65 without an extra flag.
    match provision_pqc_signing(nsec_path.as_deref())? {
        Some(pubkey) => println!("pqc_pubkey: {pubkey}"),
        None => tracing::warn!(
            "classical signing only: no ML-DSA-65 key (set MEMBRANE_PQC_KEY_FILE or unset MEMBRANE_PQC_SIGN=off)"
        ),
    }
    let registry = ChannelRegistry::load(registry_path)?;
    let default_iac: IntentAuthorizationCredential =
        serde_json::from_str(&std::fs::read_to_string(iac_path)?)?;

    let publisher = new_publisher(BusPublisherConfig {
        relay_url: relay.to_string(),
        keys: keys.clone(),
    });
    // The gate verifies every live read against the generation record the
    // installer committed (`membrane registry apply`); anything else fails
    // closed.
    let revision_state_path = revision_state_path(registry_path);
    let mut gate = Gate::new(registry.clone(), publisher)
        .with_identity_registry_path(registry_path.clone())
        .with_revision_state_path(revision_state_path);
    if let Some(path) = std::env::var_os("MEMBRANE_OPERATOR_OIDC_CONFIG") {
        let config = serde_yaml::from_str::<membrane_gate::oidc::OidcConfig>(
            &std::fs::read_to_string(path).context("read operator OIDC config")?,
        )
        .context("parse operator OIDC config")?;
        gate = gate.with_operator_oidc(config)?;
    }
    if let Some(path) = std::env::var_os("MEMBRANE_EDGE_AUTH_CONFIG") {
        let config = serde_yaml::from_str::<membrane_gate::edge_auth::EdgeAuthConfig>(
            &std::fs::read_to_string(path).context("read edge auth config")?,
        )
        .context("parse edge auth config")?;
        let issuer = config.issuer.clone();
        gate = gate.with_edge_auth(config)?;
        println!("gate: edge assertion required (issuer {issuer})");
    }
    let siem_export_config = std::env::var_os(membrane_gate::siem_export::ENV_EXPORT_CONFIG);
    if let Some(path) = &siem_export_config {
        if std::env::var_os(ENV_WEBHOOK_URL).is_some() {
            bail!(
                "{} and {ENV_WEBHOOK_URL} are both set; use only the hardened export",
                membrane_gate::siem_export::ENV_EXPORT_CONFIG
            );
        }
        let operation_dir = std::env::var_os("MEMBRANE_OPERATION_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(".membrane/tool-operations"));
        let exporter = membrane_gate::siem_export::SiemExporter::start_from_file(
            std::path::Path::new(path),
            &operation_dir,
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        let status = exporter.status();
        println!(
            "gate: SIEM export enabled (failure_mode={:?}, pending={})",
            status.failure_mode, status.pending
        );
        gate = gate.with_siem_export(exporter);
    } else if let Some(shipper) =
        SiemWebhookShipper::from_env().map_err(|e| anyhow::anyhow!("{e}"))?
    {
        println!(
            "gate: SIEM webhook enabled (format={}, fail_open={}, urls={})",
            shipper.config().format.as_str(),
            shipper.config().fail_open,
            shipper.config().urls.len()
        );
        gate = gate.with_siem_shipper(Arc::new(shipper));
    } else {
        println!("gate: SIEM webhook disabled (set {ENV_WEBHOOK_URL} to enable live shipping)");
    }
    let gate = Arc::new(gate);

    gate.validate_iac(Some(&default_iac), now_secs())
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    let pubkey = keys.public_key().to_hex();
    let operations = Arc::new(membrane_gate::operations::OperationJournal::from_env());
    let bus_events = fetch_membrane_bus_events(relay, None, 5_000).await?;
    let session_chain = operations.import_relay(&bus_events, &pubkey)?;
    println!(
        "gate: chain head cp_hash={} session_nonce={}",
        session_chain.last_cp_hash, session_chain.session_nonce
    );
    if let Some(scope) = &session_chain.degraded_scope_id {
        println!(
            "gate: degraded scope={scope} reason={}",
            session_chain.degraded_reason.as_deref().unwrap_or("?")
        );
    }
    println!("gate: Δt={}s", registry.delta_t_secs);

    let github_cfg = GitHubConnectorConfig::try_from_env(registry.github_repo_allowlist.clone())
        .map_err(|e| anyhow::anyhow!("GitHub token: {e}"))?;
    let model_api = registry.model_api_url.as_deref().unwrap_or("<mock>");
    println!("gate: IAC ok, model_api={model_api}, listen={listen}");
    println!(
        "gate: GitHub connector repos={:?} token_source={}/{}/{} configured={}",
        registry.github_repo_allowlist,
        ENV_TOKEN_FILE,
        ENV_TOKEN_PRIMARY,
        ENV_TOKEN_FALLBACK,
        github_cfg.has_token()
    );
    if registry.github_repo_allowlist.is_empty() {
        println!(
            "gate: github_repo_allowlist empty - GitHub invokes will fail closed until configured"
        );
    }

    let proxy = Arc::new(LlmProxy::new(registry.model_api_url.clone()).with_dev_mock_from_env());
    let approvals = match &registry.approval {
        Some(policy) => {
            policy.validate().map_err(anyhow::Error::msg)?;
            let path = std::env::var("MEMBRANE_APPROVAL_STORE").context(
                "approval gates are configured: set MEMBRANE_APPROVAL_STORE to a durable file path",
            )?;
            println!(
                "gate: approval gates holdable_tools={:?} ttl={}s store={path}",
                policy.holdable_tools, policy.ttl_secs
            );
            Some(Arc::new(membrane_gate::approval::ApprovalStore::open(
                path,
            )?))
        }
        None => None,
    };
    let state = GateServerState {
        gate,
        proxy,
        default_iac: Some(default_iac),
        session_chain: Arc::new(tokio::sync::Mutex::new(session_chain)),
        operations: operations.clone(),
        github: Arc::new(GitHubConnector::new(github_cfg)),
        deploy: deploy_connector_from_env()?,
        audit: Arc::new(membrane_gate::audit::AuditLog::default()),
        spend: membrane_gate::routstr::SpendService::from_env()?.map(Arc::new),
        approvals,
        delegation: delegation_service_from_env(operations.clone())?,
    };

    run_gate_server(state, listen).await
}

/// Delegation wiring from trusted operator configuration. The envelope
/// directory comes from env; with none set the delegation route fails closed.
fn delegation_service_from_env(
    operations: Arc<membrane_gate::operations::OperationJournal>,
) -> anyhow::Result<Option<Arc<membrane_gate::delegation_issue::DelegationService>>> {
    let Some(dir) = std::env::var_os("MEMBRANE_DELEGATION_DIR") else {
        return Ok(None);
    };
    let store = membrane_gate::delegation_issue::EnvelopeStore::open(dir)
        .map_err(|e| anyhow::anyhow!("delegation envelope store: {e}"))?;
    Ok(Some(Arc::new(
        membrane_gate::delegation_issue::DelegationService::new(store, operations),
    )))
}

/// Deploy connector wiring from trusted operator configuration. Targets and
/// the artifact store come from env, never from callers. Both or neither must
/// be set; with neither, deploy calls fail closed.
fn deploy_connector_from_env() -> anyhow::Result<Option<Arc<membrane_gate::deploy::DeployConnector>>>
{
    use membrane_gate::deploy::{
        ArtifactStore, DeployConnector, HttpPolicyExecutor, TargetEndpoints,
    };
    let targets = std::env::var("MEMBRANE_DEPLOY_TARGETS").ok();
    let store_dir = std::env::var("MEMBRANE_DEPLOY_ARTIFACT_STORE").ok();
    match (targets, store_dir) {
        (Some(targets), Some(store_dir)) => {
            let (inventory, endpoints) =
                TargetEndpoints::parse(&targets).map_err(anyhow::Error::msg)?;
            let store = ArtifactStore::open(&store_dir).map_err(anyhow::Error::msg)?;
            let executor = HttpPolicyExecutor::new(endpoints).map_err(anyhow::Error::msg)?;
            println!("gate: deploy connector targets=[{targets}] store={store_dir}");
            Ok(Some(Arc::new(DeployConnector::new(
                inventory,
                store,
                Arc::new(executor),
            ))))
        }
        (None, None) => {
            println!("gate: no deploy connector configured - deploy invokes fail closed");
            Ok(None)
        }
        _ => bail!(
            "deploy connector needs both MEMBRANE_DEPLOY_TARGETS (id=url,...) and MEMBRANE_DEPLOY_ARTIFACT_STORE (dir)"
        ),
    }
}

async fn evidence_export(
    relay: &str,
    format: SiemFormat,
    since_secs: i64,
    subject_pubkey: Option<&str>,
    out: &PathBuf,
    signed_events_out: Option<&PathBuf>,
) -> Result<()> {
    if since_secs < 0 {
        bail!("--since-secs must be zero or greater");
    }
    let since = now_secs().saturating_sub(since_secs);
    let bus_events = fetch_membrane_bus_events(relay, Some(since), 10_000).await?;
    let bus_events: Vec<_> = bus_events
        .into_iter()
        .filter(|bus_event| {
            subject_pubkey
                .map(|subject| bus_event.event.subject_pubkey == subject)
                .unwrap_or(true)
        })
        .collect();
    if let Some(path) = signed_events_out {
        let mut body = String::new();
        for bus_event in &bus_events {
            // Keep the Nostr event id next to the signed domain envelope so
            // each line joins exactly to the id the projection exported; the
            // id itself is unsigned transport metadata, not part of the
            // receipt's signed fields.
            let line = serde_json::json!({
                "nostr_event_id": bus_event.id.to_hex(),
                "event": bus_event.event,
            });
            body.push_str(&serde_json::to_string(&line)?);
            body.push('\n');
        }
        std::fs::write(path, body)?;
        println!(
            "signed events: {} event(s), out={}",
            bus_events.len(),
            path.display()
        );
    }
    let events: Vec<_> = bus_events
        .iter()
        .map(|bus_event| {
            let id = bus_event.id.to_hex();
            SiemEvent::from_membrane_event(&bus_event.event, Some(&id))
        })
        .collect();

    let body = match format {
        SiemFormat::Ocsf => {
            serde_json::to_string_pretty(&build_ocsf_inspired_pack(&events, now_secs()))?
        }
        SiemFormat::Jsonl => render_jsonl(&events)?,
    };
    std::fs::write(out, body)?;
    println!(
        "SIEM export: {} event(s), format={}, out={}",
        events.len(),
        match format {
            SiemFormat::Ocsf => "ocsf-inspired",
            SiemFormat::Jsonl => "jsonl",
        },
        out.display()
    );
    Ok(())
}

#[cfg(feature = "ots")]
async fn rollup_export(relay: &str, nsec: SigningKeyArgs, day: &str, out: &PathBuf) -> Result<()> {
    let keys = load_keys(nsec)?;
    let (period_start, period_end) = day_bounds_utc(day)?;
    let events = fetch_membrane_events(relay, Some(period_start), 5_000).await?;
    let bundle = build_rollup_bundle(
        &events,
        &keys.public_key().to_hex(),
        period_start,
        period_end,
    )?;
    validate_rollup_bundle(&bundle)?;

    let json = serde_json::to_string_pretty(&bundle)?;
    std::fs::write(out, json)?;
    println!("rollup exported for {day}");
    println!("  period: {period_start} .. {period_end}");
    println!("  cp_chain_root: {}", bundle.cp_chain_root);
    println!("  last_bus_root: {}", bundle.last_bus_root);
    println!("  out: {}", out.display());
    Ok(())
}

#[cfg(feature = "ots")]
fn rollup_sign(nsec: SigningKeyArgs, input: &PathBuf, out: &PathBuf) -> Result<()> {
    let keys = load_keys(nsec)?;
    let bundle: RollupBundle =
        serde_json::from_str(&std::fs::read_to_string(input)?).context("parse rollup bundle")?;
    validate_rollup_bundle(&bundle)?;
    let mut signed = SignedRollupBundle::sign(bundle, &keys)?;
    if let Some(pk) = pqc_signing_key() {
        signed = signed.with_pqc(&pk)?;
    }
    let json = serde_json::to_string_pretty(&signed)?;
    std::fs::write(out, json)?;
    println!("signed rollup written to {}", out.display());
    println!("  ots_digest: {}", signed.ots_digest_hex()?);
    Ok(())
}

#[cfg(feature = "ots")]
async fn rollup_stamp(
    relay: &str,
    nsec: SigningKeyArgs,
    input: &PathBuf,
    ots_out: &PathBuf,
    mock: bool,
) -> Result<()> {
    let keys = load_keys(nsec)?;
    let signed: SignedRollupBundle =
        serde_json::from_str(&std::fs::read_to_string(input)?).context("parse signed rollup")?;
    validate_rollup_bundle(&signed.bundle)?;

    let digest = signed.ots_digest()?;
    let digest_hex = hex::encode(digest);
    println!("ots_digest: {digest_hex}");

    let stamp = if mock {
        MockOtsStamper.stamp_digest(digest).await?
    } else {
        HttpOtsStamper::new(HttpOtsStamper::default_calendars())?
            .stamp_digest(digest)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?
    };

    std::fs::write(ots_out, &stamp.proof_bytes)?;
    println!(
        "OTS proof written to {} (calendar: {})",
        ots_out.display(),
        stamp.calendar_url
    );

    let publisher = new_publisher(BusPublisherConfig {
        relay_url: relay.to_string(),
        keys: keys.clone(),
    });

    let now = now_secs();
    let mut anchor = MembraneEvent::new(
        EventType::AnchorOts,
        keys.public_key().to_hex(),
        signed.bundle.last_cp_hash.clone(),
        now,
        MembranePayload::Generic(serde_json::json!({
            "target": digest_hex,
            "ots_b64": stamp.proof_b64(),
            "period_end": signed.bundle.period_end,
            "cp_chain_root": signed.bundle.cp_chain_root,
            "last_bus_root": signed.bundle.last_bus_root,
            "log_root": signed.bundle.log_root,
            "log_size": signed.bundle.log_size,
        })),
    );

    let id = publisher.publish(&mut anchor, None).await?;
    println!(
        "published membrane.anchor.ots kind {} event {}",
        membrane_kind_for(EventType::AnchorOts),
        id.to_hex()
    );
    Ok(())
}

struct IacIssueArgs<'a> {
    relay: &'a str,
    nsec: SigningKeyArgs,
    model: &'a str,
    scope_id: Option<&'a str>,
    ttl_secs: i64,
    parent_cp_hash: Option<&'a str>,
    channels: &'a [String],
    tools: &'a [String],
    caller_pubkey: &'a str,
    out: &'a PathBuf,
}

async fn iac_issue(args: IacIssueArgs<'_>) -> Result<()> {
    let IacIssueArgs {
        relay,
        nsec,
        model,
        scope_id,
        ttl_secs,
        parent_cp_hash,
        channels,
        tools,
        caller_pubkey,
        out,
    } = args;
    let relay_owned = effective_relay(relay).await;
    let relay = relay_owned.as_str();
    let keys = load_keys(nsec)?;
    let now = now_secs();
    let scope_id = scope_id
        .map(str::to_string)
        .unwrap_or_else(|| format!("session-{}", now));

    let parent = match parent_cp_hash {
        Some(hash) => hash.to_string(),
        None => {
            let (head, _, _) =
                fetch_session_chain_bootstrap(relay, &keys.public_key().to_hex()).await?;
            head
        }
    };

    let mut iac = IntentAuthorizationCredential::new_session_with_tools(
        scope_id.clone(),
        model,
        parent.clone(),
        now + ttl_secs,
        channels.to_vec(),
        vec!["cloud-telemetry".into(), "training-retention".into()],
        tools.to_vec(),
    );
    nostr::PublicKey::from_hex(caller_pubkey).context("caller public key")?;
    iac.caller_pubkey = Some(caller_pubkey.to_ascii_lowercase());
    iac.sign(&keys).map_err(|e| anyhow::anyhow!("{e}"))?;
    if let Some(pk) = pqc_signing_key() {
        iac.sign_pqc(&pk).map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    let iac_hash = iac.hash_hex()?;

    let publisher = new_publisher(BusPublisherConfig {
        relay_url: relay.to_string(),
        keys: keys.clone(),
    });
    let mut issued_event = MembraneEvent::new(
        EventType::Iac,
        keys.public_key().to_hex(),
        parent.clone(),
        now,
        MembranePayload::Generic(serde_json::json!({
            "scope_id": scope_id,
            "model_allowlist": iac.model_allowlist,
            "tool_allowlist": iac.tool_allowlist,
            "iac_hash": iac_hash,
            "parent_cp_hash": parent,
            "valid_until": iac.valid_until,
        })),
    );
    let issued_event_id = publisher.publish(&mut issued_event, None).await?;

    if let Some(shipper) = SiemWebhookShipper::from_env().map_err(|e| anyhow::anyhow!("{e}"))? {
        let mapped = SiemEvent::from_membrane_event(&issued_event, Some(&issued_event_id.to_hex()));
        shipper
            .deliver_respecting_fail_open(&mapped)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        println!(
            "  siem webhook: shipped authorization_issued ({})",
            shipper.config().format.as_str()
        );
    }

    let json = serde_json::to_string_pretty(&iac)?;
    std::fs::write(out, json)?;
    println!("session IAC written to {}", out.display());
    println!("  scope_id: {scope_id}");
    println!("  model: {model}");
    println!("  tools: {:?}", iac.tool_allowlist);
    println!("  valid_until: {} (+{ttl_secs}s)", iac.valid_until);
    println!("  parent_cp_hash: {parent}");
    println!("  signer: {}", keys.public_key().to_hex());
    println!("  authorization_event: {}", issued_event_id.to_hex());
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn iac_reissue(
    relay: &str,
    nsec: SigningKeyArgs,
    previous: &PathBuf,
    ttl_secs: i64,
    parent_cp_hash: Option<&str>,
    caller_pubkey: Option<String>,
    add_models: Vec<String>,
    add_tools: Vec<String>,
    add_channels: Vec<String>,
    out: &PathBuf,
) -> Result<()> {
    if previous == out {
        bail!("--out must differ from --previous; the old credential is kept as evidence");
    }
    let relay_owned = effective_relay(relay).await;
    let relay = relay_owned.as_str();
    let keys = load_keys(nsec)?;
    let now = now_secs();
    let old: IntentAuthorizationCredential =
        serde_json::from_str(&std::fs::read_to_string(previous).context("read previous IAC")?)
            .context("parse previous IAC")?;
    let old_hash = old.hash_hex()?;
    if let Some(pk) = caller_pubkey.as_deref() {
        nostr::PublicKey::from_hex(pk).context("caller public key")?;
    }
    let parent = match parent_cp_hash {
        Some(hash) => hash.to_string(),
        None => {
            let (head, _, _) =
                fetch_session_chain_bootstrap(relay, &keys.public_key().to_hex()).await?;
            head
        }
    };
    let (mut iac, changes) = old
        .reissue(
            &keys.public_key().to_hex(),
            &membrane_core::iac::ReissueRequest {
                now,
                ttl_secs,
                parent_cp_hash: parent.clone(),
                caller_pubkey,
                add_models,
                add_tools,
                add_channels,
            },
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    iac.sign(&keys).map_err(|e| anyhow::anyhow!("{e}"))?;
    if let Some(pk) = pqc_signing_key() {
        iac.sign_pqc(&pk).map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    let iac_hash = iac.hash_hex()?;

    let publisher = new_publisher(BusPublisherConfig {
        relay_url: relay.to_string(),
        keys: keys.clone(),
    });
    let mut event = MembraneEvent::new(
        EventType::Iac,
        keys.public_key().to_hex(),
        parent.clone(),
        now,
        MembranePayload::Generic(serde_json::json!({
            "scope_id": iac.scope_id,
            "model_allowlist": iac.model_allowlist,
            "tool_allowlist": iac.tool_allowlist,
            "iac_hash": iac_hash,
            "supersedes_iac_hash": old_hash,
            "parent_cp_hash": parent,
            "valid_until": iac.valid_until,
            "reissued": true,
        })),
    );
    let event_id = publisher.publish(&mut event, None).await?;

    std::fs::write(out, serde_json::to_string_pretty(&iac)?)?;
    println!("re-issued IAC written to {}", out.display());
    println!("  previous: {old_hash}");
    println!("  new:      {iac_hash}");
    println!("  changes:");
    for c in &changes {
        println!("    {}: {} -> {}", c.field, c.from, c.to);
    }
    println!("  authorization_event: {}", event_id.to_hex());
    println!(
        "  The gate loads the new file at start; restart it with --iac {}",
        out.display()
    );
    Ok(())
}

struct ToolsInvokeArgs<'a> {
    gate_url: &'a str,
    iac_path: &'a PathBuf,
    nsec: SigningKeyArgs,
    gate_pubkey: &'a str,
    tool: &'a str,
    operation_id: Option<&'a str>,
    model: &'a str,
    owner: &'a str,
    repo: &'a str,
    issue_number: Option<u64>,
    pull_number: Option<u64>,
    body: Option<&'a str>,
    commit_title: Option<&'a str>,
}

async fn tools_invoke(args: ToolsInvokeArgs<'_>) -> Result<()> {
    let ToolsInvokeArgs {
        gate_url,
        iac_path,
        nsec,
        gate_pubkey,
        tool,
        operation_id,
        model,
        owner,
        repo,
        issue_number,
        pull_number,
        body,
        commit_title,
    } = args;
    let iac_raw = std::fs::read_to_string(iac_path).context("read IAC")?;
    let url = format!("{}/v1/tools/invoke", gate_url.trim_end_matches('/'));
    let payload = serde_json::json!({
        "tool": tool,
        "operation_id": operation_id,
        "model": model,
        "owner": owner,
        "repo": repo,
        "issue_number": issue_number,
        "pull_number": pull_number,
        "body": body,
        "commit_title": commit_title,
    });
    let client = reqwest::Client::new();
    let keys = load_keys(nsec)?;
    let iac: IntentAuthorizationCredential = serde_json::from_str(&iac_raw)?;
    iac.verify_signature(gate_pubkey)?;
    anyhow::ensure!(
        iac.caller_pubkey.as_deref() == Some(keys.public_key().to_hex().as_str()),
        "IAC caller does not match caller key"
    );
    let health: serde_json::Value = client
        .get(format!("{}/health", gate_url.trim_end_matches('/')))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let audience = health["caller_audience"]
        .as_str()
        .context("gate lacks caller challenge")?;
    anyhow::ensure!(
        audience.starts_with(&format!("{gate_pubkey}:")),
        "foreign gate challenge"
    );
    let typed: membrane_gate::ToolInvokeRequest = serde_json::from_value(payload.clone())?;
    let proof = membrane_core::caller::CallerProof::sign(
        &keys,
        audience,
        "/v1/tools/invoke",
        &typed,
        &iac,
        now_secs(),
        nostr::Keys::generate().public_key().to_hex(),
    )?;
    let resp = client
        .post(&url)
        .header("Content-Type", "application/json")
        .header("X-Membrane-IAC", serde_json::to_string(&iac)?)
        .header("X-Membrane-Caller-Proof", serde_json::to_string(&proof)?)
        .json(&payload)
        .send()
        .await
        .context("POST /v1/tools/invoke")?;
    let status = resp.status();
    let cp = resp
        .headers()
        .get("x-membrane-cp-hash")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let text = resp.text().await.context("read response body")?;
    println!("HTTP {status}");
    if let Some(cp) = cp {
        println!("x-membrane-cp-hash: {cp}");
    }
    println!("{text}");
    if !status.is_success() {
        bail!("tool invoke blocked or failed");
    }
    Ok(())
}

fn iac_sign(nsec: SigningKeyArgs, input: &PathBuf, out: &PathBuf) -> Result<()> {
    let keys = load_keys(nsec)?;
    let mut iac: IntentAuthorizationCredential =
        serde_json::from_str(&std::fs::read_to_string(input).context("read IAC input")?)
            .context("parse IAC")?;
    iac.sign(&keys).map_err(|e| anyhow::anyhow!("{e}"))?;
    if let Some(pk) = pqc_signing_key() {
        iac.sign_pqc(&pk).map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    let json = serde_json::to_string_pretty(&iac)?;
    std::fs::write(out, json)?;
    println!("signed IAC written to {}", out.display());
    println!("  signer: {}", keys.public_key().to_hex());
    Ok(())
}

fn iac_verify(input: &PathBuf, pubkey: &str) -> Result<()> {
    let iac: IntentAuthorizationCredential =
        serde_json::from_str(&std::fs::read_to_string(input).context("read IAC input")?)
            .context("parse IAC")?;
    iac.verify_signature(pubkey)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    if let Some(vk) = pqc_verifying_key()? {
        iac.verify_pqc(&vk)
            .map_err(|e| anyhow::anyhow!("ML-DSA-65: {e}"))?;
        println!("IAC signature valid for pubkey {pubkey} (Schnorr + ML-DSA-65)");
    } else {
        println!("IAC signature valid for pubkey {pubkey}");
    }
    Ok(())
}

/// Read a receipt file: one entry per line, raw line bytes are the log entry.
fn read_log_entries(input: &PathBuf) -> Result<Vec<Vec<u8>>> {
    let text = std::fs::read_to_string(input)
        .with_context(|| format!("read receipt file {}", input.display()))?;
    Ok(text.lines().map(|l| l.as_bytes().to_vec()).collect())
}

fn log_root(input: &PathBuf) -> Result<()> {
    let tree = OrderedLogTree::new(read_log_entries(input)?);
    println!("log_root: {}", tree.root_hex());
    println!("log_size: {}", tree.tree_size());
    Ok(())
}

fn log_prove(input: &PathBuf, index: u64, out: Option<&PathBuf>) -> Result<()> {
    let tree = OrderedLogTree::new(read_log_entries(input)?);
    let proof = tree
        .inclusion_proof(index)
        .with_context(|| format!("index {index} outside tree of size {}", tree.tree_size()))?;
    let json = serde_json::to_string_pretty(&proof.to_json())?;
    match out {
        Some(path) => {
            std::fs::write(path, &json)?;
            println!("inclusion proof written to {}", path.display());
        }
        None => println!("{json}"),
    }
    Ok(())
}

fn log_verify(proof_path: &PathBuf, entry_file: &PathBuf, root_hex: &str) -> Result<()> {
    let proof_json: InclusionProofJson =
        serde_json::from_str(&std::fs::read_to_string(proof_path)?).context("parse proof JSON")?;
    let proof = InclusionProof::from_json(&proof_json)?;
    let entry_text = std::fs::read_to_string(entry_file)
        .with_context(|| format!("read entry file {}", entry_file.display()))?;
    let entry = entry_text
        .trim_end_matches(['\r', '\n'])
        .as_bytes()
        .to_vec();
    let root_bytes: [u8; 32] = hex::decode(root_hex)
        .context("root is not hex")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("root must be 64 hex chars"))?;
    if proof.verify(&entry, &root_bytes) {
        println!(
            "OK: entry {} included in tree of size {}",
            proof.leaf_index, proof.tree_size
        );
        Ok(())
    } else {
        bail!("proof does not verify against the given root")
    }
}

fn write_secret_key_file(path: &PathBuf, hex_key: &str) -> Result<()> {
    use std::io::Write;
    let mut f = std::fs::File::create(path).context("create key file")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .context("chmod 0600 key file")?;
    }
    f.write_all(hex_key.as_bytes()).context("write key file")?;
    f.write_all(b"\n").context("write key file")?;
    Ok(())
}

fn read_hex_file(path: &PathBuf) -> Result<Vec<u8>> {
    let text = std::fs::read_to_string(path).context("read key file")?;
    let text = text.trim();
    anyhow::ensure!(
        text.len() % 2 == 0 && text.chars().all(|c| c.is_ascii_hexdigit()),
        "key file is not even-length hex"
    );
    (0..text.len())
        .step_by(2)
        .map(|i| Ok(u8::from_str_radix(&text[i..i + 2], 16)?))
        .collect()
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn keygen_pqc(scheme: &str, out: &PathBuf) -> Result<()> {
    match scheme {
        "ml-dsa-65" => {
            use ml_dsa::KeyExport;
            let (sk, vk) = membrane_core::signature::generate_ml_dsa_keypair();
            write_secret_key_file(out, &hex_of(sk.to_bytes().as_slice()))?;
            let pk = hex_of(vk.to_bytes().as_slice());
            std::fs::write(out.with_extension("pub"), format!("{pk}\n"))?;
            println!("OK: ML-DSA-65 keypair; secret {out:?} (0600), public key hex:\n{pk}");
        }
        "slh-dsa-shake-128s" => {
            let (sk, vk) = anchor::generate_slh_dsa_keypair();
            write_secret_key_file(out, &hex_of(sk.to_bytes().as_slice()))?;
            let pk = hex_of(vk.to_bytes().as_slice());
            std::fs::write(out.with_extension("pub"), format!("{pk}\n"))?;
            println!("OK: SLH-DSA-SHAKE-128s anchor keypair; secret {out:?} (0600), public key hex:\n{pk}");
        }
        other => bail!("unknown scheme {other:?}: use ml-dsa-65 or slh-dsa-shake-128s"),
    }
    Ok(())
}

fn keygen_operator_bundle(nsec: SigningKeyArgs, out: &PathBuf) -> Result<()> {
    let keys = load_keys(nsec)?;
    let pk = pqc_signing_key().context("--pqc-key-file (ML-DSA-65 seed) is required")?;
    let bundle = membrane_core::signature::OperatorKeyBundle::create(&keys, &pk);
    bundle.verify().map_err(|e| anyhow::anyhow!("{e}"))?;
    std::fs::write(out, serde_json::to_string_pretty(&bundle)?)?;
    println!("OK: operator key bundle written to {}", out.display());
    println!("  schnorr pubkey: {}", bundle.schnorr_pubkey);
    println!("  ml-dsa-65 pubkey: {}", bundle.ml_dsa_pubkey);
    Ok(())
}

fn keygen_bundle_verify(input: &PathBuf, pubkey: &str) -> Result<()> {
    let bundle: membrane_core::signature::OperatorKeyBundle =
        serde_json::from_str(&std::fs::read_to_string(input)?).context("parse bundle")?;
    anyhow::ensure!(
        bundle.schnorr_pubkey.eq_ignore_ascii_case(pubkey),
        "bundle is bound to a different Schnorr key than --pubkey"
    );
    bundle.verify().map_err(|e| anyhow::anyhow!("{e}"))?;
    println!("OK: bundle verifies under both keys");
    println!("  ml-dsa-65 pubkey: {}", bundle.ml_dsa_pubkey);
    Ok(())
}

fn load_slh_dsa_sk(path: &PathBuf) -> Result<slh_dsa::SigningKey<anchor::AnchorSlhDsa>> {
    let bytes = read_hex_file(path)?;
    slh_dsa::SigningKey::<anchor::AnchorSlhDsa>::try_from(bytes.as_slice())
        .map_err(|e| anyhow::anyhow!("invalid SLH-DSA secret key: {e}"))
}

fn log_anchor(
    input: &PathBuf,
    key_file: &PathBuf,
    chain: &PathBuf,
    timestamp: Option<u64>,
) -> Result<()> {
    let sk = load_slh_dsa_sk(key_file)?;
    let tree = OrderedLogTree::new(read_log_entries(input)?);
    let ts = match timestamp {
        Some(ts) => ts,
        None => u64::try_from(now_secs()).context("system clock before epoch")?,
    };
    let existing = match std::fs::read_to_string(chain) {
        Ok(text) => anchor::parse_chain(&text).context("parse existing anchor chain")?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e).context("read anchor chain"),
    };
    let anchor = Anchor::sign(tree.tree_size(), tree.root(), ts, existing.last(), &sk);
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(chain)
        .context("open anchor chain")?;
    writeln!(f, "{}", serde_json::to_string(&anchor)?).context("append anchor")?;
    println!(
        "OK: anchor #{} appended to {chain:?} (tree_size {}, root {})",
        existing.len() + 1,
        anchor.tree_size,
        anchor.root
    );
    println!("{}", serde_json::to_string_pretty(&anchor)?);
    Ok(())
}

fn log_anchor_verify(chain: &PathBuf, pubkey: Option<&str>) -> Result<()> {
    let text = std::fs::read_to_string(chain).context("read anchor chain")?;
    let anchors = anchor::parse_chain(&text).context("parse anchor chain")?;
    let first_size = anchors.first().map(|a| a.tree_size).unwrap_or(0);
    let last = anchors.last().cloned();
    let n = anchor::verify_chain(&anchors, pubkey).context("anchor chain verification failed")?;
    match last {
        Some(last) => println!(
            "OK: {n} anchors verified (sizes {first_size}..{}, latest root {}, latest timestamp {})",
            last.tree_size, last.root, last.timestamp
        ),
        None => println!("OK: {n} anchors verified"),
    }
    Ok(())
}

fn log_sth(nsec: SigningKeyArgs, input: &PathBuf, timestamp: Option<u64>) -> Result<()> {
    let keys = load_keys(nsec)?;
    let tree = OrderedLogTree::new(read_log_entries(input)?);
    let ts = match timestamp {
        Some(ts) => ts,
        None => u64::try_from(now_secs()).context("system clock before epoch")?,
    };
    let mut sth = SignedTreeHead::sign(tree.tree_size(), tree.root(), ts, &keys);
    if let Some(pk) = pqc_signing_key() {
        sth = sth.with_pqc(&pk);
    }
    let json = serde_json::to_string_pretty(&sth)?;
    println!("{json}");
    Ok(())
}

fn log_sth_verify(input: &PathBuf, pubkey: &str) -> Result<()> {
    let sth: SignedTreeHead =
        serde_json::from_str(&std::fs::read_to_string(input)?).context("parse STH JSON")?;
    sth.verify(pubkey)?;
    let hybrid = match pqc_verifying_key()? {
        Some(vk) => {
            sth.verify_pqc(&vk)?;
            " + ML-DSA-65"
        }
        None => "",
    };
    println!(
        "OK: STH signature{hybrid} valid for pubkey {pubkey} (tree_size {}, root {})",
        sth.tree_size, sth.root
    );
    Ok(())
}

#[cfg(feature = "ots")]
async fn rollup_daily(
    relay: &str,
    nsec: SigningKeyArgs,
    day: Option<&str>,
    work_dir: &PathBuf,
    mock: bool,
) -> Result<()> {
    let day = match day {
        Some(d) => d.to_string(),
        None => {
            let yesterday = chrono::Utc::now() - chrono::Duration::days(1);
            yesterday.format("%Y-%m-%d").to_string()
        }
    };

    std::fs::create_dir_all(work_dir)?;
    let rollup_path = work_dir.join(format!("rollup-{day}.json"));
    let signed_path = work_dir.join(format!("rollup-{day}.signed.json"));
    let ots_path = work_dir.join(format!("rollup-{day}.ots"));

    rollup_export(relay, nsec.clone(), &day, &rollup_path).await?;
    rollup_sign(nsec.clone(), &rollup_path, &signed_path)?;
    rollup_stamp(relay, nsec, &signed_path, &ots_path, mock).await?;
    println!("daily rollup complete for {day}");
    Ok(())
}

#[cfg(feature = "demo")]
async fn run_local_demo(listen: &str) -> Result<()> {
    // Ephemeral local keys — never requires NOSTR_NSEC or production secrets.
    let keys = nostr::Keys::generate();
    let publisher = new_publisher(BusPublisherConfig {
        relay_url: "memory://demo".into(),
        keys: keys.clone(),
    });
    let registry = demo_registry();
    let mut gate = Gate::new(registry, publisher);
    // Optional: only when the operator exports a webhook URL into the demo env.
    // Public sandbox must leave this unset. Simulation events stay marked simulation=true.
    match SiemWebhookShipper::from_env() {
        Ok(Some(shipper)) => {
            println!(
                "  siem webhook: optional local shipper enabled (format={})",
                shipper.config().format.as_str()
            );
            gate = gate.with_siem_shipper(Arc::new(shipper));
        }
        Ok(None) => {}
        Err(err) => bail!("invalid SIEM webhook env: {err}"),
    }
    let gate = Arc::new(gate);

    println!("Membrane demo (local, simulation-only)");
    println!("  listen:      http://{listen}/");
    println!("  issuer:      {}", keys.public_key().to_hex());
    println!("  bus:         memory://demo (no relay required)");
    println!("  demo APIs:   /demo/api/* (disabled in production gate start)");
    println!("  scope:       gateway-routed traffic only; tools are simulated");
    println!();
    println!("Open the dashboard, then: issue → allowed → block → sever → evidence");

    let state = DemoServerState {
        gate,
        session_chain: Arc::new(tokio::sync::Mutex::new(SessionChainState::genesis())),
        runtime: Arc::new(tokio::sync::Mutex::new(DemoRuntime::new())),
    };
    run_demo_dashboard(state, listen).await
}

async fn run_iac_smoke(relay: &str, nsec: SigningKeyArgs, registry_path: &PathBuf) -> Result<()> {
    let keys = load_keys(nsec)?;
    let registry = ChannelRegistry::load(registry_path)?;
    let publisher = new_publisher(BusPublisherConfig {
        relay_url: relay.to_string(),
        keys: keys.clone(),
    });
    let gate = Gate::new(registry.clone(), publisher);

    let now = now_secs();
    let req = RouterSessionRequest {
        model_id: "sha256:demo-model".into(),
        context_chunks: vec![b"demo prompt chunk".to_vec()],
        session_nonce: 42,
        parent_cp_hash: "0".repeat(64),
        scope_id: None,
        tool_id: None,
        policy_digest: None,
        policy_revision: None,
    };

    println!("=== Step 1: open router without IAC (expect fail-closed) ===");
    match gate.open_router_session(None, req.clone(), now, None).await {
        Ok(_) => bail!("expected fail-closed without IAC"),
        Err(err) => println!("FAIL-CLOSED: {err}"),
    }

    let iac = demo_iac(&keys, now);
    println!("\n=== Step 2: open router with valid IAC (expect bus event) ===");
    let outcome = gate
        .open_router_session(Some(&iac), req.clone(), now, None)
        .await?;
    println!("OK: membrane.cp.router published");
    println!(
        "  bus_event_id: {}",
        outcome.bus_event_id.as_deref().unwrap_or_default()
    );
    println!("  context_merkle_root: {}", outcome.context_merkle_root);
    println!("  cp_hash: {}", outcome.cp_hash);

    let req2 = RouterSessionRequest {
        model_id: "sha256:demo-model".into(),
        context_chunks: vec![b"second turn".to_vec()],
        session_nonce: 43,
        parent_cp_hash: outcome.cp_hash.clone(),
        scope_id: None,
        tool_id: None,
        policy_digest: None,
        policy_revision: None,
    };
    println!("\n=== Step 2b: chained router CP (parent = prior cp_hash) ===");
    let outcome2 = gate
        .open_router_session(Some(&iac), req2, now + 1, outcome.bus_event_id.as_deref())
        .await?;
    println!("  cp_hash: {}", outcome2.cp_hash);
    if outcome.cp_hash == outcome2.cp_hash {
        bail!("expected distinct cp hashes across chain");
    }

    let events = fetch_membrane_events(relay, Some(now - 60), 100).await?;
    let root = membrane_core::bus_root_from_events(&events)?;
    println!("\n=== Step 3: recompute bus_root from relay ===");
    println!("  events fetched: {}", events.len());
    println!("  bus_root: {}", root.unwrap_or_else(|| "<empty>".into()));

    println!("\n=== Step 4: model API proxy ===");
    if registry.model_api_url.is_some() {
        let proxy = LlmProxy::new(registry.model_api_url.clone());
        let llm = proxy.complete("sha256:demo-model", "membrane demo").await?;
        println!("  {llm}");
    } else {
        println!("  skipped: no model_api_url in the channel registry");
    }

    Ok(())
}

fn demo_iac(keys: &nostr::Keys, now: i64) -> IntentAuthorizationCredential {
    let mut iac = IntentAuthorizationCredential {
        version: IntentAuthorizationCredential::SCHEMA_VERSION.to_string(),
        caller_pubkey: None,
        scope_id: "demo-session-001".into(),
        permitted_channels: vec!["local-llm".into()],
        model_allowlist: vec!["sha256:demo-model".into()],
        tool_allowlist: Vec::new(),
        decoder_version: None,
        stimulation_policy: None,
        context_merkle_bound: "f".repeat(64),
        forbidden_exports: vec!["cloud-telemetry".into(), "training-retention".into()],
        valid_until: now + Duration::minutes(5).num_seconds(),
        parent_cp_hash: "0".repeat(64),
        parent: None,
        signature: None,
        pqc_signature: None,
    };
    iac.sign(keys).expect("demo IAC sign");
    iac
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64
}

fn registry_validate(file: &Path, json: bool, strict: bool) -> Result<()> {
    let text = std::fs::read_to_string(file).with_context(|| format!("read {}", file.display()))?;
    let (_, report) = validate_registry_text(&text);
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_validation_report(&report);
    }
    if !report.is_valid() {
        bail!(
            "{} is not a valid registry ({} error(s))",
            file.display(),
            report.errors.len()
        );
    }
    if strict && !report.warnings.is_empty() {
        bail!(
            "{} has {} warning(s) and --strict is set",
            file.display(),
            report.warnings.len()
        );
    }
    if !json {
        println!("{}: valid", file.display());
    }
    Ok(())
}

fn registry_diff(old: &Path, new: &Path, json: bool) -> Result<()> {
    let old_text =
        std::fs::read_to_string(old).with_context(|| format!("read {}", old.display()))?;
    let new_text =
        std::fs::read_to_string(new).with_context(|| format!("read {}", new.display()))?;
    let (old_registry, old_report) = validate_registry_text(&old_text);
    let (new_registry, new_report) = validate_registry_text(&new_text);
    let (Some(old_registry), Some(new_registry)) = (old_registry, new_registry) else {
        eprintln!("{}:", old.display());
        print_validation_report(&old_report);
        eprintln!("{}:", new.display());
        print_validation_report(&new_report);
        bail!("cannot diff: one of the registries does not parse");
    };
    if !new_report.is_valid() {
        eprintln!(
            "note: {} has {} validation error(s); run `membrane registry validate`",
            new.display(),
            new_report.errors.len()
        );
    }
    let diff = diff_registries(&old_registry, &new_registry);
    if json {
        println!("{}", serde_json::to_string_pretty(&diff)?);
    } else {
        println!("{}", diff.render_text());
    }
    Ok(())
}

/// The one canonical generation-record location for a live registry: the
/// MEMBRANE_REVISION_STATE override when set, otherwise a sibling of the
/// registry file. The gate and `registry apply` share this resolution so an
/// override never leaves the installer writing a record the gate ignores.
fn revision_state_path(registry_path: &Path) -> std::path::PathBuf {
    std::env::var_os("MEMBRANE_REVISION_STATE")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| membrane_gate::policy::revision_state_path_for(registry_path))
}

fn registry_migrate(to: &Path) -> Result<()> {
    let state_path = revision_state_path(to);
    let record = membrane_gate::policy::migrate_registry(to, &state_path)?;
    println!(
        "recorded generation {} at {} under a fresh policy epoch",
        record.revision,
        state_path.display()
    );
    println!("trust reset: approvals granted before this point will not match again");
    Ok(())
}

fn registry_apply(candidate: &Path, to: &Path) -> Result<()> {
    let state_path = revision_state_path(to);
    let report =
        membrane_gate::policy::install_registry_with_state_path(candidate, to, &state_path)?;
    print_validation_report(&report);
    if !report.is_valid() {
        bail!(
            "refused to install {} over {} ({} error(s)); the live registry is unchanged",
            candidate.display(),
            to.display(),
            report.errors.len()
        );
    }
    println!("installed {} -> {}", candidate.display(), to.display());
    Ok(())
}

fn print_validation_report(report: &ValidationReport) {
    for error in &report.errors {
        println!("error: {error}");
    }
    for warning in &report.warnings {
        println!("warning: {warning}");
    }
    if report.errors.is_empty() && report.warnings.is_empty() {
        println!("no issues found");
    }
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    #[cfg(feature = "demo")]
    #[test]
    fn demo_is_the_local_dashboard() {
        let cli = Cli::try_parse_from(["membrane", "demo"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Demo { listen } if listen == "127.0.0.1:8790"
        ));
    }

    #[cfg(not(feature = "demo"))]
    #[test]
    fn demo_is_absent_without_feature() {
        assert!(Cli::try_parse_from(["membrane", "demo"]).is_err());
    }

    #[test]
    fn rollup_command_matches_feature() {
        let result = Cli::try_parse_from(["membrane", "rollup", "daily", "--mock"]);
        assert_eq!(result.is_ok(), cfg!(feature = "ots"));
    }

    #[test]
    fn iac_smoke_keeps_the_operator_test() {
        let cli = Cli::try_parse_from(["membrane", "iac-smoke"]).unwrap();
        assert!(matches!(cli.command, Commands::IacSmoke { .. }));
    }

    #[test]
    fn evidence_export_supports_standard_formats() {
        for format in ["ocsf", "jsonl"] {
            let cli = Cli::try_parse_from([
                "membrane", "evidence", "export", "--format", format, "--out", "siem.out",
            ])
            .unwrap();
            assert!(matches!(
                cli.command,
                Commands::Evidence {
                    command: EvidenceCommands::Export { .. }
                }
            ));
        }
    }

    #[test]
    fn iac_issue_accepts_tool_flags() {
        let cli = Cli::try_parse_from([
            "membrane",
            "iac",
            "issue",
            "--model",
            "sha256:demo-model",
            "--caller-pubkey",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "--tool",
            "github.comment",
            "--out",
            "session-iac.json",
        ])
        .unwrap();
        match cli.command {
            Commands::Iac {
                command: IacCommands::Issue { tools, .. },
            } => assert_eq!(tools, vec!["github.comment".to_string()]),
            _ => panic!("expected iac issue"),
        }
    }

    #[test]
    fn tools_invoke_parses() {
        let cli = Cli::try_parse_from([
            "membrane",
            "tools",
            "invoke",
            "--iac",
            "session-iac.json",
            "--gate-pubkey",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "--tool",
            "github.comment",
            "--model",
            "demo",
            "--owner",
            "acme",
            "--repo",
            "pilot",
            "--issue-number",
            "1",
            "--body",
            "hi",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Commands::Tools {
                command: ToolsCommands::Invoke { .. }
            }
        ));
    }

    #[test]
    fn landing_demo_is_not_a_command() {
        assert!(Cli::try_parse_from(["membrane", "landing-demo"]).is_err());
    }
}

#[cfg(test)]
mod pqc_default_tests {
    use super::*;

    #[test]
    fn the_default_key_sits_beside_the_schnorr_key() {
        let nsec = std::path::Path::new("/keys/operator.nsec");
        assert_eq!(
            pqc_key_path(nsec),
            std::path::PathBuf::from("/keys/operator.nsec.pqc")
        );
    }

    #[test]
    fn a_written_seed_reloads_as_the_same_key() {
        let dir = std::env::temp_dir().join(format!(
            "membrane-pqc-default-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("operator.nsec.pqc");
        let (key, _) = membrane_core::signature::generate_ml_dsa_keypair();
        let seed = membrane_core::signature::ml_dsa_seed_hex(&key);
        write_secret(&path, &seed).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "seed file must be private");
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let reloaded = membrane_core::signature::ml_dsa_signing_key_from_seed_hex(&text).unwrap();
        assert_eq!(
            membrane_core::signature::ml_dsa_verifying_key_hex(&reloaded),
            membrane_core::signature::ml_dsa_verifying_key_hex(&key)
        );
        // create_new refuses to clobber an existing key file.
        assert!(write_secret(&path, &seed).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
