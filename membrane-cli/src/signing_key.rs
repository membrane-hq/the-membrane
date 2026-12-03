//! Local signing-key source shared by CLI commands and the walkthrough helper.
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Args;
use membrane_gate::secret::Secret;
use nostr::Keys;

/// The file is the only source. Raw values are not accepted: process
/// arguments and the environment retain copies outside the zeroed text
/// holder (process listings, shell history, /proc/<pid>/environ).
#[derive(Args, Clone, Debug, Default)]
pub struct SigningKeyArgs {
    /// Private signing-key file (mode 0600 on Unix)
    #[arg(long, env = "NOSTR_NSEC_FILE", value_name = "PATH")]
    pub nsec_file: Option<PathBuf>,
}

impl SigningKeyArgs {
    pub fn load_keys(self) -> Result<Keys> {
        let path = self
            .nsec_file
            .context("signing key required: use NOSTR_NSEC_FILE or --nsec-file")?;
        let secret = Secret::from_file(&path).context("load NOSTR_NSEC_FILE")?;
        // Do not propagate a parser error that could quote secret input.
        Keys::parse(secret.expose()).map_err(|_| anyhow::anyhow!("invalid Nostr signing key"))
    }
}
