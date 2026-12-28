//! Adapter configuration schema and validation.
//!
//! The config is the reviewed artifact: `membrane-mcp gen-config` writes it,
//! the operator reviews it, `membrane-mcp check` re-validates it against the
//! live gate before `serve` will start. Every trust-affecting value is
//! pinned here: exact issuer, exact resource, exact subject, exact scope,
//! pinned JWKS, pinned gate operator key.

use serde::Deserialize;
use std::path::{Path, PathBuf};

/// MCP tool names this adapter build can serve. Anything else in `tools`
/// fails validation, so a config can never promise a tool that does not exist.
pub const SUPPORTED_TOOLS: [&str; 2] = ["github_issue_read", "github_comment"];

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterConfig {
    /// Loopback listener for the adapter itself, e.g. `127.0.0.1:8790`.
    /// Only the operator's ingress (tunnel or reverse proxy) may reach it.
    pub listen: String,
    /// Public base URL the ingress exposes, e.g. `https://mcp.example.com`.
    /// Must be https; used to build the OAuth resource-metadata URL.
    pub public_base_url: String,
    pub gate: GateConfig,
    pub oauth: OAuthConfig,
    #[serde(default)]
    pub mcp: McpConfig,
    /// Enabled MCP tools. Each entry must be in [`SUPPORTED_TOOLS`].
    pub tools: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateConfig {
    /// Gate base URL. Loopback only unless `allow_remote_gate` is set.
    pub url: String,
    /// Operator signing key (64 lowercase hex). The adapter verifies the IAC
    /// signature against it and pins the live caller audience to it.
    pub pubkey: String,
    /// Operator-issued IAC granting the MCP tools (`membrane iac issue`).
    pub iac_path: PathBuf,
    /// Caller secret key file (nsec or 64-hex), mode 0600. This is the key
    /// the IAC's `caller_pubkey` binds.
    pub caller_key_path: PathBuf,
    /// Caller-declared model label recorded in gate receipts.
    #[serde(default = "default_model")]
    pub model: String,
    /// Escape hatch for a non-loopback gate URL. Off means fail closed.
    #[serde(default)]
    pub allow_remote_gate: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthConfig {
    /// Token issuer, e.g. `https://tenant.us.auth0.com/`. Exact match.
    pub issuer: String,
    /// Expected audience: the resource URL of the MCP endpoint,
    /// e.g. `https://mcp.example.com/mcp`. Exact match.
    pub resource: String,
    /// The one approved OAuth subject, e.g. `auth0|abc123`. Exact match.
    /// Never a tenant, domain or wildcard.
    pub subject: String,
    /// Required scope, e.g. `issue:read`.
    pub scope: String,
    /// Pinned JWKS file. The adapter fetches no keys at runtime.
    pub jwks_path: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpConfig {
    #[serde(default = "default_server_name")]
    pub server_name: String,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            server_name: default_server_name(),
        }
    }
}

fn default_server_name() -> String {
    "membrane-mcp".into()
}

fn default_model() -> String {
    "chatgpt".into()
}

impl AdapterConfig {
    pub fn load(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path.as_ref())?;
        Ok(serde_yaml::from_str(&text)?)
    }

    /// Fail-closed validation. Returns every problem found, not the first.
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if !self.public_base_url.starts_with("https://") {
            problems.push("public_base_url must be an https URL".into());
        }
        if self.public_base_url.ends_with('/') {
            problems.push("public_base_url must not end with '/'".into());
        }
        let expected_resource = format!("{}/mcp", self.public_base_url);
        if self.oauth.resource != expected_resource {
            problems.push(format!(
                "oauth.resource must equal the MCP endpoint URL ({expected_resource})"
            ));
        }
        if !is_loopback_url(&self.gate.url) && !self.gate.allow_remote_gate {
            problems.push(
                "gate.url is not loopback; set gate.allow_remote_gate: true only for a deliberate remote gate"
                    .into(),
            );
        }
        let key = self.gate.pubkey.as_str();
        if key.len() != 64
            || !key
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            problems.push("gate.pubkey must be 64 lowercase hex characters".into());
        }
        if self.oauth.subject.trim().is_empty() || self.oauth.subject.contains('*') {
            problems.push("oauth.subject must be one exact subject, never a wildcard".into());
        }
        if self.oauth.scope.trim().is_empty() {
            problems.push("oauth.scope must not be empty".into());
        }
        if self.tools.is_empty() {
            problems.push("tools must enable at least one tool".into());
        }
        for tool in &self.tools {
            if !SUPPORTED_TOOLS.contains(&tool.as_str()) {
                problems.push(format!(
                    "tool '{tool}' is not served by this adapter build (supported: {})",
                    SUPPORTED_TOOLS.join(", ")
                ));
            }
        }
        if self.listen.trim().is_empty() {
            problems.push("listen must not be empty".into());
        }
        problems
    }
}

pub fn is_loopback_url(url: &str) -> bool {
    let host = url
        .split("://")
        .nth(1)
        .unwrap_or(url)
        .split(['/', ':'])
        .next()
        .unwrap_or("");
    matches!(host, "127.0.0.1" | "localhost" | "[::1]")
}

/// File-mode check for secret-bearing paths. Warns; does not read contents.
pub fn mode_problems(path: &Path, label: &str) -> Vec<String> {
    let mut problems = Vec::new();
    match std::fs::metadata(path) {
        Err(e) => problems.push(format!("{label} {}: {e}", path.display())),
        Ok(meta) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    problems.push(format!(
                        "{label} {} is mode {:o}; secret files must be 0600",
                        path.display(),
                        mode
                    ));
                }
            }
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> AdapterConfig {
        serde_yaml::from_str(
            r#"
listen: "127.0.0.1:8790"
public_base_url: "https://mcp.example.com"
gate:
  url: "http://127.0.0.1:8787"
  pubkey: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  iac_path: "/etc/membrane-mcp/iac.json"
  caller_key_path: "/etc/membrane-mcp/caller.nsec"
oauth:
  issuer: "https://tenant.us.auth0.com/"
  resource: "https://mcp.example.com/mcp"
  subject: "auth0|abc123"
  scope: "issue:read"
  jwks_path: "/etc/membrane-mcp/jwks.json"
tools: ["github_issue_read"]
"#,
        )
        .unwrap()
    }

    #[test]
    fn good_config_validates() {
        assert!(good().validate().is_empty());
    }

    #[test]
    fn http_public_url_refused() {
        let mut cfg = good();
        cfg.public_base_url = "http://mcp.example.com".into();
        assert!(!cfg.validate().is_empty());
    }

    #[test]
    fn resource_must_match_endpoint() {
        let mut cfg = good();
        cfg.oauth.resource = "https://other.example.com/mcp".into();
        assert!(!cfg.validate().is_empty());
    }

    #[test]
    fn remote_gate_needs_opt_in() {
        let mut cfg = good();
        cfg.gate.url = "http://10.0.0.5:8787".into();
        assert!(!cfg.validate().is_empty());
        cfg.gate.allow_remote_gate = true;
        assert!(cfg.validate().is_empty());
    }

    #[test]
    fn wildcard_subject_refused() {
        let mut cfg = good();
        cfg.oauth.subject = "*".into();
        assert!(!cfg.validate().is_empty());
    }

    #[test]
    fn unknown_tool_refused() {
        let mut cfg = good();
        cfg.tools = vec!["github_issue_write".into()];
        assert!(!cfg.validate().is_empty());
    }

    #[test]
    fn unknown_fields_refused() {
        let text = "listen: x\nbogus: 1\n";
        assert!(serde_yaml::from_str::<AdapterConfig>(text).is_err());
    }
}
