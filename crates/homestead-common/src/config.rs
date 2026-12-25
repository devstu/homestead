use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Agent configuration stored at `C:\ProgramData\Homestead\homestead.toml` (or custom path).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    /// Ordered list of server base HTTPS URLs (primary LAN first, Tailscale fallback second).
    pub server_urls: Vec<String>,
    /// Pinned SHA-256 hex fingerprint of the server's self-signed TLS certificate.
    /// If omitted, standard WebPKI verification is used (for Nginx Proxy Manager / Let's Encrypt).
    pub tls_cert_sha256: Option<String>,
    /// Optional enrollment token (cleared or kept after enrollment).
    pub enrollment_token: Option<String>,
    /// Optional human-friendly room/owner label (e.g. "Living Room", "Son's PC").
    pub label: Option<String>,
    /// Optional SSH public key(s) to authorize during OpenSSH bootstrap.
    #[serde(default)]
    pub authorized_ssh_keys: Vec<String>,
    /// Heartbeat interval in seconds (default: 30).
    #[serde(default = "default_heartbeat_secs")]
    pub heartbeat_secs: u64,
    /// Whether this machine has already completed enrollment with the server.
    #[serde(default)]
    pub enrolled: bool,
    /// Let the server run commands and open a terminal here. Not used on Windows, where it always can.
    /// Only `homestead-agent remote-commands` changes it, never the server.
    #[serde(default)]
    pub remote_commands: bool,
}

fn default_heartbeat_secs() -> u64 {
    crate::DEFAULT_HEARTBEAT_SECS
}

impl AgentConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read agent config at {}", path.display()))?;
        toml::from_str(&raw)
            .with_context(|| format!("failed to parse agent config at {}", path.display()))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!("failed to create config directory {}", parent.display())
            })?;
        }
        let body = toml::to_string_pretty(self).context("failed to serialize agent config")?;
        fs::write(path, body)
            .with_context(|| format!("failed to write agent config at {}", path.display()))
    }
}

/// CLI client configuration stored at `~/.config/homestead/cli.toml` (or via env/flags).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliConfig {
    pub server_url: String,
    pub admin_token: String,
    pub tls_cert_sha256: Option<String>,
}

impl CliConfig {
    pub fn default_path() -> Option<PathBuf> {
        if let Ok(home) = std::env::var("HOME") {
            return Some(PathBuf::from(home).join(".config/homestead/cli.toml"));
        }
        if let Ok(appdata) = std::env::var("APPDATA") {
            return Some(PathBuf::from(appdata).join("Homestead").join("cli.toml"));
        }
        None
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read CLI config at {}", path.display()))?;
        toml::from_str(&raw)
            .with_context(|| format!("failed to parse CLI config at {}", path.display()))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let body = toml::to_string_pretty(self)?;
        // The admin token controls every PC. Create the file private, before the token is in it.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::OpenOptions::new().create(true).append(true).open(path)?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
        fs::write(path, body)?;
        Ok(())
    }
}
