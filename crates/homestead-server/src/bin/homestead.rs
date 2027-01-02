use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use clap::{Parser, Subcommand};
use futures_util::{SinkExt, StreamExt};
use homestead_common::auth::{constant_time_eq, sha256_hex};
use homestead_common::config::CliConfig;
use homestead_common::os::OsType;
use homestead_common::protocol::{
    AdminPtyMessage, AlertTestRequest, AlertTestResponse, AlertsStatusResponse,
    DeleteMachineResponse, ExecRequest, FileTransferResponse, FleetJobResponse,
    GroupUpdateRequest, IdentifyRequest,
    JobRunRecord, JobStreamEvent, LabelUpdateRequest, MachineDetail, MachineSummary, OutputStream,
    PowerAction, PowerRequest, ProfileHistoryEntry, RebootPolicy, RebootRequest, RenameRequest,
    RenameResponse, SelfUpdateRequest, ServerInfoResponse, SyncSshKeysRequest, TokenCreateRequest,
    TokenInfo, TokenRotateResponse, WakeRequest, WakeResponse, WindowsUpdateAction,
    WindowsUpdateRequest, WingetAction, WingetRequest,
};
use homestead_common::tls::{build_client_tls_config, install_crypto_provider};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{Connector, connect_async_tls_with_config};

#[path = "../cli_games.rs"]
mod cli_games;
#[path = "../cli_health.rs"]
mod cli_health;
#[path = "../cli_pending.rs"]
mod cli_pending;
#[path = "../cli_queue.rs"]
mod cli_queue;

#[derive(Debug, Parser)]
#[command(name = "homestead", version, about = "Homestead fleet management CLI")]
struct Cli {
    /// Homestead server HTTPS URL (e.g. https://192.168.1.10:8743)
    #[arg(long, env = "HOMESTEAD_SERVER", global = true)]
    server: Option<String>,

    /// Admin bearer token
    #[arg(long, env = "HOMESTEAD_ADMIN_TOKEN", global = true)]
    token: Option<String>,

    /// Pinned SHA-256 fingerprint of server TLS certificate
    #[arg(long, env = "HOMESTEAD_TLS_SHA256", global = true)]
    tls_sha256: Option<String>,

    /// Path to cli.toml config file
    #[arg(long, env = "HOMESTEAD_CLI_CONFIG", global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

/// Narrows an `--all` command. Machines whose OS cannot run the command are skipped either way.
#[derive(Debug, Default, clap::Args)]
struct FleetFilter {
    /// With --all, only machines in this group
    #[arg(long, requires = "all")]
    group: Option<String>,
    /// With --all, only machines running this OS (windows, linux, macos)
    // Without an explicit parser clap uses `From<String>`, which accepts any name.
    #[arg(long, requires = "all", value_parser = OsType::from_str)]
    os: Option<OsType>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Save server URL, admin token, and TLS fingerprint to ~/.config/homestead/cli.toml
    InitConfig,
    /// Show server version, TLS fingerprint, and machine counts
    Info,
    /// List enrolled machines and live connection status
    List,
    /// Show detailed hardware/OS status and recent jobs for a machine
    Status {
        /// Machine hostname, label, or machine_id
        target: String,
    },
    /// Show stored profile history snapshots for a machine
    History {
        /// Machine hostname, label, or machine_id
        target: String,
        /// Maximum number of snapshots to show
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Trigger an on-screen identification banner on a target machine
    Identify {
        /// Machine hostname, label, or machine_id
        target: String,
        /// Optional custom message shown alongside hostname & label
        #[arg(long)]
        message: Option<String>,
        /// Banner display duration in seconds
        #[arg(long, default_value_t = 15)]
        duration: u64,
    },
    /// Safely standardize a machine's Windows hostname (validated & fleet-unique)
    Rename {
        /// Machine hostname, label, or machine_id
        target: String,
        /// New Windows hostname (1-15 chars, A-Z/0-9/'-', not all numeric)
        new_name: String,
        /// Reboot policy after staging rename: manual, when-idle, or now
        #[arg(long, default_value = "manual")]
        reboot: RebootPolicy,
    },
    /// Set or clear a machine's human-friendly room/owner label
    Label {
        /// Machine hostname, label, or machine_id
        target: String,
        /// New room/owner label (omit with --clear to remove label)
        label: Option<String>,
        /// Clear the machine's label
        #[arg(long)]
        clear: bool,
    },
    /// Put a machine in a group, or take it out of one. A machine has at most one group.
    Group {
        /// Machine hostname, label, or machine_id
        target: String,
        /// Group name, stored in lowercase (omit with --clear)
        #[arg(required_unless_present = "clear", conflicts_with = "clear")]
        name: Option<String>,
        /// Remove the machine from its group
        #[arg(long)]
        clear: bool,
    },
    /// Run a command or script on a machine or --all: PowerShell on Windows, bash on Linux.
    ///
    /// With --all it goes to Windows machines only. Add --os linux to run bash on Linux machines
    /// that allow it (`sudo homestead-agent remote-commands on`).
    Exec {
        /// Execute across all online machines
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        filter: FleetFilter,
        /// Target machine (or the command when --all is used)
        target: Option<String>,
        /// Command or script (optional if --file is used)
        command: Option<String>,
        /// Read the script from a local file
        #[arg(long)]
        file: Option<PathBuf>,
        /// Execution timeout in seconds
        #[arg(long, default_value_t = 60)]
        timeout: u64,
        /// Dispatch asynchronously and return job ID(s) immediately
        #[arg(long = "async")]
        r#async: bool,
        /// Dispatch asynchronously and stream live output via SSE until completion
        #[arg(long)]
        stream: bool,
        #[command(flatten)]
        queue: cli_queue::QueueFlags,
    },
    /// View or live-stream output logs for a specific job ID
    JobLogs {
        /// Job ID (UUID)
        job_id: String,
        /// Follow live output via SSE until job completion
        #[arg(long, short = 'f')]
        follow: bool,
    },
    /// Check or install OS updates on a machine or --all: Windows Update, apt, or dnf.
    ///
    /// With --all it goes to Windows machines only. Add --os linux for Linux machines.
    Updates {
        /// Run across all online machines
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        filter: FleetFilter,
        /// Target machine (or action 'check'|'install' when --all is used)
        target_or_action: Option<String>,
        /// Action when targeting a single machine: check (default) or install
        action: Option<String>,
        /// Reboot policy after install: manual, when-idle (Windows only), or now
        #[arg(long, default_value = "manual")]
        reboot: RebootPolicy,
        /// Dispatch asynchronously and return job ID(s) immediately
        #[arg(long = "async")]
        r#async: bool,
        /// Dispatch asynchronously and stream live output via SSE until completion
        #[arg(long)]
        stream: bool,
        #[command(flatten)]
        queue: cli_queue::QueueFlags,
    },
    /// Run winget package operations (list, upgrade-all, upgrade <id>, install <id>)
    Winget {
        /// Run across all online machines
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        filter: FleetFilter,
        /// Positional args: `<target> [list|upgrade-all|upgrade <id>|install <id>]` or with `--all`: `[list|upgrade-all|upgrade <id>|install <id>]`
        args: Vec<String>,
        /// Dispatch asynchronously and return job ID(s) immediately
        #[arg(long = "async")]
        r#async: bool,
        /// Dispatch asynchronously and stream live output via SSE until completion
        #[arg(long)]
        stream: bool,
        #[command(flatten)]
        queue: cli_queue::QueueFlags,
    },
    /// Push a local file to a remote Windows machine (e.g. `homestead push ./app.zip KIDS-PC:C:\Temp\app.zip`)
    Push {
        /// Path to local file to upload
        local_path: PathBuf,
        /// Remote destination in `<target>:<remote_path>` format
        remote: String,
    },
    /// Pull a file from a remote Windows machine (e.g. `homestead pull KIDS-PC:C:\Temp\log.txt ./log.txt`)
    Pull {
        /// Remote source in `<target>:<remote_path>` format
        remote: String,
        /// Local destination file path
        local_path: PathBuf,
    },
    /// Send a Wake-on-LAN magic packet to power on a machine
    Wake {
        /// Machine hostname, label, or machine_id
        target: String,
        /// Optional MAC address override (defaults to stored physical LAN MAC)
        #[arg(long)]
        mac: Option<String>,
        /// Optional explicit broadcast address (e.g. 192.168.1.255 or 192.168.1.255:9)
        #[arg(long)]
        broadcast: Option<String>,
    },
    /// Schedule a power-off / shutdown on a target machine
    Shutdown {
        /// Machine hostname, label, or machine_id
        target: String,
        /// Countdown delay in seconds before shutdown
        #[arg(long, default_value_t = 30)]
        delay: u64,
        /// Force running applications to close without warning
        #[arg(long)]
        force: bool,
        /// Optional shutdown reason message
        #[arg(long)]
        reason: Option<String>,
    },
    /// Put a target machine to sleep / suspend
    Sleep {
        /// Machine hostname, label, or machine_id
        target: String,
        /// Delay in seconds before entering sleep
        #[arg(long, default_value_t = 3)]
        delay: u64,
    },
    /// Permanently delete a machine from Homestead (disconnects agent if online and prunes records)
    Delete {
        /// Machine hostname, label, or machine_id
        target: String,
        /// Skip interactive confirmation prompt
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Inspect Discord alert configuration or send a test alert
    Alerts {
        #[command(subcommand)]
        action: Option<AlertsAction>,
    },
    /// Open an interactive shell on a machine: PowerShell on Windows, bash on Linux machines that allow it
    Shell {
        /// Machine hostname, label, or machine_id
        target: String,
        /// Initial terminal columns
        #[arg(long, default_value_t = 120)]
        cols: u16,
        /// Initial terminal rows
        #[arg(long, default_value_t = 32)]
        rows: u16,
        /// Optional shell command line to run instead
        #[arg(long)]
        shell: Option<String>,
    },
    /// Update the agent on a Windows machine or --all. Elsewhere, run the installer on the machine
    Update {
        /// Self-update all online machines
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        filter: FleetFilter,
        /// Machine hostname, label, or machine_id (omit when using --all)
        target: Option<String>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        sha256: Option<String>,
        #[arg(long)]
        version: Option<String>,
        #[command(flatten)]
        queue: cli_queue::QueueFlags,
    },
    /// Trigger an immediate hardware/OS profile refresh on a target machine or --all
    Profile {
        /// Refresh profile across all online machines
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        filter: FleetFilter,
        /// Machine hostname, label, or machine_id (omit when using --all)
        target: Option<String>,
    },
    /// Show PC health: an overview, or every detail for one machine or --all
    Health(cli_health::HealthArgs),
    /// Close games left open on locked PCs: show or set the rule for a machine or a group
    Games(cli_games::GamesArgs),
    /// Sync authorized SSH public keys to administrators_authorized_keys on a machine or --all
    SyncSshKeys {
        /// Sync keys across all online machines
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        filter: FleetFilter,
        /// Machine hostname, label, or machine_id (omit when using --all)
        target: Option<String>,
        /// Explicit SSH public key(s) to sync (defaults to server HOMESTEAD_SSH_KEYS)
        #[arg(long)]
        key: Vec<String>,
    },
    /// Schedule a reboot on a target machine
    Reboot {
        /// Machine hostname, label, or machine_id
        target: String,
        /// Countdown delay in seconds before reboot
        #[arg(long, default_value_t = 30)]
        delay: u64,
        /// Force running applications to close without warning
        #[arg(long)]
        force: bool,
        /// Optional reboot reason message shown to logged-in users
        #[arg(long)]
        reason: Option<String>,
    },
    /// Print or write the server's auto-generated OpenSSH config
    SshConfig {
        /// Write SSH config to a file path instead of stdout
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Show recent job execution history across the fleet or for one machine
    Jobs {
        /// Optional machine hostname, label, or machine_id filter
        target: Option<String>,
        /// Maximum number of job runs to display
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Show jobs waiting for a machine to come online
    Queue,
    /// Cancel a job that is waiting for its machine to come online
    Cancel {
        /// Job ID (UUID), from `homestead queue`
        job_id: String,
    },
    /// Show machines that asked to join and wait for your approval
    Pending,
    /// Let a waiting machine join, after checking that its code matches the one its installer showed
    Approve {
        /// Code from `homestead pending`
        code: String,
    },
    /// Refuse a waiting machine. To ask again, it must run the installer again
    Reject {
        /// Code from `homestead pending` (omit when using --all)
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        code: Option<String>,
        /// Refuse every waiting machine
        #[arg(long)]
        all: bool,
    },
    /// Manage household enrollment tokens
    Token {
        #[command(subcommand)]
        action: TokenAction,
    },
    /// Download a Discord-ready homestead-setup.zip bundle from the server
    Bundle {
        /// Output zip path
        #[arg(long, default_value = "homestead-setup.zip")]
        out: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum AlertsAction {
    /// Show Discord alerts configuration and delivery counters
    Status,
    /// Send a test Discord webhook alert
    Test {
        /// Optional custom message body for the test alert
        #[arg(long)]
        message: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum TokenAction {
    /// List enrollment tokens
    List,
    /// Revoke all active tokens and generate a new one
    Rotate {
        #[arg(long, default_value = "rotated")]
        label: String,
    },
    /// Create an additional active enrollment token
    Create {
        #[arg(long, default_value = "manual")]
        label: String,
    },
    /// Revoke a specific enrollment token by ID
    Revoke { id: String },
}

struct ClientCtx {
    server_url: String,
    admin_token: String,
    tls_sha256: Option<String>,
    http: reqwest::Client,
}

impl ClientCtx {
    fn from_cli(cli: &Cli) -> Result<Self> {
        let cfg_path = cli.config.clone().or_else(CliConfig::default_path);
        let file_cfg = cfg_path
            .as_ref()
            .filter(|p| p.exists())
            .and_then(|p| CliConfig::load(p).ok());

        let server_url = cli
            .server
            .clone()
            .or_else(|| file_cfg.as_ref().map(|c| c.server_url.clone()))
            .context("missing --server (or HOMESTEAD_SERVER or cli.toml)")?
            .trim_end_matches('/')
            .to_string();

        let admin_token = cli
            .token
            .clone()
            .or_else(|| file_cfg.as_ref().map(|c| c.admin_token.clone()))
            .context("missing --token (or HOMESTEAD_ADMIN_TOKEN or cli.toml)")?;

        let tls_sha256 = cli
            .tls_sha256
            .clone()
            .or_else(|| file_cfg.as_ref().and_then(|c| c.tls_cert_sha256.clone()));

        let tls_cfg = build_client_tls_config(tls_sha256.as_deref())?;
        let http = reqwest::Client::builder()
            .use_preconfigured_tls(tls_cfg)
            .build()?;

        Ok(Self {
            server_url,
            admin_token,
            tls_sha256,
            http,
        })
    }

    fn auth_header(&self) -> String {
        format!("Bearer {}", self.admin_token)
    }

    /// Path and query for a fleet endpoint. Servers without filter support ignore `group` and `os`
    /// and would run on every machine, so a filtered command is refused there.
    async fn fleet_path(
        &self,
        endpoint: &str,
        filter: &FleetFilter,
        is_async: bool,
    ) -> Result<String> {
        if filter.group.is_some() || filter.os.is_some() {
            let info: ServerInfoResponse = self.get_json("/api/admin/info").await?;
            if !info.fleet_filters {
                bail!("this server is too old for --group and --os; update the server first");
            }
        }
        Ok(fleet_path(endpoint, filter, is_async))
    }

    async fn get_json<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T> {
        let url = format!("{}{path}", self.server_url);
        let resp = self
            .http
            .get(&url)
            .header("Authorization", self.auth_header())
            .send()
            .await
            .with_context(|| format!("GET {url} failed"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("HTTP {status}: {text}");
        }
        Ok(resp.json().await?)
    }

    async fn get_text(&self, path: &str) -> Result<String> {
        let url = format!("{}{path}", self.server_url);
        let resp = self
            .http
            .get(&url)
            .header("Authorization", self.auth_header())
            .send()
            .await
            .with_context(|| format!("GET {url} failed"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("HTTP {status}: {text}");
        }
        Ok(resp.text().await?)
    }

    async fn delete_json<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T> {
        let url = format!("{}{path}", self.server_url);
        let resp = self
            .http
            .delete(&url)
            .header("Authorization", self.auth_header())
            .send()
            .await
            .with_context(|| format!("DELETE {url} failed"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("HTTP {status}: {text}");
        }
        Ok(resp.json().await?)
    }

    async fn post_json<B: serde::Serialize, T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        Ok(self.send_post(path, body).await?.json().await?)
    }

    /// POST with no answer expected.
    async fn post(&self, path: &str) -> Result<()> {
        self.send_post(path, &serde_json::json!({})).await?;
        Ok(())
    }

    async fn send_post<B: serde::Serialize>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<reqwest::Response> {
        let url = format!("{}{path}", self.server_url);
        let resp = self
            .http
            .post(&url)
            .header("Authorization", self.auth_header())
            .json(body)
            .send()
            .await
            .with_context(|| format!("POST {url} failed"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("HTTP {status}: {text}");
        }
        Ok(resp)
    }

    async fn patch_json<B: serde::Serialize, T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        let url = format!("{}{path}", self.server_url);
        let resp = self
            .http
            .patch(&url)
            .header("Authorization", self.auth_header())
            .json(body)
            .send()
            .await
            .with_context(|| format!("PATCH {url} failed"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("HTTP {status}: {text}");
        }
        Ok(resp.json().await?)
    }
}

/// Windows gives a program's main thread 1 MB of stack, and an unoptimized `run` needs more. Use 8 MB, as
/// Linux and macOS do.
fn main() -> Result<()> {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(run)?
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

#[tokio::main]
async fn run() -> Result<()> {
    install_crypto_provider();
    let cli = Cli::parse();

    if matches!(cli.command, Command::InitConfig) {
        let server_url = cli
            .server
            .clone()
            .context("pass --server when running init-config")?;
        let admin_token = cli
            .token
            .clone()
            .context("pass --token when running init-config")?;
        let path = cli
            .config
            .clone()
            .or_else(CliConfig::default_path)
            .context("cannot determine config path; pass --config")?;
        let cfg = CliConfig {
            server_url,
            admin_token,
            tls_cert_sha256: cli.tls_sha256.clone(),
        };
        cfg.save(&path)?;
        println!("Saved Homestead CLI config to {}", path.display());
        return Ok(());
    }

    let ctx = ClientCtx::from_cli(&cli)?;

    match cli.command {
        Command::InitConfig => unreachable!(),
        Command::Info => {
            let info: ServerInfoResponse = ctx.get_json("/api/admin/info").await?;
            println!("Homestead Server v{}", info.server_version);
            println!("  TLS SHA-256:   {}", info.tls_cert_sha256);
            println!("  TLS Port:      {}", info.tls_port);
            if let Some(p) = info.http_bootstrap_port {
                println!("  HTTP Port:     {p}");
            }
            if !info.public_server_urls.is_empty() {
                println!("  Public URLs:   {}", info.public_server_urls.join(", "));
            }
            println!(
                "  Profile Poll:  {}",
                if info.profile_poll_secs > 0 {
                    format!("every {}s", info.profile_poll_secs)
                } else {
                    "disabled".into()
                }
            );
            println!(
                "  Machines:      {} online / {} total",
                info.online_machines, info.total_machines
            );
            println!(
                "  Alerts:        {}",
                if info.discord_alerts_enabled {
                    "Discord webhook enabled"
                } else {
                    "disabled"
                }
            );
        }
        Command::List => {
            let machines: Vec<MachineSummary> = ctx.get_json("/api/admin/machines").await?;
            cli_pending::print_hint(&ctx).await;
            if machines.is_empty() {
                println!("No machines enrolled yet.");
                return Ok(());
            }
            println!(
                "{:<22} {:<16} {:<8} {:<12} {:<8} {:<16} {:<16} {:<14} {:<6} {}",
                "HOSTNAME", "LABEL", "OS", "GROUP", "STATE", "LAN IP", "TAILSCALE IP", "USER", "SSH", "LAST SEEN"
            );
            println!("{}", "-".repeat(140));
            for m in machines {
                let host_col = match &m.desired_hostname {
                    Some(d) => format!("{}->{}", m.hostname, d),
                    None if m.pending_reboot => format!("{}*", m.hostname),
                    None => m.hostname.clone(),
                };
                let state = if m.online { "online" } else { "offline" };
                let ssh = match m.ssh_running {
                    Some(true) => "up",
                    Some(false) => "down",
                    None => "-",
                };
                let last_seen = m
                    .last_seen_at
                    .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string())
                    .unwrap_or_else(|| "-".into());
                println!(
                    "{:<22} {:<16} {:<8} {:<12} {:<8} {:<16} {:<16} {:<14} {:<6} {}",
                    truncate(&host_col, 22),
                    truncate(m.label.as_deref().unwrap_or("-"), 16),
                    m.os.as_str(),
                    truncate(m.group.as_deref().unwrap_or("-"), 12),
                    state,
                    m.lan_ip.as_deref().unwrap_or("-"),
                    m.tailscale_ip.as_deref().unwrap_or("-"),
                    truncate(m.logged_in_user.as_deref().unwrap_or("-"), 14),
                    ssh,
                    last_seen,
                );
            }
        }
        Command::Status { target } => {
            let enc = encode_path_segment(&target);
            let detail: MachineDetail = ctx
                .get_json(&format!("/api/admin/machines/{enc}"))
                .await?;
            let s = &detail.summary;
            println!("Machine: {}", s.hostname);
            if let Some(ref desired) = s.desired_hostname {
                println!("  Desired Host:   {desired} (pending reboot)");
            }
            println!("  ID:             {}", s.machine_id);
            println!("  Label:          {}", s.label.as_deref().unwrap_or("-"));
            println!("  Group:          {}", s.group.as_deref().unwrap_or("-"));
            println!("  OS Type:        {}", s.os);
            println!("  State:          {}", if s.online { "ONLINE" } else { "OFFLINE" });
            println!("  LAN IP:         {}", s.lan_ip.as_deref().unwrap_or("-"));
            if let Some(ref mac) = s.mac_address {
                println!("  MAC Address:    {mac}");
            }
            println!("  Tailscale IP:   {}", s.tailscale_ip.as_deref().unwrap_or("-"));
            println!("  Logged-in User: {}", s.logged_in_user.as_deref().unwrap_or("-"));
            println!("  Pending Reboot: {}", s.pending_reboot);
            println!("  SSH Running:    {:?}", s.ssh_running);
            println!("  Agent Version:  {}", s.agent_version.as_deref().unwrap_or("-"));
            println!("  Enrolled At:    {}", s.enrolled_at.to_rfc3339());
            if let Some(ls) = s.last_seen_at {
                println!("  Last Seen:      {}", ls.to_rfc3339());
            }
            if let Some(p) = &detail.latest_profile {
                println!("\nHardware & OS Profile:");
                println!(
                    "  OS:             {} {} (build {})",
                    p.os_name,
                    p.os_version,
                    p.os_build.as_deref().unwrap_or("-")
                );
                if p.system_manufacturer.is_some() || p.system_model.is_some() {
                    println!(
                        "  System:         {} {}",
                        p.system_manufacturer.as_deref().unwrap_or(""),
                        p.system_model.as_deref().unwrap_or("")
                    );
                }
                if let Some(ref mb) = p.motherboard {
                    println!("  Motherboard:    {mb}");
                }
                println!("  CPU:            {} ({} cores)", p.cpu_brand, p.cpu_cores);
                println!("  RAM:            {} MB", p.memory_total_mb);
                for g in &p.gpus {
                    println!("  GPU:            {}", g.name);
                }
                for m in &p.monitors {
                    println!(
                        "  Monitor:        {}{}",
                        m.name,
                        m.resolution
                            .as_deref()
                            .map(|r| format!(" ({r})"))
                            .unwrap_or_default()
                    );
                }
                for d in &p.disks {
                    println!(
                        "  Disk:           {} ({}) {}/{} GB free",
                        d.mount_point, d.file_system, d.available_gb, d.total_gb
                    );
                }
                if !p.local_users.is_empty() {
                    println!("  Local Users:    {}", p.local_users.join(", "));
                }
                if !p.admin_users.is_empty() {
                    println!("  Admin Users:    {}", p.admin_users.join(", "));
                }
                if p.defender_enabled.is_some() || p.realtime_protection.is_some() {
                    println!(
                        "  Defender:       enabled={:?} realtime={:?}",
                        p.defender_enabled, p.realtime_protection
                    );
                }
                if p.windows_update_summary.is_some() || p.windows_update_pending_count.is_some() {
                    println!(
                        "  OS Updates:     {} (pending={:?})",
                        p.windows_update_summary.as_deref().unwrap_or("-"),
                        p.windows_update_pending_count
                    );
                }
                if !p.installed_apps.is_empty() {
                    println!("  Installed Apps: {} recorded", p.installed_apps.len());
                }
            }
            if !detail.recent_jobs.is_empty() {
                println!("\nRecent Jobs:");
                for j in detail.recent_jobs.iter().take(5) {
                    println!(
                        "  [{}] {} ({}) exit={:?} — {}",
                        j.created_at.format("%H:%M:%S"),
                        j.kind,
                        j.status,
                        j.exit_code,
                        truncate(&j.command.replace('\n', " "), 60)
                    );
                }
            }
        }
        Command::History { target, limit } => {
            let enc = encode_path_segment(&target);
            let entries: Vec<ProfileHistoryEntry> = ctx
                .get_json(&format!("/api/admin/machines/{enc}/profiles?limit={limit}"))
                .await?;
            if entries.is_empty() {
                println!("No profile history found for '{target}'.");
                return Ok(());
            }
            println!(
                "{:<6} {:<20} {:<16} {:<22} {:<8} {:<6} {}",
                "ID", "RECORDED (UTC)", "HOSTNAME", "OS", "RAM", "APPS", "UPDATES / REBOOT"
            );
            println!("{}", "-".repeat(106));
            for e in entries {
                let p = &e.profile;
                let os = format!("{} {}", p.os_name, p.os_version);
                let ram = format!("{}GB", p.memory_total_mb / 1024);
                let health = format!(
                    "{}{}",
                    p.windows_update_summary.as_deref().unwrap_or("-"),
                    if p.pending_reboot { " [REBOOT]" } else { "" }
                );
                println!(
                    "{:<6} {:<20} {:<16} {:<22} {:<8} {:<6} {}",
                    e.id,
                    e.recorded_at.format("%Y-%m-%d %H:%M:%S"),
                    truncate(&p.hostname, 16),
                    truncate(&os, 22),
                    ram,
                    p.installed_apps.len(),
                    health
                );
            }
        }
        Command::Identify {
            target,
            message,
            duration,
        } => {
            let enc = encode_path_segment(&target);
            let rec: JobRunRecord = ctx
                .post_json(
                    &format!("/api/admin/machines/{enc}/identify"),
                    &IdentifyRequest {
                        message,
                        duration_secs: Some(duration),
                    },
                )
                .await?;
            print_single_job_result(&rec);
        }
        Command::Rename {
            target,
            new_name,
            reboot,
        } => {
            let enc = encode_path_segment(&target);
            let resp: RenameResponse = ctx
                .post_json(
                    &format!("/api/admin/machines/{enc}/rename"),
                    &RenameRequest {
                        new_hostname: new_name,
                        reboot_policy: reboot,
                    },
                )
                .await?;
            println!(
                "Rename {} -> {} (reboot policy: {})",
                resp.previous_hostname, resp.desired_hostname, resp.reboot_policy
            );
            if let Some(note) = resp.note {
                println!("  {note}");
            }
            if let Some(job) = resp.job {
                print_single_job_result(&job);
            }
        }
        Command::Label {
            target,
            label,
            clear,
        } => {
            let new_label = if clear {
                None
            } else {
                let l = label.context("provide a <label> or pass --clear")?;
                Some(l)
            };
            let enc = encode_path_segment(&target);
            let updated: MachineSummary = ctx
                .patch_json(
                    &format!("/api/admin/machines/{enc}/label"),
                    &LabelUpdateRequest { label: new_label },
                )
                .await?;
            println!(
                "Updated label for {} -> {}",
                updated.hostname,
                updated.label.as_deref().unwrap_or("(cleared)")
            );
        }
        Command::Group {
            target,
            name,
            clear: _,
        } => {
            let enc = encode_path_segment(&target);
            let updated: MachineSummary = ctx
                .patch_json(
                    &format!("/api/admin/machines/{enc}/group"),
                    &GroupUpdateRequest { group: name },
                )
                .await?;
            println!(
                "Group for {} -> {}",
                updated.hostname,
                updated.group.as_deref().unwrap_or("(none)")
            );
        }
        Command::Exec {
            all,
            filter,
            target,
            command,
            file,
            timeout,
            r#async,
            stream,
            queue,
        } => {
            let use_async = r#async || stream;
            let suffix = if use_async { "?async=true" } else { "" };
            if all {
                let script = match (file, command, target) {
                    (Some(path), _, _) => fs::read_to_string(&path)
                        .with_context(|| format!("failed to read script {}", path.display()))?,
                    (None, Some(cmd), _) => cmd,
                    (None, None, Some(cmd)) => cmd,
                    (None, None, None) => {
                        bail!("provide a command or --file <path> with --all")
                    }
                };
                let resp: FleetJobResponse = ctx
                    .post_json(
                        &queue.add_to(ctx.fleet_path("exec", &filter, use_async).await?),
                        &ExecRequest {
                            script,
                            timeout_secs: Some(timeout),
                        },
                    )
                    .await?;
                handle_fleet_dispatch_output(&ctx, &resp, r#async, stream).await?;
            } else {
                let target_name = target
                    .context("provide a <target> machine or pass --all")?;
                let script = match (command, file) {
                    (_, Some(path)) => fs::read_to_string(&path)
                        .with_context(|| format!("failed to read script {}", path.display()))?,
                    (Some(cmd), None) => cmd,
                    (None, None) => {
                        bail!("provide either a command or --file <path>")
                    }
                };
                let enc = encode_path_segment(&target_name);
                let rec: JobRunRecord = ctx
                    .post_json(
                        &queue.add_to(format!("/api/admin/machines/{enc}/exec{suffix}")),
                        &ExecRequest {
                            script,
                            timeout_secs: Some(timeout),
                        },
                    )
                    .await?;
                handle_single_dispatch_output(&ctx, rec, r#async, stream).await?;
            }
        }
        Command::JobLogs { job_id, follow } => {
            if follow {
                let completed = stream_job_logs(&ctx, &job_id, None).await?;
                if let Some(job) = completed {
                    if let Some(code) = job.exit_code {
                        if code != 0 {
                            std::process::exit(code);
                        }
                    }
                }
            } else {
                let enc = encode_path_segment(&job_id);
                let rec: JobRunRecord = ctx.get_json(&format!("/api/admin/jobs/{enc}")).await?;
                println!(
                    "Job {} | machine={} | kind={} | status={} | exit={:?}",
                    rec.job_id,
                    rec.hostname.as_deref().unwrap_or(&rec.machine_id),
                    rec.kind,
                    rec.status,
                    rec.exit_code
                );
                print_single_job_result(&rec);
            }
        }
        Command::Updates {
            all,
            filter,
            target_or_action,
            action,
            reboot,
            r#async,
            stream,
            queue,
        } => {
            let use_async = r#async || stream;
            let suffix = if use_async { "?async=true" } else { "" };
            if all {
                let action_str = target_or_action.as_deref().unwrap_or("check");
                let parsed_action = WindowsUpdateAction::from_str(action_str)
                    .map_err(|e| anyhow::anyhow!(e))?;
                let req = WindowsUpdateRequest {
                    action: parsed_action,
                    reboot_policy: reboot,
                };
                let resp: FleetJobResponse = ctx
                    .post_json(&queue.add_to(ctx.fleet_path("updates", &filter, use_async).await?), &req)
                    .await?;
                handle_fleet_dispatch_output(&ctx, &resp, r#async, stream).await?;
            } else {
                let target_name = target_or_action
                    .context("provide a <target> machine or pass --all")?;
                let action_str = action.as_deref().unwrap_or("check");
                let parsed_action = WindowsUpdateAction::from_str(action_str)
                    .map_err(|e| anyhow::anyhow!(e))?;
                let req = WindowsUpdateRequest {
                    action: parsed_action,
                    reboot_policy: reboot,
                };
                let enc = encode_path_segment(&target_name);
                let rec: JobRunRecord = ctx
                    .post_json(&queue.add_to(format!("/api/admin/machines/{enc}/updates{suffix}")), &req)
                    .await?;
                handle_single_dispatch_output(&ctx, rec, r#async, stream).await?;
            }
        }
        Command::Winget {
            all,
            filter,
            args,
            r#async,
            stream,
            queue,
        } => {
            let use_async = r#async || stream;
            let suffix = if use_async { "?async=true" } else { "" };
            if all {
                let action_str = args.first().map(String::as_str).unwrap_or("list");
                let parsed_action = WingetAction::from_str(action_str)
                    .map_err(|e| anyhow::anyhow!(e))?;
                let package_id = args.get(1).cloned();
                if matches!(parsed_action, WingetAction::Upgrade | WingetAction::Install)
                    && package_id.as_deref().map(str::trim).filter(|s| !s.is_empty()).is_none()
                {
                    bail!("package ID is required for `winget --all {}`", parsed_action);
                }
                let req = WingetRequest {
                    action: parsed_action,
                    package_id,
                };
                let resp: FleetJobResponse = ctx
                    .post_json(&queue.add_to(ctx.fleet_path("winget", &filter, use_async).await?), &req)
                    .await?;
                handle_fleet_dispatch_output(&ctx, &resp, r#async, stream).await?;
            } else {
                let target_name = args
                    .first()
                    .cloned()
                    .context("provide `<target> [list|upgrade-all|upgrade <id>|install <id>]` or pass --all")?;
                let action_str = args.get(1).map(String::as_str).unwrap_or("list");
                let parsed_action = WingetAction::from_str(action_str)
                    .map_err(|e| anyhow::anyhow!(e))?;
                let package_id = args.get(2).cloned();
                if matches!(parsed_action, WingetAction::Upgrade | WingetAction::Install)
                    && package_id.as_deref().map(str::trim).filter(|s| !s.is_empty()).is_none()
                {
                    bail!("package ID is required for `winget {target_name} {}`", parsed_action);
                }
                let req = WingetRequest {
                    action: parsed_action,
                    package_id,
                };
                let enc = encode_path_segment(&target_name);
                let rec: JobRunRecord = ctx
                    .post_json(&queue.add_to(format!("/api/admin/machines/{enc}/winget{suffix}")), &req)
                    .await?;
                handle_single_dispatch_output(&ctx, rec, r#async, stream).await?;
            }
        }
        Command::Push { local_path, remote } => {
            let (target, remote_path) = split_remote_spec(&remote)?;
            let bytes = fs::read(&local_path)
                .with_context(|| format!("failed to read local file {}", local_path.display()))?;
            let local_sha = sha256_hex(&bytes);
            let enc_target = encode_path_segment(target);
            let enc_remote = encode_path_segment(remote_path);
            let url = format!(
                "{}/api/admin/machines/{enc_target}/files/push?remote_path={enc_remote}",
                ctx.server_url
            );
            let resp = ctx
                .http
                .post(&url)
                .header("Authorization", ctx.auth_header())
                .header("Content-Type", "application/octet-stream")
                .header("X-Homestead-SHA256", &local_sha)
                .body(bytes)
                .send()
                .await
                .with_context(|| format!("POST {url} failed"))?;
            if !resp.status().is_success() {
                let status = resp.status();
                let text = resp.text().await.unwrap_or_default();
                bail!("HTTP {status}: {text}");
            }
            let res: FileTransferResponse = resp.json().await?;
            println!(
                "Pushed {} -> {}:{} ({} bytes, SHA-256={})",
                local_path.display(),
                target,
                res.remote_path,
                res.size_bytes,
                res.sha256
            );
            if !res.message.is_empty() {
                println!("  {}", res.message);
            }
        }
        Command::Pull { remote, local_path } => {
            let (target, remote_path) = split_remote_spec(&remote)?;
            let enc_target = encode_path_segment(target);
            let enc_remote = encode_path_segment(remote_path);
            let url = format!(
                "{}/api/admin/machines/{enc_target}/files/pull?remote_path={enc_remote}",
                ctx.server_url
            );
            let resp = ctx
                .http
                .get(&url)
                .header("Authorization", ctx.auth_header())
                .send()
                .await
                .with_context(|| format!("GET {url} failed"))?;
            if !resp.status().is_success() {
                let status = resp.status();
                let text = resp.text().await.unwrap_or_default();
                bail!("HTTP {status}: {text}");
            }
            let expected_sha = resp
                .headers()
                .get("X-Homestead-SHA256")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim().to_ascii_lowercase());
            let bytes = resp.bytes().await?;
            let actual_sha = sha256_hex(&bytes);
            if let Some(ref exp) = expected_sha {
                if !constant_time_eq(actual_sha.as_bytes(), exp.as_bytes()) {
                    bail!(
                        "SHA-256 verification failed for pulled file (expected {exp}, got {actual_sha})"
                    );
                }
            }
            if let Some(parent) = local_path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            fs::write(&local_path, &bytes)
                .with_context(|| format!("failed to write {}", local_path.display()))?;
            println!(
                "Pulled {}:{} -> {} ({} bytes, SHA-256={actual_sha})",
                target,
                remote_path,
                local_path.display(),
                bytes.len()
            );
        }
        Command::Wake {
            target,
            mac,
            broadcast,
        } => {
            let enc = encode_path_segment(&target);
            let resp: WakeResponse = ctx
                .post_json(
                    &format!("/api/admin/machines/{enc}/wake"),
                    &WakeRequest {
                        mac_address: mac,
                        broadcast_addr: broadcast,
                    },
                )
                .await?;
            println!("{}", resp.message);
        }
        Command::Shutdown {
            target,
            delay,
            force,
            reason,
        } => {
            let enc = encode_path_segment(&target);
            let rec: JobRunRecord = ctx
                .post_json(
                    &format!("/api/admin/machines/{enc}/power"),
                    &PowerRequest {
                        action: PowerAction::Shutdown,
                        delay_secs: Some(delay),
                        force,
                        reason,
                    },
                )
                .await?;
            print_single_job_result(&rec);
        }
        Command::Sleep { target, delay } => {
            let enc = encode_path_segment(&target);
            let rec: JobRunRecord = ctx
                .post_json(
                    &format!("/api/admin/machines/{enc}/power"),
                    &PowerRequest {
                        action: PowerAction::Sleep,
                        delay_secs: Some(delay),
                        force: false,
                        reason: None,
                    },
                )
                .await?;
            print_single_job_result(&rec);
        }
        Command::Delete { target, yes } => {
            if !yes {
                print!("Delete machine '{target}' from Homestead? [y/N]: ");
                std::io::stdout().flush()?;
                let mut input = String::new();
                std::io::stdin().read_line(&mut input)?;
                let ans = input.trim().to_ascii_lowercase();
                if ans != "y" && ans != "yes" {
                    println!("Aborted.");
                    return Ok(());
                }
            }
            let enc = encode_path_segment(&target);
            let del: DeleteMachineResponse =
                ctx.delete_json(&format!("/api/admin/machines/{enc}")).await?;
            println!(
                "Deleted machine {} (id={}, was_online={})",
                del.hostname, del.machine_id, del.was_online
            );
        }
        Command::Alerts { action } => match action.unwrap_or(AlertsAction::Status) {
            AlertsAction::Status => {
                let st: AlertsStatusResponse = ctx.get_json("/api/admin/alerts/status").await?;
                println!(
                    "Discord Alerts:     {}",
                    if st.enabled { "ENABLED" } else { "disabled" }
                );
                println!("  Webhook Set:      {}", st.webhook_configured);
                println!("  Cooldown:         {}s", st.cooldown_secs);
                println!("  Low Disk Rule:    < {}% free", st.disk_low_pct_threshold);
                println!("  Pending Updates:  >= {}", st.pending_updates_threshold);
                println!("  Alerts Sent:      {}", st.sent_count);
                if let Some(ts) = st.last_alert_at {
                    println!("  Last Alert At:    {}", ts.to_rfc3339());
                }
                if let Some(err) = st.last_error {
                    println!("  Last Error:       {err}");
                }
            }
            AlertsAction::Test { message } => {
                let resp: AlertTestResponse = ctx
                    .post_json(
                        "/api/admin/alerts/test",
                        &AlertTestRequest { message },
                    )
                    .await?;
                println!("{}", resp.message);
            }
        },
        Command::Shell {
            target,
            cols,
            rows,
            shell,
        } => {
            run_interactive_shell(&ctx, &target, cols, rows, shell).await?;
        }
        Command::Update {
            all,
            filter,
            target,
            url,
            sha256,
            version,
            queue,
        } => {
            let req = SelfUpdateRequest {
                download_url: url,
                expected_sha256: sha256,
                target_version: version,
            };
            if all {
                let resp: FleetJobResponse = ctx
                    .post_json(&queue.add_to(ctx.fleet_path("update", &filter, false).await?), &req)
                    .await?;
                print_fleet_response(&resp);
            } else {
                let target_name = target.context("provide a <target> machine or pass --all")?;
                let enc = encode_path_segment(&target_name);
                let rec: JobRunRecord = ctx
                    .post_json(&queue.add_to(format!("/api/admin/machines/{enc}/update")), &req)
                    .await?;
                if cli_queue::is_waiting(&rec) {
                    cli_queue::print_waiting(&rec);
                    return Ok(());
                }
                println!("Update status: {} (exit={:?})", rec.status, rec.exit_code);
                print_single_job_result(&rec);
            }
        }
        Command::Profile {
            all,
            filter,
            target,
        } => {
            if all {
                let resp: FleetJobResponse = ctx
                    .post_json(
                        &ctx.fleet_path("profile", &filter, false).await?,
                        &serde_json::json!({}),
                    )
                    .await?;
                print_fleet_response(&resp);
            } else {
                let target_name = target.context("provide a <target> machine or pass --all")?;
                let enc = encode_path_segment(&target_name);
                let rec: JobRunRecord = ctx
                    .post_json(
                        &format!("/api/admin/machines/{enc}/profile"),
                        &serde_json::json!({}),
                    )
                    .await?;
                println!(
                    "Profile refreshed on {} ({}, {}ms)",
                    rec.hostname.as_deref().unwrap_or(&target_name),
                    rec.status,
                    rec.duration_ms.unwrap_or(0)
                );
            }
        }
        Command::Health(args) => cli_health::run(&ctx, args).await?,
        Command::Games(args) => cli_games::run(&ctx, args).await?,
        Command::SyncSshKeys {
            all,
            filter,
            target,
            key,
        } => {
            let req = SyncSshKeysRequest {
                authorized_keys: key,
            };
            if all {
                let resp: FleetJobResponse = ctx
                    .post_json(&ctx.fleet_path("sync-ssh-keys", &filter, false).await?, &req)
                    .await?;
                print_fleet_response(&resp);
            } else {
                let target_name = target.context("provide a <target> machine or pass --all")?;
                let enc = encode_path_segment(&target_name);
                let rec: JobRunRecord = ctx
                    .post_json(&format!("/api/admin/machines/{enc}/sync-ssh-keys"), &req)
                    .await?;
                print_single_job_result(&rec);
            }
        }
        Command::Reboot {
            target,
            delay,
            force,
            reason,
        } => {
            let enc = encode_path_segment(&target);
            let rec: JobRunRecord = ctx
                .post_json(
                    &format!("/api/admin/machines/{enc}/reboot"),
                    &RebootRequest {
                        delay_secs: Some(delay),
                        force,
                        reason,
                    },
                )
                .await?;
            print_single_job_result(&rec);
        }
        Command::SshConfig { out } => {
            let cfg = ctx.get_text("/api/admin/ssh-config").await?;
            if let Some(path) = out {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)?;
                    }
                }
                fs::write(&path, &cfg)
                    .with_context(|| format!("failed to write SSH config to {}", path.display()))?;
                println!("Wrote SSH config to {} ({} bytes)", path.display(), cfg.len());
            } else {
                print!("{cfg}");
            }
        }
        Command::Jobs { target, limit } => {
            let path = match target {
                Some(t) => format!(
                    "/api/admin/jobs?target={}&limit={limit}",
                    encode_path_segment(&t)
                ),
                None => format!("/api/admin/jobs?limit={limit}"),
            };
            let jobs: Vec<JobRunRecord> = ctx.get_json(&path).await?;
            if jobs.is_empty() {
                println!("No jobs recorded.");
                return Ok(());
            }
            println!(
                "{:<20} {:<16} {:<15} {:<10} {:<6} {}",
                "TIME (UTC)", "MACHINE", "KIND", "STATUS", "EXIT", "COMMAND"
            );
            println!("{}", "-".repeat(110));
            for j in jobs {
                let host = j.hostname.as_deref().unwrap_or(&j.machine_id);
                let exit = j
                    .exit_code
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "-".into());
                println!(
                    "{:<20} {:<16} {:<15} {:<10} {:<6} {}",
                    j.created_at.format("%Y-%m-%d %H:%M:%S"),
                    truncate(host, 16),
                    truncate(&j.kind, 15),
                    truncate(&j.status, 10),
                    exit,
                    truncate(&j.command.replace('\n', " "), 42)
                );
            }
        }
        Command::Pending => cli_pending::list(&ctx).await?,
        Command::Approve { code } => cli_pending::approve(&ctx, &code).await?,
        Command::Reject { code, .. } => cli_pending::reject(&ctx, code.as_deref()).await?,
        Command::Queue => cli_queue::list(&ctx).await?,
        Command::Cancel { job_id } => cli_queue::cancel(&ctx, &job_id).await?,
        Command::Token { action } => match action {
            TokenAction::List => {
                let tokens: Vec<TokenInfo> = ctx.get_json("/api/admin/tokens").await?;
                println!(
                    "{:<38} {:<14} {:<18} {:<8} {}",
                    "ID", "LABEL", "PREVIEW", "ACTIVE", "CREATED"
                );
                for t in tokens {
                    println!(
                        "{:<38} {:<14} {:<18} {:<8} {}",
                        t.id,
                        truncate(&t.label, 14),
                        t.token_preview,
                        if t.active { "yes" } else { "no" },
                        t.created_at.format("%Y-%m-%d %H:%M")
                    );
                }
            }
            TokenAction::Rotate { label } => {
                let resp: TokenRotateResponse = ctx
                    .post_json(
                        "/api/admin/tokens/rotate",
                        &TokenCreateRequest { label: Some(label) },
                    )
                    .await?;
                println!("Rotated enrollment tokens (revoked {} previous).", resp.revoked_previous_count);
                println!("New Token: {}", resp.token);
            }
            TokenAction::Create { label } => {
                let resp: TokenRotateResponse = ctx
                    .post_json(
                        "/api/admin/tokens",
                        &TokenCreateRequest { label: Some(label) },
                    )
                    .await?;
                println!("Created enrollment token ({}):", resp.id);
                println!("Token: {}", resp.token);
            }
            TokenAction::Revoke { id } => {
                let url = format!("{}/api/admin/tokens/{id}", ctx.server_url);
                let resp = ctx
                    .http
                    .delete(&url)
                    .header("Authorization", ctx.auth_header())
                    .send()
                    .await?;
                if !resp.status().is_success() {
                    bail!("HTTP {}: {}", resp.status(), resp.text().await.unwrap_or_default());
                }
                println!("Revoked token {id}.");
            }
        },
        Command::Bundle { out } => {
            let url = format!("{}/downloads/homestead-setup.zip", ctx.server_url);
            let resp = ctx.http.get(&url).send().await?;
            if !resp.status().is_success() {
                bail!("HTTP {}: {}", resp.status(), resp.text().await.unwrap_or_default());
            }
            let sha = resp
                .headers()
                .get("X-Homestead-SHA256")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            let bytes = resp.bytes().await?;
            fs::write(&out, &bytes)?;
            println!(
                "Wrote {} ({} bytes){}",
                out.display(),
                bytes.len(),
                sha.map(|h| format!(" SHA-256={h}")).unwrap_or_default()
            );
        }
    }

    Ok(())
}

async fn run_interactive_shell(
    ctx: &ClientCtx,
    target: &str,
    cols: u16,
    rows: u16,
    shell: Option<String>,
) -> Result<()> {
    let enc = url::form_urlencoded::byte_serialize(target.as_bytes()).collect::<String>();
    let ws_base = ctx
        .server_url
        .replacen("https://", "wss://", 1)
        .replacen("http://", "ws://", 1);
    let ws_url = format!("{ws_base}/api/admin/machines/{enc}/shell");

    let mut req = ws_url.into_client_request()?;
    req.headers_mut().insert(
        "Authorization",
        ctx.auth_header().parse()?,
    );

    let tls_cfg = Arc::new(build_client_tls_config(ctx.tls_sha256.as_deref())?);
    let (ws_stream, _) =
        connect_async_tls_with_config(req, None, false, Some(Connector::Rustls(tls_cfg)))
            .await
            .context("failed to open interactive shell WebSocket")?;

    let (mut ws_tx, mut ws_rx) = ws_stream.split();

    let open = AdminPtyMessage::Open { cols, rows, shell };
    ws_tx
        .send(Message::Text(serde_json::to_string(&open)?.into()))
        .await?;

    let _raw_guard = RawTerminalGuard::enter();

    let (in_tx, mut in_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut stdin = std::io::stdin();
        let mut buf = [0u8; 1024];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if in_tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let send_task = tokio::spawn(async move {
        while let Some(chunk) = in_rx.recv().await {
            let msg = AdminPtyMessage::Data {
                data_b64: B64.encode(&chunk),
            };
            if let Ok(txt) = serde_json::to_string(&msg) {
                if ws_tx.send(Message::Text(txt.into())).await.is_err() {
                    break;
                }
            }
        }
        // Keep the socket open until the remote shell exits (important for piped stdin
        // where EOF arrives before remote command output finishes).
        let _ = ws_tx;
    });

    let mut stdout = std::io::stdout();
    while let Some(frame) = ws_rx.next().await {
        match frame {
            Ok(Message::Text(txt)) => {
                if let Ok(msg) = serde_json::from_str::<AdminPtyMessage>(&txt) {
                    match msg {
                        AdminPtyMessage::Data { data_b64 } => {
                            if let Ok(bytes) = B64.decode(data_b64) {
                                let _ = stdout.write_all(&bytes);
                                let _ = stdout.flush();
                            }
                        }
                        AdminPtyMessage::Close { exit_code, reason } => {
                            drop(_raw_guard);
                            eprintln!(
                                "\n[homestead shell closed: exit={:?} reason={}]",
                                exit_code,
                                reason.unwrap_or_else(|| "eof".into())
                            );
                            send_task.abort();
                            return Ok(());
                        }
                        AdminPtyMessage::Error { message } => {
                            drop(_raw_guard);
                            eprintln!("\n[homestead shell error: {message}]");
                            send_task.abort();
                            return Ok(());
                        }
                        _ => {}
                    }
                }
            }
            Ok(Message::Close(_)) | Err(_) => break,
            _ => {}
        }
    }

    send_task.abort();
    Ok(())
}

fn fleet_path(endpoint: &str, filter: &FleetFilter, is_async: bool) -> String {
    let mut params = Vec::new();
    if is_async {
        params.push("async=true".to_string());
    }
    if let Some(group) = &filter.group {
        params.push(format!("group={}", encode_path_segment(group)));
    }
    if let Some(os) = filter.os {
        params.push(format!("os={os}"));
    }
    let query = if params.is_empty() {
        String::new()
    } else {
        format!("?{}", params.join("&"))
    };
    format!("/api/admin/fleet/{endpoint}{query}")
}

fn encode_path_segment(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// Split `<target>:<remote_path>` on the FIRST `:` so Windows drive letters like `C:\foo` are preserved.
fn split_remote_spec(spec: &str) -> Result<(&str, &str)> {
    let (target, remote_path) = spec
        .split_once(':')
        .context("expected remote spec in `<target>:<remote_path>` format (e.g. KIDS-PC:C:\\Temp\\file.txt)")?;
    let target = target.trim();
    let remote_path = remote_path.trim();
    if target.is_empty() || remote_path.is_empty() {
        bail!("invalid remote spec '{spec}': both target and remote_path must be non-empty");
    }
    Ok((target, remote_path))
}

async fn handle_single_dispatch_output(
    ctx: &ClientCtx,
    rec: JobRunRecord,
    is_async: bool,
    stream: bool,
) -> Result<()> {
    if cli_queue::is_waiting(&rec) {
        cli_queue::print_waiting(&rec);
    } else if stream {
        let completed = stream_job_logs(ctx, &rec.job_id, None).await?;
        if let Some(job) = completed {
            if let Some(code) = job.exit_code {
                if code != 0 {
                    std::process::exit(code);
                }
            }
        }
    } else if is_async {
        println!(
            "Dispatched async job {} on {} (status={})",
            rec.job_id,
            rec.hostname.as_deref().unwrap_or(&rec.machine_id),
            rec.status
        );
        println!("Follow live logs with: homestead job-logs {} --follow", rec.job_id);
    } else {
        print_single_job_result(&rec);
        if let Some(code) = rec.exit_code {
            if code != 0 {
                std::process::exit(code);
            }
        }
    }
    Ok(())
}

async fn handle_fleet_dispatch_output(
    ctx: &ClientCtx,
    resp: &FleetJobResponse,
    is_async: bool,
    stream: bool,
) -> Result<()> {
    if stream {
        println!(
            "Dispatched fleet jobs: {}/{} machines streaming ({} waiting, {} skipped)",
            resp.succeeded, resp.total_targets, resp.queued, resp.skipped
        );
        let mut futs = Vec::new();
        for r in &resp.results {
            if let Some(job) = r.job.as_ref().filter(|j| cli_queue::is_waiting(j)) {
                println!("[{}] offline, waiting as job {}", r.hostname, job.job_id);
            } else if let Some(ref job) = r.job {
                let job_id = job.job_id.clone();
                let host = r.hostname.clone();
                futs.push(async move {
                    let res = stream_job_logs(ctx, &job_id, Some(&host)).await;
                    (host, job_id, res)
                });
            } else {
                println!(
                    "[{}] not sent ({})",
                    r.hostname,
                    r.error.as_deref().unwrap_or("offline")
                );
            }
        }
        let outcomes = futures_util::future::join_all(futs).await;
        for (host, job_id, res) in outcomes {
            match res {
                Ok(Some(job)) => {
                    eprintln!(
                        "[{host}] job {job_id} finished: {} (exit={:?}, {}ms)",
                        job.status,
                        job.exit_code,
                        job.duration_ms.unwrap_or(0)
                    );
                }
                Ok(None) => eprintln!("[{host}] job {job_id} stream ended"),
                Err(e) => eprintln!("[{host}] job {job_id} stream error: {e}"),
            }
        }
    } else if is_async {
        println!(
            "Dispatched async fleet jobs: {}/{} running ({} waiting, {} offline/failed, {} skipped)",
            resp.succeeded, resp.total_targets, resp.queued, resp.failed, resp.skipped
        );
        for r in &resp.results {
            if let Some(ref job) = r.job {
                println!("  {:<20} job_id={} ({})", r.hostname, job.job_id, job.status);
            } else {
                println!(
                    "  {:<20} NOT SENT ({})",
                    r.hostname,
                    r.error.as_deref().unwrap_or("offline")
                );
            }
        }
    } else {
        print_fleet_response(resp);
    }
    Ok(())
}

async fn stream_job_logs(
    ctx: &ClientCtx,
    job_id: &str,
    prefix: Option<&str>,
) -> Result<Option<JobRunRecord>> {
    let enc = encode_path_segment(job_id);
    let url = format!("{}/api/admin/jobs/{enc}/stream", ctx.server_url);
    let resp = ctx
        .http
        .get(&url)
        .header("Authorization", ctx.auth_header())
        .header("Accept", "text/event-stream")
        .send()
        .await
        .with_context(|| format!("GET {url} failed"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        bail!("HTTP {status}: {text}");
    }

    let mut stream = resp.bytes_stream();
    let mut buf = String::new();
    let mut saw_output = false;
    let mut completed_job: Option<JobRunRecord> = None;

    while let Some(chunk_res) = stream.next().await {
        let bytes = chunk_res.context("error reading SSE stream")?;
        buf.push_str(&String::from_utf8_lossy(&bytes));
        while let Some(pos) = buf.find('\n') {
            let line = buf[..pos].trim_end_matches('\r').to_string();
            buf.drain(..=pos);
            let Some(data) = line.strip_prefix("data:") else {
                continue;
            };
            let data = data.trim();
            if data.is_empty() {
                continue;
            }
            if let Ok(event) = serde_json::from_str::<JobStreamEvent>(data) {
                match event {
                    JobStreamEvent::Output { stream, chunk, .. } => {
                        saw_output = true;
                        match stream {
                            OutputStream::Stdout => {
                                let mut out = std::io::stdout();
                                if let Some(p) = prefix {
                                    let _ = write!(out, "[{p}] {chunk}");
                                } else {
                                    let _ = write!(out, "{chunk}");
                                }
                                let _ = out.flush();
                            }
                            OutputStream::Stderr => {
                                let mut err = std::io::stderr();
                                if let Some(p) = prefix {
                                    let _ = write!(err, "[{p}] {chunk}");
                                } else {
                                    let _ = write!(err, "{chunk}");
                                }
                                let _ = err.flush();
                            }
                        }
                    }
                    JobStreamEvent::Completed { job } => {
                        if !saw_output {
                            if let Some(p) = prefix {
                                if !job.stdout.is_empty() {
                                    print!("[{p}] {}", job.stdout);
                                    if !job.stdout.ends_with('\n') {
                                        println!();
                                    }
                                }
                                if !job.stderr.is_empty() {
                                    eprint!("[{p}] {}", job.stderr);
                                    if !job.stderr.ends_with('\n') {
                                        eprintln!();
                                    }
                                }
                            } else {
                                print_single_job_result(&job);
                            }
                        } else if let Some(ref err) = job.error {
                            if let Some(p) = prefix {
                                eprintln!("[{p}] ERROR: {err}");
                            } else {
                                eprintln!("ERROR: {err}");
                            }
                        }
                        completed_job = Some(job);
                    }
                }
            }
        }
    }

    Ok(completed_job)
}

fn print_single_job_result(rec: &JobRunRecord) {
    if !rec.stdout.is_empty() {
        print!("{}", rec.stdout);
        if !rec.stdout.ends_with('\n') {
            println!();
        }
    }
    if !rec.stderr.is_empty() {
        eprint!("{}", rec.stderr);
        if !rec.stderr.ends_with('\n') {
            eprintln!();
        }
    }
    if let Some(ref err) = rec.error {
        eprintln!("ERROR: {err}");
    }
}

fn print_fleet_response(resp: &FleetJobResponse) {
    println!(
        "Fleet summary: {}/{} succeeded ({} waiting, {} failed/offline, {} skipped)",
        resp.succeeded, resp.total_targets, resp.queued, resp.failed, resp.skipped
    );
    for r in &resp.results {
        let label_suffix = r
            .label
            .as_deref()
            .map(|l| format!(" ({l})"))
            .unwrap_or_default();
        if let Some(job) = r.job.as_ref().filter(|j| cli_queue::is_waiting(j)) {
            println!("\n=== {}{} [WAITING] ===", r.hostname, label_suffix);
            println!("  offline; job {} will run when it is next online", job.job_id);
            continue;
        }
        if !r.dispatched {
            let state = if r.skipped { "SKIPPED" } else { "NOT SENT" };
            println!("\n=== {}{} [{state}] ===", r.hostname, label_suffix);
            if let Some(ref err) = r.error {
                println!("  {err}");
            }
            continue;
        }
        if let Some(ref job) = r.job {
            println!(
                "\n=== {}{} [{} | exit={:?} | {}ms] ===",
                r.hostname,
                label_suffix,
                job.status.to_uppercase(),
                job.exit_code,
                job.duration_ms.unwrap_or(0)
            );
            print_single_job_result(job);
        } else {
            println!(
                "\n=== {}{} [ERROR] ===",
                r.hostname, label_suffix
            );
            if let Some(ref err) = r.error {
                eprintln!("  {err}");
            }
        }
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

/// Best-effort raw console guard for interactive shell on Windows (VT + raw input) and Unix (`stty raw -echo`).
struct RawTerminalGuard {
    #[cfg(windows)]
    stdin_handle: windows_sys::Win32::Foundation::HANDLE,
    #[cfg(windows)]
    stdout_handle: windows_sys::Win32::Foundation::HANDLE,
    #[cfg(windows)]
    orig_in_mode: u32,
    #[cfg(windows)]
    orig_out_mode: u32,
    #[cfg(windows)]
    active: bool,
    #[cfg(not(windows))]
    saved_stty: Option<String>,
}

impl RawTerminalGuard {
    fn enter() -> Self {
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::System::Console::{
                ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT,
                ENABLE_VIRTUAL_TERMINAL_INPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
                GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetConsoleMode,
            };
            let h_in = GetStdHandle(STD_INPUT_HANDLE);
            let h_out = GetStdHandle(STD_OUTPUT_HANDLE);
            let mut orig_in = 0u32;
            let mut orig_out = 0u32;
            let ok_in = GetConsoleMode(h_in, &mut orig_in) != 0;
            let ok_out = GetConsoleMode(h_out, &mut orig_out) != 0;
            if ok_in && ok_out {
                let raw_in = (orig_in
                    & !(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT))
                    | ENABLE_VIRTUAL_TERMINAL_INPUT;
                let _ = SetConsoleMode(h_in, raw_in);
                let _ = SetConsoleMode(h_out, orig_out | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
                return Self {
                    stdin_handle: h_in,
                    stdout_handle: h_out,
                    orig_in_mode: orig_in,
                    orig_out_mode: orig_out,
                    active: true,
                };
            }
            Self {
                stdin_handle: std::ptr::null_mut(),
                stdout_handle: std::ptr::null_mut(),
                orig_in_mode: 0,
                orig_out_mode: 0,
                active: false,
            }
        }
        #[cfg(not(windows))]
        {
            use std::io::IsTerminal;
            if !std::io::stdin().is_terminal() {
                return Self { saved_stty: None };
            }
            let saved = std::process::Command::new("stty")
                .arg("-g")
                .stdin(std::process::Stdio::inherit())
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .filter(|s| !s.is_empty());
            if saved.is_some() {
                let _ = std::process::Command::new("stty")
                    .args(["raw", "-echo"])
                    .stdin(std::process::Stdio::inherit())
                    .status();
            }
            Self { saved_stty: saved }
        }
    }
}

impl Drop for RawTerminalGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        if self.active {
            unsafe {
                use windows_sys::Win32::System::Console::SetConsoleMode;
                let _ = SetConsoleMode(self.stdin_handle, self.orig_in_mode);
                let _ = SetConsoleMode(self.stdout_handle, self.orig_out_mode);
            }
        }
        #[cfg(not(windows))]
        if let Some(ref state) = self.saved_stty {
            let _ = std::process::Command::new("stty")
                .arg(state)
                .stdin(std::process::Stdio::inherit())
                .status();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_global_flags_work_before_and_after_subcommands() {
        let parsed = Cli::try_parse_from([
            "homestead",
            "list",
            "--server",
            "https://127.0.0.1:28743",
            "--token",
            "hsa_test",
        ])
        .unwrap();
        assert_eq!(parsed.server.as_deref(), Some("https://127.0.0.1:28743"));
        assert_eq!(parsed.token.as_deref(), Some("hsa_test"));
        assert!(matches!(parsed.command, Command::List));
    }

    #[test]
    fn cli_parses_phase2_commands_and_fleet_all_flags() {
        let exec_all =
            Cli::try_parse_from(["homestead", "exec", "--all", "hostname"]).unwrap();
        match exec_all.command {
            Command::Exec { all, target, .. } => {
                assert!(all);
                assert_eq!(target.as_deref(), Some("hostname"));
            }
            _ => panic!("expected Exec"),
        }

        let rename = Cli::try_parse_from([
            "homestead",
            "rename",
            "KIDS-PC",
            "KIDS-PC-01",
            "--reboot",
            "when-idle",
        ])
        .unwrap();
        match rename.command {
            Command::Rename {
                target,
                new_name,
                reboot,
            } => {
                assert_eq!(target, "KIDS-PC");
                assert_eq!(new_name, "KIDS-PC-01");
                assert_eq!(reboot, RebootPolicy::WhenIdle);
            }
            _ => panic!("expected Rename"),
        }

        let prof_all = Cli::try_parse_from(["homestead", "profile", "--all"]).unwrap();
        assert!(matches!(prof_all.command, Command::Profile { all: true, .. }));

        let sync_all = Cli::try_parse_from(["homestead", "sync-ssh-keys", "--all"]).unwrap();
        assert!(matches!(
            sync_all.command,
            Command::SyncSshKeys { all: true, .. }
        ));

        let ssh_cfg =
            Cli::try_parse_from(["homestead", "ssh-config", "--out", "ssh_config"]).unwrap();
        assert!(matches!(ssh_cfg.command, Command::SshConfig { out: Some(_) }));
    }

    #[test]
    fn when_online_adds_to_the_request() {
        let path = |args: &[&str]| match Cli::try_parse_from(args).unwrap().command {
            Command::Exec { queue, .. } => (queue.add_to("/x".into()), queue.add_to("/x?a=1".into())),
            other => panic!("{other:?}"),
        };
        let exec = ["homestead", "exec", "PC", "dir"];
        assert_eq!(path(&exec), ("/x".into(), "/x?a=1".into()));
        let mut args = exec.to_vec();
        args.extend(["--when-online", "--expires-hours", "48"]);
        assert_eq!(
            path(&args),
            (
                "/x?when_online=true&expires_hours=48".into(),
                "/x?a=1&when_online=true&expires_hours=48".into()
            )
        );
        for bad in [
            &["--expires-hours", "48"][..],
            &["--when-online", "--expires-hours", "0"],
        ] {
            assert!(Cli::try_parse_from(exec.iter().chain(bad)).is_err());
        }
    }

    #[test]
    fn group_and_os_only_narrow_all() {
        let parsed = Cli::try_parse_from([
            "homestead", "exec", "--all", "--group", "Family PCs", "--os", "windows", "hostname",
        ])
        .unwrap();
        let Command::Exec { all: true, filter, target, .. } = parsed.command else {
            panic!("expected Exec --all");
        };
        assert_eq!(target.as_deref(), Some("hostname"));
        assert_eq!(
            fleet_path("exec", &filter, true),
            "/api/admin/fleet/exec?async=true&group=Family+PCs&os=windows"
        );
        assert_eq!(
            fleet_path("update", &FleetFilter::default(), false),
            "/api/admin/fleet/update"
        );

        // Without --all a filter would be silently ignored, so it is an error. So is a bad OS.
        assert!(Cli::try_parse_from(["homestead", "update", "PC", "--group", "family"]).is_err());
        assert!(Cli::try_parse_from(["homestead", "update", "PC", "--os", "linux"]).is_err());
        assert!(Cli::try_parse_from(["homestead", "update", "--all", "--os", "beos"]).is_err());

        assert!(Cli::try_parse_from(["homestead", "group", "PC", "family"]).is_ok());
        assert!(Cli::try_parse_from(["homestead", "group", "PC", "--clear"]).is_ok());
        assert!(Cli::try_parse_from(["homestead", "group", "PC"]).is_err());
        assert!(Cli::try_parse_from(["homestead", "group", "PC", "family", "--clear"]).is_err());
    }

    #[test]
    fn cli_parses_phase3_commands_and_remote_specs() {
        let (t, p) = split_remote_spec("KIDS-PC:C:\\Users\\kid\\Desktop\\test.zip").unwrap();
        assert_eq!(t, "KIDS-PC");
        assert_eq!(p, "C:\\Users\\kid\\Desktop\\test.zip");
        assert!(split_remote_spec("no_colon").is_err());

        let exec_stream = Cli::try_parse_from([
            "homestead",
            "exec",
            "KIDS-PC",
            "Get-Date",
            "--stream",
        ])
        .unwrap();
        assert!(matches!(
            exec_stream.command,
            Command::Exec {
                stream: true,
                r#async: false,
                ..
            }
        ));

        let job_logs =
            Cli::try_parse_from(["homestead", "job-logs", "job-123", "-f"]).unwrap();
        assert!(matches!(
            job_logs.command,
            Command::JobLogs { follow: true, .. }
        ));

        let upd = Cli::try_parse_from([
            "homestead",
            "updates",
            "KIDS-PC",
            "install",
            "--reboot",
            "when-idle",
            "--stream",
        ])
        .unwrap();
        assert!(matches!(
            upd.command,
            Command::Updates {
                all: false,
                reboot: RebootPolicy::WhenIdle,
                stream: true,
                ..
            }
        ));

        let wg = Cli::try_parse_from([
            "homestead",
            "winget",
            "--all",
            "upgrade",
            "Mozilla.Firefox",
            "--async",
        ])
        .unwrap();
        assert!(matches!(
            wg.command,
            Command::Winget {
                all: true,
                r#async: true,
                ..
            }
        ));

        let push = Cli::try_parse_from([
            "homestead",
            "push",
            "./foo.bin",
            "KIDS-PC:C:\\Temp\\foo.bin",
        ])
        .unwrap();
        assert!(matches!(push.command, Command::Push { .. }));

        let pull = Cli::try_parse_from([
            "homestead",
            "pull",
            "KIDS-PC:C:\\Temp\\foo.bin",
            "./out.bin",
        ])
        .unwrap();
        assert!(matches!(pull.command, Command::Pull { .. }));

        let wake = Cli::try_parse_from([
            "homestead",
            "wake",
            "KIDS-PC",
            "--mac",
            "AA:BB:CC:DD:EE:FF",
        ])
        .unwrap();
        assert!(matches!(wake.command, Command::Wake { .. }));

        let shutdown = Cli::try_parse_from([
            "homestead",
            "shutdown",
            "KIDS-PC",
            "--delay",
            "15",
            "--force",
        ])
        .unwrap();
        assert!(matches!(
            shutdown.command,
            Command::Shutdown {
                delay: 15,
                force: true,
                ..
            }
        ));

        let sleep = Cli::try_parse_from(["homestead", "sleep", "KIDS-PC"]).unwrap();
        assert!(matches!(sleep.command, Command::Sleep { delay: 3, .. }));

        let del = Cli::try_parse_from(["homestead", "delete", "KIDS-PC", "-y"]).unwrap();
        assert!(matches!(del.command, Command::Delete { yes: true, .. }));

        let alerts_test = Cli::try_parse_from([
            "homestead",
            "alerts",
            "test",
            "--message",
            "hello",
        ])
        .unwrap();
        assert!(matches!(
            alerts_test.command,
            Command::Alerts {
                action: Some(AlertsAction::Test { .. })
            }
        ));
    }
}
