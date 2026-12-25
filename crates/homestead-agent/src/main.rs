use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use homestead_agent::client;
use homestead_agent::profile;
use homestead_agent::service;
use homestead_agent::ssh_bootstrap;
use homestead_agent::state::{
    AgentPaths, DEFAULT_DATA_DIR, load_config, load_or_create_identity, save_config,
};
use homestead_common::DEFAULT_HEARTBEAT_SECS;
use homestead_common::auth::approval_code;
use homestead_common::config::AgentConfig;
use homestead_common::os::{Feature, OsType};
use homestead_common::tls::install_crypto_provider;
use tokio::sync::watch;
use tracing::{info, warn};

#[derive(Debug, Parser)]
#[command(name = "homestead-agent", version, about = "Homestead fleet agent")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Enroll this machine with the Homestead server and install the agent service (on Windows, also set up OpenSSH)
    Install {
        /// Data directory for homestead.toml, agent.key, and machine_id
        #[arg(long, default_value = DEFAULT_DATA_DIR)]
        data_dir: PathBuf,

        /// Optional pre-populated homestead.toml to load defaults from
        #[arg(long)]
        config: Option<PathBuf>,

        /// Server HTTPS URL(s) (primary LAN first, Tailscale fallback second)
        #[arg(long = "server")]
        servers: Vec<String>,

        /// Pinned SHA-256 fingerprint of the server TLS certificate
        #[arg(long)]
        tls_sha256: Option<String>,

        /// Household enrollment token
        #[arg(long)]
        token: Option<String>,

        /// Optional room/owner label (e.g. "Living Room", "Office PC")
        #[arg(long)]
        label: Option<String>,

        /// Authorized SSH public key(s) to add to administrators_authorized_keys
        #[arg(long = "ssh-key")]
        ssh_keys: Vec<String>,

        /// Skip best-effort Windows OpenSSH Server bootstrap
        #[arg(long)]
        no_ssh: bool,

        /// Skip service installation (enroll and save config only; useful for local testing)
        #[arg(long)]
        no_service: bool,
    },

    /// Stop and remove the agent service (optionally purge data directory)
    Uninstall {
        #[arg(long, default_value = DEFAULT_DATA_DIR)]
        data_dir: PathBuf,

        /// Also delete config, keys, and machine_id from data_dir
        #[arg(long)]
        purge: bool,
    },

    /// Show local agent identity, enrollment state, service status, and OpenSSH status
    Status {
        #[arg(long, default_value = DEFAULT_DATA_DIR)]
        data_dir: PathBuf,
    },

    /// Allow or refuse remote commands and the terminal on this machine (off by default)
    #[cfg(unix)]
    RemoteCommands {
        setting: Switch,

        #[arg(long, default_value = DEFAULT_DATA_DIR)]
        data_dir: PathBuf,
    },

    /// Run the agent (on Windows, as a service unless --foreground is given)
    Run {
        #[arg(long, default_value = DEFAULT_DATA_DIR)]
        data_dir: PathBuf,

        /// Run in foreground terminal instead of Windows Service Control Manager
        #[arg(long)]
        foreground: bool,
    },
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, clap::ValueEnum)]
enum Switch {
    On,
    Off,
}

/// Ctrl+C, or SIGTERM from systemd or launchd.
async fn wait_for_stop_signal() {
    #[cfg(unix)]
    if let Ok(mut term) =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "homestead_agent=info,homestead_common=info".into()),
        )
        .init();

    install_crypto_provider();
    let cli = Cli::parse();

    match cli.command {
        Command::Install {
            data_dir,
            config,
            servers,
            tls_sha256,
            token,
            label,
            ssh_keys,
            no_ssh,
            no_service,
        } => {
            let paths = AgentPaths::from_data_dir(&data_dir);
            paths.ensure_dir()?;

            let mut cfg = if let Some(cfg_path) = config.as_ref().filter(|p| p.exists()) {
                AgentConfig::load(cfg_path)?
            } else if paths.config_path.exists() {
                AgentConfig::load(&paths.config_path)?
            } else {
                AgentConfig {
                    server_urls: Vec::new(),
                    tls_cert_sha256: None,
                    enrollment_token: None,
                    label: None,
                    authorized_ssh_keys: Vec::new(),
                    heartbeat_secs: DEFAULT_HEARTBEAT_SECS,
                    enrolled: false,
                    remote_commands: false,
                }
            };

            if !servers.is_empty() {
                cfg.server_urls = servers;
            }
            if let Some(pin) = tls_sha256 {
                cfg.tls_cert_sha256 = Some(pin);
            }
            if let Some(tok) = token {
                cfg.enrollment_token = Some(tok);
            }
            if let Some(lbl) = label {
                cfg.label = Some(lbl);
            }
            if !ssh_keys.is_empty() {
                for k in ssh_keys {
                    if !cfg.authorized_ssh_keys.contains(&k) {
                        cfg.authorized_ssh_keys.push(k);
                    }
                }
            }

            if cfg.server_urls.is_empty() {
                bail!("at least one --server URL is required (or provide it in homestead.toml)");
            }

            let identity = load_or_create_identity(&paths)?;
            info!(machine_id = %identity.machine_id, "loaded agent identity");

            // Pragmatic best-effort Windows OpenSSH bootstrap (non-blocking)
            if !no_ssh {
                let ssh_status =
                    ssh_bootstrap::bootstrap_openssh_best_effort(&cfg.authorized_ssh_keys);
                if ssh_status.running {
                    info!("Windows OpenSSH Server (sshd) is installed and running");
                } else {
                    warn!(
                        installed = ssh_status.installed,
                        note = ?ssh_status.note,
                        "OpenSSH bootstrap did not complete cleanly; continuing Homestead registration"
                    );
                }
            }

            let initial_profile = profile::collect_profile();
            save_config(&paths, &cfg)?;

            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            let enroll_resp =
                rt.block_on(client::enroll_machine(&cfg, &identity, &initial_profile))?;

            cfg.enrolled = true;
            cfg.enrollment_token = None;
            save_config(&paths, &cfg)?;
            if enroll_resp.pending {
                println!(
                    "{} asked to join. It connects once you approve it in the Homestead dashboard.",
                    initial_profile.hostname
                );
                // The installers look for this line.
                println!("Approval code: {}", approval_code(&identity.public_key_b64)?);
            } else {
                println!(
                    "Enrolled machine {} (hostname={}) with server v{}",
                    enroll_resp.machine_id, initial_profile.hostname, enroll_resp.server_version
                );
            }

            if !no_service {
                let exe_path = std::env::current_exe()
                    .context("failed to determine current agent path")?;
                service::platform::install_and_start_service(&exe_path, &data_dir)?;
                println!("Installed and started service '{}'", service::SERVICE_NAME);
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                if enroll_resp.pending {
                    // It cannot connect yet.
                } else if homestead_agent::connected::wait(std::time::Duration::from_secs(30)) {
                    println!("Connected to the server.");
                } else {
                    bail!("the service started but did not reach the server in 30 seconds; see {}", service::platform::LOG);
                }
            } else {
                println!("Skipping service install (--no-service). Run with: homestead-agent run --foreground --data-dir \"{}\"", data_dir.display());
            }
        }
        Command::Uninstall { data_dir, purge } => {
            if let Err(e) = service::platform::uninstall_service() {
                warn!(error = %e, "service uninstall warning");
            }
            if purge && data_dir.exists() {
                fs::remove_dir_all(&data_dir).with_context(|| {
                    format!("failed to purge data dir {}", data_dir.display())
                })?;
                println!("Purged {}", data_dir.display());
            }
            #[cfg(unix)]
            if purge {
                let exe = std::env::current_exe()?;
                for suffix in ["", ".bak", ".failed"] {
                    let _ = fs::remove_file(format!("{}{suffix}", exe.display()));
                }
                // The installer's shortcut to the agent, which is elsewhere on a Mac.
                #[cfg(target_os = "macos")]
                if let Some(link) = Some("/usr/local/bin/homestead-agent").filter(|l| fs::read_link(l).is_ok()) {
                    fs::remove_file(link)?;
                }
            }
            println!("Uninstalled Homestead agent.");
        }
        #[cfg(unix)]
        Command::RemoteCommands { setting, data_dir } => {
            if !OsType::current().supports(Feature::Exec) {
                bail!("the {} agent only reports; it has no remote commands to turn on", OsType::current());
            }
            let paths = AgentPaths::from_data_dir(&data_dir);
            let mut cfg = load_config(&paths)?;
            cfg.remote_commands = setting == Switch::On;
            save_config(&paths, &cfg)?;
            // The agent reads the setting when it starts. Stopping it also ends any open terminal.
            service::platform::restart_service()?;
            if cfg.remote_commands {
                println!("Remote commands are ON. Anyone with the Homestead admin token can now run commands here as root.");
            } else {
                println!("Remote commands are OFF.");
            }
        }
        Command::Status { data_dir } => {
            let paths = AgentPaths::from_data_dir(&data_dir);
            println!("Homestead Agent v{}", env!("CARGO_PKG_VERSION"));
            println!("  Hostname:        {}", profile::current_hostname());
            println!("  Data Dir:        {}", data_dir.display());
            println!("  Service:         {}", service::platform::query_service_state());
            let ssh = ssh_bootstrap::probe_ssh_status();
            println!(
                "  OpenSSH (sshd):  installed={}, running={}",
                ssh.installed, ssh.running
            );
            if paths.machine_id_path.exists() {
                let mid = fs::read_to_string(&paths.machine_id_path).unwrap_or_default();
                println!("  Machine ID:      {}", mid.trim());
            }
            if paths.key_path.exists() {
                let code = load_or_create_identity(&paths)
                    .and_then(|identity| approval_code(&identity.public_key_b64));
                println!("  Approval code:   {}", code.unwrap_or_else(|e| format!("unknown ({e})")));
            }
            if paths.config_path.exists() {
                match load_config(&paths) {
                    Ok(cfg) => {
                        println!("  Enrolled:        {}", cfg.enrolled);
                        #[cfg(unix)]
                        println!(
                            "  Remote commands: {}",
                            if cfg.remote_commands { "on" } else { "off" }
                        );
                        println!("  Label:           {}", cfg.label.as_deref().unwrap_or("-"));
                        println!("  Server URLs:     {}", cfg.server_urls.join(", "));
                        println!(
                            "  Pinned TLS:      {}",
                            cfg.tls_cert_sha256.as_deref().unwrap_or("(WebPKI)")
                        );
                    }
                    Err(e) => println!("  Config Error:    {e}"),
                }
            } else {
                println!("  Config:          not found");
            }
        }
        Command::Run {
            data_dir,
            foreground,
        } => {
            #[cfg(windows)]
            if !foreground {
                return service::win::run_as_windows_service(data_dir);
            }
            #[cfg(not(windows))]
            let _ = foreground;

            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(async move {
                let (tx, rx) = watch::channel(false);
                tokio::spawn(async move {
                    wait_for_stop_signal().await;
                    let _ = tx.send(true);
                });
                let paths = AgentPaths::from_data_dir(&data_dir);
                client::run_agent_loop(&paths, rx).await
            })?;
        }
    }

    Ok(())
}
