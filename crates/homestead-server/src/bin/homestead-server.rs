use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Parser;
use homestead_common::auth::generate_secret_token;
use homestead_common::tls::{
    build_server_tls_config, install_crypto_provider, load_or_generate_tls_cert,
};
use homestead_common::{
    DEFAULT_HEARTBEAT_SECS, DEFAULT_HTTP_BOOTSTRAP_PORT, DEFAULT_PROFILE_POLL_SECS,
    DEFAULT_TLS_PORT,
};
use homestead_server::addresses::resolve_addresses;
use homestead_server::alerts::AlertManager;
use homestead_server::auto_update::spawn_agent_updates;
use homestead_server::db::Database;
use homestead_server::http::{build_bootstrap_router, build_main_router};
use homestead_server::mail::Mailer;
use homestead_server::queue::spawn_queue;
use homestead_server::releases::{ReleaseCheck, spawn_release_check};
use homestead_server::state::{AppState, LiveRegistry};
use homestead_server::health::{WeeklyTime, spawn_weekly_checks};
use homestead_server::{serve_http, serve_tls, spawn_profile_poller};
use tokio::net::TcpListener;
use tracing::info;

const DEFAULT_HEALTH_SCHEDULE: &str = "sat 17:00";

#[derive(Debug, Parser)]
#[command(name = "homestead-server", version, about = "Homestead fleet control server")]
struct Args {
    /// Directory for SQLite database, TLS certs, admin token, and downloads
    #[arg(long, env = "HOMESTEAD_DATA_DIR", default_value = "./data")]
    data_dir: PathBuf,

    /// Bind host/IP for listeners
    #[arg(long, env = "HOMESTEAD_BIND", default_value = "0.0.0.0")]
    bind: String,

    /// Main TLS API/WS port
    #[arg(long, env = "HOMESTEAD_TLS_PORT", default_value_t = DEFAULT_TLS_PORT)]
    tls_port: u16,

    /// Optional plain-HTTP LAN bootstrap port (0 to disable)
    #[arg(long, env = "HOMESTEAD_HTTP_BOOTSTRAP_PORT", default_value_t = DEFAULT_HTTP_BOOTSTRAP_PORT)]
    http_bootstrap_port: u16,

    /// Required. HTTPS address(es) PCs use to reach this server, like https://192.168.1.10:8743
    /// (comma-separated or repeated)
    #[arg(long, env = "HOMESTEAD_PUBLIC_URLS", value_delimiter = ',')]
    public_server_url: Vec<String>,

    /// Address PCs download the installer from. Defaults to the plain-HTTP port on the first IPv4
    /// address in the public URLs, like http://192.168.1.10:8744
    #[arg(long, env = "HOMESTEAD_DOWNLOAD_BASE_URL")]
    public_download_base_url: Option<String>,

    /// Path to Windows homestead-agent.exe for downloads & Discord zip
    #[arg(long, env = "HOMESTEAD_AGENT_BINARY")]
    agent_binary: Option<PathBuf>,

    /// Folder of agent files that came with the server. Files in <data_dir>/downloads are used first
    #[arg(long, env = "HOMESTEAD_BUNDLED_AGENTS_DIR")]
    bundled_agents_dir: Option<PathBuf>,

    /// Authorized SSH public key(s) embedded into installers (repeated or '||' separated)
    #[arg(long, env = "HOMESTEAD_SSH_KEYS", value_delimiter = '|')]
    ssh_key: Vec<String>,

    /// Additional TLS certificate SANs (DNS names or IPs)
    #[arg(long, env = "HOMESTEAD_CERT_SANS", value_delimiter = ',')]
    cert_san: Vec<String>,

    /// Admin bearer token (auto-generated and saved in <data_dir>/admin.token if omitted)
    #[arg(long, env = "HOMESTEAD_ADMIN_TOKEN")]
    admin_token: Option<String>,

    /// Optional initial enrollment token seed (auto-generated if DB has no active tokens)
    #[arg(long, env = "HOMESTEAD_ENROLLMENT_TOKEN")]
    enrollment_token: Option<String>,

    /// Heartbeat interval advertised to agents (seconds)
    #[arg(long, env = "HOMESTEAD_HEARTBEAT_SECS", default_value_t = DEFAULT_HEARTBEAT_SECS)]
    heartbeat_secs: u64,

    /// Background profile poll interval across online machines (seconds; 0 to disable)
    #[arg(long, env = "HOMESTEAD_PROFILE_POLL_SECS", default_value_t = DEFAULT_PROFILE_POLL_SECS)]
    profile_poll_secs: u64,

    /// Ask GitHub once a day whether a newer version is published, and show it in the dashboard: "on" or "off"
    #[arg(long, env = "HOMESTEAD_CHECK_FOR_UPDATES", default_value = "on", value_parser = on_or_off)]
    check_for_updates: OnOff,

    /// Update the agent on Windows PCs, one at a time, after the server is updated: "on" or "off"
    #[arg(long, env = "HOMESTEAD_AUTO_UPDATE_PCS", default_value = "on", value_parser = on_or_off)]
    auto_update_pcs: OnOff,

    /// Weekly health check of every PC: day and UTC time, like "sat 17:00", or "off"
    #[arg(long, env = "HOMESTEAD_HEALTH_SCHEDULE", default_value = DEFAULT_HEALTH_SCHEDULE)]
    health_schedule: String,

    /// SMTP relay for the weekly health email, like smtp://relay.example:587/my-domain. The path is the
    /// name this server gives the relay. TLS is required unless the relay is on this computer.
    #[arg(long, env = "HOMESTEAD_SMTP_URL", default_value = "")]
    smtp_url: String,

    /// Sender address of the weekly health email
    #[arg(long, env = "HOMESTEAD_EMAIL_FROM", default_value = "")]
    email_from: String,

    /// Who gets the weekly health email (comma-separated)
    #[arg(long, env = "HOMESTEAD_EMAIL_TO", default_value = "")]
    email_to: String,

    /// Optional Discord webhook URL for fleet alerts (leave unset to disable alerts)
    #[arg(long, env = "HOMESTEAD_DISCORD_WEBHOOK")]
    discord_webhook: Option<String>,

    /// Minimum cooldown seconds between duplicate Discord alerts per machine and rule
    #[arg(long, env = "HOMESTEAD_ALERT_COOLDOWN_SECS", default_value_t = 300)]
    alert_cooldown_secs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum OnOff {
    On,
    Off,
}

/// Docker passes a setting left empty as an empty value. Treat that as not set.
fn on_or_off(s: &str) -> Result<OnOff, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "on" | "" => Ok(OnOff::On),
        "off" => Ok(OnOff::Off),
        _ => Err("use on or off".into()),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "homestead_server=info,homestead_common=info".into()),
        )
        .init();

    install_crypto_provider();
    let mut args = Args::parse();
    // Docker passes a setting left empty as an empty value. Treat that as not set: an empty token
    // must never become the real one.
    let given = |token: &String| !token.trim().is_empty();
    args.admin_token = args.admin_token.filter(given);
    args.enrollment_token = args.enrollment_token.filter(given);
    if args.health_schedule.trim().is_empty() {
        args.health_schedule = DEFAULT_HEALTH_SCHEDULE.into();
    }
    let health_schedule = match args.health_schedule.trim() {
        s if s.eq_ignore_ascii_case("off") => None,
        s => Some(s.parse::<WeeklyTime>().map_err(anyhow::Error::msg)?),
    };
    let http_bootstrap_port = Some(args.http_bootstrap_port).filter(|port| *port != 0);
    // Checked before anything is written, so a server without an address leaves no files behind.
    let addresses = resolve_addresses(
        &args.public_server_url,
        args.public_download_base_url.as_deref(),
        &args.cert_san,
        http_bootstrap_port,
    )?;
    let mailer = Mailer::new(&args.smtp_url, &args.email_from, &args.email_to)?;

    fs::create_dir_all(&args.data_dir)
        .with_context(|| format!("failed to create data_dir {}", args.data_dir.display()))?;
    let downloads_dir = args.data_dir.join("downloads");
    fs::create_dir_all(&downloads_dir)?;

    // 1. Admin bearer token
    let admin_token_path = args.data_dir.join("admin.token");
    let admin_token = if let Some(tok) = args.admin_token {
        tok
    } else if admin_token_path.exists() {
        fs::read_to_string(&admin_token_path)?.trim().to_string()
    } else {
        let tok = generate_secret_token("hsa");
        fs::write(&admin_token_path, format!("{tok}\n"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&admin_token_path, fs::Permissions::from_mode(0o600));
        }
        info!(path = %admin_token_path.display(), "generated new admin bearer token");
        tok
    };

    // 2. TLS certificate
    let cert_path = args.data_dir.join("certs").join("server.crt");
    let key_path = args.data_dir.join("certs").join("server.key");
    let cert_bundle = load_or_generate_tls_cert(&cert_path, &key_path, &addresses.cert_sans)?;
    let tls_cfg = Arc::new(build_server_tls_config(
        &cert_bundle.cert_pem,
        &cert_bundle.key_pem,
    )?);

    // Save fingerprint file for easy CLI / ops reference
    fs::write(
        args.data_dir.join("certs").join("server.sha256"),
        format!("{}\n", cert_bundle.sha256_fingerprint),
    )?;

    // 3. SQLite DB & initial enrollment token
    let db_path = args.data_dir.join("homestead.db");
    let db = Database::open(&db_path)?;
    if let Ok(cleaned) = db.fail_all_running_jobs("server restarted before job completed") {
        if cleaned > 0 {
            info!(cleaned, "marked orphaned running jobs from previous run as failed");
        }
    }
    if let Some(new_enroll) = db.ensure_enrollment_token(args.enrollment_token.as_deref())? {
        info!(enrollment_token = %new_enroll, "created initial active enrollment token");
    }

    // 4. SSH keys & alerts
    let authorized_ssh_keys: Vec<String> = args
        .ssh_key
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let alerts = Arc::new(AlertManager::new(
        args.discord_webhook,
        args.alert_cooldown_secs,
    ));

    let state = AppState {
        db,
        data_dir: args.data_dir.clone(),
        admin_token,
        tls_cert_sha256: cert_bundle.sha256_fingerprint.clone(),
        tls_port: args.tls_port,
        http_bootstrap_port,
        public_server_urls: addresses.server_urls.clone(),
        public_download_base_url: addresses.download_base_url,
        windows_agent_path: args.agent_binary,
        bundled_agents_dir: args.bundled_agents_dir,
        authorized_ssh_keys,
        heartbeat_secs: args.heartbeat_secs,
        profile_poll_secs: args.profile_poll_secs,
        live: Arc::new(LiveRegistry::new()),
        alerts,
        mailer,
        releases: match args.check_for_updates {
            OnOff::On => Some(Arc::new(ReleaseCheck::new()?)),
            OnOff::Off => None,
        },
        auto_update_agents: args.auto_update_pcs == OnOff::On,
    };

    if let Err(e) = state.regenerate_ssh_config() {
        tracing::warn!(error = %e, "initial ssh_config generation failed");
    }

    let _poller = spawn_profile_poller(state.clone());
    let _queue = spawn_queue(state.clone());
    let _agent_updates = spawn_agent_updates(state.clone());
    let _release_check = state.releases.clone().map(spawn_release_check);
    let _weekly_checks = health_schedule.map(|s| spawn_weekly_checks(state.clone(), s));

    info!(
        tls_sha256 = %cert_bundle.sha256_fingerprint,
        tls_port = args.tls_port,
        http_bootstrap_port = ?http_bootstrap_port,
        public_server_urls = ?addresses.server_urls,
        profile_poll_secs = args.profile_poll_secs,
        health_schedule = %args.health_schedule,
        discord_alerts_enabled = state.alerts.is_enabled(),
        email_enabled = state.mailer.is_some(),
        db = %db_path.display(),
        "Homestead server initialized"
    );

    let tls_addr: SocketAddr = format!("{}:{}", args.bind, args.tls_port).parse()?;
    let tls_listener = TcpListener::bind(tls_addr).await?;
    let main_router = build_main_router(state.clone());

    if let Some(http_port) = http_bootstrap_port {
        let http_addr: SocketAddr = format!("{}:{}", args.bind, http_port).parse()?;
        let http_listener = TcpListener::bind(http_addr).await?;
        let bootstrap_router = build_bootstrap_router(state);
        tokio::try_join!(
            serve_tls(tls_listener, tls_cfg, main_router),
            serve_http(http_listener, bootstrap_router)
        )?;
    } else {
        serve_tls(tls_listener, tls_cfg, main_router).await?;
    }

    Ok(())
}
