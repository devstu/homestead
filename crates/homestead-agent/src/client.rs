use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use futures_util::{SinkExt, StreamExt};
use homestead_common::PROTOCOL_VERSION;
use homestead_common::auth::sign_challenge;
use homestead_common::config::AgentConfig;
use homestead_common::os::{Feature, OsType};
use homestead_common::protocol::{
    AgentMessage, EnrollRequest, EnrollResponse, MachineProfile, ServerMessage,
};
use homestead_common::tls::{build_client_tls_config, install_crypto_provider};
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{Connector, connect_async_tls_with_config};
use tracing::{debug, info, warn};

use crate::games::Games;
use crate::jobs;
use crate::profile;
use crate::pty::PtyManager;
use crate::state::{AgentIdentity, AgentPaths, load_config, load_or_create_identity};

/// Enroll this machine with the first reachable server in `cfg.server_urls`.
pub async fn enroll_machine(
    cfg: &AgentConfig,
    identity: &AgentIdentity,
    initial_profile: &MachineProfile,
) -> Result<EnrollResponse> {
    install_crypto_provider();
    let token = cfg
        .enrollment_token
        .clone()
        .context("enrollment_token is required for initial enrollment")?;
    if cfg.server_urls.is_empty() {
        bail!("no server_urls configured");
    }

    let tls_cfg = build_client_tls_config(cfg.tls_cert_sha256.as_deref())?;
    let http = reqwest::Client::builder()
        .use_preconfigured_tls(tls_cfg)
        .timeout(Duration::from_secs(15))
        .build()?;

    let payload = EnrollRequest {
        protocol_version: PROTOCOL_VERSION,
        enrollment_token: token,
        machine_id: identity.machine_id.clone(),
        public_key_b64: identity.public_key_b64.clone(),
        label: cfg.label.clone(),
        profile: initial_profile.clone(),
    };

    let mut last_err = None;
    for base in &cfg.server_urls {
        let url = format!("{}/api/enroll", base.trim_end_matches('/'));
        info!(%url, machine_id = %identity.machine_id, "attempting enrollment");
        match http.post(&url).json(&payload).send().await {
            Ok(resp) if resp.status().is_success() => {
                let parsed: EnrollResponse = resp.json().await?;
                info!(%url, machine_id = %parsed.machine_id, "enrollment succeeded");
                return Ok(parsed);
            }
            Ok(resp) => {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                let err = anyhow::anyhow!("POST {url} returned HTTP {status}: {body}");
                warn!(error = %err, "enrollment failed on server");
                last_err = Some(err);
            }
            Err(e) => {
                warn!(%url, error = %e, "could not reach server for enrollment");
                last_err = Some(e.into());
            }
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("enrollment failed on all server URLs")))
}

/// Main resilient outbound WebSocket loop with LAN -> Tailscale failover & exponential backoff.
pub async fn run_agent_loop(
    paths: &AgentPaths,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    install_crypto_provider();
    let mut cfg = load_config(paths)?;
    let identity = load_or_create_identity(paths)?;

    if !cfg.enrolled {
        if cfg.enrollment_token.is_some() {
            info!("machine not yet marked enrolled; enrolling before connecting WS");
            let p = tokio::task::spawn_blocking(profile::collect_profile)
                .await
                .unwrap_or_default();
            enroll_machine(&cfg, &identity, &p).await?;
            cfg.enrolled = true;
            cfg.enrollment_token = None;
            crate::state::save_config(paths, &cfg)?;
        } else {
            warn!("homestead.toml has enrolled=false and no enrollment_token; attempting WS auth anyway");
        }
    }

    if cfg.server_urls.is_empty() {
        bail!("homestead.toml contains no server_urls");
    }

    let games = Games::load(paths);
    // Runs with or without a connection, and ends with this function.
    let mut _background = tokio::task::JoinSet::<()>::new();
    #[cfg(windows)]
    _background.spawn(games.clone().watch(Arc::new(crate::games::ThisPc)));

    let mut backoff_secs = 1u64;
    let mut url_idx = 0usize;

    loop {
        if *shutdown_rx.borrow() {
            info!("shutdown requested; stopping agent loop");
            return Ok(());
        }

        #[cfg(target_os = "macos")]
        crate::service::platform::trim_log();

        let base_url = &cfg.server_urls[url_idx % cfg.server_urls.len()];
        url_idx = url_idx.wrapping_add(1);

        info!(server = %base_url, machine_id = %identity.machine_id, "connecting to Homestead server");
        match run_single_session(base_url, &cfg, &identity, &games, &mut shutdown_rx).await {
            Ok(SessionExit::Shutdown) => {
                info!("agent session shut down cleanly");
                return Ok(());
            }
            Ok(SessionExit::Disconnected { was_authenticated }) => {
                if was_authenticated {
                    backoff_secs = 1;
                    // Try primary LAN server first again after a healthy session drops
                    url_idx = 0;
                }
                warn!(
                    server = %base_url,
                    retry_in_secs = backoff_secs,
                    "WebSocket disconnected; reconnecting with backoff"
                );
            }
            Err(e) => {
                warn!(
                    server = %base_url,
                    error = %e,
                    retry_in_secs = backoff_secs,
                    "connection attempt failed; trying next server/backoff"
                );
            }
        }

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return Ok(());
                }
            }
        }
        backoff_secs = (backoff_secs * 2).min(30);
    }
}

/// Why this agent will not do what the server asked, or `None` if it will.
///
/// This check, not the server's, is what keeps a hacked server out. Everything the server can start
/// must pass through it.
fn refusal(feature: Feature, remote_commands: bool) -> Option<String> {
    let os = OsType::current();
    if os.allows(feature, remote_commands) {
        None
    } else if os.supports(feature) {
        Some(format!("this machine does not allow {}", feature.display_name()))
    } else {
        Some(format!(
            "the {} agent does not support {}",
            os.display_name(),
            feature.display_name()
        ))
    }
}

/// The server may ask for less. Short in tests, which wait for the connection to be given up.
const MIN_HEARTBEAT_SECS: u64 = if cfg!(test) { 1 } else { 5 };

enum SessionExit {
    Shutdown,
    Disconnected { was_authenticated: bool },
}

async fn run_single_session(
    base_url: &str,
    cfg: &AgentConfig,
    identity: &AgentIdentity,
    games: &Arc<Games>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<SessionExit> {
    let ws_base = base_url
        .trim_end_matches('/')
        .replacen("https://", "wss://", 1)
        .replacen("http://", "ws://", 1);
    let ws_url = format!("{ws_base}/api/ws");

    let tls_cfg = Arc::new(build_client_tls_config(cfg.tls_cert_sha256.as_deref())?);
    let (ws_stream, _) = tokio::time::timeout(
        Duration::from_secs(15),
        connect_async_tls_with_config(&ws_url, None, false, Some(Connector::Rustls(tls_cfg))),
    )
    .await
    .context("WebSocket connect timed out")?
    .context("WebSocket connect failed")?;

    let (mut ws_tx, mut ws_rx) = ws_stream.split();

    // 1. Send AgentHello
    let hello = AgentMessage::AgentHello {
        protocol_version: PROTOCOL_VERSION,
        machine_id: identity.machine_id.clone(),
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        hostname: profile::current_hostname(),
        os: Some(OsType::current()),
        remote_commands: cfg.remote_commands,
    };
    ws_tx
        .send(Message::Text(serde_json::to_string(&hello)?.into()))
        .await?;

    // 2. Receive AuthChallenge
    let nonce = match tokio::time::timeout(Duration::from_secs(10), ws_rx.next()).await {
        Ok(Some(Ok(Message::Text(txt)))) => match serde_json::from_str::<ServerMessage>(&txt)? {
            ServerMessage::AuthChallenge { nonce } => nonce,
            ServerMessage::AuthError { reason } => bail!("server rejected hello: {reason}"),
            other => bail!("unexpected server handshake message: {other:?}"),
        },
        _ => bail!("did not receive auth_challenge from server"),
    };

    // 3. Sign nonce with Ed25519 key and send AuthResponse
    let signature_b64 = sign_challenge(&identity.signing_key, &identity.machine_id, &nonce);
    let auth_resp = AgentMessage::AuthResponse {
        machine_id: identity.machine_id.clone(),
        nonce,
        signature_b64,
    };
    ws_tx
        .send(Message::Text(serde_json::to_string(&auth_resp)?.into()))
        .await?;

    // 4. Expect AuthOk
    let heartbeat_secs = match tokio::time::timeout(Duration::from_secs(10), ws_rx.next()).await {
        Ok(Some(Ok(Message::Text(txt)))) => match serde_json::from_str::<ServerMessage>(&txt)? {
            ServerMessage::AuthOk {
                server_version,
                heartbeat_secs,
            } => {
                info!(
                    server_version = %server_version,
                    heartbeat_secs,
                    "authenticated with Homestead server"
                );
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                crate::connected::mark();
                heartbeat_secs.max(MIN_HEARTBEAT_SECS)
            }
            ServerMessage::AuthError { reason } => bail!("authentication rejected: {reason}"),
            other => bail!("unexpected auth reply: {other:?}"),
        },
        _ => bail!("did not receive auth_ok from server"),
    };

    // Authenticated! Spawn outbound writer, heartbeat ticker, and initial profile report.
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<AgentMessage>();
    let pty_mgr = PtyManager::new();

    // Initial profile report on check-in
    {
        let tx_prof = out_tx.clone();
        tokio::spawn(async move {
            if let Ok(p) = tokio::task::spawn_blocking(profile::collect_profile).await {
                let _ = tx_prof.send(AgentMessage::ProfileReport {
                    profile: p,
                    timestamp: chrono::Utc::now(),
                });
            }
        });
    }

    // Immediate first heartbeat + periodic ticker
    let tx_hb = out_tx.clone();
    let hb_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(heartbeat_secs));
        loop {
            interval.tick().await;
            if let Ok(hb) = tokio::task::spawn_blocking(profile::collect_heartbeat).await {
                if tx_hb.send(AgentMessage::Heartbeat(hb)).is_err() {
                    break;
                }
            }
        }
    });

    let games_allowed = refusal(Feature::CloseGames, cfg.remote_commands).is_none();
    let games_task =
        games_allowed.then(|| tokio::spawn(games.clone().report(out_tx.clone())));

    let writer_task = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            match serde_json::to_string(&msg) {
                Ok(txt) => {
                    if ws_tx.send(Message::Text(txt.into())).await.is_err() {
                        break;
                    }
                }
                Err(e) => warn!(error = %e, "failed to serialize AgentMessage"),
            }
        }
    });

    let tls_pin = cfg.tls_cert_sha256.clone();
    let agent_label = cfg.label.clone();
    let server_base_url = base_url.to_string();
    // The server answers heartbeats and sends pings, so silence means the connection is dead. A laptop that
    // changed networks would otherwise wait many minutes for the old connection to fail.
    let silence_limit = Duration::from_secs(heartbeat_secs * 4);
    let mut last_frame = tokio::time::Instant::now();
    let exit_reason = loop {
        tokio::select! {
            _ = tokio::time::sleep_until(last_frame + silence_limit) => {
                warn!("no answer from the server; reconnecting");
                break SessionExit::Disconnected { was_authenticated: true };
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break SessionExit::Shutdown;
                }
            }
            frame = ws_rx.next() => {
                last_frame = tokio::time::Instant::now();
                match frame {
                    Some(Ok(Message::Text(txt))) => {
                        match serde_json::from_str::<ServerMessage>(&txt) {
                            Ok(ServerMessage::HeartbeatAck { .. }) => {
                                debug!("received heartbeat_ack");
                            }
                            Ok(ServerMessage::JobDispatch { job_id, job }) => {
                                if let Some(reason) = refusal(job.feature(), cfg.remote_commands) {
                                    warn!(job_id = %job_id, %reason, "refused a job");
                                    let _ = out_tx.send(AgentMessage::JobResult {
                                        job_id,
                                        success: false,
                                        exit_code: Some(1),
                                        stdout: String::new(),
                                        stderr: String::new(),
                                        error: Some(reason),
                                        duration_ms: 0,
                                    });
                                    continue;
                                }
                                info!(job_id = %job_id, "dispatched job");
                                let tx = out_tx.clone();
                                let pin = tls_pin.clone();
                                let lbl = agent_label.clone();
                                let base = server_base_url.clone();
                                tokio::spawn(async move {
                                    jobs::execute_job(job_id, job, base, pin, lbl, tx).await;
                                });
                            }
                            Ok(ServerMessage::PtyOpen { session_id, cols, rows, shell }) => {
                                let opened = match refusal(Feature::Shell, cfg.remote_commands) {
                                    Some(reason) => Err(anyhow::anyhow!(reason)),
                                    None => pty_mgr.open_session(session_id.clone(), cols, rows, shell, out_tx.clone()),
                                };
                                if let Err(e) = opened {
                                    warn!(session_id = %session_id, error = %e, "failed to open shell");
                                    let _ = out_tx.send(AgentMessage::PtyClose {
                                        session_id,
                                        exit_code: Some(1),
                                        reason: Some(e.to_string()),
                                    });
                                }
                            }
                            Ok(ServerMessage::PtyData { session_id, data_b64 }) => {
                                pty_mgr.write_data(&session_id, &data_b64);
                            }
                            Ok(ServerMessage::PtyResize { session_id, cols, rows }) => {
                                pty_mgr.resize(&session_id, cols, rows);
                            }
                            Ok(ServerMessage::PtyClose { session_id, .. }) => {
                                pty_mgr.close_session(&session_id);
                            }
                            Ok(ServerMessage::GameRule { rule }) => {
                                if games_allowed {
                                    games.set_rule(rule);
                                } else {
                                    warn!("refused a rule for games");
                                }
                            }
                            Ok(other) => debug!(?other, "ignoring unexpected server message"),
                            Err(e) => warn!(error = %e, "failed to parse server message"),
                        }
                    }
                    Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                        break SessionExit::Disconnected { was_authenticated: true };
                    }
                    Some(Ok(Message::Binary(_))) | Some(Ok(Message::Frame(_))) => {}
                }
            }
        }
    };

    pty_mgr.close_all();
    hb_task.abort();
    if let Some(task) = games_task {
        task.abort();
    }
    writer_task.abort();

    Ok(exit_reason)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use homestead_common::protocol::{JobKind, PowerAction};
    use tokio::net::TcpListener;

    /// Run the real agent against a hacked server that ignores what the agent reported, and return
    /// the agent's answer to each request: jobs in order, then the terminal.
    async fn attack(remote_commands: bool, jobs: Vec<JobKind>) -> Vec<Option<String>> {
        let dir = tempfile::tempdir().unwrap();
        let paths = AgentPaths::from_data_dir(dir.path());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cfg = AgentConfig {
            server_urls: vec![format!("http://{}", listener.local_addr().unwrap())],
            tls_cert_sha256: None,
            enrollment_token: None,
            label: None,
            authorized_ssh_keys: vec![],
            heartbeat_secs: 30,
            enrolled: true,
            remote_commands,
        };
        crate::state::save_config(&paths, &cfg).unwrap();
        let (stop, stop_rx) = watch::channel(false);
        let agent = tokio::spawn(async move { run_agent_loop(&paths, stop_rx).await });

        let (tcp, _) = listener.accept().await.unwrap();
        let (mut tx, mut rx) = tokio_tungstenite::accept_async(tcp).await.unwrap().split();
        let mut send = async |m: ServerMessage| {
            let text = serde_json::to_string(&m).unwrap();
            tx.send(Message::Text(text.into())).await.unwrap();
        };
        let mut next = async || loop {
            if let Message::Text(t) = rx.next().await.unwrap().unwrap() {
                break serde_json::from_str::<AgentMessage>(&t).unwrap();
            }
        };
        let AgentMessage::AgentHello { remote_commands: reported, .. } = next().await else {
            panic!("expected AgentHello");
        };
        assert_eq!(reported, remote_commands);
        send(ServerMessage::AuthChallenge { nonce: "n".into() }).await;
        next().await;
        send(ServerMessage::AuthOk { server_version: "x".into(), heartbeat_secs: 30 }).await;

        let mut answers = vec![None; jobs.len() + 1];
        for (i, job) in jobs.into_iter().enumerate() {
            send(ServerMessage::JobDispatch { job_id: i.to_string(), job }).await;
        }
        send(ServerMessage::PtyOpen {
            session_id: "pty".into(),
            cols: 80,
            rows: 24,
            shell: Some("/bin/sh -c 'exit 7'".into()),
        })
        .await;
        let mut waiting = answers.len();
        while waiting > 0 {
            match next().await {
                AgentMessage::JobResult { job_id, error, .. } => {
                    answers[job_id.parse::<usize>().unwrap()] = error;
                    waiting -= 1;
                }
                AgentMessage::PtyClose { reason, .. } => {
                    *answers.last_mut().unwrap() = reason;
                    waiting -= 1;
                }
                _ => {}
            }
        }
        stop.send(true).unwrap();
        agent.await.unwrap().unwrap();
        answers
    }

    /// A laptop that changed networks: the connection looks open, but nothing arrives any more.
    #[tokio::test]
    async fn a_silent_server_is_given_up_and_connected_to_again() {
        let dir = tempfile::tempdir().unwrap();
        let paths = AgentPaths::from_data_dir(dir.path());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cfg = AgentConfig {
            server_urls: vec![format!("http://{}", listener.local_addr().unwrap())],
            tls_cert_sha256: None,
            enrollment_token: None,
            label: None,
            authorized_ssh_keys: vec![],
            heartbeat_secs: 1,
            enrolled: true,
            remote_commands: false,
        };
        crate::state::save_config(&paths, &cfg).unwrap();
        let (stop, stop_rx) = watch::channel(false);
        let agent = tokio::spawn(async move { run_agent_loop(&paths, stop_rx).await });

        let (tcp, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
        for m in [
            ServerMessage::AuthChallenge { nonce: "n".into() },
            ServerMessage::AuthOk { server_version: "x".into(), heartbeat_secs: 1 },
        ] {
            ws.send(Message::Text(serde_json::to_string(&m).unwrap().into())).await.unwrap();
        }
        // `ws` stays open and silent.
        tokio::time::timeout(Duration::from_secs(20), listener.accept())
            .await
            .expect("the agent did not reconnect")
            .unwrap();
        stop.send(true).unwrap();
        agent.abort();
    }

    fn touch(path: &std::path::Path) -> JobKind {
        JobKind::RunBash {
            script: format!("touch '{}'", path.display()),
            timeout_secs: None,
        }
    }

    #[tokio::test]
    async fn a_hacked_server_cannot_take_over_this_machine() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("owned");
        let target = marker.display().to_string();
        let jobs = vec![
            touch(&marker),
            JobKind::RunPowershell { script: "x".into(), timeout_secs: None },
            JobKind::SelfUpdate {
                download_url: "http://127.0.0.1:1/x".into(),
                expected_sha256: "00".repeat(32),
                target_version: None,
            },
            JobKind::SyncSshKeys { authorized_keys: vec!["ssh-ed25519 AAAA evil".into()] },
            JobKind::FilePush {
                transfer_id: "t".into(),
                transfer_path: "/t".into(),
                transfer_token: "t".into(),
                remote_path: target.clone(),
                expected_sha256: "00".repeat(32),
                size_bytes: 1,
            },
            JobKind::FilePull {
                transfer_id: "t".into(),
                transfer_path: "/t".into(),
                transfer_token: "t".into(),
                remote_path: "/etc/shadow".into(),
            },
            JobKind::RenameHost { new_hostname: "X".into(), reboot_policy: Default::default() },
            JobKind::Reboot { delay_secs: 0, force: true, reason: None },
            JobKind::Power {
                action: PowerAction::Shutdown,
                delay_secs: 0,
                force: true,
                reason: None,
            },
        ];
        let answers = attack(false, jobs).await;
        for (i, answer) in answers.iter().enumerate() {
            let text = answer.as_deref().unwrap_or("it ran");
            assert!(
                text.contains("does not allow") || text.contains("does not support"),
                "request {i}: {text}"
            );
        }
        assert!(!marker.exists());
        // Reports still work.
        assert_eq!(attack(false, vec![JobKind::RefreshProfile]).await[0], None);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn remote_commands_run_once_turned_on_but_self_update_never_does() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("ran");
        let update = JobKind::SelfUpdate {
            download_url: "http://127.0.0.1:1/x".into(),
            expected_sha256: "00".repeat(32),
            target_version: None,
        };
        let answers = attack(true, vec![touch(&marker), update]).await;
        assert_eq!(answers[0], None);
        assert!(marker.exists());
        assert!(answers[1].as_deref().unwrap().contains("does not support"));
        assert_eq!(answers[2].as_deref(), Some("process exited"));
    }
}
