use std::convert::Infallible;
use std::io::{Cursor, Write};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequest, Path as AxumPath, Query, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use futures_util::future::join_all;
use futures_util::{SinkExt, StreamExt};
use homestead_common::auth::{
    constant_time_eq, generate_nonce_b64, generate_secret_token, sha256_hex, verify_challenge,
    verifying_key_from_b64, verifying_key_to_b64,
};
use homestead_common::config::AgentConfig;
use homestead_common::hostname::validate_windows_hostname;
use homestead_common::os::{Feature, OsType, normalize_group};
use homestead_common::protocol::{
    AdminPtyMessage, AgentMessage, AlertTestRequest, AlertTestResponse, AlertsStatusResponse,
    DeleteMachineResponse, EnrollRequest, EnrollResponse, ExecRequest, FileTransferResponse,
    FleetJobResponse, FleetMachineJobResult, GroupUpdateRequest, IdentifyRequest, JobKind,
    JobRunRecord,
    JobStreamEvent, LabelUpdateRequest, MachineDetail, MachineSummary, PowerAction, PowerRequest,
    ProfileHistoryEntry, RebootRequest, RenameRequest, RenameResponse, SelfUpdateRequest,
    ServerInfoResponse, ServerMessage, SyncSshKeysRequest, TokenCreateRequest, TokenInfo,
    TokenRotateResponse, WakeRequest, WakeResponse, WindowsUpdateAction, WindowsUpdateRequest,
    WingetAction, WingetRequest,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};
use uuid::Uuid;
use zip::write::SimpleFileOptions;

use crate::addresses::lan_host;
use crate::db::{AmbiguousName, Known, MachineRow, populate_hardware_summary};
use crate::pending;
use crate::queue;
use crate::state::{AppState, JobOutcome, TransferDirection, TransferTicket};
use crate::wol;

const MAX_TRANSFER_BODY_BYTES: usize = 256 * 1024 * 1024;
const TRANSFER_TICKET_TTL_SECS: u64 = 1800;

const INSTALL_PS1_TEMPLATE: &str = include_str!("../../../installer/install.ps1");
const INSTALL_SH_TEMPLATE: &str = include_str!("../../../installer/install.sh");
const INSTALL_CMD_TEMPLATE: &str = include_str!("../../../installer/install.cmd");
const DASHBOARD_HTML: &str = include_str!("dashboard.html");
const INSTALL_GUIDE_HTML: &str = include_str!("install_guide.html");

/// Build the full HTTPS/WSS router (dashboard, install guide, enrollment, agent WS, downloads, admin API).
pub fn build_main_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(serve_dashboard))
        .route("/dashboard", get(serve_dashboard))
        .route("/install", get(serve_install_guide))
        .route("/setup", get(serve_install_guide))
        .route("/health", get(health))
        .route("/api/enroll", post(enroll))
        .route("/api/ws", get(agent_ws_upgrade))
        .route("/install.ps1", get(serve_install_ps1))
        .route("/install.sh", get(serve_install_sh))
        .route("/downloads/homestead-setup.zip", get(serve_setup_zip))
        .route("/downloads/{file}", get(serve_agent_download))
        .route("/api/admin/info", get(admin_info))
        .route("/api/admin/ssh-config", get(admin_ssh_config))
        .route("/api/admin/jobs", get(admin_list_jobs))
        .route("/api/admin/jobs/{job_id}", get(admin_get_job))
        .route("/api/admin/jobs/{job_id}/stream", get(admin_job_stream))
        .route("/api/admin/machines", get(admin_list_machines))
        .route(
            "/api/admin/machines/{target}",
            get(admin_machine_detail).delete(admin_delete_machine),
        )
        .route(
            "/api/admin/machines/{target}/profiles",
            get(admin_profile_history),
        )
        .route("/api/admin/machines/{target}/label", patch(admin_update_label))
        .route("/api/admin/machines/{target}/group", patch(admin_update_group))
        .route("/api/admin/machines/{target}/exec", post(admin_exec))
        .route("/api/admin/machines/{target}/updates", post(admin_os_update))
        .route("/api/admin/machines/{target}/winget", post(admin_winget))
        .route("/api/admin/machines/{target}/update", post(admin_update))
        .route(
            "/api/admin/machines/{target}/profile",
            post(admin_refresh_profile),
        )
        .route("/api/admin/machines/{target}/identify", post(admin_identify))
        .route("/api/admin/machines/{target}/rename", post(admin_rename))
        .route(
            "/api/admin/machines/{target}/sync-ssh-keys",
            post(admin_sync_ssh_keys),
        )
        .route("/api/admin/machines/{target}/reboot", post(admin_reboot))
        .route("/api/admin/machines/{target}/power", post(admin_power))
        .route("/api/admin/machines/{target}/wake", post(admin_wake))
        .route(
            "/api/admin/machines/{target}/files/push",
            post(admin_file_push).layer(DefaultBodyLimit::max(MAX_TRANSFER_BODY_BYTES)),
        )
        .route(
            "/api/admin/machines/{target}/files/pull",
            get(admin_file_pull),
        )
        .route(
            "/api/transfers/{transfer_id}",
            get(transfer_download)
                .put(transfer_upload)
                .layer(DefaultBodyLimit::max(MAX_TRANSFER_BODY_BYTES)),
        )
        .route(
            "/api/admin/machines/{target}/shell",
            get(admin_shell_upgrade),
        )
        .route("/api/admin/fleet/exec", post(admin_fleet_exec))
        .route("/api/admin/fleet/updates", post(admin_fleet_os_update))
        .route("/api/admin/fleet/winget", post(admin_fleet_winget))
        .route("/api/admin/fleet/profile", post(admin_fleet_profile))
        .route("/api/admin/fleet/update", post(admin_fleet_update))
        .route(
            "/api/admin/fleet/sync-ssh-keys",
            post(admin_fleet_sync_ssh_keys),
        )
        .route("/api/admin/alerts/status", get(admin_alerts_status))
        .route("/api/admin/alerts/test", post(admin_alerts_test))
        .route(
            "/api/admin/tokens",
            get(admin_list_tokens).post(admin_create_token),
        )
        .route("/api/admin/tokens/rotate", post(admin_rotate_tokens))
        .route("/api/admin/tokens/{id}", delete(admin_revoke_token))
        .merge(crate::health::routes())
        .merge(crate::queue::routes())
        .merge(crate::pending::routes())
        .merge(crate::auto_update::routes())
        .merge(crate::games::routes())
        .with_state(state)
}

/// Build the optional plain-HTTP LAN bootstrap router (port 8744): serves install guide, installer & downloads.
pub fn build_bootstrap_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(serve_bootstrap_landing))
        .route("/install", get(serve_bootstrap_landing))
        .route("/setup", get(serve_bootstrap_landing))
        .route("/health", get(health))
        .route("/install.ps1", get(serve_install_ps1))
        .route("/install.sh", get(serve_install_sh))
        .route("/downloads/homestead-setup.zip", get(serve_setup_zip))
        .route("/downloads/{file}", get(serve_agent_download))
        .with_state(state)
}

async fn serve_dashboard() -> impl IntoResponse {
    Html(DASHBOARD_HTML)
}

fn render_install_guide(state: &AppState, dashboard_url: &str) -> String {
    let primary_base = state
        .public_download_base_url
        .clone()
        .or_else(|| state.public_server_urls.first().cloned())
        .unwrap_or_else(|| format!("https://127.0.0.1:{}", state.tls_port));
    let primary_clean = primary_base.trim_end_matches('/');

    // Derive a direct LAN IP fallback base (e.g. http://192.168.1.10:8744) in case a PC uses custom DNS
    let fallback_base = if let Some(http_port) = state.http_bootstrap_port {
        let lan_host = lan_host(&state.public_server_urls).unwrap_or_else(|| "127.0.0.1".to_string());
        format!("http://{lan_host}:{http_port}")
    } else {
        state
            .public_server_urls
            .first()
            .cloned()
            .unwrap_or_else(|| primary_clean.to_string())
            .trim_end_matches('/')
            .to_string()
    };

    let sha_note = load_agent_binary(state, OsType::Windows)
        .map(|(_, h)| format!("&middot; Agent SHA-256: <code>{}...</code>", &h[..12.min(h.len())]))
        .unwrap_or_default();

    INSTALL_GUIDE_HTML
        .replace("__HOMESTEAD_PRIMARY_BASE__", primary_clean)
        .replace("__HOMESTEAD_FALLBACK_BASE__", &fallback_base)
        .replace("__HOMESTEAD_DASHBOARD_URL__", dashboard_url)
        .replace("__HOMESTEAD_VERSION__", env!("CARGO_PKG_VERSION"))
        .replace("__HOMESTEAD_AGENT_SHA_NOTE__", &sha_note)
}

async fn serve_install_guide(State(state): State<AppState>) -> impl IntoResponse {
    Html(render_install_guide(&state, "/dashboard"))
}

async fn serve_bootstrap_landing(State(state): State<AppState>) -> impl IntoResponse {
    let dash_base = state
        .public_download_base_url
        .as_deref()
        .filter(|u| u.starts_with("https://"))
        .or_else(|| state.public_server_urls.first().map(|s| s.as_str()))
        .unwrap_or("https://127.0.0.1:8743");
    let dashboard_url = format!("{}/dashboard", dash_base.trim_end_matches('/'));
    Html(render_install_guide(&state, &dashboard_url))
}

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

pub(crate) fn check_admin_auth(headers: &HeaderMap, state: &AppState) -> Result<(), (StatusCode, String)> {
    let auth_hdr = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, "missing Authorization header".into()))?;
    let token = auth_hdr
        .strip_prefix("Bearer ")
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, "expected Bearer token".into()))?;
    if !constant_time_eq(token.as_bytes(), state.admin_token.as_bytes()) {
        return Err((StatusCode::UNAUTHORIZED, "invalid admin token".into()));
    }
    Ok(())
}

pub(crate) fn find_target(state: &AppState, target: &str) -> Result<MachineRow, (StatusCode, String)> {
    match state.db.find_machine(target) {
        Ok(Some(row)) => Ok(row),
        Ok(None) => Err((StatusCode::NOT_FOUND, format!("machine '{target}' not found"))),
        Err(e) if e.is::<AmbiguousName>() => Err((StatusCode::CONFLICT, e.to_string())),
        Err(e) => Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
    }
}

/// Accept EITHER `Authorization: Bearer <token>` header OR `?token=<token>` query parameter
/// (required for browser EventSource / WebSocket connections that cannot send custom headers).
fn check_admin_auth_or_query(
    headers: &HeaderMap,
    query_token: Option<&str>,
    state: &AppState,
) -> Result<(), (StatusCode, String)> {
    if let Some(auth_hdr) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        let token = auth_hdr
            .strip_prefix("Bearer ")
            .ok_or_else(|| (StatusCode::UNAUTHORIZED, "expected Bearer token".into()))?;
        if !constant_time_eq(token.as_bytes(), state.admin_token.as_bytes()) {
            return Err((StatusCode::UNAUTHORIZED, "invalid admin token".into()));
        }
        return Ok(());
    }
    if let Some(tok) = query_token.map(str::trim).filter(|s| !s.is_empty()) {
        if constant_time_eq(tok.as_bytes(), state.admin_token.as_bytes()) {
            return Ok(());
        }
        return Err((StatusCode::UNAUTHORIZED, "invalid admin token".into()));
    }
    Err((
        StatusCode::UNAUTHORIZED,
        "missing Authorization header or token query parameter".into(),
    ))
}

/// Replace control characters in what a machine says about itself. Its text ends up in terminals and files.
fn clean<T: Serialize + DeserializeOwned>(report: T) -> serde_json::Result<T> {
    fn walk(value: &mut serde_json::Value) {
        match value {
            serde_json::Value::String(s) => *s = s.replace(char::is_control, " "),
            serde_json::Value::Array(items) => items.iter_mut().for_each(walk),
            serde_json::Value::Object(fields) => fields.values_mut().for_each(walk),
            _ => {}
        }
    }
    let mut value = serde_json::to_value(report)?;
    walk(&mut value);
    serde_json::from_value(value)
}

fn parse_agent_message(text: &str) -> serde_json::Result<AgentMessage> {
    match serde_json::from_str(text)? {
        report @ (AgentMessage::AgentHello { .. }
        | AgentMessage::Heartbeat(_)
        | AgentMessage::ProfileReport { .. }
        | AgentMessage::Games { .. }) => clean(report),
        other => Ok(other),
    }
}

// --- Enrollment ---

async fn enroll(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(req): Json<EnrollRequest>,
) -> Result<Json<EnrollResponse>, (StatusCode, String)> {
    let req = clean(req).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let id = &req.machine_id;
    if id.is_empty() || id.len() > 64 || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err((StatusCode::BAD_REQUEST, "invalid machine_id".into()));
    }
    let valid_token = state
        .db
        .validate_enrollment_token(&req.enrollment_token)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if !valid_token {
        warn!(machine_id = %req.machine_id, "enrollment rejected: invalid or revoked token");
        return Err((
            StatusCode::UNAUTHORIZED,
            "invalid or revoked enrollment token".into(),
        ));
    }

    let public_key = verifying_key_from_b64(&req.public_key_b64)
        .map(|key| verifying_key_to_b64(&key))
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid public key: {e}")))?;

    let known = state
        .db
        .refresh_enrolled_machine(id, &public_key, req.label.as_deref(), &req.profile)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let (enrolled_at, pending) = match known {
        Known::Approved(at) => (at, false),
        Known::New => (pending::ask(&state, &req, &public_key, peer.ip())?, true),
        Known::OtherKey => {
            warn!(machine_id = %req.machine_id, "enrollment rejected: already enrolled with another key");
            return Err((
                StatusCode::CONFLICT,
                "this machine is already enrolled with a different key. If you reinstalled the agent, remove the machine in the dashboard, then run the installer again".into(),
            ));
        }
    };

    if !pending {
        info!(
            machine_id = %req.machine_id,
            hostname = %req.profile.hostname,
            label = ?req.label,
            "enrolled machine again"
        );
        if let Err(e) = state.regenerate_ssh_config() {
            warn!(error = %e, "failed to regenerate ssh_config after enrollment");
        }
    }

    Ok(Json(EnrollResponse {
        machine_id: req.machine_id,
        enrolled_at,
        server_version: env!("CARGO_PKG_VERSION").to_string(),
        message: if pending { "waiting for approval" } else { "enrolled" }.to_string(),
        pending,
    }))
}

// --- Agent WebSocket with Ed25519 challenge-response ---

async fn agent_ws_upgrade(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_agent_socket(socket, state))
}

async fn handle_agent_socket(socket: WebSocket, state: AppState) {
    let (mut ws_tx, mut ws_rx) = socket.split();

    // Step 1: Expect AgentHello within 10 seconds
    let hello = match tokio::time::timeout(Duration::from_secs(10), ws_rx.next()).await {
        Ok(Some(Ok(Message::Text(txt)))) => match parse_agent_message(&txt) {
            Ok(AgentMessage::AgentHello {
                protocol_version,
                machine_id,
                agent_version,
                hostname,
                os,
                remote_commands,
            }) => (
                protocol_version,
                machine_id,
                agent_version,
                hostname,
                os,
                remote_commands,
            ),
            Ok(_) => {
                let _ = send_ws_json(
                    &mut ws_tx,
                    &ServerMessage::AuthError {
                        reason: "expected agent_hello as first message".into(),
                    },
                )
                .await;
                return;
            }
            Err(e) => {
                let _ = send_ws_json(
                    &mut ws_tx,
                    &ServerMessage::AuthError {
                        reason: format!("malformed agent_hello: {e}"),
                    },
                )
                .await;
                return;
            }
        },
        _ => return,
    };

    let (_protocol_version, machine_id, agent_version, hostname, os, remote_commands) = hello;

    // Step 2: Lookup registered Ed25519 pubkey
    let pubkey_b64 = match state.db.get_machine_pubkey(&machine_id) {
        Ok(Some(pk)) => pk,
        Ok(None) => {
            // Waiting machines try every 30 seconds, so this is no warning.
            debug!(machine_id = %machine_id, "WS auth rejected: machine is not approved");
            let _ = send_ws_json(
                &mut ws_tx,
                &ServerMessage::AuthError {
                    reason: "not approved in Homestead yet, or removed from it".into(),
                },
            )
            .await;
            return;
        }
        Err(e) => {
            warn!(error = %e, "DB error looking up machine pubkey");
            return;
        }
    };

    // Step 3: Send random challenge nonce
    let nonce = generate_nonce_b64();
    if send_ws_json(
        &mut ws_tx,
        &ServerMessage::AuthChallenge {
            nonce: nonce.clone(),
        },
    )
    .await
    .is_err()
    {
        return;
    }

    // Step 4: Verify AuthResponse
    let auth_ok = match tokio::time::timeout(Duration::from_secs(10), ws_rx.next()).await {
        Ok(Some(Ok(Message::Text(txt)))) => match parse_agent_message(&txt) {
            Ok(AgentMessage::AuthResponse {
                machine_id: resp_mid,
                nonce: resp_nonce,
                signature_b64,
            }) => {
                resp_mid == machine_id
                    && resp_nonce == nonce
                    && verify_challenge(&pubkey_b64, &machine_id, &nonce, &signature_b64).is_ok()
            }
            _ => false,
        },
        _ => false,
    };

    if !auth_ok {
        warn!(machine_id = %machine_id, "WS auth failed: invalid Ed25519 challenge signature");
        let _ = send_ws_json(
            &mut ws_tx,
            &ServerMessage::AuthError {
                reason: "signature verification failed".into(),
            },
        )
        .await;
        return;
    }

    // Step 5: Send AuthOk and register live session
    if send_ws_json(
        &mut ws_tx,
        &ServerMessage::AuthOk {
            server_version: env!("CARGO_PKG_VERSION").to_string(),
            heartbeat_secs: state.heartbeat_secs,
        },
    )
    .await
    .is_err()
    {
        return;
    }

    // Must succeed before the agent is registered: the stored OS decides which jobs it may get.
    if let Err(e) = state
        .db
        .record_connection(&machine_id, &hostname, &agent_version, os, remote_commands)
    {
        warn!(machine_id = %machine_id, error = %e, "failed to record agent connection; dropping it");
        return;
    }

    let was_online = state.live.is_online(&machine_id);
    let initial_label = state
        .db
        .find_machine(&machine_id)
        .ok()
        .flatten()
        .and_then(|r| r.summary.label);
    let mut current_hostname = hostname.clone();

    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<ServerMessage>();
    let generation = state.live.register_agent(&machine_id, out_tx);
    info!(machine_id = %machine_id, hostname = %hostname, "agent connected and authenticated");
    if !was_online {
        state
            .alerts
            .notify_online(&machine_id, &hostname, initial_label.as_deref());
    }
    queue::deliver(&state, &machine_id);
    crate::games::send_rule(&state, &machine_id);

    let (disconnect_tx, mut disconnect_rx) = tokio::sync::oneshot::channel::<()>();
    // Ping the agent too. Collecting a heartbeat can take minutes on a busy PC, but the agent still
    // answers pings, so only a PC that is asleep or gone goes silent.
    let ping_every = Duration::from_secs(state.heartbeat_secs.max(1));
    let send_task = tokio::spawn(async move {
        let mut ping = tokio::time::interval_at(tokio::time::Instant::now() + ping_every, ping_every);
        loop {
            let sent = tokio::select! {
                msg = out_rx.recv() => match msg {
                    Some(msg) => send_ws_json(&mut ws_tx, &msg).await,
                    None => break,
                },
                _ = ping.tick() => ws_tx
                    .send(Message::Ping(Default::default()))
                    .await
                    .map_err(|_| ()),
            };
            if sent.is_err() {
                break;
            }
        }
        let _ = ws_tx.send(Message::Close(None)).await;
        let _ = disconnect_tx.send(());
    });

    // Step 6: Receive messages from agent. Any frame, including a pong, shows it is alive.
    // (marks half-open sockets from sleeping/disconnected PCs offline after 3x heartbeat_secs).
    let idle_timeout = Duration::from_secs(state.heartbeat_secs.saturating_mul(3).max(3));
    let mut timed_out = false;
    loop {
        let frame = tokio::select! {
            _ = &mut disconnect_rx => {
                break;
            }
            _ = tokio::time::sleep(idle_timeout) => {
                timed_out = true;
                warn!(
                    machine_id = %machine_id,
                    hostname = %current_hostname,
                    idle_secs = idle_timeout.as_secs(),
                    "agent heartbeat timed out; marking offline"
                );
                break;
            }
            next = ws_rx.next() => {
                match next {
                    Some(f) => f,
                    None => break,
                }
            }
        };

        match frame {
            Ok(Message::Text(txt)) => match parse_agent_message(&txt) {
                Ok(AgentMessage::Heartbeat(hb)) => {
                    debug!(machine_id = %machine_id, hostname = %hb.hostname, "heartbeat");
                    current_hostname = hb.hostname.clone();
                    match state.db.update_heartbeat(&machine_id, &hb) {
                        Ok(outcome) => {
                            if outcome.rename_completed {
                                info!(
                                    machine_id = %machine_id,
                                    hostname = %hb.hostname,
                                    "hostname rename reconciled on heartbeat; cleared desired_hostname"
                                );
                            }
                            if outcome.ssh_config_dirty {
                                if let Err(e) = state.regenerate_ssh_config() {
                                    warn!(error = %e, "failed to regenerate ssh_config after heartbeat");
                                }
                            }
                        }
                        Err(e) => {
                            warn!(error = %e, "failed to record heartbeat");
                        }
                    }
                    state.live.send_to_agent(
                        &machine_id,
                        ServerMessage::HeartbeatAck {
                            server_time: chrono::Utc::now(),
                        },
                    );
                }
                Ok(AgentMessage::ProfileReport { profile, .. }) => {
                    info!(machine_id = %machine_id, hostname = %profile.hostname, "received profile report");
                    current_hostname = profile.hostname.clone();
                    match state.db.record_profile(&machine_id, &profile) {
                        Ok(outcome) => {
                            if outcome.rename_completed {
                                info!(
                                    machine_id = %machine_id,
                                    hostname = %profile.hostname,
                                    "hostname rename reconciled on profile report; cleared desired_hostname"
                                );
                            }
                            if outcome.ssh_config_dirty {
                                if let Err(e) = state.regenerate_ssh_config() {
                                    warn!(error = %e, "failed to regenerate ssh_config after profile report");
                                }
                            }
                        }
                        Err(e) => {
                            warn!(error = %e, "failed to store profile report");
                        }
                    }
                    let label = state
                        .db
                        .find_machine(&machine_id)
                        .ok()
                        .flatten()
                        .and_then(|r| r.summary.label);
                    state.alerts.evaluate_profile(
                        &machine_id,
                        &profile.hostname,
                        label.as_deref(),
                        &profile,
                    );
                }
                Ok(AgentMessage::JobOutput {
                    job_id,
                    stream,
                    chunk,
                }) => {
                    debug!(job_id = %job_id, ?stream, bytes = chunk.len(), "job output chunk");
                    match state
                        .db
                        .append_job_output_chunk(&job_id, &machine_id, stream, &chunk)
                    {
                        Ok((seq, timestamp)) => {
                            state.live.publish_job_event(
                                &job_id,
                                JobStreamEvent::Output {
                                    job_id: job_id.clone(),
                                    seq,
                                    stream,
                                    chunk,
                                    timestamp,
                                },
                            );
                        }
                        Err(e) => {
                            warn!(job_id = %job_id, error = %e, "failed to persist job output chunk");
                        }
                    }
                }
                Ok(AgentMessage::JobResult {
                    job_id,
                    success,
                    exit_code,
                    stdout,
                    stderr,
                    error,
                    duration_ms,
                }) => {
                    let status = if success { "completed" } else { "failed" };
                    let _ = state.db.complete_job_run(
                        &job_id,
                        &machine_id,
                        status,
                        exit_code,
                        &stdout,
                        &stderr,
                        error.as_deref(),
                        duration_ms,
                    );
                    if let Ok(Some(job)) = state.db.get_job_run(&job_id) {
                        state
                            .live
                            .publish_job_event(&job_id, JobStreamEvent::Completed { job });
                    }
                    state.live.close_job_stream(&job_id);
                    state.live.complete_job_waiter(
                        &job_id,
                        JobOutcome {
                            success,
                            exit_code,
                            stdout,
                            stderr,
                            error,
                            duration_ms,
                        },
                    );
                }
                Ok(AgentMessage::PtyData {
                    session_id,
                    data_b64,
                }) => {
                    state
                        .live
                        .forward_pty_to_admin(&session_id, AdminPtyMessage::Data { data_b64 });
                }
                Ok(AgentMessage::PtyClose {
                    session_id,
                    exit_code,
                    reason,
                }) => {
                    state.live.forward_pty_to_admin(
                        &session_id,
                        AdminPtyMessage::Close { exit_code, reason },
                    );
                    state.live.remove_pty_session(&session_id);
                }
                Ok(AgentMessage::Games { sessions, events }) => {
                    crate::games::record(&state, &machine_id, sessions, events);
                }
                Ok(other) => {
                    debug!(?other, "ignoring unexpected agent message");
                }
                Err(e) => {
                    warn!(machine_id = %machine_id, error = %e, "failed to parse agent message");
                }
            },
            Ok(Message::Ping(_)) | Ok(Message::Pong(_)) => {}
            Ok(Message::Close(_)) | Err(_) => break,
            Ok(Message::Binary(_)) => {}
        }
    }

    send_task.abort();
    let went_offline = state.live.unregister_agent(&machine_id, generation);
    if went_offline {
        let disconnect_reason = if timed_out {
            "agent heartbeat timed out (machine offline or asleep)"
        } else {
            "agent disconnected before completing job"
        };
        if let Ok(failed_jobs) = state
            .db
            .fail_running_jobs_for_machine(&machine_id, disconnect_reason)
        {
            for job in failed_jobs {
                let job_id = job.job_id.clone();
                let outcome = JobOutcome {
                    success: false,
                    exit_code: None,
                    stdout: job.stdout.clone(),
                    stderr: job.stderr.clone(),
                    error: job.error.clone(),
                    duration_ms: job.duration_ms.unwrap_or(0),
                };
                state
                    .live
                    .publish_job_event(&job_id, JobStreamEvent::Completed { job });
                state.live.close_job_stream(&job_id);
                state.live.complete_job_waiter(&job_id, outcome);
            }
        }

        let (final_host, final_label) = state
            .db
            .find_machine(&machine_id)
            .ok()
            .flatten()
            .map(|r| (r.summary.hostname, r.summary.label))
            .unwrap_or_else(|| (current_hostname, initial_label));
        state
            .alerts
            .notify_offline(&machine_id, &final_host, final_label.as_deref());
    }
    info!(machine_id = %machine_id, timed_out, "agent disconnected");
}

async fn send_ws_json<T: serde::Serialize>(
    ws_tx: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    payload: &T,
) -> Result<(), ()> {
    let text = serde_json::to_string(payload).map_err(|_| ())?;
    ws_tx.send(Message::Text(text.into())).await.map_err(|_| ())
}

// --- Distribution Endpoints (Discord one-liner + Zip) ---

pub(crate) fn load_agent_binary(
    state: &AppState,
    os: OsType,
) -> Result<(Vec<u8>, String), (StatusCode, String)> {
    let path = state.agent_binary_path(os).ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            format!("no agent file is configured for {}", os.display_name()),
        )
    })?;
    let bytes = std::fs::read(&path).map_err(|e| {
        (
            StatusCode::NOT_FOUND,
            format!(
                "no {} agent on the server (expected {}): {e}",
                os.display_name(),
                path.display()
            ),
        )
    })?;
    let hash = sha256_hex(&bytes);
    Ok((bytes, hash))
}

fn render_install_ps1(state: &AppState) -> String {
    render_installer(state, INSTALL_PS1_TEMPLATE)
}

/// Empty if the server has no agent for this OS.
fn agent_sha256(state: &AppState, os: OsType) -> String {
    load_agent_binary(state, os).map(|(_, sha)| sha).unwrap_or_default()
}

fn render_installer(state: &AppState, template: &str) -> String {
    let server_urls = state.public_server_urls.join(",");
    let download_base = state
        .public_download_base_url
        .clone()
        .or_else(|| state.public_server_urls.first().cloned())
        .unwrap_or_else(|| format!("https://127.0.0.1:{}", state.tls_port));
    let downloads = format!("{}/downloads", download_base.trim_end_matches('/'));
    let enroll_token = state
        .db
        .active_enrollment_token_plaintext()
        .ok()
        .flatten()
        .unwrap_or_default();
    let ssh_keys = state.authorized_ssh_keys.join("||");

    template
        .replace("__HOMESTEAD_SERVER_URLS__", &server_urls)
        .replace("__HOMESTEAD_DOWNLOADS__", &downloads)
        .replace("__HOMESTEAD_WINDOWS_SHA256__", &agent_sha256(state, OsType::Windows))
        .replace("__HOMESTEAD_LINUX_SHA256__", &agent_sha256(state, OsType::Linux))
        .replace("__HOMESTEAD_MACOS_SHA256__", &agent_sha256(state, OsType::Macos))
        .replace("__HOMESTEAD_TLS_SHA256__", &state.tls_cert_sha256)
        .replace("__HOMESTEAD_ENROLL_TOKEN__", &enroll_token)
        .replace("__HOMESTEAD_SSH_KEYS__", &ssh_keys)
}

fn installer_response(body: String) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    (StatusCode::OK, headers, body).into_response()
}

async fn serve_install_ps1(State(state): State<AppState>) -> Response {
    installer_response(render_install_ps1(&state))
}

/// For Macs and Linux. The script itself says so if the server has no agent for the machine it runs on.
async fn serve_install_sh(State(state): State<AppState>) -> Response {
    installer_response(render_installer(&state, INSTALL_SH_TEMPLATE))
}

/// Serve `/downloads/<agent file>` and `/downloads/<agent file>.sha256` for each OS.
async fn serve_agent_download(
    AxumPath(file): AxumPath<String>,
    State(state): State<AppState>,
) -> Response {
    let (name, want_hash) = match file.strip_suffix(".sha256") {
        Some(base) => (base, true),
        None => (file.as_str(), false),
    };
    let Some(os) = [OsType::Windows, OsType::Linux, OsType::Macos]
        .into_iter()
        .find(|os| os.agent_file_name() == Some(name))
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let (bytes, hash) = match load_agent_binary(&state, os) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    if want_hash {
        return (StatusCode::OK, format!("{hash}  {name}\n")).into_response();
    }
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(hv) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
        headers.insert(header::CONTENT_DISPOSITION, hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&hash) {
        headers.insert("X-Homestead-SHA256", hv);
    }
    (StatusCode::OK, headers, bytes).into_response()
}

/// Build the Discord-ready `homestead-setup.zip` archive in memory.
pub fn build_setup_zip_bytes(state: &AppState) -> Result<(Vec<u8>, String), (StatusCode, String)> {
    let (agent_bytes, agent_sha) = load_agent_binary(state, OsType::Windows)?;
    let enroll_token = state
        .db
        .active_enrollment_token_plaintext()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let agent_cfg = AgentConfig {
        server_urls: state.public_server_urls.clone(),
        tls_cert_sha256: Some(state.tls_cert_sha256.clone()),
        enrollment_token: enroll_token,
        label: None,
        authorized_ssh_keys: state.authorized_ssh_keys.clone(),
        heartbeat_secs: state.heartbeat_secs,
        enrolled: false,
        remote_commands: false,
    };
    let toml_body = toml::to_string_pretty(&agent_cfg)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let install_ps1 = render_install_ps1(state);

    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zip = zip::ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);

        zip.start_file("homestead-agent.exe", opts)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        zip.write_all(&agent_bytes)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

        zip.start_file("homestead.toml", opts)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        zip.write_all(toml_body.as_bytes())
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

        zip.start_file("install.ps1", opts)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        zip.write_all(install_ps1.as_bytes())
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

        zip.start_file("install.cmd", opts)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        zip.write_all(INSTALL_CMD_TEMPLATE.as_bytes())
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

        zip.start_file("SHA256SUMS.txt", opts)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        zip.write_all(format!("{agent_sha}  homestead-agent.exe\n").as_bytes())
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

        zip.finish()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }

    let zip_bytes = cursor.into_inner();
    let zip_sha = sha256_hex(&zip_bytes);
    Ok((zip_bytes, zip_sha))
}

async fn serve_setup_zip(State(state): State<AppState>) -> Response {
    match build_setup_zip_bytes(&state) {
        Ok((bytes, zip_sha)) => {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/zip"),
            );
            headers.insert(
                header::CONTENT_DISPOSITION,
                HeaderValue::from_static("attachment; filename=\"homestead-setup.zip\""),
            );
            if let Ok(hv) = HeaderValue::from_str(&zip_sha) {
                headers.insert("X-Homestead-SHA256", hv);
            }
            (StatusCode::OK, headers, bytes).into_response()
        }
        Err(err) => err.into_response(),
    }
}

// --- Admin REST & PTY WS API ---

#[derive(Debug, Deserialize)]
struct ProfileHistoryQuery {
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct JobsQuery {
    target: Option<String>,
    limit: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
struct DispatchQuery {
    #[serde(rename = "async", default)]
    r#async: bool,
    /// Keep the job until the machine is online instead of failing when it is off.
    #[serde(default)]
    when_online: bool,
    expires_hours: Option<u32>,
}

/// Options shared by the `/api/admin/fleet/*` endpoints. `group` and `os` narrow the targets.
/// `when_online` and `expires_hours` work as in `DispatchQuery`.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct FleetQuery {
    #[serde(rename = "async", default)]
    r#async: bool,
    group: Option<String>,
    os: Option<String>,
    #[serde(default)]
    when_online: bool,
    expires_hours: Option<u32>,
}

#[derive(Debug, Default, Deserialize)]
struct TokenQuery {
    token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RemotePathQuery {
    remote_path: String,
}

async fn admin_info(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Result<Json<ServerInfoResponse>, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let machines = state
        .db
        .list_machines()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(ServerInfoResponse {
        server_version: env!("CARGO_PKG_VERSION").to_string(),
        tls_cert_sha256: state.tls_cert_sha256.clone(),
        tls_port: state.tls_port,
        http_bootstrap_port: state.http_bootstrap_port,
        online_machines: state.live.online_count(),
        total_machines: machines.len(),
        public_server_urls: state.public_server_urls.clone(),
        public_download_base_url: state.public_download_base_url.clone(),
        profile_poll_secs: state.profile_poll_secs,
        authorized_ssh_keys_count: state.authorized_ssh_keys.len(),
        discord_alerts_enabled: state.alerts.is_enabled(),
        fleet_filters: true,
    }))
}

async fn admin_ssh_config(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let rendered = state
        .regenerate_ssh_config()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    Ok((StatusCode::OK, resp_headers, rendered))
}

async fn admin_list_jobs(
    headers: HeaderMap,
    Query(q): Query<JobsQuery>,
    State(state): State<AppState>,
) -> Result<Json<Vec<JobRunRecord>>, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    let machine_id = match q.target.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(target) => {
            let row = find_target(&state, target)?;
            Some(row.summary.machine_id)
        }
        None => None,
    };
    let jobs = state
        .db
        .list_jobs(machine_id.as_deref(), limit)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(jobs))
}

async fn admin_get_job(
    headers: HeaderMap,
    AxumPath(job_id): AxumPath<String>,
    State(state): State<AppState>,
) -> Result<Json<JobRunRecord>, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let rec = state
        .db
        .get_job_run(&job_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, format!("job '{job_id}' not found")))?;
    Ok(Json(rec))
}

async fn admin_job_stream(
    headers: HeaderMap,
    AxumPath(job_id): AxumPath<String>,
    Query(q): Query<TokenQuery>,
    State(state): State<AppState>,
) -> Result<Response, (StatusCode, String)> {
    check_admin_auth_or_query(&headers, q.token.as_deref(), &state)?;

    // Subscribe BEFORE reading existing SQLite chunks to prevent race conditions.
    let mut rx = state.live.subscribe_job_stream(&job_id);

    let job = state
        .db
        .get_job_run(&job_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| {
            state.live.close_job_stream(&job_id);
            (StatusCode::NOT_FOUND, format!("job '{job_id}' not found"))
        })?;

    let existing_chunks = state
        .db
        .list_job_output_chunks(&job_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let is_finished = !matches!(job.status.as_str(), "running" | "queued");
    if is_finished {
        state.live.close_job_stream(&job_id);
    }

    let (sse_tx, sse_rx) = mpsc::channel::<Result<Event, Infallible>>(256);
    let state_clone = state.clone();
    let job_id_clone = job_id.clone();

    tokio::spawn(async move {
        let mut last_seq: i64 = 0;
        for (seq, stream, chunk, timestamp) in existing_chunks {
            last_seq = last_seq.max(seq);
            let ev = JobStreamEvent::Output {
                job_id: job_id_clone.clone(),
                seq,
                stream,
                chunk,
                timestamp,
            };
            if let Ok(json) = serde_json::to_string(&ev) {
                if sse_tx.send(Ok(Event::default().data(json))).await.is_err() {
                    return;
                }
            }
        }

        if is_finished {
            let ev = JobStreamEvent::Completed { job };
            if let Ok(json) = serde_json::to_string(&ev) {
                let _ = sse_tx.send(Ok(Event::default().data(json))).await;
            }
            return;
        }

        loop {
            match rx.recv().await {
                Ok(event) => match &event {
                    JobStreamEvent::Output { seq, .. } => {
                        if *seq <= last_seq {
                            continue;
                        }
                        last_seq = *seq;
                        if let Ok(json) = serde_json::to_string(&event) {
                            if sse_tx.send(Ok(Event::default().data(json))).await.is_err() {
                                return;
                            }
                        }
                    }
                    JobStreamEvent::Completed { .. } => {
                        if let Ok(json) = serde_json::to_string(&event) {
                            let _ = sse_tx.send(Ok(Event::default().data(json))).await;
                        }
                        return;
                    }
                },
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    if let Ok(Some(final_job)) = state_clone.db.get_job_run(&job_id_clone) {
                        let ev = JobStreamEvent::Completed { job: final_job };
                        if let Ok(json) = serde_json::to_string(&ev) {
                            let _ = sse_tx.send(Ok(Event::default().data(json))).await;
                        }
                    }
                    return;
                }
            }
        }
    });

    let stream = futures_util::stream::unfold(sse_rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });

    let sse = Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    );

    let mut resp = sse.into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    resp.headers_mut().insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    Ok(resp)
}

async fn admin_list_machines(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Result<Json<Vec<MachineSummary>>, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let rows = state
        .db
        .list_machines()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let profiles = state
        .db
        .latest_profiles_map()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let summaries = rows
        .into_iter()
        .map(|mut r| {
            r.summary.online = state.live.is_online(&r.summary.machine_id);
            if let Some(p) = profiles.get(&r.summary.machine_id) {
                populate_hardware_summary(&mut r.summary, p);
            }
            r.summary
        })
        .collect();
    Ok(Json(summaries))
}

async fn admin_machine_detail(
    headers: HeaderMap,
    AxumPath(target): AxumPath<String>,
    State(state): State<AppState>,
) -> Result<Json<MachineDetail>, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let mut row = find_target(&state, &target)?;
    row.summary.online = state.live.is_online(&row.summary.machine_id);
    let latest_profile = state
        .db
        .latest_profile(&row.summary.machine_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if let Some(ref p) = latest_profile {
        populate_hardware_summary(&mut row.summary, p);
    }
    let recent_jobs = state
        .db
        .recent_jobs_for_machine(&row.summary.machine_id, 20)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(MachineDetail {
        summary: row.summary,
        public_key_b64: row.public_key_b64,
        latest_profile,
        recent_jobs,
    }))
}

async fn admin_profile_history(
    headers: HeaderMap,
    AxumPath(target): AxumPath<String>,
    Query(q): Query<ProfileHistoryQuery>,
    State(state): State<AppState>,
) -> Result<Json<Vec<ProfileHistoryEntry>>, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let row = find_target(&state, &target)?;
    let limit = q.limit.unwrap_or(20).clamp(1, 200);
    let history = state
        .db
        .profile_history(&row.summary.machine_id, limit)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(history))
}

async fn admin_update_label(
    headers: HeaderMap,
    AxumPath(target): AxumPath<String>,
    State(state): State<AppState>,
    Json(req): Json<LabelUpdateRequest>,
) -> Result<Json<MachineSummary>, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let row = find_target(&state, &target)?;

    state
        .db
        .update_label(&row.summary.machine_id, req.label.as_deref())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    if let Err(e) = state.regenerate_ssh_config() {
        warn!(error = %e, "failed to regenerate ssh_config after label update");
    }

    let mut updated = state
        .db
        .find_machine(&row.summary.machine_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "machine disappeared".into()))?;
    updated.summary.online = state.live.is_online(&updated.summary.machine_id);
    if let Ok(Some(p)) = state.db.latest_profile(&updated.summary.machine_id) {
        populate_hardware_summary(&mut updated.summary, &p);
    }
    Ok(Json(updated.summary))
}

async fn admin_update_group(
    headers: HeaderMap,
    AxumPath(target): AxumPath<String>,
    State(state): State<AppState>,
    Json(req): Json<GroupUpdateRequest>,
) -> Result<Json<MachineSummary>, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let group = req
        .group
        .as_deref()
        .map(normalize_group)
        .transpose()
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let mut row = find_target(&state, &target)?;
    state
        .db
        .update_group(&row.summary.machine_id, group.as_deref())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    crate::games::send_rule(&state, &row.summary.machine_id);
    row.summary.group = group;
    row.summary.online = state.live.is_online(&row.summary.machine_id);
    if let Ok(Some(p)) = state.db.latest_profile(&row.summary.machine_id) {
        populate_hardware_summary(&mut row.summary, &p);
    }
    Ok(Json(row.summary))
}

/// Refuse a request the machine's OS does not support or its owner has not turned on. Both dispatch helpers call this, so no job
/// can bypass it. Endpoints that change something before dispatching must call it first themselves.
pub(crate) fn require_support(row: &MachineRow, feature: Feature) -> Result<(), (StatusCode, String)> {
    let os = row.summary.os;
    if os.allows(feature, row.remote_commands) {
        return Ok(());
    }
    let host = &row.summary.hostname;
    let feature_name = feature.display_name();
    let reason = if os.supports(feature) {
        format!(
            "'{host}' does not allow {feature_name}. To change that, run this on that machine: sudo homestead-agent remote-commands on"
        )
    } else if os == OsType::Linux && feature == Feature::SelfUpdate {
        format!("'{host}' runs Linux; to update its agent, run the installer again on that machine")
    } else {
        format!(
            "'{host}' runs {}, where Homestead does not support {feature_name}",
            os.display_name()
        )
    };
    Err((StatusCode::BAD_REQUEST, reason))
}

/// Helper: dispatch a single job asynchronously (returns immediately with `status = "running"`).
async fn dispatch_job_async(
    state: &AppState,
    row: &MachineRow,
    kind_name: &str,
    command_summary: &str,
    job: JobKind,
) -> Result<JobRunRecord, (StatusCode, String)> {
    require_support(row, job.feature())?;
    let machine_id = &row.summary.machine_id;
    let job_id = Uuid::new_v4().to_string();

    let rec = state
        .db
        .create_job_run(&job_id, machine_id, kind_name, command_summary)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    state.live.ensure_job_stream(&job_id);
    let dispatched = state.live.send_to_agent(
        machine_id,
        ServerMessage::JobDispatch {
            job_id: job_id.clone(),
            job,
        },
    );

    if !dispatched {
        state.live.close_job_stream(&job_id);
        let _ = state.db.complete_job_run(
            &job_id,
            machine_id,
            "failed",
            None,
            "",
            "",
            Some("machine is offline"),
            0,
        );
        return Err((
            StatusCode::CONFLICT,
            format!("machine '{}' is offline", row.summary.hostname),
        ));
    }

    Ok(rec)
}

/// Helper: dispatch a single job to an agent, persist job run, and await completion.
pub(crate) async fn dispatch_and_wait_job(
    state: &AppState,
    row: &MachineRow,
    kind_name: &str,
    command_summary: &str,
    job: JobKind,
    wait_timeout: Duration,
) -> Result<JobRunRecord, (StatusCode, String)> {
    require_support(row, job.feature())?;
    let machine_id = &row.summary.machine_id;
    let job_id = Uuid::new_v4().to_string();

    let mut rec = state
        .db
        .create_job_run(&job_id, machine_id, kind_name, command_summary)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    state.live.ensure_job_stream(&job_id);
    let waiter = state.live.register_job_waiter(&job_id);
    let dispatched = state.live.send_to_agent(
        machine_id,
        ServerMessage::JobDispatch {
            job_id: job_id.clone(),
            job,
        },
    );

    if !dispatched {
        state.live.cancel_job_waiter(&job_id);
        state.live.close_job_stream(&job_id);
        let _ = state.db.complete_job_run(
            &job_id,
            machine_id,
            "failed",
            None,
            "",
            "",
            Some("machine is offline"),
            0,
        );
        return Err((
            StatusCode::CONFLICT,
            format!("machine '{}' is offline", row.summary.hostname),
        ));
    }

    match tokio::time::timeout(wait_timeout, waiter).await {
        Ok(Ok(outcome)) => {
            rec.status = if outcome.success {
                "completed".into()
            } else {
                "failed".into()
            };
            rec.exit_code = outcome.exit_code;
            rec.stdout = outcome.stdout;
            rec.stderr = outcome.stderr;
            rec.error = outcome.error;
            rec.finished_at = Some(chrono::Utc::now());
            rec.duration_ms = Some(outcome.duration_ms);
            Ok(rec)
        }
        Ok(Err(_)) => {
            state.live.close_job_stream(&job_id);
            Err((
                StatusCode::BAD_GATEWAY,
                "agent disconnected before completing job".into(),
            ))
        }
        Err(_) => {
            time_out_job(state, &job_id, machine_id, wait_timeout);
            Err((
                StatusCode::GATEWAY_TIMEOUT,
                "timed out waiting for job result".into(),
            ))
        }
    }
}

/// Record that a machine did not answer in time.
pub(crate) fn time_out_job(state: &AppState, job_id: &str, machine_id: &str, waited: Duration) {
    state.live.cancel_job_waiter(job_id);
    let _ = state.db.complete_job_run(
        job_id,
        machine_id,
        "timeout",
        None,
        "",
        "",
        Some("server timed out waiting for job result"),
        waited.as_millis() as u64,
    );
    if let Ok(Some(job)) = state.db.get_job_run(job_id) {
        state
            .live
            .publish_job_event(job_id, JobStreamEvent::Completed { job });
    }
    state.live.close_job_stream(job_id);
}

async fn dispatch_single_endpoint(
    state: &AppState,
    row: &MachineRow,
    kind_name: &str,
    command_summary: &str,
    job: JobKind,
    wait_timeout: Duration,
    q: &DispatchQuery,
) -> Result<Response, (StatusCode, String)> {
    if q.when_online {
        // Refused even when the machine is online, so the answer does not depend on timing.
        queue::check_can_wait(&job).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        if !state.live.is_online(&row.summary.machine_id) {
            let rec = queue::enqueue(
                state,
                row,
                kind_name,
                command_summary,
                &job,
                wait_timeout,
                q.expires_hours,
            )?;
            return Ok((StatusCode::ACCEPTED, Json(rec)).into_response());
        }
    }
    if q.r#async {
        let rec = dispatch_job_async(state, row, kind_name, command_summary, job).await?;
        Ok((StatusCode::ACCEPTED, Json(rec)).into_response())
    } else {
        let rec = dispatch_and_wait_job(state, row, kind_name, command_summary, job, wait_timeout)
            .await?;
        Ok((StatusCode::OK, Json(rec)).into_response())
    }
}

/// A script in the language of `os`, with the job kind's name.
fn exec_job(os: OsType, script: &str, timeout_secs: u64) -> (&'static str, JobKind) {
    let script = script.to_string();
    let timeout_secs = Some(timeout_secs);
    match os {
        OsType::Windows => (
            "run_powershell",
            JobKind::RunPowershell {
                script,
                timeout_secs,
            },
        ),
        _ => (
            "run_bash",
            JobKind::RunBash {
                script,
                timeout_secs,
            },
        ),
    }
}

/// The OS update job for `os`: kind name, command summary, job, and how long to wait.
fn os_update_job(
    os: OsType,
    req: &WindowsUpdateRequest,
) -> (&'static str, String, JobKind, Duration) {
    let action = req.action;
    let reboot_policy = req.reboot_policy;
    let (kind, job) = match os {
        OsType::Windows => (
            "windows_update",
            JobKind::WindowsUpdate {
                action,
                reboot_policy,
            },
        ),
        _ => (
            "linux_update",
            JobKind::LinuxUpdate {
                action,
                reboot_policy,
            },
        ),
    };
    let timeout = Duration::from_secs(match action {
        WindowsUpdateAction::Check => 300,
        WindowsUpdateAction::Install => 1800,
    });
    let cmd = format!("{kind} {action} (reboot={reboot_policy})");
    (kind, cmd, job, timeout)
}

async fn admin_exec(
    headers: HeaderMap,
    AxumPath(target): AxumPath<String>,
    Query(q): Query<DispatchQuery>,
    State(state): State<AppState>,
    Json(req): Json<ExecRequest>,
) -> Result<Response, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let row = find_target(&state, &target)?;

    let timeout_secs = req.timeout_secs.unwrap_or(60).clamp(1, 3600);
    let (kind, job) = exec_job(row.summary.os, &req.script, timeout_secs);
    dispatch_single_endpoint(
        &state,
        &row,
        kind,
        &req.script,
        job,
        Duration::from_secs(timeout_secs + 10),
        &q,
    )
    .await
}

pub(crate) fn resolve_update_params(
    state: &AppState,
    os: OsType,
    req: &SelfUpdateRequest,
) -> Result<(String, String), (StatusCode, String)> {
    match (&req.download_url, &req.expected_sha256) {
        (Some(u), Some(h)) => Ok((u.clone(), h.clone())),
        (u_opt, h_opt) => {
            let (_, server_sha) = load_agent_binary(state, os)?;
            let file_name = os.agent_file_name().unwrap_or_default();
            let base = state
                .public_server_urls
                .first()
                .cloned()
                .unwrap_or_else(|| format!("https://127.0.0.1:{}", state.tls_port));
            let default_url = format!("{}/downloads/{file_name}", base.trim_end_matches('/'));
            Ok((
                u_opt.clone().unwrap_or(default_url),
                h_opt.clone().unwrap_or(server_sha),
            ))
        }
    }
}

async fn admin_update(
    headers: HeaderMap,
    AxumPath(target): AxumPath<String>,
    Query(q): Query<DispatchQuery>,
    State(state): State<AppState>,
    body: Option<Json<SelfUpdateRequest>>,
) -> Result<Response, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let row = find_target(&state, &target)?;

    let req = body.map(|b| b.0).unwrap_or_default();
    require_support(&row, Feature::SelfUpdate)?;
    let (download_url, expected_sha256) = resolve_update_params(&state, row.summary.os, &req)?;
    dispatch_single_endpoint(
        &state,
        &row,
        "self_update",
        &download_url,
        JobKind::SelfUpdate {
            download_url: download_url.clone(),
            expected_sha256,
            target_version: req.target_version,
        },
        Duration::from_secs(120),
        &q,
    )
    .await
}

async fn admin_refresh_profile(
    headers: HeaderMap,
    AxumPath(target): AxumPath<String>,
    Query(q): Query<DispatchQuery>,
    State(state): State<AppState>,
) -> Result<Response, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let row = find_target(&state, &target)?;

    dispatch_single_endpoint(
        &state,
        &row,
        "refresh_profile",
        "refresh_profile",
        JobKind::RefreshProfile,
        Duration::from_secs(60),
        &q,
    )
    .await
}

async fn admin_os_update(
    headers: HeaderMap,
    AxumPath(target): AxumPath<String>,
    Query(q): Query<DispatchQuery>,
    State(state): State<AppState>,
    body: Option<Json<WindowsUpdateRequest>>,
) -> Result<Response, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let row = find_target(&state, &target)?;

    let req = body.map(|b| b.0).unwrap_or_default();
    let (kind, cmd, job, timeout) = os_update_job(row.summary.os, &req);
    dispatch_single_endpoint(&state, &row, kind, &cmd, job, timeout, &q).await
}

fn validate_winget_request(
    req: &WingetRequest,
) -> Result<(Option<String>, String, Duration), (StatusCode, String)> {
    let pkg = req
        .package_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if matches!(req.action, WingetAction::Upgrade | WingetAction::Install) && pkg.is_none() {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("package_id is required for winget action '{}'", req.action),
        ));
    }
    let cmd = match &pkg {
        Some(p) => format!("winget {} {p}", req.action),
        None => format!("winget {}", req.action),
    };
    let timeout = match req.action {
        WingetAction::ListUpgrades => Duration::from_secs(180),
        WingetAction::UpgradeAll | WingetAction::Upgrade | WingetAction::Install => {
            Duration::from_secs(1200)
        }
    };
    Ok((pkg, cmd, timeout))
}

async fn admin_winget(
    headers: HeaderMap,
    AxumPath(target): AxumPath<String>,
    Query(q): Query<DispatchQuery>,
    State(state): State<AppState>,
    body: Option<Json<WingetRequest>>,
) -> Result<Response, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let row = find_target(&state, &target)?;

    let req = body.map(|b| b.0).unwrap_or_default();
    let (package_id, cmd, timeout) = validate_winget_request(&req)?;
    dispatch_single_endpoint(
        &state,
        &row,
        "winget",
        &cmd,
        JobKind::Winget {
            action: req.action,
            package_id,
        },
        timeout,
        &q,
    )
    .await
}

async fn admin_identify(
    headers: HeaderMap,
    AxumPath(target): AxumPath<String>,
    State(state): State<AppState>,
    body: Option<Json<IdentifyRequest>>,
) -> Result<Json<JobRunRecord>, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let row = find_target(&state, &target)?;

    let req = body.map(|b| b.0).unwrap_or_default();
    let cmd = match req.message.as_deref() {
        Some(m) if !m.trim().is_empty() => format!("identify: {}", m.trim()),
        _ => "identify".into(),
    };
    let rec = dispatch_and_wait_job(
        &state,
        &row,
        "identify",
        &cmd,
        JobKind::Identify {
            message: req.message,
            duration_secs: req.duration_secs,
        },
        Duration::from_secs(30),
    )
    .await?;
    Ok(Json(rec))
}

async fn admin_rename(
    headers: HeaderMap,
    AxumPath(target): AxumPath<String>,
    State(state): State<AppState>,
    Json(req): Json<RenameRequest>,
) -> Result<Json<RenameResponse>, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let new_hostname = req.new_hostname.trim().to_string();
    validate_windows_hostname(&new_hostname)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid Windows hostname: {e}")))?;

    let row = find_target(&state, &target)?;
    require_support(&row, Feature::Rename)?;

    // Enforce case-insensitive uniqueness across all other machines' hostname and desired_hostname
    if let Some(conflict) = state
        .db
        .check_hostname_conflict(&new_hostname, &row.summary.machine_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    {
        return Err((
            StatusCode::CONFLICT,
            format!("hostname '{new_hostname}' is already in use by machine '{conflict}'"),
        ));
    }

    let already_matches = row.summary.hostname.eq_ignore_ascii_case(&new_hostname);
    let desired_to_store = if already_matches {
        None
    } else {
        Some(new_hostname.as_str())
    };
    state
        .db
        .set_desired_hostname(&row.summary.machine_id, desired_to_store)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    if let Err(e) = state.regenerate_ssh_config() {
        warn!(error = %e, "failed to regenerate ssh_config after setting desired_hostname");
    }

    if !state.live.is_online(&row.summary.machine_id) {
        return Err((
            StatusCode::CONFLICT,
            format!(
                "desired_hostname '{}' staged in database, but machine '{}' is offline; re-run rename once online",
                new_hostname, row.summary.hostname
            ),
        ));
    }

    let cmd = format!("rename {} -> {} (reboot={})", row.summary.hostname, new_hostname, req.reboot_policy);
    let job = dispatch_and_wait_job(
        &state,
        &row,
        "rename_host",
        &cmd,
        JobKind::RenameHost {
            new_hostname: new_hostname.clone(),
            reboot_policy: req.reboot_policy,
        },
        Duration::from_secs(75),
    )
    .await?;

    let note = if already_matches {
        Some("Machine hostname already matches target name.".into())
    } else {
        Some(format!(
            "Staged hostname rename to '{new_hostname}' with reboot policy '{}'.",
            req.reboot_policy
        ))
    };

    Ok(Json(RenameResponse {
        machine_id: row.summary.machine_id,
        previous_hostname: row.summary.hostname,
        desired_hostname: new_hostname,
        reboot_policy: req.reboot_policy,
        dispatched: true,
        job: Some(job),
        note,
    }))
}

async fn admin_sync_ssh_keys(
    headers: HeaderMap,
    AxumPath(target): AxumPath<String>,
    State(state): State<AppState>,
    body: Option<Json<SyncSshKeysRequest>>,
) -> Result<Json<JobRunRecord>, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let row = find_target(&state, &target)?;

    let req = body.map(|b| b.0).unwrap_or_default();
    let keys = if req.authorized_keys.is_empty() {
        state.authorized_ssh_keys.clone()
    } else {
        req.authorized_keys
    };
    if keys.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "no authorized SSH keys provided and server has no HOMESTEAD_SSH_KEYS configured".into(),
        ));
    }

    let cmd = format!("sync_ssh_keys ({} key(s))", keys.len());
    let rec = dispatch_and_wait_job(
        &state,
        &row,
        "sync_ssh_keys",
        &cmd,
        JobKind::SyncSshKeys {
            authorized_keys: keys,
        },
        Duration::from_secs(60),
    )
    .await?;
    Ok(Json(rec))
}

async fn admin_reboot(
    headers: HeaderMap,
    AxumPath(target): AxumPath<String>,
    State(state): State<AppState>,
    body: Option<Json<RebootRequest>>,
) -> Result<Json<JobRunRecord>, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let row = find_target(&state, &target)?;

    let req = body.map(|b| b.0).unwrap_or_default();
    let delay_secs = req.delay_secs.unwrap_or(30).min(86_400);
    let cmd = format!(
        "reboot delay={}s force={}{}",
        delay_secs,
        req.force,
        req.reason
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|r| format!(" reason={r}"))
            .unwrap_or_default()
    );
    let rec = dispatch_and_wait_job(
        &state,
        &row,
        "reboot",
        &cmd,
        JobKind::Reboot {
            delay_secs,
            force: req.force,
            reason: req.reason,
        },
        Duration::from_secs(30),
    )
    .await?;
    Ok(Json(rec))
}

async fn admin_power(
    headers: HeaderMap,
    AxumPath(target): AxumPath<String>,
    Query(q): Query<DispatchQuery>,
    State(state): State<AppState>,
    Json(req): Json<PowerRequest>,
) -> Result<Response, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let row = find_target(&state, &target)?;

    let default_delay = match req.action {
        PowerAction::Shutdown => 30,
        PowerAction::Sleep => 3,
    };
    let delay_secs = req.delay_secs.unwrap_or(default_delay).min(86_400);
    let cmd = format!(
        "power {} delay={}s force={}{}",
        req.action,
        delay_secs,
        req.force,
        req.reason
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|r| format!(" reason={r}"))
            .unwrap_or_default()
    );
    dispatch_single_endpoint(
        &state,
        &row,
        "power",
        &cmd,
        JobKind::Power {
            action: req.action,
            delay_secs,
            force: req.force,
            reason: req.reason,
        },
        Duration::from_secs(30),
        &q,
    )
    .await
}

async fn admin_wake(
    headers: HeaderMap,
    AxumPath(target): AxumPath<String>,
    State(state): State<AppState>,
    body: Option<Json<WakeRequest>>,
) -> Result<Json<WakeResponse>, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let row = find_target(&state, &target)?;
    require_support(&row, Feature::Wake)?;

    let req = body.map(|b| b.0).unwrap_or_default();
    let raw_mac = match req
        .mac_address
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(m) => m.to_string(),
        None => {
            let profile = state
                .db
                .latest_profile(&row.summary.machine_id)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            profile
                .as_ref()
                .and_then(|p| wol::select_physical_lan_mac(p, row.summary.lan_ip.as_deref()))
                .ok_or_else(|| {
                    (
                        StatusCode::BAD_REQUEST,
                        format!(
                            "no MAC address recorded for '{}'; supply mac_address or refresh profile while online",
                            row.summary.hostname
                        ),
                    )
                })?
        }
    };

    let mac_bytes = wol::parse_mac_address(&raw_mac)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid MAC address: {e}")))?;
    let formatted_mac = wol::format_mac(mac_bytes);
    let targets_sent = wol::send_wol_packet(
        mac_bytes,
        row.summary.lan_ip.as_deref(),
        req.broadcast_addr.as_deref(),
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    info!(
        machine_id = %row.summary.machine_id,
        hostname = %row.summary.hostname,
        mac = %formatted_mac,
        targets = ?targets_sent,
        "sent Wake-on-LAN magic packet"
    );

    Ok(Json(WakeResponse {
        machine_id: row.summary.machine_id,
        hostname: row.summary.hostname.clone(),
        mac_address: formatted_mac.clone(),
        targets_sent: targets_sent.clone(),
        message: format!(
            "Sent Wake-on-LAN magic packet for {} ({}) to {}",
            row.summary.hostname,
            formatted_mac,
            targets_sent.join(", ")
        ),
    }))
}

async fn admin_delete_machine(
    headers: HeaderMap,
    AxumPath(target): AxumPath<String>,
    State(state): State<AppState>,
) -> Result<Json<DeleteMachineResponse>, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let row = find_target(&state, &target)?;

    let was_online = state.live.disconnect_agent(&row.summary.machine_id);
    let deleted = state
        .db
        .delete_machine(&row.summary.machine_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    if let Err(e) = state.regenerate_ssh_config() {
        warn!(error = %e, "failed to regenerate ssh_config after machine delete");
    }

    info!(
        machine_id = %row.summary.machine_id,
        hostname = %row.summary.hostname,
        was_online,
        deleted,
        "deleted machine from fleet"
    );

    Ok(Json(DeleteMachineResponse {
        machine_id: row.summary.machine_id,
        hostname: row.summary.hostname,
        was_online,
        deleted,
    }))
}

// --- Native File Transfer (Push & Pull + Agent Staging Endpoints) ---

async fn ensure_transfers_dir(state: &AppState) -> Result<std::path::PathBuf, (StatusCode, String)> {
    let dir = state.data_dir.join("transfers");
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("failed to create transfers dir: {e}")))?;
    let expired = state
        .live
        .cleanup_expired_transfers(Duration::from_secs(TRANSFER_TICKET_TTL_SECS));
    for path in expired {
        let _ = tokio::fs::remove_file(path).await;
    }
    Ok(dir)
}

fn extract_remote_basename(remote_path: &str) -> String {
    let raw = remote_path
        .rsplit(['/', '\\'])
        .find(|seg| !seg.trim().is_empty())
        .unwrap_or("download.bin");
    let sanitized: String = raw
        .chars()
        .filter(|&c| c != '"' && c != '\r' && c != '\n' && c != '\\' && c != '/')
        .collect();
    if sanitized.is_empty() {
        "download.bin".to_string()
    } else {
        sanitized
    }
}

/// Call this only after checking who sent the request: a handler that takes `Bytes` directly holds up to
/// `MAX_TRANSFER_BODY_BYTES` in memory for anyone.
async fn read_upload(request: Request) -> Result<Bytes, (StatusCode, String)> {
    Bytes::from_request(request, &())
        .await
        .map_err(|e| (e.status(), e.body_text()))
}

async fn admin_file_push(
    headers: HeaderMap,
    AxumPath(target): AxumPath<String>,
    Query(q): Query<RemotePathQuery>,
    State(state): State<AppState>,
    request: Request,
) -> Result<Json<FileTransferResponse>, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let remote_path = q.remote_path.trim().to_string();
    if remote_path.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "remote_path is required".into()));
    }
    let row = find_target(&state, &target)?;
    require_support(&row, Feature::Files)?;

    if !state.live.is_online(&row.summary.machine_id) {
        return Err((
            StatusCode::CONFLICT,
            format!("machine '{}' is offline", row.summary.hostname),
        ));
    }

    let body = read_upload(request).await?;
    let actual_sha256 = sha256_hex(&body);
    if let Some(hdr_sha) = headers
        .get("X-Homestead-SHA256")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    {
        if !constant_time_eq(actual_sha256.as_bytes(), hdr_sha.as_bytes()) {
            return Err((
                StatusCode::BAD_REQUEST,
                format!(
                    "SHA-256 mismatch on uploaded push body (header={hdr_sha}, computed={actual_sha256})"
                ),
            ));
        }
    }

    let size_bytes = body.len() as u64;
    let transfers_dir = ensure_transfers_dir(&state).await?;
    let transfer_id = Uuid::new_v4().to_string();
    let transfer_token = generate_secret_token("hst");
    let file_path = transfers_dir.join(&transfer_id);

    tokio::fs::write(&file_path, &body)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("failed to stage push file: {e}")))?;

    state.live.register_transfer(TransferTicket {
        transfer_id: transfer_id.clone(),
        transfer_token: transfer_token.clone(),
        machine_id: row.summary.machine_id.clone(),
        direction: TransferDirection::Push,
        file_path: file_path.clone(),
        expected_sha256: Some(actual_sha256.clone()),
        actual_sha256: Some(actual_sha256.clone()),
        size_bytes,
        created_at: Instant::now(),
    });

    let cmd = format!("file_push -> {remote_path} ({size_bytes} bytes)");
    let job_res = dispatch_and_wait_job(
        &state,
        &row,
        "file_push",
        &cmd,
        JobKind::FilePush {
            transfer_id: transfer_id.clone(),
            transfer_path: format!("/api/transfers/{transfer_id}"),
            transfer_token,
            remote_path: remote_path.clone(),
            expected_sha256: actual_sha256.clone(),
            size_bytes,
        },
        Duration::from_secs(600),
    )
    .await;

    state.live.remove_transfer(&transfer_id);
    let _ = tokio::fs::remove_file(&file_path).await;

    let rec = job_res?;
    if rec.status != "completed" {
        let err_msg = rec
            .error
            .or_else(|| {
                let s = rec.stderr.trim();
                if s.is_empty() { None } else { Some(s.to_string()) }
            })
            .unwrap_or_else(|| format!("file push job failed (status={})", rec.status));
        return Err((StatusCode::BAD_GATEWAY, err_msg));
    }

    let message = if rec.stdout.trim().is_empty() {
        format!("Pushed {size_bytes} bytes to {remote_path}")
    } else {
        rec.stdout.trim().to_string()
    };

    Ok(Json(FileTransferResponse {
        job_id: rec.job_id,
        machine_id: row.summary.machine_id,
        remote_path,
        size_bytes,
        sha256: actual_sha256,
        status: rec.status,
        message,
    }))
}

async fn admin_file_pull(
    headers: HeaderMap,
    AxumPath(target): AxumPath<String>,
    Query(q): Query<RemotePathQuery>,
    State(state): State<AppState>,
) -> Result<Response, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let remote_path = q.remote_path.trim().to_string();
    if remote_path.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "remote_path is required".into()));
    }
    let row = find_target(&state, &target)?;
    require_support(&row, Feature::Files)?;

    if !state.live.is_online(&row.summary.machine_id) {
        return Err((
            StatusCode::CONFLICT,
            format!("machine '{}' is offline", row.summary.hostname),
        ));
    }

    let transfers_dir = ensure_transfers_dir(&state).await?;
    let transfer_id = Uuid::new_v4().to_string();
    let transfer_token = generate_secret_token("hst");
    let file_path = transfers_dir.join(&transfer_id);

    state.live.register_transfer(TransferTicket {
        transfer_id: transfer_id.clone(),
        transfer_token: transfer_token.clone(),
        machine_id: row.summary.machine_id.clone(),
        direction: TransferDirection::Pull,
        file_path: file_path.clone(),
        expected_sha256: None,
        actual_sha256: None,
        size_bytes: 0,
        created_at: Instant::now(),
    });

    let cmd = format!("file_pull <- {remote_path}");
    let job_res = dispatch_and_wait_job(
        &state,
        &row,
        "file_pull",
        &cmd,
        JobKind::FilePull {
            transfer_id: transfer_id.clone(),
            transfer_path: format!("/api/transfers/{transfer_id}"),
            transfer_token,
            remote_path: remote_path.clone(),
        },
        Duration::from_secs(600),
    )
    .await;

    let ticket = state.live.remove_transfer(&transfer_id);

    let rec = match job_res {
        Ok(r) => r,
        Err(e) => {
            let _ = tokio::fs::remove_file(&file_path).await;
            return Err(e);
        }
    };

    if rec.status != "completed" {
        let _ = tokio::fs::remove_file(&file_path).await;
        let err_msg = rec
            .error
            .or_else(|| {
                let s = rec.stderr.trim();
                if s.is_empty() { None } else { Some(s.to_string()) }
            })
            .unwrap_or_else(|| format!("file pull job failed (status={})", rec.status));
        return Err((StatusCode::BAD_GATEWAY, err_msg));
    }

    let bytes = tokio::fs::read(&file_path).await.map_err(|e| {
        (
            StatusCode::BAD_GATEWAY,
            format!("agent reported pull success but staged file is missing: {e}"),
        )
    })?;
    let _ = tokio::fs::remove_file(&file_path).await;

    let sha256 = ticket
        .and_then(|t| t.actual_sha256)
        .unwrap_or_else(|| sha256_hex(&bytes));
    let basename = extract_remote_basename(&remote_path);

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{basename}\"")) {
        resp_headers.insert(header::CONTENT_DISPOSITION, cd);
    }
    if let Ok(hv) = HeaderValue::from_str(&sha256) {
        resp_headers.insert(HeaderName::from_static("x-homestead-sha256"), hv);
    }
    if let Ok(sz) = HeaderValue::from_str(&bytes.len().to_string()) {
        resp_headers.insert(HeaderName::from_static("x-homestead-size"), sz);
    }

    Ok((StatusCode::OK, resp_headers, bytes).into_response())
}

async fn transfer_download(
    headers: HeaderMap,
    AxumPath(transfer_id): AxumPath<String>,
    State(state): State<AppState>,
) -> Result<Response, (StatusCode, String)> {
    let token = headers
        .get("X-Transfer-Token")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, "missing X-Transfer-Token header".into()))?;
    let ticket = state
        .live
        .verify_transfer_token(&transfer_id, token, TransferDirection::Push)
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, "invalid or expired transfer token".into()))?;

    let bytes = tokio::fs::read(&ticket.file_path).await.map_err(|e| {
        (
            StatusCode::NOT_FOUND,
            format!("staged transfer file not found: {e}"),
        )
    })?;

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Some(sha) = ticket.expected_sha256 {
        if let Ok(hv) = HeaderValue::from_str(&sha) {
            resp_headers.insert(HeaderName::from_static("x-homestead-sha256"), hv);
        }
    }
    Ok((StatusCode::OK, resp_headers, bytes).into_response())
}

async fn transfer_upload(
    headers: HeaderMap,
    AxumPath(transfer_id): AxumPath<String>,
    State(state): State<AppState>,
    request: Request,
) -> Result<StatusCode, (StatusCode, String)> {
    let token = headers
        .get("X-Transfer-Token")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, "missing X-Transfer-Token header".into()))?;
    let ticket = state
        .live
        .verify_transfer_token(&transfer_id, token, TransferDirection::Pull)
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, "invalid or expired transfer token".into()))?;

    let body = read_upload(request).await?;
    let actual_sha256 = sha256_hex(&body);
    if let Some(hdr_sha) = headers
        .get("X-Homestead-SHA256")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    {
        if !constant_time_eq(actual_sha256.as_bytes(), hdr_sha.as_bytes()) {
            return Err((
                StatusCode::BAD_REQUEST,
                format!(
                    "SHA-256 mismatch on agent pull upload (header={hdr_sha}, computed={actual_sha256})"
                ),
            ));
        }
    }

    tokio::fs::write(&ticket.file_path, &body)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to save pulled file: {e}"),
            )
        })?;
    state
        .live
        .update_transfer_pull_result(&transfer_id, actual_sha256, body.len() as u64);

    Ok(StatusCode::OK)
}

// --- Fleet Fan-Out Endpoints ---

/// Pick the machines a fleet request names. An empty match is an error, so a mistyped group is
/// not mistaken for success.
pub(crate) fn fleet_targets(
    state: &AppState,
    q: &FleetQuery,
) -> Result<Vec<MachineRow>, (StatusCode, String)> {
    let bad_request = |e: String| (StatusCode::BAD_REQUEST, e);
    let group = q
        .group
        .as_deref()
        .map(normalize_group)
        .transpose()
        .map_err(bad_request)?;
    let os = q
        .os
        .as_deref()
        .map(str::parse::<OsType>)
        .transpose()
        .map_err(bad_request)?;

    let mut machines = state
        .db
        .list_machines()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    machines.retain(|m| {
        (group.is_none() || m.summary.group == group) && os.is_none_or(|os| m.summary.os == os)
    });
    if machines.is_empty() && (group.is_some() || os.is_some()) {
        return Err((
            StatusCode::NOT_FOUND,
            "no enrolled machines match that group and OS".into(),
        ));
    }
    Ok(machines)
}

/// The OS for a command that only fits one, such as a script. Windows unless the caller chose, so a
/// PowerShell script never reaches bash, and routine PC updates never touch a server.
fn single_os(q: &FleetQuery) -> Result<OsType, (StatusCode, String)> {
    q.os.as_deref().map_or(Ok(OsType::Windows), |os| {
        os.parse().map_err(|e| (StatusCode::BAD_REQUEST, e))
    })
}

/// Run one job on every machine `q` selects that supports `feature`; the rest are reported as
/// skipped, and so are other OSes when `only_os` is set. `make_job` returns the command summary and job for a machine's OS.
#[allow(clippy::too_many_arguments)]
async fn run_fleet_fanout<F>(
    state: &AppState,
    q: &FleetQuery,
    kind_name: &'static str,
    feature: Feature,
    only_os: Option<OsType>,
    wait_timeout: Duration,
    is_async: bool,
    make_job: F,
) -> Result<FleetJobResponse, (StatusCode, String)>
where
    F: Fn(OsType) -> Result<(String, JobKind), String>,
{
    let machines = fleet_targets(state, q)?;

    let futures = machines.into_iter().map(|row| {
        let state = state.clone();
        let planned = match require_support(&row, feature) {
            Err((_, reason)) => Err((true, reason)),
            Ok(()) if only_os.is_some_and(|os| os != row.summary.os) => Err((
                true,
                format!(
                    "sent to {} machines only; choose OS '{}' to reach this one",
                    only_os.unwrap_or_default().display_name(),
                    row.summary.os
                ),
            )),
            Ok(()) if !q.when_online && !state.live.is_online(&row.summary.machine_id) => {
                Err((false, "machine is offline".to_string()))
            }
            Ok(()) => make_job(row.summary.os)
                .and_then(|(cmd, job)| {
                    if q.when_online {
                        queue::check_can_wait(&job)?;
                    }
                    Ok((cmd, job))
                })
                .map_err(|e| (false, e)),
        };
        async move {
            let machine_id = row.summary.machine_id.clone();
            let hostname = row.summary.hostname.clone();
            let label = row.summary.label.clone();

            let (cmd, job) = match planned {
                Ok(p) => p,
                Err((skipped, reason)) => {
                    return FleetMachineJobResult {
                        machine_id,
                        hostname,
                        label,
                        dispatched: false,
                        skipped,
                        job: None,
                        error: Some(reason),
                    };
                }
            };

            if q.when_online && !state.live.is_online(&machine_id) {
                let queued = queue::enqueue(
                    &state,
                    &row,
                    kind_name,
                    &cmd,
                    &job,
                    wait_timeout,
                    q.expires_hours,
                );
                let (job, error) = match queued {
                    Ok(rec) => (Some(rec), None),
                    Err((_, e)) => (None, Some(e)),
                };
                return FleetMachineJobResult {
                    machine_id,
                    hostname,
                    label,
                    dispatched: false,
                    skipped: false,
                    job,
                    error,
                };
            }

            let dispatch_res = if is_async {
                dispatch_job_async(&state, &row, kind_name, &cmd, job).await
            } else {
                dispatch_and_wait_job(&state, &row, kind_name, &cmd, job, wait_timeout).await
            };

            match dispatch_res {
                Ok(rec) => {
                    let err = if is_async || rec.status == "completed" {
                        None
                    } else {
                        rec.error
                            .clone()
                            .or_else(|| Some(format!("job {}", rec.status)))
                    };
                    FleetMachineJobResult {
                        machine_id,
                        hostname,
                        label,
                        dispatched: true,
                        skipped: false,
                        job: Some(rec),
                        error: err,
                    }
                }
                Err((_, msg)) => FleetMachineJobResult {
                    machine_id,
                    hostname,
                    label,
                    dispatched: true,
                    skipped: false,
                    job: None,
                    error: Some(msg),
                },
            }
        }
    });

    let results = join_all(futures).await;
    let total_targets = results.len();
    let succeeded = results
        .iter()
        .filter(|r| {
            r.dispatched
                && r.job
                    .as_ref()
                    .map(|j| if is_async { j.status == "running" || j.status == "completed" } else { j.status == "completed" })
                    .unwrap_or(false)
        })
        .count();
    let skipped = results.iter().filter(|r| r.skipped).count();
    let queued = results
        .iter()
        .filter(|r| !r.dispatched && r.job.is_some())
        .count();
    let failed = total_targets.saturating_sub(succeeded + skipped + queued);

    Ok(FleetJobResponse {
        total_targets,
        succeeded,
        failed,
        skipped,
        queued,
        results,
    })
}

async fn admin_fleet_exec(
    headers: HeaderMap,
    Query(q): Query<FleetQuery>,
    State(state): State<AppState>,
    Json(req): Json<ExecRequest>,
) -> Result<Response, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let timeout_secs = req.timeout_secs.unwrap_or(60).clamp(1, 3600);
    let os = single_os(&q)?;
    let (kind, job) = exec_job(os, &req.script, timeout_secs);
    let resp = run_fleet_fanout(
        &state,
        &q,
        kind,
        Feature::Exec,
        Some(os),
        Duration::from_secs(timeout_secs + 10),
        q.r#async,
        |_| Ok((req.script.clone(), job.clone())),
    )
    .await?;
    let status = if q.r#async {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(resp)).into_response())
}

async fn admin_fleet_os_update(
    headers: HeaderMap,
    Query(q): Query<FleetQuery>,
    State(state): State<AppState>,
    body: Option<Json<WindowsUpdateRequest>>,
) -> Result<Response, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let os = single_os(&q)?;
    let (kind, cmd, job, timeout) = os_update_job(os, &req);
    let resp = run_fleet_fanout(
        &state,
        &q,
        kind,
        Feature::OsUpdate,
        Some(os),
        timeout,
        q.r#async,
        |_| Ok((cmd.clone(), job.clone())),
    )
    .await?;
    let status = if q.r#async {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(resp)).into_response())
}

async fn admin_fleet_winget(
    headers: HeaderMap,
    Query(q): Query<FleetQuery>,
    State(state): State<AppState>,
    body: Option<Json<WingetRequest>>,
) -> Result<Response, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let (package_id, cmd, timeout) = validate_winget_request(&req)?;
    let action = req.action;
    let resp = run_fleet_fanout(
        &state,
        &q,
        "winget",
        Feature::Winget,
        None,
        timeout,
        q.r#async,
        |_| {
            let job = JobKind::Winget {
                action,
                package_id: package_id.clone(),
            };
            Ok((cmd.clone(), job))
        },
    )
    .await?;
    let status = if q.r#async {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(resp)).into_response())
}

async fn admin_fleet_profile(
    headers: HeaderMap,
    Query(q): Query<FleetQuery>,
    State(state): State<AppState>,
) -> Result<Json<FleetJobResponse>, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let resp = run_fleet_fanout(
        &state,
        &q,
        "refresh_profile",
        Feature::Profile,
        None,
        Duration::from_secs(60),
        false,
        |_| Ok(("refresh_profile".into(), JobKind::RefreshProfile)),
    )
    .await?;
    Ok(Json(resp))
}

async fn admin_fleet_update(
    headers: HeaderMap,
    Query(q): Query<FleetQuery>,
    State(state): State<AppState>,
    body: Option<Json<SelfUpdateRequest>>,
) -> Result<Json<FleetJobResponse>, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let resp = run_fleet_fanout(
        &state,
        &q,
        "self_update",
        Feature::SelfUpdate,
        None,
        Duration::from_secs(120),
        false,
        |os| {
            let (download_url, expected_sha256) =
                resolve_update_params(&state, os, &req).map_err(|(_, e)| e)?;
            let job = JobKind::SelfUpdate {
                download_url: download_url.clone(),
                expected_sha256,
                target_version: req.target_version.clone(),
            };
            Ok((download_url, job))
        },
    )
    .await?;
    Ok(Json(resp))
}

async fn admin_fleet_sync_ssh_keys(
    headers: HeaderMap,
    Query(q): Query<FleetQuery>,
    State(state): State<AppState>,
    body: Option<Json<SyncSshKeysRequest>>,
) -> Result<Json<FleetJobResponse>, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let keys = if req.authorized_keys.is_empty() {
        state.authorized_ssh_keys.clone()
    } else {
        req.authorized_keys
    };
    if keys.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "no authorized SSH keys provided and server has no HOMESTEAD_SSH_KEYS configured".into(),
        ));
    }
    let cmd = format!("sync_ssh_keys ({} key(s))", keys.len());
    let resp = run_fleet_fanout(
        &state,
        &q,
        "sync_ssh_keys",
        Feature::SyncSshKeys,
        None,
        Duration::from_secs(60),
        false,
        |_| {
            let job = JobKind::SyncSshKeys {
                authorized_keys: keys.clone(),
            };
            Ok((cmd.clone(), job))
        },
    )
    .await?;
    Ok(Json(resp))
}

// --- Alerts Endpoints ---

async fn admin_alerts_status(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Result<Json<AlertsStatusResponse>, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    Ok(Json(state.alerts.status()))
}

async fn admin_alerts_test(
    headers: HeaderMap,
    State(state): State<AppState>,
    body: Option<Json<AlertTestRequest>>,
) -> Result<Json<AlertTestResponse>, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    if !state.alerts.is_enabled() {
        return Err((
            StatusCode::BAD_REQUEST,
            "Discord webhook alerts are not configured (set HOMESTEAD_DISCORD_WEBHOOK)".into(),
        ));
    }
    let req = body.map(|b| b.0).unwrap_or_default();
    let resp = state
        .alerts
        .send_test_alert(req.message.as_deref())
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
    Ok(Json(resp))
}

async fn admin_shell_upgrade(
    headers: HeaderMap,
    AxumPath(target): AxumPath<String>,
    Query(q): Query<TokenQuery>,
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
) -> Result<Response, (StatusCode, String)> {
    check_admin_auth_or_query(&headers, q.token.as_deref(), &state)?;
    let row = find_target(&state, &target)?;
    require_support(&row, Feature::Shell)?;
    if !state.live.is_online(&row.summary.machine_id) {
        return Err((
            StatusCode::CONFLICT,
            format!("machine '{}' is offline", row.summary.hostname),
        ));
    }
    let machine_id = row.summary.machine_id;
    Ok(ws
        .on_upgrade(move |socket| handle_admin_pty_socket(socket, state, machine_id))
        .into_response())
}

async fn handle_admin_pty_socket(socket: WebSocket, state: AppState, machine_id: String) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let session_id = Uuid::new_v4().to_string();
    let mut from_agent = state.live.register_pty_session(&session_id, &machine_id);

    // Forward PTY output from agent -> admin CLI
    let out_task = tokio::spawn(async move {
        while let Some(msg) = from_agent.recv().await {
            let is_close = matches!(msg, AdminPtyMessage::Close { .. });
            if send_ws_json(&mut ws_tx, &msg).await.is_err() || is_close {
                break;
            }
        }
    });

    let mut opened = false;
    while let Some(frame) = ws_rx.next().await {
        match frame {
            Ok(Message::Text(txt)) => match serde_json::from_str::<AdminPtyMessage>(&txt) {
                Ok(AdminPtyMessage::Open { cols, rows, shell }) => {
                    opened = true;
                    if !state.live.send_to_agent(
                        &machine_id,
                        ServerMessage::PtyOpen {
                            session_id: session_id.clone(),
                            cols,
                            rows,
                            shell,
                        },
                    ) {
                        break;
                    }
                }
                Ok(AdminPtyMessage::Data { data_b64 }) => {
                    if !state.live.send_to_agent(
                        &machine_id,
                        ServerMessage::PtyData {
                            session_id: session_id.clone(),
                            data_b64,
                        },
                    ) {
                        break;
                    }
                }
                Ok(AdminPtyMessage::Resize { cols, rows }) => {
                    let _ = state.live.send_to_agent(
                        &machine_id,
                        ServerMessage::PtyResize {
                            session_id: session_id.clone(),
                            cols,
                            rows,
                        },
                    );
                }
                Ok(AdminPtyMessage::Close { reason, .. }) => {
                    let _ = state.live.send_to_agent(
                        &machine_id,
                        ServerMessage::PtyClose {
                            session_id: session_id.clone(),
                            reason,
                        },
                    );
                    break;
                }
                _ => {}
            },
            Ok(Message::Close(_)) | Err(_) => break,
            _ => {}
        }
    }

    if opened {
        let _ = state.live.send_to_agent(
            &machine_id,
            ServerMessage::PtyClose {
                session_id: session_id.clone(),
                reason: Some("admin closed shell".into()),
            },
        );
    }
    state.live.remove_pty_session(&session_id);
    out_task.abort();
}

async fn admin_list_tokens(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Result<Json<Vec<TokenInfo>>, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let tokens = state
        .db
        .list_tokens()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(tokens))
}

async fn admin_create_token(
    headers: HeaderMap,
    State(state): State<AppState>,
    Json(req): Json<TokenCreateRequest>,
) -> Result<Json<TokenRotateResponse>, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let label = req.label.unwrap_or_else(|| "manual".to_string());
    let token = generate_secret_token("hse");
    let info = state
        .db
        .insert_enrollment_token(&token, &label)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(TokenRotateResponse {
        id: info.id,
        token,
        label: info.label,
        created_at: info.created_at,
        revoked_previous_count: 0,
    }))
}

async fn admin_rotate_tokens(
    headers: HeaderMap,
    State(state): State<AppState>,
    Json(req): Json<TokenCreateRequest>,
) -> Result<Json<TokenRotateResponse>, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let label = req.label.unwrap_or_else(|| "rotated".to_string());
    let resp = state
        .db
        .rotate_enrollment_tokens(&label)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    info!(id = %resp.id, revoked = resp.revoked_previous_count, "rotated enrollment tokens");
    Ok(Json(resp))
}

async fn admin_revoke_token(
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    State(state): State<AppState>,
) -> Result<StatusCode, (StatusCode, String)> {
    check_admin_auth(&headers, &state)?;
    let removed = state
        .db
        .revoke_token(&id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if removed {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err((StatusCode::NOT_FOUND, "active token not found".into()))
    }
}
