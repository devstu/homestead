//! Keeps the agent on each Windows PC at the server's version.
//!
//! A bad agent could cut off every PC at once, so PCs are updated one at a time. The next one starts only after
//! the last one has connected with the new agent. If a PC does not, updates stop until it does or the owner
//! decides to go on.

use std::time::Duration;

use anyhow::Result;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, TimeDelta, Utc};
use homestead_common::os::OsType;
use homestead_common::protocol::{JobKind, SelfUpdateRequest};
use serde::Serialize;
use tracing::{info, warn};

use crate::db::{Database, MachineRow};
use crate::http::{check_admin_auth, dispatch_and_wait_job, resolve_update_params};
use crate::queue::DeliveryGuard;
use crate::releases::{ReleaseStatus, Version};
use crate::state::AppState;

const TICK: Duration = Duration::from_secs(30);
const JOB_TIMEOUT: Duration = Duration::from_secs(120);
/// How long a PC may take from the start of its update until it is back with the new agent.
const TIME_TO_RETURN: TimeDelta = TimeDelta::minutes(5);
/// How long to leave a PC alone after its agent reported that it could not update.
const RETRY_AFTER: TimeDelta = TimeDelta::hours(24);

// --- Storage ---

/// The last automatic update sent to each PC. `sent_at` is in Unix milliseconds.
/// `swapped`: the agent said it had replaced itself. `error`: the update failed and the old agent still works.
pub(crate) const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS agent_updates (
    machine_id TEXT PRIMARY KEY REFERENCES machines(machine_id) ON DELETE CASCADE,
    version    TEXT NOT NULL,
    sent_at    INTEGER NOT NULL,
    swapped    INTEGER NOT NULL DEFAULT 0,
    error      TEXT
);
"#;

struct Sent {
    at: i64,
    swapped: bool,
    error: Option<String>,
}

impl Database {
    fn record_update_sent(&self, machine_id: &str, version: Version, now: DateTime<Utc>) -> Result<()> {
        self.conn.lock().unwrap().execute(
            "INSERT OR REPLACE INTO agent_updates (machine_id, version, sent_at) VALUES (?1, ?2, ?3)",
            &[
                machine_id.into(),
                version.to_string().into(),
                now.timestamp_millis().into(),
            ],
        )?;
        Ok(())
    }

    fn record_update_swapped(&self, machine_id: &str) -> Result<()> {
        self.conn.lock().unwrap().execute(
            "UPDATE agent_updates SET swapped = 1 WHERE machine_id = ?1",
            &[machine_id.into()],
        )?;
        Ok(())
    }

    fn record_update_failed(&self, machine_id: &str, error: &str) -> Result<()> {
        self.conn.lock().unwrap().execute(
            "UPDATE agent_updates SET error = ?2 WHERE machine_id = ?1",
            &[machine_id.into(), error.into()],
        )?;
        Ok(())
    }

    fn update_sent(&self, machine_id: &str, version: Version) -> Result<Option<Sent>> {
        self.conn
            .lock()
            .unwrap()
            .query_opt(
                "SELECT sent_at, swapped, error FROM agent_updates WHERE machine_id = ?1 AND version = ?2",
                &[machine_id.into(), version.to_string().into()],
            )?
            .map(|r| {
                Ok(Sent {
                    at: r.get_i64(0)?,
                    swapped: r.get_i64(1)? != 0,
                    error: r.get_opt_text(2)?,
                })
            })
            .transpose()
    }

    fn has_running_job(&self, machine_id: &str) -> Result<bool> {
        let running = self.conn.lock().unwrap().query_opt(
            "SELECT 1 FROM job_runs WHERE machine_id = ?1 AND status = 'running' LIMIT 1",
            &[machine_id.into()],
        )?;
        Ok(running.is_some())
    }
}

// --- Deciding ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    On,
    /// Turned off in the server's settings.
    Off,
    /// The owner put their own agent file on the server, and its version is not known.
    OwnFile,
}

fn mode(state: &AppState) -> Mode {
    let bundled = state
        .bundled_agents_dir
        .as_ref()
        .zip(OsType::Windows.agent_file_name())
        .map(|(dir, name)| dir.join(name));
    if !state.auto_update_agents {
        Mode::Off
    } else if bundled.is_some_and(|path| path.exists() && state.agent_binary_path(OsType::Windows) == Some(path)) {
        Mode::On
    } else {
        Mode::OwnFile
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
struct Problem {
    hostname: String,
    online: bool,
    error: Option<String>,
}

/// Windows PCs and their agents.
struct Fleet {
    current: usize,
    /// Older than the server.
    old: Vec<MachineRow>,
    /// The PC being updated right now.
    updating: Option<String>,
    /// The PC that did not come back with the new agent.
    stuck: Option<(MachineRow, Sent)>,
    /// PCs that reported a failure and still run the old agent.
    failed: Vec<Problem>,
    next: Option<MachineRow>,
}

fn look(state: &AppState, target: Version, now: DateTime<Utc>) -> Result<Fleet> {
    let mut fleet = Fleet {
        current: 0,
        old: vec![],
        updating: None,
        stuck: None,
        failed: vec![],
        next: None,
    };
    for row in state.db.list_machines()? {
        let m = &row.summary;
        // An agent with an unknown version may be the owner's own build. Leave it alone.
        let Some(version) = m.agent_version.as_deref().and_then(|v| v.parse::<Version>().ok()) else {
            continue;
        };
        if m.os != OsType::Windows {
            continue;
        }
        if version >= target {
            fleet.current += 1;
            continue;
        }
        let online = state.live.is_online(&m.machine_id);
        let sent = state.db.update_sent(&m.machine_id, target)?;
        let waited = sent.as_ref().map(|sent| TimeDelta::milliseconds(now.timestamp_millis() - sent.at));
        let due = match (sent, waited) {
            (Some(Sent { error: Some(error), .. }), Some(waited)) => {
                fleet.failed.push(Problem {
                    hostname: m.hostname.clone(),
                    online,
                    error: Some(error),
                });
                waited >= RETRY_AFTER
            }
            (Some(_), Some(waited)) if waited < TIME_TO_RETURN => {
                fleet.updating = Some(m.hostname.clone());
                false
            }
            (Some(sent), _) => {
                fleet.stuck = Some((row.clone(), sent));
                false
            }
            (None, _) => true,
        };
        if due && online && fleet.next.is_none() && !is_busy(state, &m.machine_id)? {
            fleet.next = Some(row.clone());
        }
        fleet.old.push(row);
    }
    if fleet.updating.is_some() || fleet.stuck.is_some() {
        fleet.next = None;
    }
    Ok(fleet)
}

/// An update restarts the agent, which would end whatever it is doing.
fn is_busy(state: &AppState, machine_id: &str) -> Result<bool> {
    Ok(state.live.has_terminal(machine_id)
        || state.live.health_running.lock().unwrap().contains(machine_id)
        || state.db.has_running_job(machine_id)?)
}

// --- Updating ---

/// Keep PCs up to date. The first look is after one tick, so PCs can reconnect after a server restart.
pub fn spawn_agent_updates(state: AppState) -> tokio::task::JoinHandle<()> {
    match mode(&state) {
        Mode::On => {}
        Mode::Off => info!("automatic agent updates are off"),
        Mode::OwnFile => info!("automatic agent updates are off, because the agent file is not the one that came with this server"),
    }
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(TICK).await;
            if let Err(e) = tick(&state, Version::of_this_server(), Utc::now()).await {
                warn!(error = %e, "automatic agent update check failed; trying again soon");
            }
        }
    })
}

/// Update one PC, if it is time to. Returns when its agent has gone to restart or has reported a failure.
async fn tick(state: &AppState, target: Version, now: DateTime<Utc>) -> Result<()> {
    if mode(state) != Mode::On {
        return Ok(());
    }
    let fleet = look(state, target, now)?;
    if let Some((row, sent)) = &fleet.stuck {
        let m = &row.summary;
        // It never said it had replaced its agent, and it is back: it slept or lost its network meanwhile.
        if !sent.swapped && state.live.is_online(&m.machine_id) {
            warn!(hostname = %m.hostname, "lost contact during an automatic agent update");
            state
                .db
                .record_update_failed(&m.machine_id, "lost contact during the update")?;
        }
        return Ok(());
    }
    match fleet.next {
        Some(row) => update(state, &row, target, now).await,
        None => Ok(()),
    }
}

async fn update(state: &AppState, row: &MachineRow, target: Version, now: DateTime<Utc>) -> Result<()> {
    let m = &row.summary;
    // Waiting jobs must not start while the agent is about to restart.
    let Some(_guard) = DeliveryGuard::acquire(state, &m.machine_id) else {
        return Ok(());
    };
    let (download_url, expected_sha256) =
        resolve_update_params(state, m.os, &SelfUpdateRequest::default()).map_err(|(_, e)| anyhow::anyhow!(e))?;
    info!(hostname = %m.hostname, from = m.agent_version.as_deref(), to = %target, "updating an agent");
    state.db.record_update_sent(&m.machine_id, target, now)?;
    let command = format!("{download_url} (automatic)");
    let job = JobKind::SelfUpdate {
        download_url,
        expected_sha256,
        target_version: Some(target.to_string()),
    };
    let result = dispatch_and_wait_job(state, row, "self_update", &command, job, JOB_TIMEOUT).await;
    match result {
        Ok(rec) if rec.status == "completed" => {
            state.db.record_update_swapped(&m.machine_id)?;
            for _ in 0..60 {
                if !state.live.is_online(&m.machine_id) {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
        // An exit code means that the agent itself reported the failure.
        Ok(rec) if rec.exit_code.is_some() => {
            let error = rec.error.unwrap_or_else(|| "the agent gave no reason".into());
            warn!(hostname = %m.hostname, %error, "an agent could not update itself");
            state.db.record_update_failed(&m.machine_id, &error)?;
        }
        // Nothing was sent.
        Err((StatusCode::CONFLICT, error)) => state.db.record_update_failed(&m.machine_id, &error)?,
        // It is not known how far it got. The next ticks find out.
        Ok(_) | Err(_) => {}
    }
    Ok(())
}

// --- API ---

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/admin/versions", get(versions))
        .route("/api/admin/versions/continue", post(go_on))
}

#[derive(Debug, Serialize)]
struct Versions {
    server_version: String,
    /// Missing if the check is turned off.
    release: Option<ReleaseStatus>,
    agents: AgentVersions,
}

#[derive(Debug, Serialize)]
struct AgentVersions {
    automatic: Mode,
    current: usize,
    old: Vec<String>,
    updating: Option<String>,
    /// Automatic updates wait for this PC or for the owner.
    stuck: Option<Problem>,
    failed: Vec<Problem>,
}

type ApiError = (StatusCode, String);

fn internal(e: anyhow::Error) -> ApiError {
    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

async fn versions(headers: HeaderMap, State(state): State<AppState>) -> Result<Json<Versions>, ApiError> {
    check_admin_auth(&headers, &state)?;
    let server = Version::of_this_server();
    let fleet = look(&state, server, Utc::now()).map_err(internal)?;
    Ok(Json(Versions {
        server_version: server.to_string(),
        release: state.releases.as_ref().map(|r| r.status()),
        agents: AgentVersions {
            automatic: mode(&state),
            current: fleet.current,
            old: fleet.old.into_iter().map(|r| r.summary.hostname).collect(),
            updating: fleet.updating,
            stuck: fleet.stuck.map(|(row, sent)| Problem {
                online: state.live.is_online(&row.summary.machine_id),
                hostname: row.summary.hostname,
                error: sent.error,
            }),
            failed: fleet.failed,
        },
    }))
}

/// The owner decided to update the other PCs even though one did not come back. That one is tried again in a day.
async fn go_on(headers: HeaderMap, State(state): State<AppState>) -> Result<StatusCode, ApiError> {
    check_admin_auth(&headers, &state)?;
    let fleet = look(&state, Version::of_this_server(), Utc::now()).map_err(internal)?;
    let Some((row, _)) = fleet.stuck else {
        return Err((StatusCode::CONFLICT, "automatic updates are not stopped".into()));
    };
    state
        .db
        .record_update_failed(&row.summary.machine_id, "did not come back with the new agent")
        .map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
#[path = "auto_update_tests.rs"]
mod tests;
