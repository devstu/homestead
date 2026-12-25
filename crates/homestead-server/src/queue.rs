//! Jobs that wait for an offline machine. When it comes online they run one at a time, oldest first.
//!
//! `job_runs.status` is the only record of a job's state: `queued` means waiting. `queued_jobs` holds
//! what is needed to send it. A job that was sent is never sent again, even if the machine drops off
//! before answering, because it may already have run.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, TimeDelta, Utc};
use homestead_common::protocol::{
    JobKind, JobRunRecord, JobStreamEvent, RebootPolicy, ServerMessage,
};
use homestead_common::queue::{DEFAULT_EXPIRES_HOURS, MAX_EXPIRES_HOURS, QueuedJob};
use tracing::{info, warn};
use uuid::Uuid;

use crate::db::{Database, MachineRow};
use crate::http::{check_admin_auth, require_support, time_out_job};
use crate::state::{AppState, LiveRegistry};

const TICK: Duration = Duration::from_secs(60);

type ApiError = (StatusCode, String);

// --- Storage ---

/// Times are Unix milliseconds.
pub(crate) const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS queued_jobs (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id       TEXT NOT NULL UNIQUE REFERENCES jobs(job_id) ON DELETE CASCADE,
    machine_id   TEXT NOT NULL REFERENCES machines(machine_id) ON DELETE CASCADE,
    job_json     TEXT NOT NULL,
    timeout_secs INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_queued_jobs_machine
    ON queued_jobs(machine_id, id);
"#;

struct Claimed {
    job_id: String,
    job_json: String,
    timeout: Duration,
}

impl Database {
    fn insert_queued_job(
        &self,
        machine_id: &str,
        kind: &str,
        command: &str,
        job: &JobKind,
        timeout: Duration,
        expires_at: DateTime<Utc>,
    ) -> Result<String> {
        let job_id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        let guard = self.conn.lock().unwrap();
        guard.execute(
            "INSERT INTO jobs (job_id, kind, command, created_at) VALUES (?1, ?2, ?3, ?4)",
            &[
                job_id.as_str().into(),
                kind.into(),
                command.into(),
                now.as_str().into(),
            ],
        )?;
        guard.execute(
            "INSERT INTO queued_jobs (job_id, machine_id, job_json, timeout_secs, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            &[
                job_id.as_str().into(),
                machine_id.into(),
                serde_json::to_string(job)?.into(),
                timeout.as_secs().into(),
                expires_at.timestamp_millis().into(),
            ],
        )?;
        // Last, because this row is what makes the job exist.
        guard.execute(
            "INSERT INTO job_runs (job_id, machine_id, status, stdout, stderr, created_at)
             VALUES (?1, ?2, 'queued', '', '', ?3)",
            &[job_id.as_str().into(), machine_id.into(), now.as_str().into()],
        )?;
        Ok(job_id)
    }

    /// `(job_id, machine_id, expires_at)` of every waiting job, oldest first.
    fn waiting_jobs(&self) -> Result<Vec<(String, String, i64)>> {
        self.conn
            .lock()
            .unwrap()
            .query_all(
                "SELECT q.job_id, q.machine_id, q.expires_at FROM queued_jobs q
                 JOIN job_runs r ON r.job_id = q.job_id
                 WHERE r.status = 'queued' ORDER BY q.id",
                &[],
            )?
            .iter()
            .map(|r| Ok((r.get_text(0)?, r.get_text(1)?, r.get_i64(2)?)))
            .collect()
    }

    /// Mark a machine's oldest waiting job as running and return it.
    fn claim_queued_job(&self, machine_id: &str) -> Result<Option<Claimed>> {
        let now = Utc::now();
        let guard = self.conn.lock().unwrap();
        let Some(r) = guard.query_opt(
            "SELECT q.job_id, q.job_json, q.timeout_secs FROM queued_jobs q
             JOIN job_runs r ON r.job_id = q.job_id
             WHERE q.machine_id = ?1 AND q.expires_at > ?2 AND r.status = 'queued'
             ORDER BY q.id LIMIT 1",
            &[machine_id.into(), now.timestamp_millis().into()],
        )?
        else {
            return Ok(None);
        };
        let claimed = Claimed {
            job_id: r.get_text(0)?,
            job_json: r.get_text(1)?,
            timeout: Duration::from_secs(r.get_i64(2)?.max(1) as u64),
        };
        // The run starts now. `jobs.created_at` keeps the time it was requested.
        guard.execute(
            "UPDATE job_runs SET status = 'running', created_at = ?1 WHERE job_id = ?2",
            &[now.to_rfc3339().into(), claimed.job_id.as_str().into()],
        )?;
        Ok(Some(claimed))
    }

    /// Put back a claimed job that could not be sent.
    fn unclaim_queued_job(&self, job_id: &str) -> Result<()> {
        self.conn.lock().unwrap().execute(
            "UPDATE job_runs SET status = 'queued' WHERE job_id = ?1 AND status = 'running'",
            &[job_id.into()],
        )?;
        Ok(())
    }

    /// End a job that is still waiting. False if it is not waiting any more.
    fn end_waiting_job(&self, job_id: &str, status: &str, reason: &str) -> Result<bool> {
        let changed = self.conn.lock().unwrap().execute(
            "UPDATE job_runs SET status = ?1, error = ?2, finished_at = ?3
             WHERE job_id = ?4 AND status = 'queued'",
            &[
                status.into(),
                reason.into(),
                Utc::now().to_rfc3339().into(),
                job_id.into(),
            ],
        )?;
        Ok(changed > 0)
    }

    fn purge_finished_queue_rows(&self) -> Result<()> {
        self.conn.lock().unwrap().execute(
            "DELETE FROM queued_jobs WHERE job_id NOT IN (
                 SELECT job_id FROM job_runs WHERE status IN ('queued', 'running'))",
            &[],
        )?;
        Ok(())
    }
}

// --- Queueing ---

/// Whether a job may run hours later, when someone has just turned the machine on.
pub(crate) fn check_can_wait(job: &JobKind) -> Result<(), String> {
    // Every kind is listed, so that a new one is a deliberate choice.
    match job {
        JobKind::WindowsUpdate {
            reboot_policy: RebootPolicy::Now,
            ..
        }
        | JobKind::LinuxUpdate {
            reboot_policy: RebootPolicy::Now,
            ..
        } => Err("a job that restarts the machine right away cannot wait for it to come online; use another reboot policy".into()),
        JobKind::RunPowershell { .. }
        | JobKind::RunBash { .. }
        | JobKind::SelfUpdate { .. }
        | JobKind::WindowsUpdate { .. }
        | JobKind::LinuxUpdate { .. }
        | JobKind::Winget { .. } => Ok(()),
        JobKind::RefreshProfile
        | JobKind::Identify { .. }
        | JobKind::RenameHost { .. }
        | JobKind::SyncSshKeys { .. }
        | JobKind::Reboot { .. }
        | JobKind::FilePush { .. }
        | JobKind::FilePull { .. }
        | JobKind::Power { .. } => {
            Err("this kind of job cannot wait for a machine to come online".into())
        }
    }
}

/// Store a job until its machine is online.
pub(crate) fn enqueue(
    state: &AppState,
    row: &MachineRow,
    kind: &str,
    command: &str,
    job: &JobKind,
    timeout: Duration,
    expires_hours: Option<u32>,
) -> Result<JobRunRecord, ApiError> {
    require_support(row, job.feature())?;
    check_can_wait(job).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let hours = expires_hours
        .unwrap_or(DEFAULT_EXPIRES_HOURS)
        .clamp(1, MAX_EXPIRES_HOURS);
    let expires_at = Utc::now() + TimeDelta::hours(hours.into());
    let machine_id = &row.summary.machine_id;
    let job_id = state
        .db
        .insert_queued_job(machine_id, kind, command, job, timeout, expires_at)
        .map_err(internal)?;
    let rec = find_job(state, &job_id)?;
    info!(hostname = %row.summary.hostname, %job_id, kind, %expires_at, "job is waiting for its machine");
    // It may have connected since the caller looked.
    deliver(state, machine_id);
    Ok(rec)
}

// --- Delivery ---

/// Marks a machine's queue as being worked on until dropped, so that its jobs never overlap.
pub(crate) struct DeliveryGuard {
    live: Arc<LiveRegistry>,
    machine_id: String,
}

impl DeliveryGuard {
    pub(crate) fn acquire(state: &AppState, machine_id: &str) -> Option<Self> {
        let added = state
            .live
            .queue_running
            .lock()
            .unwrap()
            .insert(machine_id.to_string());
        added.then(|| Self {
            live: state.live.clone(),
            machine_id: machine_id.to_string(),
        })
    }
}

impl Drop for DeliveryGuard {
    fn drop(&mut self) {
        self.live
            .queue_running
            .lock()
            .unwrap()
            .remove(&self.machine_id);
    }
}

/// Run a machine's waiting jobs in the background. Does nothing if it is offline or already busy
/// with them. `tick` calls this too, so a missed call only delays a job.
pub(crate) fn deliver(state: &AppState, machine_id: &str) {
    if !state.live.is_online(machine_id) {
        return;
    }
    let Some(guard) = DeliveryGuard::acquire(state, machine_id) else {
        return;
    };
    let state = state.clone();
    tokio::spawn(async move {
        if let Err(e) = run_waiting_jobs(&state, &guard.machine_id).await {
            warn!(machine_id = %guard.machine_id, error = %e, "could not run waiting jobs");
        }
        drop(guard);
    });
}

async fn run_waiting_jobs(state: &AppState, machine_id: &str) -> Result<()> {
    while state.live.is_online(machine_id) {
        let Some(claimed) = state.db.claim_queued_job(machine_id)? else {
            break;
        };
        let job_id = claimed.job_id.as_str();
        let job = match sendable(state, machine_id, &claimed.job_json) {
            Ok(job) => job,
            Err(reason) => {
                warn!(%machine_id, %job_id, %reason, "waiting job cannot run");
                state.db.unclaim_queued_job(job_id)?;
                end_waiting(state, job_id, "failed", &reason)?;
                continue;
            }
        };

        state.live.ensure_job_stream(job_id);
        let waiter = state.live.register_job_waiter(job_id);
        let sent = state.live.send_to_agent(
            machine_id,
            ServerMessage::JobDispatch {
                job_id: job_id.to_string(),
                job,
            },
        );
        if !sent {
            state.live.cancel_job_waiter(job_id);
            state.db.unclaim_queued_job(job_id)?;
            break;
        }
        info!(%machine_id, %job_id, "sent a waiting job");
        // The connection handler stores the result, including when the machine disconnects.
        if tokio::time::timeout(claimed.timeout, waiter).await.is_err() {
            time_out_job(state, job_id, machine_id, claimed.timeout);
        }
    }
    Ok(())
}

/// The stored job, if this machine and this server version can still run it.
fn sendable(state: &AppState, machine_id: &str, job_json: &str) -> Result<JobKind, String> {
    let job: JobKind = serde_json::from_str(job_json)
        .map_err(|e| format!("this server version cannot read the stored job: {e}"))?;
    let row = state
        .db
        .find_machine(machine_id)
        .map_err(|e| e.to_string())?
        .ok_or("the machine was deleted")?;
    require_support(&row, job.feature()).map_err(|(_, e)| e)?;
    Ok(job)
}

/// End a waiting job without running it, and tell anyone following it.
fn end_waiting(state: &AppState, job_id: &str, status: &str, reason: &str) -> Result<bool> {
    if !state.db.end_waiting_job(job_id, status, reason)? {
        return Ok(false);
    }
    if let Some(job) = state.db.get_job_run(job_id)? {
        state
            .live
            .publish_job_event(job_id, JobStreamEvent::Completed { job });
    }
    state.live.close_job_stream(job_id);
    Ok(true)
}

/// Expire old jobs, and run waiting jobs of machines that are online.
pub fn spawn_queue(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(TICK);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if let Err(e) = tick(&state, Utc::now()) {
                warn!(error = %e, "job queue check failed; trying again in a minute");
            }
        }
    })
}

fn tick(state: &AppState, now: DateTime<Utc>) -> Result<()> {
    for (job_id, machine_id, expires_at) in state.db.waiting_jobs()? {
        if expires_at > now.timestamp_millis() {
            deliver(state, &machine_id);
        } else if end_waiting(state, &job_id, "expired", "expired before it could run")? {
            info!(%machine_id, %job_id, "waiting job expired");
        }
    }
    state.db.purge_finished_queue_rows()
}

// --- API ---

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/admin/queue", get(list_queue))
        .route("/api/admin/jobs/{job_id}/cancel", post(cancel_job))
}

fn internal(e: anyhow::Error) -> ApiError {
    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

fn find_job(state: &AppState, job_id: &str) -> Result<JobRunRecord, ApiError> {
    state
        .db
        .get_job_run(job_id)
        .map_err(internal)?
        .ok_or_else(|| (StatusCode::NOT_FOUND, format!("job '{job_id}' not found")))
}

async fn list_queue(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Result<Json<Vec<QueuedJob>>, ApiError> {
    check_admin_auth(&headers, &state)?;
    let mut out = Vec::new();
    for (job_id, _, expires_at) in state.db.waiting_jobs().map_err(internal)? {
        // It may have been deleted with its machine since.
        if let Some(job) = state.db.get_job_run(&job_id).map_err(internal)? {
            let expires_at = DateTime::from_timestamp_millis(expires_at).unwrap_or_default();
            out.push(QueuedJob { job, expires_at });
        }
    }
    Ok(Json(out))
}

async fn cancel_job(
    headers: HeaderMap,
    AxumPath(job_id): AxumPath<String>,
    State(state): State<AppState>,
) -> Result<Json<JobRunRecord>, ApiError> {
    check_admin_auth(&headers, &state)?;
    let ended = end_waiting(&state, &job_id, "cancelled", "cancelled before it ran").map_err(internal)?;
    let job = find_job(&state, &job_id)?;
    if !ended {
        return Err((
            StatusCode::CONFLICT,
            format!("only a waiting job can be cancelled; this one is {}", job.status),
        ));
    }
    Ok(Json(job))
}

#[cfg(test)]
#[path = "queue_tests.rs"]
mod tests;
