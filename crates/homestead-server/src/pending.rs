//! Machines that asked to join and wait for the owner's approval.
//!
//! The installer page gives the enrollment token to any device on the network, so the token only lets a machine
//! ask. Until it is approved a machine is not in the `machines` table, and so it cannot connect and nothing else
//! in the server can reach it or count it.

use std::net::IpAddr;

use anyhow::Result;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use homestead_common::auth::approval_code;
use homestead_common::protocol::{EnrollRequest, MachineProfile, PendingMachine};
use tracing::{info, warn};

use crate::db::{Database, parse_dt};
use crate::http::check_admin_auth;
use crate::state::AppState;

/// Keeps one device from filling the database with requests.
const MAX_PENDING: i64 = 50;

type ApiError = (StatusCode, String);

pub(crate) const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS pending_machines (
    code           TEXT PRIMARY KEY,
    public_key_b64 TEXT NOT NULL,
    machine_id     TEXT NOT NULL,
    label          TEXT,
    profile_json   TEXT NOT NULL,
    address        TEXT NOT NULL,
    requested_at   TEXT NOT NULL
);
"#;

struct Request {
    machine: PendingMachine,
    public_key_b64: String,
    profile: MachineProfile,
}

impl Database {
    /// False if too many machines are waiting. Asking again with the same key updates the first request.
    fn insert_pending(&self, req: &EnrollRequest, code: &str, public_key_b64: &str, address: IpAddr, now: DateTime<Utc>) -> Result<bool> {
        let changed = self.conn.lock().unwrap().execute(
            "INSERT INTO pending_machines (code, public_key_b64, machine_id, label, profile_json, address, requested_at)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7
             WHERE (SELECT COUNT(*) FROM pending_machines WHERE code != ?1) < ?8
             ON CONFLICT(code) DO UPDATE SET
                machine_id = excluded.machine_id,
                label = excluded.label,
                profile_json = excluded.profile_json,
                address = excluded.address,
                requested_at = excluded.requested_at
             WHERE pending_machines.public_key_b64 = excluded.public_key_b64",
            &[
                code.into(),
                public_key_b64.into(),
                req.machine_id.as_str().into(),
                req.label.clone().into(),
                serde_json::to_string(&req.profile)?.into(),
                address.to_canonical().to_string().into(),
                now.to_rfc3339().into(),
                MAX_PENDING.into(),
            ],
        )?;
        Ok(changed > 0)
    }

    /// Oldest first. Asking again keeps a machine's place, so rows do not move under the owner's cursor.
    fn pending(&self) -> Result<Vec<Request>> {
        let rows = self.conn.lock().unwrap().query_all(
            "SELECT code, public_key_b64, machine_id, label, profile_json, address, requested_at
             FROM pending_machines ORDER BY rowid",
            &[],
        )?;
        rows.iter()
            .map(|r| {
                let profile: MachineProfile = serde_json::from_str(&r.get_text(4)?)?;
                Ok(Request {
                    machine: PendingMachine {
                        code: r.get_text(0)?,
                        machine_id: r.get_text(2)?,
                        hostname: profile.hostname.clone(),
                        label: r.get_opt_text(3)?,
                        os: profile.os.unwrap_or_default(),
                        os_name: format!("{} {}", profile.os_name, profile.os_version).trim().to_string(),
                        address: r.get_text(5)?,
                        requested_at: parse_dt(&r.get_text(6)?)?,
                    },
                    public_key_b64: r.get_text(1)?,
                    profile,
                })
            })
            .collect()
    }

    /// Remove one request, or all of them. Returns how many there were.
    fn delete_pending(&self, code: Option<&str>) -> Result<usize> {
        let guard = self.conn.lock().unwrap();
        match code {
            Some(code) => guard.execute("DELETE FROM pending_machines WHERE code = ?1", &[code.into()]),
            None => guard.execute("DELETE FROM pending_machines", &[]),
        }
    }

    fn delete_pending_of_machine(&self, machine_id: &str) -> Result<usize> {
        self.conn.lock().unwrap().execute(
            "DELETE FROM pending_machines WHERE machine_id = ?1",
            &[machine_id.into()],
        )
    }
}

/// Store a machine's request to join. `req` must already be checked.
pub(crate) fn ask(
    state: &AppState,
    req: &EnrollRequest,
    public_key_b64: &str,
    address: IpAddr,
) -> Result<DateTime<Utc>, ApiError> {
    let now = Utc::now();
    let code = approval_code(public_key_b64).map_err(internal)?;
    let stored = state
        .db
        .insert_pending(req, &code, public_key_b64, address, now)
        .map_err(internal)?;
    if !stored {
        warn!(%address, "enrollment rejected: too many machines are waiting for approval");
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "too many machines are waiting for approval; approve or reject some in the dashboard, then run the installer again".into(),
        ));
    }
    info!(%code, hostname = %req.profile.hostname, %address, "a machine asks to join and waits for approval");
    Ok(now)
}

// --- API ---

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/admin/pending", get(list).delete(reject_all))
        .route("/api/admin/pending/{code}", delete(reject))
        .route("/api/admin/pending/{code}/approve", post(approve))
}

fn internal(e: anyhow::Error) -> ApiError {
    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

/// People may type a code by hand.
fn find(state: &AppState, code: &str) -> Result<Request, ApiError> {
    let plain = |code: &str| code.replace(['-', ' '], "").to_ascii_uppercase();
    state
        .db
        .pending()
        .map_err(internal)?
        .into_iter()
        .find(|r| plain(&r.machine.code) == plain(code))
        .ok_or_else(|| (StatusCode::NOT_FOUND, format!("no machine with code '{code}' is waiting for approval")))
}

async fn list(headers: HeaderMap, State(state): State<AppState>) -> Result<Json<Vec<PendingMachine>>, ApiError> {
    check_admin_auth(&headers, &state)?;
    let waiting = state.db.pending().map_err(internal)?;
    Ok(Json(waiting.into_iter().map(|r| r.machine).collect()))
}

async fn approve(
    headers: HeaderMap,
    AxumPath(code): AxumPath<String>,
    State(state): State<AppState>,
) -> Result<Json<PendingMachine>, ApiError> {
    check_admin_auth(&headers, &state)?;
    let Request { machine, public_key_b64, profile } = find(&state, &code)?;
    state
        .db
        .upsert_enrolled_machine(&machine.machine_id, &public_key_b64, machine.label.as_deref(), &profile)
        .map_err(internal)?
        .ok_or_else(|| {
            (
                StatusCode::CONFLICT,
                format!(
                    "'{}' has the ID of a machine that is already enrolled with a different key; remove that one first, or reject this one",
                    machine.hostname
                ),
            )
        })?;
    // Any other request with this ID is an older install of the same machine, or a fake.
    state.db.delete_pending_of_machine(&machine.machine_id).map_err(internal)?;
    if let Err(e) = state.regenerate_ssh_config() {
        warn!(error = %e, "failed to regenerate ssh_config after approval");
    }
    info!(code = %machine.code, machine_id = %machine.machine_id, hostname = %machine.hostname, "approved machine");
    Ok(Json(machine))
}

async fn reject(
    headers: HeaderMap,
    AxumPath(code): AxumPath<String>,
    State(state): State<AppState>,
) -> Result<Json<PendingMachine>, ApiError> {
    check_admin_auth(&headers, &state)?;
    let machine = find(&state, &code)?.machine;
    state.db.delete_pending(Some(&machine.code)).map_err(internal)?;
    info!(code = %machine.code, hostname = %machine.hostname, "rejected machine");
    Ok(Json(machine))
}

async fn reject_all(headers: HeaderMap, State(state): State<AppState>) -> Result<Json<usize>, ApiError> {
    check_admin_auth(&headers, &state)?;
    let count = state.db.delete_pending(None).map_err(internal)?;
    info!(count, "rejected all waiting machines");
    Ok(Json(count))
}
