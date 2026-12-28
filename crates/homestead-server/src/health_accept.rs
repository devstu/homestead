//! Accepted health warnings: known problems that should not be reported again until they change.
//!
//! Stored reports are never edited. What was accepted is applied each time a report is read.

use anyhow::Result;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use homestead_common::health::{Grade, HealthAccept, HealthReport, MachineHealth};

use crate::db::Database;
use crate::health::{ApiError, UNFINISHED_CHECK, internal, machine_health};
use crate::http::{check_admin_auth, find_target};
use crate::state::AppState;

/// `(item, detail)` as they were in the report when they were accepted.
type Accepted = (String, String);

impl Database {
    /// The latest report, with accepted warnings marked and left out of the overall grade.
    pub fn latest_health(&self, machine_id: &str) -> Result<Option<HealthReport>> {
        let Some(mut report) = self.latest_health_report(machine_id)? else {
            return Ok(None);
        };
        apply(&mut report, &self.accepted_health(machine_id)?);
        Ok(Some(report))
    }

    fn accepted_health(&self, machine_id: &str) -> Result<Vec<Accepted>> {
        self.conn
            .lock()
            .unwrap()
            .query_all(
                "SELECT item, detail FROM health_accepted WHERE machine_id = ?1",
                &[machine_id.into()],
            )?
            .iter()
            .map(|r| Ok((r.get_text(0)?, r.get_text(1)?)))
            .collect()
    }

    fn accept_health(&self, machine_id: &str, item: &str, detail: &str) -> Result<()> {
        self.conn.lock().unwrap().execute(
            "INSERT OR IGNORE INTO health_accepted (machine_id, item, detail) VALUES (?1, ?2, ?3)",
            &[machine_id.into(), item.into(), detail.into()],
        )?;
        Ok(())
    }

    fn unaccept_health(&self, machine_id: &str, item: &str, detail: &str) -> Result<()> {
        self.conn.lock().unwrap().execute(
            "DELETE FROM health_accepted WHERE machine_id = ?1 AND item = ?2 AND detail = ?3",
            &[machine_id.into(), item.into(), detail.into()],
        )?;
        Ok(())
    }
}

fn apply(report: &mut HealthReport, accepted: &[Accepted]) {
    for i in &mut report.items {
        i.accepted = matches!(i.grade, Grade::Red | Grade::Yellow)
            && i.item != UNFINISHED_CHECK
            && accepted
                .iter()
                .any(|(item, detail)| *item == i.item && covers(detail, &i.detail));
    }
    // Below the open warnings, above the checks that passed.
    report.items.sort_by_key(|i| {
        let grade = if i.accepted { Grade::Green } else { i.grade };
        (grade, !i.accepted)
    });
    if report.finished && report.items.iter().any(|i| i.accepted) {
        let open = report.items.iter().find(|i| i.needs_attention());
        report.overall = open.map_or(Grade::Green, |i| i.grade);
    }
}

/// Whether accepting `accepted` also covers what a report says now. The text must be the same,
/// except that a list of past events may shrink as they pass out of the 30 days.
fn covers(accepted: &str, now: &str) -> bool {
    if accepted == now {
        return true;
    }
    let (Some(old), Some(new)) = (Events::parse(accepted), Events::parse(now)) else {
        return false;
    };
    old.what == new.what
        && old.scope == new.scope
        && new.latest <= old.latest
        && new.counts.iter().zip(&old.counts).all(|(n, o)| n <= o)
}

/// "2 unexpected shutdowns, 0 blue screens in 30 days; latest 2026-01-31 18:39"
struct Events<'a> {
    counts: Vec<u64>,
    /// The words around the counts.
    what: Vec<&'a str>,
    /// Which disk or drive, if any.
    scope: &'a str,
    /// Year first, so that text order is time order.
    latest: &'a str,
}

impl<'a> Events<'a> {
    fn parse(detail: &'a str) -> Option<Self> {
        let (head, tail) = detail.split_once(" in 30 days")?;
        let (scope, latest) = tail.rsplit_once("latest ")?;
        let is_digit = |c: char| c.is_ascii_digit();
        Some(Self {
            counts: head
                .split(|c| !is_digit(c))
                .filter(|s| !s.is_empty())
                .map(|s| s.parse().ok())
                .collect::<Option<_>>()?,
            what: head.split(is_digit).filter(|s| !s.is_empty()).collect(),
            scope,
            latest,
        })
    }
}

// --- API ---

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/admin/machines/{target}/health/accept", post(accept))
        .route("/api/admin/machines/{target}/health/unaccept", post(unaccept))
}

async fn accept(
    headers: HeaderMap,
    AxumPath(target): AxumPath<String>,
    State(state): State<AppState>,
    Json(req): Json<HealthAccept>,
) -> Result<Json<MachineHealth>, ApiError> {
    change(&headers, &state, &target, &req, true)
}

async fn unaccept(
    headers: HeaderMap,
    AxumPath(target): AxumPath<String>,
    State(state): State<AppState>,
    Json(req): Json<HealthAccept>,
) -> Result<Json<MachineHealth>, ApiError> {
    change(&headers, &state, &target, &req, false)
}

fn change(
    headers: &HeaderMap,
    state: &AppState,
    target: &str,
    req: &HealthAccept,
    accept: bool,
) -> Result<Json<MachineHealth>, ApiError> {
    check_admin_auth(headers, state)?;
    let row = find_target(state, target)?;
    let id = &row.summary.machine_id;
    if accept && req.item.eq_ignore_ascii_case(UNFINISHED_CHECK) {
        return Err((
            StatusCode::BAD_REQUEST,
            "a check that did not finish cannot be accepted".into(),
        ));
    }
    let report = state.db.latest_health(id).map_err(internal)?;
    let matching: Vec<_> = report
        .iter()
        .flat_map(|r| &r.items)
        .filter(|i| i.item.eq_ignore_ascii_case(&req.item))
        .filter(|i| req.detail.as_ref().is_none_or(|d| *d == i.detail))
        .filter(|i| if accept { i.needs_attention() } else { i.accepted })
        .collect();
    if matching.is_empty() {
        let kind = if accept { "open" } else { "accepted" };
        return Err((
            StatusCode::NOT_FOUND,
            format!(
                "'{}' has no {kind} warning '{}' in its latest health check",
                row.summary.hostname, req.item
            ),
        ));
    }
    if accept {
        for i in matching {
            state.db.accept_health(id, &i.item, &i.detail).map_err(internal)?;
        }
    } else {
        for (item, detail) in state.db.accepted_health(id).map_err(internal)? {
            if matching
                .iter()
                .any(|i| i.item == item && covers(&detail, &i.detail))
            {
                state.db.unaccept_health(id, &item, &detail).map_err(internal)?;
            }
        }
    }
    machine_health(state, row).map(Json).map_err(internal)
}

#[cfg(test)]
#[path = "health_accept_tests.rs"]
mod tests;
