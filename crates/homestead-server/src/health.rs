//! PC health checks: run the read-only check script, grade and store the result, and run every PC
//! once a week with one summary email.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Datelike, NaiveTime, TimeDelta, Utc, Weekday};
use homestead_common::health::{
    Grade, HealthItem, HealthReport, HealthStart, HealthStartState, MachineHealth,
};
use homestead_common::os::Feature;
use homestead_common::protocol::{JobKind, JobRunRecord, WindowsUpdateAction, WingetAction};
use tokio::net::TcpStream;
use tracing::{info, warn};

use crate::db::{Database, MachineRow};
use crate::http::{
    FleetQuery, check_admin_auth, dispatch_and_wait_job, find_target, fleet_targets, load_agent_binary,
    require_support,
};
use crate::state::{AppState, LiveRegistry};

const CHECK_SCRIPT: &str = include_str!("../../../health-check/check.ps1");
const CHECK_TIMEOUT_SECS: u64 = 120;
const WINDOWS_UPDATE_TIMEOUT: Duration = Duration::from_secs(300);
const WINGET_TIMEOUT: Duration = Duration::from_secs(130);

/// A little over a week, so a weekly check that runs late does not flag every PC.
const STALE_AFTER: TimeDelta = TimeDelta::days(8);
/// How long the weekly summary waits for PCs that are off.
const SUMMARY_WAIT: TimeDelta = TimeDelta::hours(24);
/// Defender definition updates. New ones arrive almost daily and install themselves, and the script
/// already grades how old the definitions are.
const DEFENDER_DEFINITIONS_KB: &str = "KB2267602";
/// A check that did not finish is retried this many times a week, at least this far apart.
const MAX_ATTEMPTS: usize = 3;
const RETRY_AFTER: TimeDelta = TimeDelta::hours(1);
const TICK: Duration = Duration::from_secs(60);
const EMAIL_RETRY: TimeDelta = TimeDelta::minutes(15);
const REPORTS_KEPT_PER_MACHINE: i64 = 52;
/// The item that says why a check did not finish.
pub(crate) const UNFINISHED_CHECK: &str = "Check";

pub(crate) type ApiError = (StatusCode, String);

// --- Storage ---

/// Times are Unix milliseconds.
pub(crate) const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS health_reports (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    machine_id  TEXT NOT NULL REFERENCES machines(machine_id) ON DELETE CASCADE,
    started_at  INTEGER NOT NULL,
    finished    INTEGER NOT NULL,
    report_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_health_reports_machine
    ON health_reports(machine_id, id DESC);

CREATE TABLE IF NOT EXISTS health_rounds (
    slot            INTEGER PRIMARY KEY,
    opened_at       INTEGER NOT NULL,
    active          INTEGER NOT NULL,
    summary_sent_at INTEGER
);

CREATE TABLE IF NOT EXISTS health_accepted (
    machine_id TEXT NOT NULL REFERENCES machines(machine_id) ON DELETE CASCADE,
    item       TEXT NOT NULL,
    detail     TEXT NOT NULL,
    PRIMARY KEY (machine_id, item, detail)
);
"#;

/// One week's checks. `slot` is the scheduled time.
#[derive(Debug, Clone, Copy)]
struct Round {
    slot: i64,
    opened_at: i64,
    /// False for the round recorded at first start, whose scheduled time was before the feature
    /// existed. It is never run.
    active: bool,
    summary_sent: bool,
}

impl Database {
    pub fn save_health_report(&self, machine_id: &str, report: &HealthReport) -> Result<()> {
        let guard = self.conn.lock().unwrap();
        guard.execute(
            "INSERT INTO health_reports (machine_id, started_at, finished, report_json)
             VALUES (?1, ?2, ?3, ?4)",
            &[
                machine_id.into(),
                report.started_at.timestamp_millis().into(),
                report.finished.into(),
                serde_json::to_string(report)?.into(),
            ],
        )?;
        guard.execute(
            "DELETE FROM health_reports WHERE machine_id = ?1 AND id NOT IN (
                 SELECT id FROM health_reports WHERE machine_id = ?1 ORDER BY id DESC LIMIT ?2)",
            &[machine_id.into(), REPORTS_KEPT_PER_MACHINE.into()],
        )?;
        Ok(())
    }

    /// As stored. Use `latest_health` for anything that is shown or sent.
    pub(crate) fn latest_health_report(&self, machine_id: &str) -> Result<Option<HealthReport>> {
        self.conn
            .lock()
            .unwrap()
            .query_opt(
                "SELECT report_json FROM health_reports WHERE machine_id = ?1
                 ORDER BY id DESC LIMIT 1",
                &[machine_id.into()],
            )?
            .map(|r| serde_json::from_str(&r.get_text(0)?).context("invalid stored health report"))
            .transpose()
    }

    /// `(started_at, finished)` of each check since `since`, newest first.
    fn health_attempts_since(&self, machine_id: &str, since: i64) -> Result<Vec<(i64, bool)>> {
        self.conn
            .lock()
            .unwrap()
            .query_all(
                "SELECT started_at, finished FROM health_reports
                 WHERE machine_id = ?1 AND started_at >= ?2 ORDER BY id DESC",
                &[machine_id.into(), since.into()],
            )?
            .iter()
            .map(|r| Ok((r.get_i64(0)?, r.get_bool(1)?)))
            .collect()
    }

    fn latest_health_round(&self) -> Result<Option<Round>> {
        self.conn
            .lock()
            .unwrap()
            .query_opt(
                "SELECT slot, opened_at, active, summary_sent_at FROM health_rounds
                 ORDER BY slot DESC LIMIT 1",
                &[],
            )?
            .map(|r| {
                Ok(Round {
                    slot: r.get_i64(0)?,
                    opened_at: r.get_i64(1)?,
                    active: r.get_bool(2)?,
                    summary_sent: r.get_opt_i64(3)?.is_some(),
                })
            })
            .transpose()
    }

    fn open_health_round(&self, slot: i64, now: i64, active: bool) -> Result<Round> {
        self.conn.lock().unwrap().execute(
            "INSERT INTO health_rounds (slot, opened_at, active) VALUES (?1, ?2, ?3)",
            &[slot.into(), now.into(), active.into()],
        )?;
        Ok(Round {
            slot,
            opened_at: now,
            active,
            summary_sent: false,
        })
    }

    fn mark_health_summary_sent(&self, slot: i64, now: i64) -> Result<()> {
        self.conn.lock().unwrap().execute(
            "UPDATE health_rounds SET summary_sent_at = ?1 WHERE slot = ?2",
            &[now.into(), slot.into()],
        )?;
        Ok(())
    }
}

// --- Reading job output ---

#[derive(Debug, Default)]
struct ScriptOutput {
    items: Vec<HealthItem>,
    /// The script printed its last line. Nothing else proves that it checked everything.
    done: bool,
    agent_sha256: Option<String>,
}

fn parse_script_output(stdout: &str) -> ScriptOutput {
    let mut out = ScriptOutput::default();
    for line in stdout.lines() {
        let mut parts = line.trim().splitn(3, '|');
        let (Some(kind), Some(item), Some(detail)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let grade = match kind {
            "RED" => Grade::Red,
            "YELLOW" => Grade::Yellow,
            "GREEN" => Grade::Green,
            "INFO" => Grade::Info,
            "META" => {
                match item {
                    "done" => out.done = detail == "1",
                    "agentsha" => out.agent_sha256 = Some(detail.to_ascii_lowercase()),
                    _ => {}
                }
                continue;
            }
            _ => continue,
        };
        out.items.push(item_of(grade, item, detail));
    }
    out
}

fn item_of(grade: Grade, item: &str, detail: impl AsRef<str>) -> HealthItem {
    HealthItem {
        grade,
        item: item.to_string(),
        detail: clip(detail.as_ref(), 1000),
        accepted: false,
    }
}

fn clip(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s.to_string(),
    }
}

/// Why a job produced no usable output, on one line.
fn failure_reason(result: &Result<JobRunRecord, ApiError>) -> String {
    let raw = match result {
        Err((_, msg)) => msg.as_str(),
        Ok(rec) => [
            rec.error.as_deref().unwrap_or(""),
            rec.stderr.as_str(),
            rec.stdout.as_str(),
        ]
        .into_iter()
        .map(str::trim)
        .find(|s| !s.is_empty())
        .unwrap_or("no output"),
    };
    clip(&raw.split_whitespace().collect::<Vec<_>>().join(" "), 200)
}

fn script_items(result: &Result<JobRunRecord, ApiError>) -> ScriptOutput {
    let mut out = match result {
        Ok(rec) => parse_script_output(&rec.stdout),
        Err(_) => ScriptOutput::default(),
    };
    if out.done && !out.items.iter().any(|i| i.grade != Grade::Info) {
        out.done = false;
    }
    if !out.done {
        let reason = failure_reason(result);
        out.items
            .push(item_of(Grade::Red, UNFINISHED_CHECK, format!("did not finish: {reason}")));
    }
    out
}

fn windows_update_item(result: &Result<JobRunRecord, ApiError>) -> HealthItem {
    const NAME: &str = "Windows updates";
    let output = match result {
        Ok(rec) if rec.status == "completed" => rec.stdout.as_str(),
        _ => "",
    };
    let count = output.lines().find_map(|l| {
        l.trim()
            .strip_prefix("Pending Windows Updates: ")?
            .parse::<u32>()
            .ok()
    });
    match count {
        None => item_of(
            Grade::Yellow,
            NAME,
            format!("live check failed: {}", failure_reason(result)),
        ),
        Some(0) => item_of(Grade::Green, NAME, "none pending"),
        Some(total) => {
            // "[1/3] Title [KB123] - 52.1 MB (downloaded, no-reboot)"
            let (definitions, others): (Vec<&str>, Vec<&str>) = output
                .lines()
                .filter_map(|l| {
                    let title = l.trim().strip_prefix('[')?.split_once("] ")?.1;
                    Some(title.rsplit_once(" - ").map_or(title, |(t, _)| t))
                })
                .partition(|t| t.contains(DEFENDER_DEFINITIONS_KB));
            // Subtract from the reported total, so an update whose line was not understood still counts.
            let n = (total as usize).saturating_sub(definitions.len());
            if n == 0 {
                return item_of(Grade::Green, NAME, "only Defender definitions pending");
            }
            let titles: Vec<String> = others.iter().map(|t| clip(t, 120)).collect();
            item_of(
                Grade::Yellow,
                NAME,
                format!("{n} pending: {}", titles.join("; ")),
            )
        }
    }
}

fn winget_item(result: &Result<JobRunRecord, ApiError>) -> HealthItem {
    let count = result.as_ref().ok().and_then(|rec| {
        rec.stdout.lines().find_map(|l| {
            let l = l.trim();
            if l.starts_with("No applicable update found") {
                return Some(0);
            }
            let (n, rest) = l.split_once(' ')?;
            (rest.starts_with("upgrade available") || rest.starts_with("upgrades available"))
                .then(|| n.parse::<u32>().ok())
                .flatten()
        })
    });
    let detail = match count {
        Some(n) => format!("{n} available"),
        None => "count unavailable".to_string(),
    };
    item_of(Grade::Info, "App updates", detail)
}

fn build_report(
    started_at: DateTime<Utc>,
    finished: bool,
    mut items: Vec<HealthItem>,
) -> HealthReport {
    items.sort_by_key(|i| i.grade);
    let overall = if finished {
        items.first().map_or(Grade::Red, |i| i.grade)
    } else {
        Grade::Red
    };
    HealthReport {
        started_at,
        finished_at: Utc::now(),
        overall,
        finished,
        items,
    }
}

// --- Running a check ---

/// Marks a machine as being checked until dropped, so that two checks never overlap.
struct RunningGuard {
    live: Arc<LiveRegistry>,
    machine_id: String,
}

impl RunningGuard {
    fn acquire(state: &AppState, machine_id: &str) -> Option<Self> {
        let added = state
            .live
            .health_running
            .lock()
            .unwrap()
            .insert(machine_id.to_string());
        added.then(|| Self {
            live: state.live.clone(),
            machine_id: machine_id.to_string(),
        })
    }
}

impl Drop for RunningGuard {
    fn drop(&mut self) {
        self.live
            .health_running
            .lock()
            .unwrap()
            .remove(&self.machine_id);
    }
}

fn is_running(state: &AppState, machine_id: &str) -> bool {
    state.live.health_running.lock().unwrap().contains(machine_id)
}

/// Start a check in the background. The result is saved even if the requester goes away.
fn start_check(state: &AppState, row: MachineRow) -> HealthStart {
    let start = |state| HealthStart {
        machine_id: row.summary.machine_id.clone(),
        hostname: row.summary.hostname.clone(),
        state,
    };
    if !row.summary.os.supports(Feature::HealthCheck) {
        return start(HealthStartState::Skipped);
    }
    if !state.live.is_online(&row.summary.machine_id) {
        return start(HealthStartState::Offline);
    }
    let Some(guard) = RunningGuard::acquire(state, &row.summary.machine_id) else {
        return start(HealthStartState::AlreadyRunning);
    };
    let answer = start(HealthStartState::Started);
    let state = state.clone();
    tokio::spawn(async move {
        let host = &row.summary.hostname;
        match run_check(&state, &row).await {
            Some(report) => {
                info!(hostname = %host, overall = report.overall.as_str(), finished = report.finished, "health check done");
                if let Err(e) = state.db.save_health_report(&row.summary.machine_id, &report) {
                    warn!(hostname = %host, error = %e, "failed to save health report");
                }
            }
            None => info!(hostname = %host, "machine went offline before its health check started"),
        }
        drop(guard);
    });
    answer
}

/// Run one check. `None` means nothing was sent because the machine is offline.
async fn run_check(state: &AppState, row: &MachineRow) -> Option<HealthReport> {
    let started_at = Utc::now();
    let script = CHECK_SCRIPT.replace("\r\n", "\n");
    let (check, updates, winget) = tokio::join!(
        dispatch_and_wait_job(
            state,
            row,
            "health_check",
            "health-check/check.ps1 (read-only)",
            JobKind::RunPowershell {
                script,
                timeout_secs: Some(CHECK_TIMEOUT_SECS),
            },
            Duration::from_secs(CHECK_TIMEOUT_SECS + 10),
        ),
        dispatch_and_wait_job(
            state,
            row,
            "windows_update",
            "windows_update check (health check)",
            JobKind::WindowsUpdate {
                action: WindowsUpdateAction::Check,
                reboot_policy: Default::default(),
            },
            WINDOWS_UPDATE_TIMEOUT,
        ),
        dispatch_and_wait_job(
            state,
            row,
            "winget",
            "winget list (health check)",
            JobKind::Winget {
                action: WingetAction::ListUpgrades,
                package_id: None,
            },
            WINGET_TIMEOUT,
        ),
    );
    if matches!(check, Err((StatusCode::CONFLICT, _))) {
        return None;
    }

    let ScriptOutput {
        mut items,
        done,
        agent_sha256,
    } = script_items(&check);
    items.push(windows_update_item(&updates));
    items.push(winget_item(&winget));
    if done {
        items.push(agent_item(state, row, agent_sha256.as_deref()));
        let sshd_running = items
            .iter()
            .any(|i| i.item == "SSH service" && i.detail.starts_with("Running"));
        if let (true, Some(ip)) = (sshd_running, &row.summary.lan_ip) {
            items.push(ssh_port_item(ip).await);
        }
    }
    Some(build_report(started_at, done, items))
}

fn agent_item(state: &AppState, row: &MachineRow, installed: Option<&str>) -> HealthItem {
    const NAME: &str = "Homestead agent";
    match (load_agent_binary(state, row.summary.os), installed) {
        (Err(_), _) => item_of(Grade::Info, NAME, "no copy on the server to compare with"),
        (Ok((_, current)), Some(sha)) if sha == current => item_of(Grade::Green, NAME, "current"),
        _ => item_of(Grade::Yellow, NAME, "differs from the server copy"),
    }
}

async fn ssh_port_item(ip: &str) -> HealthItem {
    let connect = TcpStream::connect(format!("{ip}:22"));
    match tokio::time::timeout(Duration::from_secs(6), connect).await {
        Ok(Ok(_)) => item_of(Grade::Green, "SSH port", "the server can reach port 22"),
        _ => item_of(Grade::Yellow, "SSH port", "the server cannot reach port 22"),
    }
}

// --- API ---

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/admin/health", get(list_health))
        .route(
            "/api/admin/machines/{target}/health",
            get(get_health).post(start_one),
        )
        .route("/api/admin/fleet/health", post(start_fleet))
        .route("/api/admin/health/email", post(email_latest))
        .merge(crate::health_accept::routes())
}

pub(crate) fn internal(e: anyhow::Error) -> ApiError {
    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

pub(crate) fn machine_health(state: &AppState, row: MachineRow) -> Result<MachineHealth> {
    let m = row.summary;
    // Read before the report: a check saves its report first and then stops being "running".
    let running = is_running(state, &m.machine_id);
    let latest = state.db.latest_health(&m.machine_id)?;
    Ok(MachineHealth {
        online: state.live.is_online(&m.machine_id),
        supported: m.os.supports(Feature::HealthCheck),
        running,
        stale: latest
            .as_ref()
            .is_some_and(|r| Utc::now() - r.finished_at > STALE_AFTER),
        latest,
        machine_id: m.machine_id,
        hostname: m.hostname,
        label: m.label,
        os: m.os,
    })
}

async fn list_health(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Result<Json<Vec<MachineHealth>>, ApiError> {
    check_admin_auth(&headers, &state)?;
    let rows = state.db.list_machines().map_err(internal)?;
    rows.into_iter()
        .map(|row| machine_health(&state, row))
        .collect::<Result<Vec<_>>>()
        .map(Json)
        .map_err(internal)
}

async fn get_health(
    headers: HeaderMap,
    AxumPath(target): AxumPath<String>,
    State(state): State<AppState>,
) -> Result<Json<MachineHealth>, ApiError> {
    check_admin_auth(&headers, &state)?;
    let row = find_target(&state, &target)?;
    machine_health(&state, row).map(Json).map_err(internal)
}

async fn start_one(
    headers: HeaderMap,
    AxumPath(target): AxumPath<String>,
    State(state): State<AppState>,
) -> Result<(StatusCode, Json<HealthStart>), ApiError> {
    check_admin_auth(&headers, &state)?;
    let row = find_target(&state, &target)?;
    require_support(&row, Feature::HealthCheck)?;
    let answer = start_check(&state, row);
    if answer.state == HealthStartState::Offline {
        return Err((
            StatusCode::CONFLICT,
            format!("machine '{}' is offline", answer.hostname),
        ));
    }
    Ok((StatusCode::ACCEPTED, Json(answer)))
}

async fn start_fleet(
    headers: HeaderMap,
    Query(q): Query<FleetQuery>,
    State(state): State<AppState>,
) -> Result<(StatusCode, Json<Vec<HealthStart>>), ApiError> {
    check_admin_auth(&headers, &state)?;
    let answers = fleet_targets(&state, &q)?
        .into_iter()
        .map(|row| start_check(&state, row))
        .collect();
    Ok((StatusCode::ACCEPTED, Json(answers)))
}

/// Email the latest results now, without running any checks.
async fn email_latest(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Result<StatusCode, ApiError> {
    check_admin_auth(&headers, &state)?;
    let Some(mailer) = &state.mailer else {
        return Err((
            StatusCode::BAD_REQUEST,
            "email is not set up on the server (see HOMESTEAD_SMTP_URL)".into(),
        ));
    };
    let summary = latest_summary(&state).map_err(internal)?;
    mailer
        .send(&summary.title, &summary.text)
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("could not send the email: {e:#}")))?;
    Ok(StatusCode::NO_CONTENT)
}

fn latest_summary(state: &AppState) -> Result<Summary> {
    let machines = checkable_machines(&state.db)?;
    let since = (Utc::now() - STALE_AFTER).timestamp_millis();
    let mut checked = HashSet::new();
    for row in &machines {
        let id = &row.summary.machine_id;
        let attempts = state.db.health_attempts_since(id, since)?;
        if attempts.first().is_some_and(|(_, finished)| *finished) {
            checked.insert(id.clone());
        }
    }
    build_summary(&state.db, &machines, &checked, since)
}

fn checkable_machines(db: &Database) -> Result<Vec<MachineRow>> {
    let mut machines = db.list_machines()?;
    machines.retain(|m| m.summary.os.supports(Feature::HealthCheck));
    Ok(machines)
}

// --- Weekly schedule ---

/// A weekly time in UTC, written like `sat 17:00`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WeeklyTime {
    weekday: Weekday,
    time: NaiveTime,
}

impl std::str::FromStr for WeeklyTime {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = || format!("invalid weekly time '{s}' (expected UTC, like 'sat 17:00')");
        let (day, time) = s.trim().split_once(' ').ok_or_else(bad)?;
        Ok(Self {
            weekday: day.parse().map_err(|_| bad())?,
            time: NaiveTime::parse_from_str(time.trim(), "%H:%M").map_err(|_| bad())?,
        })
    }
}

impl WeeklyTime {
    /// The most recent scheduled time at or before `now`.
    fn latest(self, now: DateTime<Utc>) -> DateTime<Utc> {
        let days = now.weekday().days_since(self.weekday);
        let slot = (now.date_naive() - TimeDelta::days(days.into()))
            .and_time(self.time)
            .and_utc();
        if slot > now { slot - TimeDelta::days(7) } else { slot }
    }
}

/// Check every PC once a week. A PC that is off is checked when it is next online.
pub fn spawn_weekly_checks(state: AppState, schedule: WeeklyTime) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut retry_email_at = DateTime::<Utc>::MIN_UTC;
        let mut interval = tokio::time::interval(TICK);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if let Err(e) = tick(&state, schedule, Utc::now(), &mut retry_email_at).await {
                warn!(error = %e, "weekly health check failed; trying again in a minute");
            }
        }
    })
}

async fn tick(
    state: &AppState,
    schedule: WeeklyTime,
    now: DateTime<Utc>,
    retry_email_at: &mut DateTime<Utc>,
) -> Result<()> {
    let slot = schedule.latest(now).timestamp_millis();
    let now_ms = now.timestamp_millis();
    let round = match state.db.latest_health_round()? {
        // First start: wait for the next scheduled time instead of checking every PC right away.
        None => state.db.open_health_round(slot, now_ms, false)?,
        Some(r) if r.slot < slot => state.db.open_health_round(slot, now_ms, true)?,
        Some(r) => r,
    };
    if !round.active {
        return Ok(());
    }

    let machines = checkable_machines(&state.db)?;
    let mut checked = HashSet::new();
    for row in &machines {
        let id = &row.summary.machine_id;
        let attempts = state.db.health_attempts_since(id, round.slot)?;
        if attempts.iter().any(|(_, finished)| *finished) {
            checked.insert(id.clone());
        } else if attempts.len() < MAX_ATTEMPTS
            && attempts
                .first()
                .is_none_or(|(at, _)| now_ms - at >= RETRY_AFTER.num_milliseconds())
        {
            start_check(state, row.clone());
        }
    }

    let waited = now_ms - round.opened_at >= SUMMARY_WAIT.num_milliseconds();
    let busy = machines
        .iter()
        .any(|m| is_running(state, &m.summary.machine_id));
    if round.summary_sent || busy || !(waited || checked.len() == machines.len()) {
        return Ok(());
    }
    if let Some(mailer) = state.mailer.as_ref().filter(|_| !machines.is_empty()) {
        if now < *retry_email_at {
            return Ok(());
        }
        let summary = build_summary(&state.db, &machines, &checked, round.slot)?;
        if let Err(e) = mailer.send(&summary.title, &summary.text).await {
            *retry_email_at = now + EMAIL_RETRY;
            return Err(e.context("could not send the weekly health summary"));
        }
    }
    state.db.mark_health_summary_sent(round.slot, now_ms)
}

struct Summary {
    title: String,
    text: String,
}

/// `checked` holds the machines with a finished check since `since`, the start of this round. The rest are listed as not
/// checked, whatever an older report says.
fn build_summary(
    db: &Database,
    machines: &[MachineRow],
    checked: &HashSet<String>,
    since: i64,
) -> Result<Summary> {
    let (mut red, mut yellow, mut green, mut unchecked) = (vec![], vec![], vec![], vec![]);
    for row in machines {
        let m = &row.summary;
        let name = match m.label.as_deref().filter(|l| !l.trim().is_empty()) {
            Some(label) => format!("{label} ({})", m.hostname),
            None => m.hostname.clone(),
        };
        let latest = db.latest_health(&m.machine_id)?;
        let report = match latest {
            Some(r) if checked.contains(&m.machine_id) && r.finished => r,
            Some(r) if !r.finished && r.started_at.timestamp_millis() >= since => {
                unchecked.push(format!("⚪ {name}: the check did not finish"));
                continue;
            }
            _ => {
                unchecked.push(format!("⚪ {name}: not checked this week"));
                continue;
            }
        };
        let of = |grade| {
            let open = report.items.iter().filter(|i| i.needs_attention());
            open.filter(move |i| i.grade == grade)
        };
        let warnings: Vec<_> = of(Grade::Yellow).map(|i| i.item.as_str()).collect();
        match report.overall {
            Grade::Red => {
                let problems: Vec<_> = of(Grade::Red)
                    .map(|i| format!("{}: {}", i.item, clip(&i.detail, 120)))
                    .collect();
                let more = match warnings.len() {
                    0 => String::new(),
                    n => format!(" (+{n} yellow)"),
                };
                red.push(format!("🔴 {name}: {}{more}", problems.join("; ")));
            }
            Grade::Yellow => yellow.push(format!("🟡 {name}: {}", warnings.join(", "))),
            _ => green.push(format!("🟢 {name}")),
        }
    }

    let title = format!(
        "Weekly PC health: {} red, {} yellow, {} green, {} not checked",
        red.len(),
        yellow.len(),
        green.len(),
        unchecked.len()
    );
    let lines: Vec<String> = [red, unchecked, yellow, green]
        .into_iter()
        .flatten()
        .map(|l| clip(&l, 600))
        .collect();
    Ok(Summary {
        title,
        text: lines.join("\n"),
    })
}

#[cfg(test)]
#[path = "health_tests.rs"]
mod tests;
