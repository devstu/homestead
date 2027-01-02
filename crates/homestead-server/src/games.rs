//! Rules for games left open on locked PCs. The PCs follow them on their own; this stores the rules,
//! hands them out, and keeps what the PCs report.

use anyhow::Result;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{Duration, Utc};
use homestead_common::games::{
    GameEvent, GameMode, GameRule, GameSession, GamesOverview, GroupRule, MachineGames, RuleSource,
};
use homestead_common::os::{Feature, normalize_group};
use homestead_common::protocol::ServerMessage;
use tracing::warn;

use crate::db::{Database, MachineRow};
use crate::health::{ApiError, internal};
use crate::http::{check_admin_auth, find_target, require_support};
use crate::state::AppState;

pub(crate) const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS machine_game_rules (
    machine_id TEXT PRIMARY KEY REFERENCES machines(machine_id) ON DELETE CASCADE,
    rule       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS group_game_rules (
    group_name TEXT PRIMARY KEY,
    rule       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS game_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    machine_id TEXT NOT NULL REFERENCES machines(machine_id) ON DELETE CASCADE,
    at         TEXT NOT NULL,
    event      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_game_events_machine ON game_events(machine_id, id DESC);
"#;

const KEEP_DAYS: i64 = 90;
const KEEP_EVENTS: u32 = 500;
const SHOW_EVENTS: u32 = 50;
/// A PC never has more than this to say at once, unless something is wrong with it.
const MAX_PER_REPORT: usize = 100;

impl Database {
    /// The rule in force on a machine: its own, or else its group's.
    fn game_rule(&self, machine: &MachineRow) -> Result<Option<(GameRule, RuleSource)>> {
        let conn = self.conn.lock().unwrap();
        let find = |sql: &str, key: &str| -> Result<Option<GameRule>> {
            let rows = conn.query_all(sql, &[key.into()])?;
            rows.first()
                .map(|r| Ok(serde_json::from_str(&r.get_text(0)?)?))
                .transpose()
        };
        let own = find(
            "SELECT rule FROM machine_game_rules WHERE machine_id = ?1",
            &machine.summary.machine_id,
        )?;
        if let Some(rule) = own {
            return Ok(Some((rule, RuleSource::Machine)));
        }
        let Some(group) = &machine.summary.group else {
            return Ok(None);
        };
        let groups = find("SELECT rule FROM group_game_rules WHERE group_name = ?1", group)?;
        Ok(groups.map(|rule| (rule, RuleSource::Group)))
    }

    fn group_game_rules(&self) -> Result<Vec<GroupRule>> {
        self.conn
            .lock()
            .unwrap()
            .query_all("SELECT group_name, rule FROM group_game_rules ORDER BY group_name", &[])?
            .iter()
            .map(|r| {
                Ok(GroupRule {
                    group: r.get_text(0)?,
                    rule: serde_json::from_str(&r.get_text(1)?)?,
                })
            })
            .collect()
    }

    fn set_game_rule(&self, source: RuleSource, key: &str, rule: Option<&GameRule>) -> Result<()> {
        let (table, column) = match source {
            RuleSource::Machine => ("machine_game_rules", "machine_id"),
            RuleSource::Group => ("group_game_rules", "group_name"),
        };
        let conn = self.conn.lock().unwrap();
        match rule {
            Some(rule) => conn.execute(
                &format!("INSERT OR REPLACE INTO {table} ({column}, rule) VALUES (?1, ?2)"),
                &[key.into(), serde_json::to_string(rule)?.into()],
            )?,
            None => conn.execute(&format!("DELETE FROM {table} WHERE {column} = ?1"), &[key.into()])?,
        };
        Ok(())
    }

    fn add_game_event(&self, machine_id: &str, event: &GameEvent) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO game_events (machine_id, at, event) VALUES (?1, ?2, ?3)",
            &[
                machine_id.into(),
                event.at.to_rfc3339().into(),
                serde_json::to_string(event)?.into(),
            ],
        )?;
        conn.execute(
            &format!(
                "DELETE FROM game_events WHERE machine_id = ?1 AND (at < ?2 OR id NOT IN
                 (SELECT id FROM game_events WHERE machine_id = ?1 ORDER BY id DESC LIMIT {KEEP_EVENTS}))"
            ),
            &[
                machine_id.into(),
                (Utc::now() - Duration::days(KEEP_DAYS)).to_rfc3339().into(),
            ],
        )?;
        Ok(())
    }

    /// Newest first.
    fn game_events(&self, machine_id: &str) -> Result<Vec<GameEvent>> {
        self.conn
            .lock()
            .unwrap()
            .query_all(
                &format!("SELECT event FROM game_events WHERE machine_id = ?1 ORDER BY id DESC LIMIT {SHOW_EVENTS}"),
                &[machine_id.into()],
            )?
            .iter()
            .map(|r| Ok(serde_json::from_str(&r.get_text(0)?)?))
            .collect()
    }
}

/// Give a connected machine the rule in force. It keeps the last one it got, so "no rule" is sent too.
pub(crate) fn send_rule(state: &AppState, machine_id: &str) {
    let result = state.db.find_machine(machine_id).and_then(|row| {
        let Some(row) = row.filter(|r| r.summary.os.allows(Feature::CloseGames, r.remote_commands))
        else {
            return Ok(());
        };
        let rule = state.db.game_rule(&row)?.map(|(rule, _)| rule);
        let rule = rule.filter(|r| r.mode != GameMode::Off);
        state.live.send_to_agent(machine_id, ServerMessage::GameRule { rule });
        Ok(())
    });
    if let Err(e) = result {
        warn!(%machine_id, error = %e, "could not send the rule for games");
    }
}

/// Handle what a machine reported. Its clock may be wrong, but it cannot report from the future.
pub(crate) fn record(
    state: &AppState,
    machine_id: &str,
    mut sessions: Vec<GameSession>,
    mut events: Vec<GameEvent>,
) {
    sessions.truncate(MAX_PER_REPORT);
    for s in &mut sessions {
        s.games.truncate(MAX_PER_REPORT);
    }
    events.truncate(MAX_PER_REPORT);
    state.live.set_games(machine_id, sessions);
    let machine = state.db.find_machine(machine_id).ok().flatten();
    for mut event in events {
        event.at = event.at.min(Utc::now());
        if let Err(e) = state.db.add_game_event(machine_id, &event) {
            warn!(%machine_id, error = %e, "could not store what happened to a game");
        }
        if let Some(m) = &machine {
            let m = &m.summary;
            state.alerts.notify_game(machine_id, &m.hostname, m.label.as_deref(), &event);
        }
    }
}

// --- API ---

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/admin/games", get(overview))
        .route(
            "/api/admin/machines/{target}/games",
            get(one).post(set_for_machine).delete(clear_for_machine),
        )
        .route(
            "/api/admin/groups/{group}/games",
            post(set_for_group).delete(clear_for_group),
        )
}

fn machine_games(state: &AppState, row: MachineRow) -> Result<MachineGames> {
    let found = state.db.game_rule(&row)?;
    let (rule, source) = found.unzip();
    let m = row.summary;
    Ok(MachineGames {
        supported: m.os.allows(Feature::CloseGames, row.remote_commands),
        online: state.live.is_online(&m.machine_id),
        sessions: state.live.games(&m.machine_id),
        events: Vec::new(),
        machine_id: m.machine_id,
        hostname: m.hostname,
        label: m.label,
        group: m.group,
        os: m.os,
        rule,
        source,
    })
}

fn everything(state: &AppState) -> Result<GamesOverview> {
    Ok(GamesOverview {
        machines: state
            .db
            .list_machines()?
            .into_iter()
            .map(|row| machine_games(state, row))
            .collect::<Result<_>>()?,
        groups: state.db.group_game_rules()?,
    })
}

fn with_events(state: &AppState, target: &str) -> Result<Json<MachineGames>, ApiError> {
    let row = find_target(state, target)?;
    let mut games = machine_games(state, row).map_err(internal)?;
    games.events = state.db.game_events(&games.machine_id).map_err(internal)?;
    Ok(Json(games))
}

async fn overview(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Result<Json<GamesOverview>, ApiError> {
    check_admin_auth(&headers, &state)?;
    everything(&state).map(Json).map_err(internal)
}

async fn one(
    headers: HeaderMap,
    AxumPath(target): AxumPath<String>,
    State(state): State<AppState>,
) -> Result<Json<MachineGames>, ApiError> {
    check_admin_auth(&headers, &state)?;
    with_events(&state, &target)
}

async fn set_for_machine(
    headers: HeaderMap,
    AxumPath(target): AxumPath<String>,
    State(state): State<AppState>,
    Json(rule): Json<GameRule>,
) -> Result<Json<MachineGames>, ApiError> {
    check_admin_auth(&headers, &state)?;
    let row = find_target(&state, &target)?;
    require_support(&row, Feature::CloseGames)?;
    let rule = rule.checked().map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    change_machine(&state, &row, Some(&rule))
}

async fn clear_for_machine(
    headers: HeaderMap,
    AxumPath(target): AxumPath<String>,
    State(state): State<AppState>,
) -> Result<Json<MachineGames>, ApiError> {
    check_admin_auth(&headers, &state)?;
    let row = find_target(&state, &target)?;
    change_machine(&state, &row, None)
}

fn change_machine(
    state: &AppState,
    row: &MachineRow,
    rule: Option<&GameRule>,
) -> Result<Json<MachineGames>, ApiError> {
    let id = &row.summary.machine_id;
    state
        .db
        .set_game_rule(RuleSource::Machine, id, rule)
        .map_err(internal)?;
    send_rule(state, id);
    with_events(state, id)
}

async fn set_for_group(
    headers: HeaderMap,
    AxumPath(group): AxumPath<String>,
    State(state): State<AppState>,
    Json(rule): Json<GameRule>,
) -> Result<Json<GamesOverview>, ApiError> {
    check_admin_auth(&headers, &state)?;
    let rule = rule.checked().map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    change_group(&state, &group, Some(&rule))
}

async fn clear_for_group(
    headers: HeaderMap,
    AxumPath(group): AxumPath<String>,
    State(state): State<AppState>,
) -> Result<Json<GamesOverview>, ApiError> {
    check_admin_auth(&headers, &state)?;
    change_group(&state, &group, None)
}

fn change_group(
    state: &AppState,
    group: &str,
    rule: Option<&GameRule>,
) -> Result<Json<GamesOverview>, ApiError> {
    let group = normalize_group(group).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let machines = state.db.list_machines().map_err(internal)?;
    let members: Vec<_> = machines
        .iter()
        .map(|m| &m.summary)
        .filter(|m| m.group.as_ref() == Some(&group))
        .collect();
    // Most likely a typing mistake. An empty group's old rule can still be removed.
    if members.is_empty() && rule.is_some() {
        return Err((StatusCode::NOT_FOUND, format!("no machine is in group '{group}'")));
    }
    state
        .db
        .set_game_rule(RuleSource::Group, &group, rule)
        .map_err(internal)?;
    for m in members {
        send_rule(state, &m.machine_id);
    }
    everything(state).map(Json).map_err(internal)
}

#[cfg(test)]
#[path = "games_tests.rs"]
mod tests;
