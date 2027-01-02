use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use homestead_common::auth::{generate_secret_token, sha256_hex};
use homestead_common::os::OsType;
use homestead_common::protocol::{
    HeartbeatPayload, JobRunRecord, MachineProfile, MachineSummary, OutputStream,
    ProfileHistoryEntry, TokenInfo, TokenRotateResponse,
};
use uuid::Uuid;

use crate::sqlite::{SqlRow, SqliteConn};

const SCHEMA_SQL: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS machines (
    machine_id       TEXT PRIMARY KEY,
    public_key_b64   TEXT NOT NULL,
    hostname         TEXT NOT NULL,
    desired_hostname TEXT,
    label            TEXT,
    lan_ip           TEXT,
    tailscale_ip     TEXT,
    logged_in_user   TEXT,
    uptime_secs      INTEGER,
    pending_reboot   INTEGER NOT NULL DEFAULT 0,
    ssh_running      INTEGER,
    agent_version    TEXT,
    enrolled_at      TEXT NOT NULL,
    last_seen_at     TEXT
);

CREATE TABLE IF NOT EXISTS profiles (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    machine_id   TEXT NOT NULL REFERENCES machines(machine_id) ON DELETE CASCADE,
    profile_json TEXT NOT NULL,
    recorded_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_profiles_machine_time
    ON profiles(machine_id, recorded_at DESC);

CREATE TABLE IF NOT EXISTS jobs (
    job_id     TEXT PRIMARY KEY,
    kind       TEXT NOT NULL,
    command    TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS job_runs (
    job_id      TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    machine_id  TEXT NOT NULL REFERENCES machines(machine_id) ON DELETE CASCADE,
    status      TEXT NOT NULL,
    exit_code   INTEGER,
    stdout      TEXT NOT NULL DEFAULT '',
    stderr      TEXT NOT NULL DEFAULT '',
    error       TEXT,
    created_at  TEXT NOT NULL,
    finished_at TEXT,
    duration_ms INTEGER,
    PRIMARY KEY (job_id, machine_id)
);

CREATE INDEX IF NOT EXISTS idx_job_runs_machine_time
    ON job_runs(machine_id, created_at DESC);

CREATE TABLE IF NOT EXISTS job_output_chunks (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id     TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    machine_id TEXT NOT NULL REFERENCES machines(machine_id) ON DELETE CASCADE,
    stream     TEXT NOT NULL,
    chunk      TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_job_output_chunks_job_id
    ON job_output_chunks(job_id, id ASC);

CREATE TABLE IF NOT EXISTS enrollment_tokens (
    id            TEXT PRIMARY KEY,
    token_hash    TEXT NOT NULL UNIQUE,
    token_value   TEXT,
    label         TEXT NOT NULL,
    token_preview TEXT NOT NULL,
    active        INTEGER NOT NULL DEFAULT 1,
    created_at    TEXT NOT NULL,
    revoked_at    TEXT
);
"#;

/// Columns added to `machines` after the first release. All are nullable so that an older server
/// can still open the database after a rollback. A NULL `os_type` means Windows.
const ADDED_MACHINE_COLUMNS: [(&str, &str); 3] = [
    ("os_type", "TEXT"),
    ("group_name", "TEXT"),
    ("remote_commands", "INTEGER"),
];

fn add_missing_columns(conn: &SqliteConn) -> Result<()> {
    let existing = conn
        .query_all("PRAGMA table_info(machines)", &[])?
        .iter()
        .map(|r| r.get_text(1))
        .collect::<Result<Vec<_>>>()?;
    for (name, sql_type) in ADDED_MACHINE_COLUMNS {
        if !existing.iter().any(|c| c == name) {
            conn.execute_batch(&format!("ALTER TABLE machines ADD COLUMN {name} {sql_type};"))
                .with_context(|| format!("failed to add machines.{name}"))?;
        }
    }
    Ok(())
}

#[derive(Clone)]
pub struct Database {
    pub(crate) conn: Arc<Mutex<SqliteConn>>,
}

#[derive(Debug, Clone)]
pub struct MachineRow {
    pub summary: MachineSummary,
    pub public_key_b64: String,
    /// Reported by the agent. Means nothing on Windows.
    pub remote_commands: bool,
}

#[derive(Debug, thiserror::Error)]
#[error("more than one machine is called '{0}'; use its machine ID, and remove any machine you do not recognize")]
pub struct AmbiguousName(String);

/// What the server knows about a machine that asks to join.
#[derive(Debug, PartialEq)]
pub enum Known {
    Approved(DateTime<Utc>),
    OtherKey,
    New,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct UpdateOutcome {
    pub ssh_config_dirty: bool,
    pub rename_completed: bool,
}

impl Database {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = SqliteConn::open(path)?;
        conn.execute_batch(SCHEMA_SQL)?;
        conn.execute_batch(crate::health::SCHEMA_SQL)?;
        conn.execute_batch(crate::queue::SCHEMA_SQL)?;
        conn.execute_batch(crate::pending::SCHEMA_SQL)?;
        conn.execute_batch(crate::auto_update::SCHEMA_SQL)?;
        conn.execute_batch(crate::games::SCHEMA_SQL)?;
        add_missing_columns(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = SqliteConn::open_in_memory()?;
        conn.execute_batch(SCHEMA_SQL)?;
        conn.execute_batch(crate::health::SCHEMA_SQL)?;
        conn.execute_batch(crate::queue::SCHEMA_SQL)?;
        conn.execute_batch(crate::pending::SCHEMA_SQL)?;
        conn.execute_batch(crate::auto_update::SCHEMA_SQL)?;
        conn.execute_batch(crate::games::SCHEMA_SQL)?;
        add_missing_columns(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Ensure at least one active enrollment token exists; if none exist, create a default one
    /// (or insert `seed_token` if provided) and return the plaintext token if newly created.
    pub fn ensure_enrollment_token(&self, seed_token: Option<&str>) -> Result<Option<String>> {
        let guard = self.conn.lock().unwrap();
        let existing = guard.query_opt(
            "SELECT token_value FROM enrollment_tokens WHERE active = 1 ORDER BY created_at DESC LIMIT 1",
            &[],
        )?;
        if existing.is_some() {
            return Ok(None);
        }
        drop(guard);
        let token = seed_token
            .map(|s| s.to_string())
            .unwrap_or_else(|| generate_secret_token("hse"));
        self.insert_enrollment_token(&token, "initial")?;
        Ok(Some(token))
    }

    pub fn insert_enrollment_token(&self, plaintext: &str, label: &str) -> Result<TokenInfo> {
        let id = Uuid::new_v4().to_string();
        let token_hash = sha256_hex(plaintext.as_bytes());
        let preview = if plaintext.len() >= 12 {
            format!("{}...{}", &plaintext[..8], &plaintext[plaintext.len() - 4..])
        } else {
            "***".to_string()
        };
        let now = Utc::now();
        let guard = self.conn.lock().unwrap();
        guard.execute(
            "INSERT INTO enrollment_tokens (id, token_hash, token_value, label, token_preview, active, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6)",
            &[
                id.clone().into(),
                token_hash.into(),
                plaintext.into(),
                label.into(),
                preview.clone().into(),
                now.to_rfc3339().into(),
            ],
        )?;
        Ok(TokenInfo {
            id,
            label: label.to_string(),
            token_preview: preview,
            active: true,
            created_at: now,
            revoked_at: None,
        })
    }

    pub fn validate_enrollment_token(&self, plaintext: &str) -> Result<bool> {
        let token_hash = sha256_hex(plaintext.as_bytes());
        let guard = self.conn.lock().unwrap();
        let row = guard.query_opt(
            "SELECT id FROM enrollment_tokens WHERE token_hash = ?1 AND active = 1",
            &[token_hash.into()],
        )?;
        Ok(row.is_some())
    }

    pub fn active_enrollment_token_plaintext(&self) -> Result<Option<String>> {
        let guard = self.conn.lock().unwrap();
        let row = guard.query_opt(
            "SELECT token_value FROM enrollment_tokens WHERE active = 1 AND token_value IS NOT NULL ORDER BY created_at DESC LIMIT 1",
            &[],
        )?;
        match row {
            Some(r) => r.get_opt_text(0),
            None => Ok(None),
        }
    }

    pub fn list_tokens(&self) -> Result<Vec<TokenInfo>> {
        let guard = self.conn.lock().unwrap();
        let rows = guard.query_all(
            "SELECT id, label, token_preview, active, created_at, revoked_at
             FROM enrollment_tokens ORDER BY created_at DESC",
            &[],
        )?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(TokenInfo {
                id: r.get_text(0)?,
                label: r.get_text(1)?,
                token_preview: r.get_text(2)?,
                active: r.get_bool(3)?,
                created_at: parse_dt(&r.get_text(4)?)?,
                revoked_at: r
                    .get_opt_text(5)?
                    .map(|s| parse_dt(&s))
                    .transpose()?,
            });
        }
        Ok(out)
    }

    pub fn rotate_enrollment_tokens(&self, label: &str) -> Result<TokenRotateResponse> {
        let now = Utc::now();
        let new_token = generate_secret_token("hse");
        let new_id = Uuid::new_v4().to_string();
        let token_hash = sha256_hex(new_token.as_bytes());
        let preview = format!(
            "{}...{}",
            &new_token[..8],
            &new_token[new_token.len() - 4..]
        );

        let guard = self.conn.lock().unwrap();
        let revoked_count = guard.execute(
            "UPDATE enrollment_tokens SET active = 0, token_value = NULL, revoked_at = ?1 WHERE active = 1",
            &[now.to_rfc3339().into()],
        )?;
        guard.execute(
            "INSERT INTO enrollment_tokens (id, token_hash, token_value, label, token_preview, active, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6)",
            &[
                new_id.clone().into(),
                token_hash.into(),
                new_token.clone().into(),
                label.into(),
                preview.into(),
                now.to_rfc3339().into(),
            ],
        )?;
        Ok(TokenRotateResponse {
            id: new_id,
            token: new_token,
            label: label.to_string(),
            created_at: now,
            revoked_previous_count: revoked_count,
        })
    }

    pub fn revoke_token(&self, id: &str) -> Result<bool> {
        let now = Utc::now();
        let guard = self.conn.lock().unwrap();
        let changed = guard.execute(
            "UPDATE enrollment_tokens SET active = 0, token_value = NULL, revoked_at = ?1 WHERE id = ?2 AND active = 1",
            &[now.to_rfc3339().into(), id.into()],
        )?;
        Ok(changed > 0)
    }

    /// Update a machine that runs the installer again. Never adds one: that needs the owner's approval.
    pub fn refresh_enrolled_machine(
        &self,
        machine_id: &str,
        public_key_b64: &str,
        label: Option<&str>,
        profile: &MachineProfile,
    ) -> Result<Known> {
        // One lock for both steps, so that a machine being removed cannot put itself back.
        let guard = self.conn.lock().unwrap();
        let known = guard.query_opt(
            "SELECT 1 FROM machines WHERE machine_id = ?1",
            &[machine_id.into()],
        )?;
        if known.is_none() {
            return Ok(Known::New);
        }
        Ok(match write_enrolled_machine(&guard, machine_id, public_key_b64, label, profile)? {
            Some(at) => Known::Approved(at),
            None => Known::OtherKey,
        })
    }

    /// Add a machine the owner approved. `None`, and no change, if it is already enrolled with a different key.
    pub fn upsert_enrolled_machine(
        &self,
        machine_id: &str,
        public_key_b64: &str,
        label: Option<&str>,
        profile: &MachineProfile,
    ) -> Result<Option<DateTime<Utc>>> {
        let guard = self.conn.lock().unwrap();
        write_enrolled_machine(&guard, machine_id, public_key_b64, label, profile)
    }

    pub fn get_machine_pubkey(&self, machine_id: &str) -> Result<Option<String>> {
        let guard = self.conn.lock().unwrap();
        let row = guard.query_opt(
            "SELECT public_key_b64 FROM machines WHERE machine_id = ?1",
            &[machine_id.into()],
        )?;
        match row {
            Some(r) => Ok(Some(r.get_text(0)?)),
            None => Ok(None),
        }
    }

    pub fn update_heartbeat(
        &self,
        machine_id: &str,
        hb: &HeartbeatPayload,
    ) -> Result<UpdateOutcome> {
        let now = Utc::now();
        let guard = self.conn.lock().unwrap();

        let prev = guard.query_opt(
            "SELECT hostname, desired_hostname, lan_ip, tailscale_ip, logged_in_user
             FROM machines WHERE machine_id = ?1",
            &[machine_id.into()],
        )?;

        let mut outcome = UpdateOutcome::default();
        if let Some(ref r) = prev {
            let old_host = r.get_text(0)?;
            let desired = r.get_opt_text(1)?;
            let old_lan = r.get_opt_text(2)?;
            let old_ts = r.get_opt_text(3)?;
            let old_user = r.get_opt_text(4)?;

            if let Some(ref d) = desired {
                if d.eq_ignore_ascii_case(&hb.hostname) {
                    outcome.rename_completed = true;
                    outcome.ssh_config_dirty = true;
                }
            }
            if !old_host.eq_ignore_ascii_case(&hb.hostname)
                || (hb.lan_ip.is_some() && hb.lan_ip != old_lan)
                || (hb.tailscale_ip.is_some() && hb.tailscale_ip != old_ts)
                || hb.logged_in_user != old_user
            {
                outcome.ssh_config_dirty = true;
            }
        }

        if outcome.rename_completed {
            guard.execute(
                "UPDATE machines SET
                    hostname = ?1,
                    desired_hostname = NULL,
                    lan_ip = COALESCE(?2, lan_ip),
                    tailscale_ip = COALESCE(?3, tailscale_ip),
                    logged_in_user = ?4,
                    uptime_secs = ?5,
                    pending_reboot = ?6,
                    ssh_running = COALESCE(?7, ssh_running),
                    agent_version = ?8,
                    last_seen_at = ?9
                 WHERE machine_id = ?10",
                &[
                    hb.hostname.clone().into(),
                    hb.lan_ip.clone().into(),
                    hb.tailscale_ip.clone().into(),
                    hb.logged_in_user.clone().into(),
                    hb.uptime_secs.into(),
                    hb.pending_reboot.into(),
                    hb.ssh_running.into(),
                    hb.agent_version.clone().into(),
                    now.to_rfc3339().into(),
                    machine_id.into(),
                ],
            )?;
        } else {
            guard.execute(
                "UPDATE machines SET
                    hostname = ?1,
                    lan_ip = COALESCE(?2, lan_ip),
                    tailscale_ip = COALESCE(?3, tailscale_ip),
                    logged_in_user = ?4,
                    uptime_secs = ?5,
                    pending_reboot = ?6,
                    ssh_running = COALESCE(?7, ssh_running),
                    agent_version = ?8,
                    last_seen_at = ?9
                 WHERE machine_id = ?10",
                &[
                    hb.hostname.clone().into(),
                    hb.lan_ip.clone().into(),
                    hb.tailscale_ip.clone().into(),
                    hb.logged_in_user.clone().into(),
                    hb.uptime_secs.into(),
                    hb.pending_reboot.into(),
                    hb.ssh_running.into(),
                    hb.agent_version.clone().into(),
                    now.to_rfc3339().into(),
                    machine_id.into(),
                ],
            )?;
        }
        Ok(outcome)
    }

    /// Record a new authenticated agent session. `os` is what the agent reported; `None` is Windows.
    pub fn record_connection(
        &self,
        machine_id: &str,
        hostname: &str,
        agent_version: &str,
        os: Option<OsType>,
        remote_commands: bool,
    ) -> Result<()> {
        let now = Utc::now();
        let guard = self.conn.lock().unwrap();
        guard.execute(
            "UPDATE machines SET hostname = ?1, agent_version = ?2, last_seen_at = ?3, os_type = ?4,
                remote_commands = ?5
             WHERE machine_id = ?6",
            &[
                hostname.into(),
                agent_version.into(),
                now.to_rfc3339().into(),
                os.unwrap_or_default().as_str().into(),
                remote_commands.into(),
                machine_id.into(),
            ],
        )?;
        Ok(())
    }

    pub fn record_profile(
        &self,
        machine_id: &str,
        profile: &MachineProfile,
    ) -> Result<UpdateOutcome> {
        let now = Utc::now();
        let (lan_ip, tailscale_ip) = extract_ips(profile);
        let ssh_running = profile.ssh_status.as_ref().map(|s| s.running);
        let profile_json = serde_json::to_string(profile)?;

        let guard = self.conn.lock().unwrap();

        let prev = guard.query_opt(
            "SELECT hostname, desired_hostname, lan_ip, tailscale_ip, logged_in_user
             FROM machines WHERE machine_id = ?1",
            &[machine_id.into()],
        )?;

        let mut outcome = UpdateOutcome::default();
        if let Some(ref r) = prev {
            let old_host = r.get_text(0)?;
            let desired = r.get_opt_text(1)?;
            let old_lan = r.get_opt_text(2)?;
            let old_ts = r.get_opt_text(3)?;
            let old_user = r.get_opt_text(4)?;

            if let Some(ref d) = desired {
                if d.eq_ignore_ascii_case(&profile.hostname) {
                    outcome.rename_completed = true;
                    outcome.ssh_config_dirty = true;
                }
            }
            if !old_host.eq_ignore_ascii_case(&profile.hostname)
                || (lan_ip.is_some() && lan_ip != old_lan)
                || (tailscale_ip.is_some() && tailscale_ip != old_ts)
                || profile.logged_in_user != old_user
            {
                outcome.ssh_config_dirty = true;
            }
        }

        guard.execute(
            "INSERT INTO profiles (machine_id, profile_json, recorded_at) VALUES (?1, ?2, ?3)",
            &[machine_id.into(), profile_json.into(), now.to_rfc3339().into()],
        )?;
        if outcome.rename_completed {
            guard.execute(
                "UPDATE machines SET
                    hostname = ?1,
                    desired_hostname = NULL,
                    lan_ip = COALESCE(?2, lan_ip),
                    tailscale_ip = COALESCE(?3, tailscale_ip),
                    logged_in_user = ?4,
                    uptime_secs = ?5,
                    pending_reboot = ?6,
                    ssh_running = COALESCE(?7, ssh_running),
                    agent_version = ?8,
                    last_seen_at = ?9
                 WHERE machine_id = ?10",
                &[
                    profile.hostname.clone().into(),
                    lan_ip.into(),
                    tailscale_ip.into(),
                    profile.logged_in_user.clone().into(),
                    profile.uptime_secs.into(),
                    profile.pending_reboot.into(),
                    ssh_running.into(),
                    profile.agent_version.clone().into(),
                    now.to_rfc3339().into(),
                    machine_id.into(),
                ],
            )?;
        } else {
            guard.execute(
                "UPDATE machines SET
                    hostname = ?1,
                    lan_ip = COALESCE(?2, lan_ip),
                    tailscale_ip = COALESCE(?3, tailscale_ip),
                    logged_in_user = ?4,
                    uptime_secs = ?5,
                    pending_reboot = ?6,
                    ssh_running = COALESCE(?7, ssh_running),
                    agent_version = ?8,
                    last_seen_at = ?9
                 WHERE machine_id = ?10",
                &[
                    profile.hostname.clone().into(),
                    lan_ip.into(),
                    tailscale_ip.into(),
                    profile.logged_in_user.clone().into(),
                    profile.uptime_secs.into(),
                    profile.pending_reboot.into(),
                    ssh_running.into(),
                    profile.agent_version.clone().into(),
                    now.to_rfc3339().into(),
                    machine_id.into(),
                ],
            )?;
        }
        Ok(outcome)
    }

    pub fn update_label(&self, machine_id: &str, label: Option<&str>) -> Result<bool> {
        let cleaned = label.map(str::trim).filter(|s| !s.is_empty());
        let guard = self.conn.lock().unwrap();
        let changed = guard.execute(
            "UPDATE machines SET label = ?1 WHERE machine_id = ?2",
            &[cleaned.map(|s| s.to_string()).into(), machine_id.into()],
        )?;
        Ok(changed > 0)
    }

    /// Set or clear a machine's group. `group` must already be normalized.
    pub fn update_group(&self, machine_id: &str, group: Option<&str>) -> Result<bool> {
        let guard = self.conn.lock().unwrap();
        let changed = guard.execute(
            "UPDATE machines SET group_name = ?1 WHERE machine_id = ?2",
            &[group.map(|s| s.to_string()).into(), machine_id.into()],
        )?;
        Ok(changed > 0)
    }

    pub fn set_desired_hostname(
        &self,
        machine_id: &str,
        desired_hostname: Option<&str>,
    ) -> Result<()> {
        let guard = self.conn.lock().unwrap();
        guard.execute(
            "UPDATE machines SET desired_hostname = ?1 WHERE machine_id = ?2",
            &[
                desired_hostname.map(|s| s.to_string()).into(),
                machine_id.into(),
            ],
        )?;
        Ok(())
    }

    /// Check whether `new_hostname` conflicts (case-insensitively) with any other enrolled
    /// machine's `hostname` or `desired_hostname`. Returns the conflicting machine's hostname if found.
    pub fn check_hostname_conflict(
        &self,
        new_hostname: &str,
        exclude_machine_id: &str,
    ) -> Result<Option<String>> {
        let guard = self.conn.lock().unwrap();
        let row = guard.query_opt(
            "SELECT hostname, desired_hostname FROM machines
             WHERE machine_id != ?1
               AND (LOWER(hostname) = LOWER(?2) OR LOWER(COALESCE(desired_hostname, '')) = LOWER(?2))
             LIMIT 1",
            &[exclude_machine_id.into(), new_hostname.into()],
        )?;
        match row {
            Some(r) => {
                let h = r.get_text(0)?;
                let d = r.get_opt_text(1)?;
                Ok(Some(match d {
                    Some(des) if des.eq_ignore_ascii_case(new_hostname) => {
                        format!("{h} (pending rename to {des})")
                    }
                    _ => h,
                }))
            }
            None => Ok(None),
        }
    }

    pub fn list_machines(&self) -> Result<Vec<MachineRow>> {
        let guard = self.conn.lock().unwrap();
        let rows = guard.query_all(
            "SELECT machine_id, public_key_b64, hostname, desired_hostname, label,
                    lan_ip, tailscale_ip, logged_in_user, uptime_secs, pending_reboot,
                    ssh_running, agent_version, enrolled_at, last_seen_at, os_type, group_name,
                    remote_commands
             FROM machines ORDER BY LOWER(hostname) ASC",
            &[],
        )?;
        rows.iter().map(row_to_machine).collect()
    }

    /// Resolve a target identifier by exact `machine_id`, case-insensitive `hostname`, or case-insensitive `label`.
    /// A name that fits several machines is an `AmbiguousName` error, so that a command never goes to a machine
    /// that only pretends to be the right one.
    pub fn find_machine(&self, target: &str) -> Result<Option<MachineRow>> {
        let guard = self.conn.lock().unwrap();
        let rows = guard.query_all(
            "SELECT machine_id, public_key_b64, hostname, desired_hostname, label,
                    lan_ip, tailscale_ip, logged_in_user, uptime_secs, pending_reboot,
                    ssh_running, agent_version, enrolled_at, last_seen_at, os_type, group_name,
                    remote_commands
             FROM machines
             WHERE machine_id = ?1 OR LOWER(hostname) = LOWER(?1) OR LOWER(label) = LOWER(?1)
             ORDER BY machine_id = ?1 DESC LIMIT 2",
            &[target.into()],
        )?;
        let row = rows.first().map(row_to_machine).transpose()?;
        match row {
            Some(row) if rows.len() > 1 && row.summary.machine_id != target => {
                Err(AmbiguousName(target.to_string()).into())
            }
            row => Ok(row),
        }
    }

    pub fn latest_profile(&self, machine_id: &str) -> Result<Option<MachineProfile>> {
        let guard = self.conn.lock().unwrap();
        let row = guard.query_opt(
            "SELECT profile_json FROM profiles WHERE machine_id = ?1 ORDER BY id DESC LIMIT 1",
            &[machine_id.into()],
        )?;
        match row {
            Some(r) => {
                let raw = r.get_text(0)?;
                let parsed: MachineProfile = serde_json::from_str(&raw)
                    .context("failed to deserialize stored MachineProfile")?;
                Ok(Some(parsed))
            }
            None => Ok(None),
        }
    }

    pub fn profile_history(
        &self,
        machine_id: &str,
        limit: usize,
    ) -> Result<Vec<ProfileHistoryEntry>> {
        let guard = self.conn.lock().unwrap();
        let rows = guard.query_all(
            "SELECT id, machine_id, recorded_at, profile_json
             FROM profiles
             WHERE machine_id = ?1
             ORDER BY id DESC
             LIMIT ?2",
            &[machine_id.into(), (limit.clamp(1, 200) as i64).into()],
        )?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let raw = r.get_text(3)?;
            let profile: MachineProfile = serde_json::from_str(&raw)
                .context("failed to deserialize stored MachineProfile in history")?;
            out.push(ProfileHistoryEntry {
                id: r.get_i64(0)?,
                machine_id: r.get_text(1)?,
                recorded_at: parse_dt(&r.get_text(2)?)?,
                profile,
            });
        }
        Ok(out)
    }

    pub fn latest_profiles_map(&self) -> Result<HashMap<String, MachineProfile>> {
        let guard = self.conn.lock().unwrap();
        let rows = guard.query_all(
            "SELECT p.machine_id, p.profile_json
             FROM profiles p
             JOIN (
                 SELECT machine_id, MAX(id) AS max_id
                 FROM profiles
                 GROUP BY machine_id
             ) latest ON p.id = latest.max_id",
            &[],
        )?;
        let mut map = HashMap::with_capacity(rows.len());
        for r in rows {
            let mid = r.get_text(0)?;
            let raw = r.get_text(1)?;
            if let Ok(profile) = serde_json::from_str::<MachineProfile>(&raw) {
                map.insert(mid, profile);
            }
        }
        Ok(map)
    }

    pub fn create_job_run(
        &self,
        job_id: &str,
        machine_id: &str,
        kind: &str,
        command: &str,
    ) -> Result<JobRunRecord> {
        let now = Utc::now();
        let guard = self.conn.lock().unwrap();
        guard.execute(
            "INSERT OR IGNORE INTO jobs (job_id, kind, command, created_at) VALUES (?1, ?2, ?3, ?4)",
            &[
                job_id.into(),
                kind.into(),
                command.into(),
                now.to_rfc3339().into(),
            ],
        )?;
        guard.execute(
            "INSERT INTO job_runs (job_id, machine_id, status, stdout, stderr, created_at)
             VALUES (?1, ?2, 'running', '', '', ?3)",
            &[job_id.into(), machine_id.into(), now.to_rfc3339().into()],
        )?;
        let hostname = guard
            .query_opt(
                "SELECT hostname FROM machines WHERE machine_id = ?1",
                &[machine_id.into()],
            )?
            .and_then(|r| r.get_text(0).ok());
        Ok(JobRunRecord {
            job_id: job_id.to_string(),
            machine_id: machine_id.to_string(),
            hostname,
            kind: kind.to_string(),
            command: command.to_string(),
            status: "running".to_string(),
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            error: None,
            created_at: now,
            finished_at: None,
            duration_ms: None,
        })
    }

    pub fn complete_job_run(
        &self,
        job_id: &str,
        machine_id: &str,
        status: &str,
        exit_code: Option<i32>,
        stdout: &str,
        stderr: &str,
        error: Option<&str>,
        duration_ms: u64,
    ) -> Result<()> {
        let now = Utc::now();
        let guard = self.conn.lock().unwrap();
        guard.execute(
            "UPDATE job_runs SET
                status = ?1,
                exit_code = ?2,
                stdout = ?3,
                stderr = ?4,
                error = ?5,
                finished_at = ?6,
                duration_ms = ?7
             WHERE job_id = ?8 AND machine_id = ?9",
            &[
                status.into(),
                exit_code.into(),
                stdout.into(),
                stderr.into(),
                error.map(|s| s.to_string()).into(),
                now.to_rfc3339().into(),
                duration_ms.into(),
                job_id.into(),
                machine_id.into(),
            ],
        )?;
        Ok(())
    }

    /// Mark any still-`running` jobs for `machine_id` as `failed` (preserving streamed output chunks),
    /// returning the finalized `JobRunRecord`s so callers can notify SSE subscribers and waiters.
    pub fn fail_running_jobs_for_machine(
        &self,
        machine_id: &str,
        reason: &str,
    ) -> Result<Vec<JobRunRecord>> {
        let running_ids: Vec<String> = {
            let guard = self.conn.lock().unwrap();
            let rows = guard.query_all(
                "SELECT job_id FROM job_runs WHERE machine_id = ?1 AND status = 'running'",
                &[machine_id.into()],
            )?;
            let mut ids = Vec::with_capacity(rows.len());
            for r in rows {
                ids.push(r.get_text(0)?);
            }
            ids
        };

        let mut finalized = Vec::with_capacity(running_ids.len());
        for job_id in running_ids {
            let Some(mut rec) = self.get_job_run(&job_id)? else {
                continue;
            };
            if rec.status != "running" {
                continue;
            }
            let now = Utc::now();
            let duration_ms = (now - rec.created_at).num_milliseconds().max(0) as u64;
            self.complete_job_run(
                &job_id,
                machine_id,
                "failed",
                None,
                &rec.stdout,
                &rec.stderr,
                Some(reason),
                duration_ms,
            )?;
            rec.status = "failed".to_string();
            rec.error = Some(reason.to_string());
            rec.finished_at = Some(now);
            rec.duration_ms = Some(duration_ms);
            finalized.push(rec);
        }
        Ok(finalized)
    }

    /// Mark any orphaned `running` jobs across all machines as `failed` on server startup.
    pub fn fail_all_running_jobs(&self, reason: &str) -> Result<usize> {
        let now = Utc::now();
        let guard = self.conn.lock().unwrap();
        let changed = guard.execute(
            "UPDATE job_runs
             SET status = 'failed',
                 error = COALESCE(error, ?1),
                 finished_at = COALESCE(finished_at, ?2)
             WHERE status = 'running'",
            &[reason.into(), now.to_rfc3339().into()],
        )?;
        Ok(changed)
    }

    pub fn recent_jobs_for_machine(
        &self,
        machine_id: &str,
        limit: usize,
    ) -> Result<Vec<JobRunRecord>> {
        self.list_jobs(Some(machine_id), limit)
    }

    pub fn list_jobs(&self, machine_id: Option<&str>, limit: usize) -> Result<Vec<JobRunRecord>> {
        let guard = self.conn.lock().unwrap();
        let lim = limit.clamp(1, 500) as i64;
        let rows = if let Some(mid) = machine_id {
            guard.query_all(
                "SELECT r.job_id, r.machine_id, m.hostname, j.kind, j.command, r.status, r.exit_code,
                        r.stdout, r.stderr, r.error, r.created_at, r.finished_at, r.duration_ms
                 FROM job_runs r
                 JOIN jobs j ON j.job_id = r.job_id
                 LEFT JOIN machines m ON m.machine_id = r.machine_id
                 WHERE r.machine_id = ?1
                 ORDER BY r.created_at DESC
                 LIMIT ?2",
                &[mid.into(), lim.into()],
            )?
        } else {
            guard.query_all(
                "SELECT r.job_id, r.machine_id, m.hostname, j.kind, j.command, r.status, r.exit_code,
                        r.stdout, r.stderr, r.error, r.created_at, r.finished_at, r.duration_ms
                 FROM job_runs r
                 JOIN jobs j ON j.job_id = r.job_id
                 LEFT JOIN machines m ON m.machine_id = r.machine_id
                 ORDER BY r.created_at DESC
                 LIMIT ?1",
                &[lim.into()],
            )?
        };
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(JobRunRecord {
                job_id: r.get_text(0)?,
                machine_id: r.get_text(1)?,
                hostname: r.get_opt_text(2)?,
                kind: r.get_text(3)?,
                command: r.get_text(4)?,
                status: r.get_text(5)?,
                exit_code: r.get_opt_i64(6)?.map(|v| v as i32),
                stdout: r.get_text(7)?,
                stderr: r.get_text(8)?,
                error: r.get_opt_text(9)?,
                created_at: parse_dt(&r.get_text(10)?)?,
                finished_at: r
                    .get_opt_text(11)?
                    .map(|s| parse_dt(&s))
                    .transpose()?,
                duration_ms: r.get_opt_i64(12)?.map(|v| v as u64),
            });
        }
        Ok(out)
    }

    pub fn append_job_output_chunk(
        &self,
        job_id: &str,
        machine_id: &str,
        stream: OutputStream,
        chunk: &str,
    ) -> Result<(i64, DateTime<Utc>)> {
        let now = Utc::now();
        let stream_str = match stream {
            OutputStream::Stdout => "stdout",
            OutputStream::Stderr => "stderr",
        };
        let guard = self.conn.lock().unwrap();
        guard.execute(
            "INSERT INTO job_output_chunks (job_id, machine_id, stream, chunk, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            &[
                job_id.into(),
                machine_id.into(),
                stream_str.into(),
                chunk.into(),
                now.to_rfc3339().into(),
            ],
        )?;
        let seq_id = guard
            .query_opt("SELECT last_insert_rowid()", &[])?
            .map(|r| r.get_i64(0))
            .transpose()?
            .unwrap_or(0);
        Ok((seq_id, now))
    }

    pub fn list_job_output_chunks(
        &self,
        job_id: &str,
    ) -> Result<Vec<(i64, OutputStream, String, DateTime<Utc>)>> {
        let guard = self.conn.lock().unwrap();
        let rows = guard.query_all(
            "SELECT id, stream, chunk, created_at
             FROM job_output_chunks
             WHERE job_id = ?1
             ORDER BY id ASC",
            &[job_id.into()],
        )?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let id = r.get_i64(0)?;
            let stream = match r.get_text(1)?.as_str() {
                "stderr" => OutputStream::Stderr,
                _ => OutputStream::Stdout,
            };
            let chunk = r.get_text(2)?;
            let ts = parse_dt(&r.get_text(3)?)?;
            out.push((id, stream, chunk, ts));
        }
        Ok(out)
    }

    pub fn get_job_run(&self, job_id: &str) -> Result<Option<JobRunRecord>> {
        let guard = self.conn.lock().unwrap();
        let row = guard.query_opt(
            "SELECT r.job_id, r.machine_id, m.hostname, j.kind, j.command, r.status, r.exit_code,
                    r.stdout, r.stderr, r.error, r.created_at, r.finished_at, r.duration_ms
             FROM job_runs r
             JOIN jobs j ON j.job_id = r.job_id
             LEFT JOIN machines m ON m.machine_id = r.machine_id
             WHERE r.job_id = ?1
             LIMIT 1",
            &[job_id.into()],
        )?;
        let Some(r) = row else {
            return Ok(None);
        };
        let mut rec = JobRunRecord {
            job_id: r.get_text(0)?,
            machine_id: r.get_text(1)?,
            hostname: r.get_opt_text(2)?,
            kind: r.get_text(3)?,
            command: r.get_text(4)?,
            status: r.get_text(5)?,
            exit_code: r.get_opt_i64(6)?.map(|v| v as i32),
            stdout: r.get_text(7)?,
            stderr: r.get_text(8)?,
            error: r.get_opt_text(9)?,
            created_at: parse_dt(&r.get_text(10)?)?,
            finished_at: r
                .get_opt_text(11)?
                .map(|s| parse_dt(&s))
                .transpose()?,
            duration_ms: r.get_opt_i64(12)?.map(|v| v as u64),
        };
        if rec.status == "running" {
            let chunk_rows = guard.query_all(
                "SELECT stream, chunk FROM job_output_chunks WHERE job_id = ?1 ORDER BY id ASC",
                &[job_id.into()],
            )?;
            let mut stdout_acc = String::new();
            let mut stderr_acc = String::new();
            for cr in chunk_rows {
                let s = cr.get_text(0)?;
                let c = cr.get_text(1)?;
                if s == "stderr" {
                    stderr_acc.push_str(&c);
                } else {
                    stdout_acc.push_str(&c);
                }
            }
            if !stdout_acc.is_empty() {
                rec.stdout = stdout_acc;
            }
            if !stderr_acc.is_empty() {
                rec.stderr = stderr_acc;
            }
        }
        Ok(Some(rec))
    }

    pub fn delete_machine(&self, machine_id: &str) -> Result<bool> {
        let guard = self.conn.lock().unwrap();
        let deleted = guard.execute(
            "DELETE FROM machines WHERE machine_id = ?1",
            &[machine_id.into()],
        )?;
        if deleted > 0 {
            guard.execute(
                "DELETE FROM jobs WHERE job_id NOT IN (SELECT DISTINCT job_id FROM job_runs)",
                &[],
            )?;
        }
        Ok(deleted > 0)
    }
}

/// `None`, and no change, if the machine is already enrolled with a different key. The enrollment token
/// is no secret on the network, so it must not be enough to take a machine's place.
fn write_enrolled_machine(
    conn: &SqliteConn,
    machine_id: &str,
    public_key_b64: &str,
    label: Option<&str>,
    profile: &MachineProfile,
) -> Result<Option<DateTime<Utc>>> {
    let now = Utc::now();
    let (lan_ip, tailscale_ip) = extract_ips(profile);
    let ssh_running = profile.ssh_status.as_ref().map(|s| s.running);
    let profile_json = serde_json::to_string(profile)?;

    let changed = conn.execute(
        "INSERT INTO machines (
            machine_id, public_key_b64, hostname, label, lan_ip, tailscale_ip,
            logged_in_user, uptime_secs, pending_reboot, ssh_running, agent_version,
            enrolled_at, last_seen_at, os_type
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
         ON CONFLICT(machine_id) DO UPDATE SET
            hostname = excluded.hostname,
            label = COALESCE(excluded.label, machines.label),
            lan_ip = COALESCE(excluded.lan_ip, machines.lan_ip),
            tailscale_ip = COALESCE(excluded.tailscale_ip, machines.tailscale_ip),
            logged_in_user = excluded.logged_in_user,
            uptime_secs = excluded.uptime_secs,
            pending_reboot = excluded.pending_reboot,
            ssh_running = COALESCE(excluded.ssh_running, machines.ssh_running),
            agent_version = excluded.agent_version,
            last_seen_at = excluded.last_seen_at,
            os_type = excluded.os_type
         WHERE machines.public_key_b64 = excluded.public_key_b64",
        &[
            machine_id.into(),
            public_key_b64.into(),
            profile.hostname.clone().into(),
            label.map(|s| s.to_string()).into(),
            lan_ip.into(),
            tailscale_ip.into(),
            profile.logged_in_user.clone().into(),
            profile.uptime_secs.into(),
            profile.pending_reboot.into(),
            ssh_running.into(),
            profile.agent_version.clone().into(),
            now.to_rfc3339().into(),
            now.to_rfc3339().into(),
            profile.os.unwrap_or_default().as_str().into(),
        ],
    )?;
    if changed == 0 {
        return Ok(None);
    }

    conn.execute(
        "INSERT INTO profiles (machine_id, profile_json, recorded_at) VALUES (?1, ?2, ?3)",
        &[machine_id.into(), profile_json.into(), now.to_rfc3339().into()],
    )?;
    Ok(Some(now))
}

pub fn populate_hardware_summary(summary: &mut MachineSummary, profile: &MachineProfile) {
    summary.os_summary = Some(match &profile.os_build {
        Some(b) if !b.is_empty() => format!("{} {} ({b})", profile.os_name, profile.os_version),
        _ => format!("{} {}", profile.os_name, profile.os_version),
    });
    summary.cpu_summary = if !profile.cpu_brand.is_empty() {
        Some(format!("{} ({}c)", profile.cpu_brand, profile.cpu_cores))
    } else {
        None
    };
    summary.gpu_summary = profile.gpus.first().map(|g| g.name.clone());
    summary.memory_total_mb = Some(profile.memory_total_mb);
    if !profile.disks.is_empty() {
        let total: u64 = profile.disks.iter().map(|d| d.total_gb).sum();
        let free: u64 = profile.disks.iter().map(|d| d.available_gb).sum();
        summary.disk_total_gb = Some(total);
        summary.disk_free_gb = Some(free);
    }
    summary.mac_address = crate::wol::select_physical_lan_mac(profile, summary.lan_ip.as_deref());
}

fn row_to_machine(r: &SqlRow) -> Result<MachineRow> {
    let os = r.get_opt_text(14)?.map(OsType::from).unwrap_or_default();
    let remote_commands = r.get_opt_bool(16)?.unwrap_or(false);
    Ok(MachineRow {
        summary: MachineSummary {
            machine_id: r.get_text(0)?,
            hostname: r.get_text(2)?,
            desired_hostname: r.get_opt_text(3)?,
            label: r.get_opt_text(4)?,
            online: false, // filled in by LiveRegistry
            lan_ip: r.get_opt_text(5)?,
            tailscale_ip: r.get_opt_text(6)?,
            logged_in_user: r.get_opt_text(7)?,
            uptime_secs: r.get_opt_i64(8)?.map(|v| v as u64),
            pending_reboot: r.get_bool(9)?,
            ssh_running: r.get_opt_bool(10)?,
            agent_version: r.get_opt_text(11)?,
            enrolled_at: parse_dt(&r.get_text(12)?)?,
            last_seen_at: r
                .get_opt_text(13)?
                .map(|s| parse_dt(&s))
                .transpose()?,
            os_summary: None,
            cpu_summary: None,
            gpu_summary: None,
            memory_total_mb: None,
            disk_free_gb: None,
            disk_total_gb: None,
            mac_address: None,
            os,
            group: r.get_opt_text(15)?,
            features: os
                .features(remote_commands)
                .iter()
                .map(|f| f.as_str().to_string())
                .collect(),
        },
        public_key_b64: r.get_text(1)?,
        remote_commands,
    })
}

pub(crate) fn parse_dt(s: &str) -> Result<DateTime<Utc>> {
    let dt = DateTime::parse_from_rfc3339(s)
        .map_err(|e| anyhow::anyhow!("invalid RFC3339 timestamp '{s}': {e}"))?;
    Ok(dt.with_timezone(&Utc))
}

/// Extract primary private LAN IPv4 (192.168/10/172.16-31) and Tailscale CGNAT IPv4 (100.64.0.0/10).
pub fn extract_ips(profile: &MachineProfile) -> (Option<String>, Option<String>) {
    let mut lan: Option<String> = None;
    let mut tailscale: Option<String> = None;
    for adapter in &profile.network_adapters {
        for ip in &adapter.ipv4_addrs {
            if ip.starts_with("127.") || ip.starts_with("169.254.") {
                continue;
            }
            if is_tailscale_ip(ip) {
                if tailscale.is_none() {
                    tailscale = Some(ip.clone());
                }
            } else if lan.is_none() {
                lan = Some(ip.clone());
            }
        }
    }
    (lan, tailscale)
}

pub fn is_tailscale_ip(ip: &str) -> bool {
    if let Ok(addr) = ip.parse::<std::net::Ipv4Addr>() {
        let [a, b, ..] = addr.octets();
        return a == 100 && (64..=127).contains(&b);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use homestead_common::protocol::NetworkAdapterInfo;

    #[test]
    fn sqlite_enrollment_heartbeat_jobs_and_tokens() {
        let db = Database::open_in_memory().unwrap();
        let initial = db.ensure_enrollment_token(None).unwrap().unwrap();
        assert!(db.validate_enrollment_token(&initial).unwrap());
        assert!(!db.validate_enrollment_token("bogus").unwrap());

        let profile = MachineProfile {
            hostname: "STUDY-PC".into(),
            os_name: "Windows 11 Pro".into(),
            os_version: "24H2".into(),
            cpu_brand: "Ryzen".into(),
            cpu_cores: 16,
            memory_total_mb: 32768,
            network_adapters: vec![NetworkAdapterInfo {
                name: "Ethernet".into(),
                mac_address: "AA:BB:CC:DD:EE:FF".into(),
                ipv4_addrs: vec!["192.168.1.140".into(), "100.64.10.46".into()],
                ipv6_addrs: vec![],
            }],
            agent_version: "0.1.0".into(),
            ..Default::default()
        };

        db.upsert_enrolled_machine("m-1", "pubkey-b64", Some("Office"), &profile)
            .unwrap();

        let found = db.find_machine("study-pc").unwrap().unwrap();
        assert_eq!(found.summary.machine_id, "m-1");
        assert_eq!(found.summary.lan_ip.as_deref(), Some("192.168.1.140"));
        assert_eq!(found.summary.tailscale_ip.as_deref(), Some("100.64.10.46"));
        assert_eq!(found.summary.label.as_deref(), Some("Office"));

        let found_by_label = db.find_machine("office").unwrap().unwrap();
        assert_eq!(found_by_label.summary.machine_id, "m-1");

        db.create_job_run("job-1", "m-1", "run_powershell", "hostname")
            .unwrap();
        db.complete_job_run("job-1", "m-1", "completed", Some(0), "STUDY-PC\n", "", None, 42)
            .unwrap();
        let jobs = db.recent_jobs_for_machine("m-1", 10).unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].stdout, "STUDY-PC\n");

        let rotated = db.rotate_enrollment_tokens("wave-2").unwrap();
        assert_eq!(rotated.revoked_previous_count, 1);
        assert!(!db.validate_enrollment_token(&initial).unwrap());
        assert!(db.validate_enrollment_token(&rotated.token).unwrap());
    }

    #[test]
    fn sqlite_rename_uniqueness_reconciliation_label_and_history() {
        let db = Database::open_in_memory().unwrap();
        let p1 = MachineProfile {
            hostname: "OLD-PC-1".into(),
            os_name: "Windows 11 Pro".into(),
            os_version: "24H2".into(),
            cpu_brand: "Ryzen 7".into(),
            cpu_cores: 16,
            memory_total_mb: 32768,
            system_manufacturer: Some("ASUS".into()),
            motherboard: Some("TUF Z790".into()),
            agent_version: "0.1.0".into(),
            ..Default::default()
        };
        let p2 = MachineProfile {
            hostname: "KIDS-PC".into(),
            agent_version: "0.1.0".into(),
            ..Default::default()
        };
        db.upsert_enrolled_machine("m-1", "pk-1", Some("Office"), &p1)
            .unwrap();
        db.upsert_enrolled_machine("m-2", "pk-2", Some("Bedroom"), &p2)
            .unwrap();

        // Case-insensitive conflict with existing hostname
        assert!(db.check_hostname_conflict("kids-pc", "m-1").unwrap().is_some());
        assert!(db.check_hostname_conflict("OLD-PC-1", "m-1").unwrap().is_none());

        // Stage desired_hostname on m-1
        db.set_desired_hostname("m-1", Some("DAD-WORK")).unwrap();
        // Conflict with desired_hostname for another machine
        assert!(db.check_hostname_conflict("dad-work", "m-2").unwrap().is_some());

        // Label edit
        assert!(db.update_label("m-1", Some("Study Desk")).unwrap());
        assert_eq!(
            db.find_machine("m-1").unwrap().unwrap().summary.label.as_deref(),
            Some("Study Desk")
        );

        // Heartbeat with old hostname does NOT clear desired_hostname
        let hb_before = HeartbeatPayload {
            hostname: "OLD-PC-1".into(),
            lan_ip: Some("192.168.1.150".into()),
            tailscale_ip: None,
            logged_in_user: Some("alex".into()),
            uptime_secs: 600,
            pending_reboot: true,
            ssh_running: Some(true),
            agent_version: "0.1.0".into(),
            timestamp: Utc::now(),
        };
        let out_before = db.update_heartbeat("m-1", &hb_before).unwrap();
        assert!(!out_before.rename_completed);
        assert!(out_before.ssh_config_dirty);
        assert_eq!(
            db.find_machine("m-1")
                .unwrap()
                .unwrap()
                .summary
                .desired_hostname
                .as_deref(),
            Some("DAD-WORK")
        );

        // Post-reboot heartbeat with matching hostname (case-insensitive) clears desired_hostname
        let hb_after = HeartbeatPayload {
            hostname: "dad-work".into(),
            lan_ip: Some("192.168.1.150".into()),
            tailscale_ip: None,
            logged_in_user: Some("alex".into()),
            uptime_secs: 30,
            pending_reboot: false,
            ssh_running: Some(true),
            agent_version: "0.1.0".into(),
            timestamp: Utc::now(),
        };
        let out_after = db.update_heartbeat("m-1", &hb_after).unwrap();
        assert!(out_after.rename_completed);
        assert!(out_after.ssh_config_dirty);
        let m1 = db.find_machine("m-1").unwrap().unwrap();
        assert!(m1.summary.desired_hostname.is_none());
        assert_eq!(m1.summary.hostname, "dad-work");

        // Record a second profile and check profile history + Phase 1 JSON compat
        let mut p1_v2 = p1.clone();
        p1_v2.hostname = "DAD-WORK".into();
        db.record_profile("m-1", &p1_v2).unwrap();
        let hist = db.profile_history("m-1", 10).unwrap();
        assert_eq!(hist.len(), 2);
        assert_eq!(hist[0].profile.hostname, "DAD-WORK");
        assert_eq!(hist[1].profile.hostname, "OLD-PC-1");

        // Post-reboot reconciliation via ProfileReport clears desired_hostname as well
        db.set_desired_hostname("m-2", Some("FAMILY-PC")).unwrap();
        let mut p2_renamed = p2.clone();
        p2_renamed.hostname = "FAMILY-PC".into();
        let prof_out = db.record_profile("m-2", &p2_renamed).unwrap();
        assert!(prof_out.rename_completed);
        assert!(prof_out.ssh_config_dirty);
        assert!(db
            .find_machine("m-2")
            .unwrap()
            .unwrap()
            .summary
            .desired_hostname
            .is_none());

        // Legacy Phase 1 profile JSON stored directly in SQLite deserializes cleanly
        let legacy_json = r#"{"hostname":"LEGACY-PC","machine_guid":null,"os_name":"Windows 10","os_version":"22H2","os_build":"19045","cpu_brand":"Intel i5","cpu_cores":8,"memory_total_mb":16384,"gpus":[],"disks":[],"network_adapters":[],"local_users":["user"],"logged_in_user":null,"uptime_secs":100,"pending_reboot":false,"ssh_status":null,"agent_version":"0.1.0"}"#;
        {
            let guard = db.conn.lock().unwrap();
            guard
                .execute(
                    "INSERT INTO profiles (machine_id, profile_json, recorded_at) VALUES (?1, ?2, ?3)",
                    &["m-2".into(), legacy_json.into(), Utc::now().to_rfc3339().into()],
                )
                .unwrap();
        }
        let legacy_loaded = db.latest_profile("m-2").unwrap().unwrap();
        assert_eq!(legacy_loaded.hostname, "LEGACY-PC");
        assert!(legacy_loaded.monitors.is_empty());
        assert!(legacy_loaded.installed_apps.is_empty());
    }

    #[test]
    fn opening_a_first_release_database_adds_columns_and_keeps_machines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("homestead.db");
        {
            let old = SqliteConn::open(&path).unwrap();
            old.execute_batch(SCHEMA_SQL).unwrap();
            old.execute(
                "INSERT INTO machines (machine_id, public_key_b64, hostname, label, enrolled_at)
                 VALUES ('m-old', 'pk', 'OLD-PC', 'Den', ?1)",
                &[Utc::now().to_rfc3339().into()],
            )
            .unwrap();
        }

        // Open twice: the second open must not try to add the columns again.
        drop(Database::open(&path).unwrap());
        let db = Database::open(&path).unwrap();
        let row = db.find_machine("old-pc").unwrap().unwrap();
        assert_eq!(row.summary.os, OsType::Windows);
        assert_eq!(row.summary.label.as_deref(), Some("Den"));
        assert!(row.summary.group.is_none());
        assert_eq!(row.summary.features.len(), OsType::Windows.features(false).len());

        // A rolled-back server names its columns, so its insert still works.
        db.conn
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO machines (machine_id, public_key_b64, hostname, enrolled_at)
                 VALUES ('m-2', 'pk', 'PC-2', ?1)",
                &[Utc::now().to_rfc3339().into()],
            )
            .unwrap();
        assert_eq!(db.list_machines().unwrap().len(), 2);
    }

    #[test]
    fn os_follows_the_agent_and_group_survives_reenrollment() {
        let db = Database::open_in_memory().unwrap();
        let linux = MachineProfile {
            hostname: "linux-box".into(),
            os: Some(OsType::Linux),
            ..Default::default()
        };
        db.upsert_enrolled_machine("m-1", "pk", None, &linux).unwrap();
        assert!(db.update_group("m-1", Some("servers")).unwrap());
        db.upsert_enrolled_machine("m-1", "pk", None, &linux).unwrap();

        let get = || db.find_machine("m-1").unwrap().unwrap().summary;
        assert_eq!(get().os, OsType::Linux);
        assert_eq!(get().group.as_deref(), Some("servers"));

        // A later heartbeat or profile without an OS does not turn it into Windows.
        db.record_profile("m-1", &MachineProfile { hostname: "linux-box".into(), ..Default::default() })
            .unwrap();
        assert_eq!(get().os, OsType::Linux);

        // Remote commands follow what the agent reports, both ways. Enrolling does not allow them.
        assert_eq!(get().features, ["profile", "os_update"]);
        for on in [true, false] {
            db.record_connection("m-1", "linux-box", "0.1.0", Some(OsType::Linux), on).unwrap();
            assert_eq!(get().features.iter().any(|f| f == "exec"), on);
            assert_eq!(get().features.iter().any(|f| f == "shell"), on);
        }

        db.record_connection("m-1", "linux-box", "0.2.0", Some(OsType::Unknown), true).unwrap();
        assert_eq!(get().os, OsType::Unknown);
        assert!(get().features.is_empty());
        db.record_connection("m-1", "linux-box", "0.1.0", None, false).unwrap();
        assert_eq!(get().os, OsType::Windows);

        assert!(db.update_group("m-1", None).unwrap());
        assert!(get().group.is_none());
    }

    #[test]
    fn sqlite_job_output_chunks_and_machine_delete_cascade() {
        let db = Database::open_in_memory().unwrap();
        let profile = MachineProfile {
            hostname: "CHUNK-PC".into(),
            network_adapters: vec![NetworkAdapterInfo {
                name: "Ethernet".into(),
                mac_address: "aa-bb-cc-dd-ee-11".into(),
                ipv4_addrs: vec!["192.168.1.99".into()],
                ipv6_addrs: vec![],
            }],
            agent_version: "0.1.0".into(),
            ..Default::default()
        };
        db.upsert_enrolled_machine("m-chunk", "pk-chunk", Some("Lab"), &profile)
            .unwrap();

        let mut row = db.find_machine("m-chunk").unwrap().unwrap();
        populate_hardware_summary(&mut row.summary, &profile);
        assert_eq!(row.summary.mac_address.as_deref(), Some("AA:BB:CC:DD:EE:11"));

        db.create_job_run("job-stream-1", "m-chunk", "windows_update", "check")
            .unwrap();
        let (s1, _) = db
            .append_job_output_chunk("job-stream-1", "m-chunk", OutputStream::Stdout, "line 1\n")
            .unwrap();
        let (s2, _) = db
            .append_job_output_chunk("job-stream-1", "m-chunk", OutputStream::Stderr, "warn 1\n")
            .unwrap();
        let (s3, _) = db
            .append_job_output_chunk("job-stream-1", "m-chunk", OutputStream::Stdout, "line 2\n")
            .unwrap();
        assert!(s1 < s2 && s2 < s3);

        let chunks = db.list_job_output_chunks("job-stream-1").unwrap();
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].1, OutputStream::Stdout);
        assert_eq!(chunks[1].1, OutputStream::Stderr);

        // Running job aggregates accumulated chunks
        let running = db.get_job_run("job-stream-1").unwrap().unwrap();
        assert_eq!(running.status, "running");
        assert_eq!(running.stdout, "line 1\nline 2\n");
        assert_eq!(running.stderr, "warn 1\n");

        // Completed job returns final persisted stdout/stderr
        db.complete_job_run(
            "job-stream-1",
            "m-chunk",
            "completed",
            Some(0),
            "final out\n",
            "",
            None,
            123,
        )
        .unwrap();
        let done = db.get_job_run("job-stream-1").unwrap().unwrap();
        assert_eq!(done.status, "completed");
        assert_eq!(done.stdout, "final out\n");

        // Deleting machine cascades profiles/job_runs/chunks and prunes orphaned jobs
        assert!(db.delete_machine("m-chunk").unwrap());
        assert!(!db.delete_machine("m-chunk").unwrap());
        assert!(db.find_machine("m-chunk").unwrap().is_none());
        assert!(db.get_job_run("job-stream-1").unwrap().is_none());
        assert!(db.list_job_output_chunks("job-stream-1").unwrap().is_empty());

        let guard = db.conn.lock().unwrap();
        let orphan_jobs = guard
            .query_all("SELECT job_id FROM jobs", &[])
            .unwrap();
        assert!(orphan_jobs.is_empty());
    }
}
