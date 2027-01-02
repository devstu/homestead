use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use homestead_common::auth::constant_time_eq;
use homestead_common::games::GameSession;
use homestead_common::os::OsType;
use homestead_common::protocol::{AdminPtyMessage, JobStreamEvent, ServerMessage};
use tokio::sync::{broadcast, mpsc, oneshot};

use crate::alerts::AlertManager;
use crate::db::Database;
use crate::mail::Mailer;
use crate::releases::ReleaseCheck;
use crate::ssh_config;

#[derive(Debug, Clone)]
pub struct JobOutcome {
    pub success: bool,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub error: Option<String>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferDirection {
    Push,
    Pull,
}

#[derive(Debug, Clone)]
pub struct TransferTicket {
    pub transfer_id: String,
    pub transfer_token: String,
    pub machine_id: String,
    pub direction: TransferDirection,
    pub file_path: PathBuf,
    pub expected_sha256: Option<String>,
    pub actual_sha256: Option<String>,
    pub size_bytes: u64,
    pub created_at: Instant,
}

#[derive(Clone)]
pub struct ConnectedAgent {
    pub generation: u64,
    pub tx: mpsc::UnboundedSender<ServerMessage>,
}

/// Shared runtime state for `homestead-server`.
#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub data_dir: PathBuf,
    pub admin_token: String,
    pub tls_cert_sha256: String,
    pub tls_port: u16,
    pub http_bootstrap_port: Option<u16>,
    /// Publicly advertised agent server URLs (e.g. `["https://192.168.1.10:8743", "https://tower.example.ts.net:8743"]`)
    pub public_server_urls: Vec<String>,
    /// Public URL used by `install.ps1` to download `homestead-agent.exe`
    pub public_download_base_url: Option<String>,
    /// Path to the Windows agent when it is not the default. Other OSes never use this.
    pub windows_agent_path: Option<PathBuf>,
    /// Agent files that came with the server, used for any OS without one in the downloads folder.
    pub bundled_agents_dir: Option<PathBuf>,
    /// Authorized SSH public keys embedded into `install.ps1` and `homestead-setup.zip`
    pub authorized_ssh_keys: Vec<String>,
    pub heartbeat_secs: u64,
    pub profile_poll_secs: u64,
    pub live: Arc<LiveRegistry>,
    pub alerts: Arc<AlertManager>,
    /// Sends the weekly health summary, if email is set up.
    pub mailer: Option<Mailer>,
    /// Looks for new versions of Homestead, unless turned off.
    pub releases: Option<Arc<ReleaseCheck>>,
    /// Update Windows agents to the server's version.
    pub auto_update_agents: bool,
}

impl AppState {
    /// Where this OS's agent file is stored. The file may not exist yet.
    pub fn agent_binary_path(&self, os: OsType) -> Option<PathBuf> {
        if os == OsType::Windows && self.windows_agent_path.is_some() {
            return self.windows_agent_path.clone();
        }
        let name = os.agent_file_name()?;
        let published = self.data_dir.join("downloads").join(name);
        // A file put in the downloads folder wins, so an owner can serve their own build.
        let bundled = self.bundled_agents_dir.as_ref().map(|dir| dir.join(name));
        Some(match bundled {
            Some(bundled) if !published.exists() && bundled.exists() => bundled,
            _ => published,
        })
    }

    /// Re-render and write `<data_dir>/ssh_config` from all enrolled machines in SQLite.
    pub fn regenerate_ssh_config(&self) -> Result<String> {
        let machines = self.db.list_machines()?;
        ssh_config::write_ssh_config(&self.data_dir, &machines)
    }
}

pub struct LiveRegistry {
    next_gen: AtomicU64,
    agents: Mutex<HashMap<String, ConnectedAgent>>,
    pending_jobs: Mutex<HashMap<String, oneshot::Sender<JobOutcome>>>,
    job_streams: Mutex<HashMap<String, broadcast::Sender<JobStreamEvent>>>,
    pty_sessions: Mutex<HashMap<String, (String, mpsc::UnboundedSender<AdminPtyMessage>)>>,
    transfers: Mutex<HashMap<String, TransferTicket>>,
    /// What each connected machine with a rule for games last reported.
    games: Mutex<HashMap<String, Vec<GameSession>>>,
    /// IDs of machines whose health check is in progress.
    pub(crate) health_running: Mutex<HashSet<String>>,
    /// IDs of machines whose waiting jobs are being run.
    pub(crate) queue_running: Mutex<HashSet<String>>,
}

impl LiveRegistry {
    pub fn new() -> Self {
        Self {
            next_gen: AtomicU64::new(1),
            agents: Mutex::new(HashMap::new()),
            pending_jobs: Mutex::new(HashMap::new()),
            job_streams: Mutex::new(HashMap::new()),
            pty_sessions: Mutex::new(HashMap::new()),
            transfers: Mutex::new(HashMap::new()),
            games: Mutex::new(HashMap::new()),
            health_running: Mutex::new(HashSet::new()),
            queue_running: Mutex::new(HashSet::new()),
        }
    }

    pub fn register_agent(&self, machine_id: &str, tx: mpsc::UnboundedSender<ServerMessage>) -> u64 {
        let generation = self.next_gen.fetch_add(1, Ordering::Relaxed);
        let mut map = self.agents.lock().unwrap();
        map.insert(
            machine_id.to_string(),
            ConnectedAgent { generation, tx },
        );
        generation
    }

    /// Unregister an agent if its generation matches the currently live connection.
    /// Returns `true` if the live session was actually removed (so callers know the machine went offline).
    pub fn unregister_agent(&self, machine_id: &str, generation: u64) -> bool {
        let removed = {
            let mut map = self.agents.lock().unwrap();
            if let Some(existing) = map.get(machine_id) {
                if existing.generation == generation {
                    map.remove(machine_id);
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };

        if removed {
            self.close_machine_pty_sessions(machine_id, "agent disconnected");
            self.set_games(machine_id, Vec::new());
        }
        removed
    }

    pub fn set_games(&self, machine_id: &str, sessions: Vec<GameSession>) {
        let mut games = self.games.lock().unwrap();
        if sessions.is_empty() {
            games.remove(machine_id);
        } else {
            games.insert(machine_id.to_string(), sessions);
        }
    }

    pub fn games(&self, machine_id: &str) -> Vec<GameSession> {
        let games = self.games.lock().unwrap();
        games.get(machine_id).cloned().unwrap_or_default()
    }

    /// Force-disconnect an online agent (e.g. during machine deletion).
    /// Dropping its channel sender causes `send_task` to close the WebSocket and exit.
    /// Returns `true` if the machine was online.
    pub fn disconnect_agent(&self, machine_id: &str) -> bool {
        let removed = self.agents.lock().unwrap().remove(machine_id).is_some();
        self.set_games(machine_id, Vec::new());
        self.close_machine_pty_sessions(machine_id, "machine deleted");
        removed
    }

    fn close_machine_pty_sessions(&self, machine_id: &str, reason: &str) {
        let mut ptys = self.pty_sessions.lock().unwrap();
        let closed: Vec<String> = ptys
            .iter()
            .filter_map(|(sid, (mid, _))| {
                if mid == machine_id {
                    Some(sid.clone())
                } else {
                    None
                }
            })
            .collect();
        for sid in closed {
            if let Some((_, tx)) = ptys.remove(&sid) {
                let _ = tx.send(AdminPtyMessage::Close {
                    exit_code: None,
                    reason: Some(reason.to_string()),
                });
            }
        }
    }

    pub fn is_online(&self, machine_id: &str) -> bool {
        self.agents.lock().unwrap().contains_key(machine_id)
    }

    pub fn online_count(&self) -> usize {
        self.agents.lock().unwrap().len()
    }

    pub fn send_to_agent(&self, machine_id: &str, msg: ServerMessage) -> bool {
        let map = self.agents.lock().unwrap();
        if let Some(agent) = map.get(machine_id) {
            agent.tx.send(msg).is_ok()
        } else {
            false
        }
    }

    pub fn register_job_waiter(&self, job_id: &str) -> oneshot::Receiver<JobOutcome> {
        let (tx, rx) = oneshot::channel();
        self.pending_jobs
            .lock()
            .unwrap()
            .insert(job_id.to_string(), tx);
        rx
    }

    pub fn complete_job_waiter(&self, job_id: &str, outcome: JobOutcome) {
        if let Some(tx) = self.pending_jobs.lock().unwrap().remove(job_id) {
            let _ = tx.send(outcome);
        }
    }

    pub fn cancel_job_waiter(&self, job_id: &str) {
        self.pending_jobs.lock().unwrap().remove(job_id);
    }

    pub fn ensure_job_stream(&self, job_id: &str) -> broadcast::Sender<JobStreamEvent> {
        let mut map = self.job_streams.lock().unwrap();
        map.entry(job_id.to_string())
            .or_insert_with(|| broadcast::channel(256).0)
            .clone()
    }

    pub fn subscribe_job_stream(&self, job_id: &str) -> broadcast::Receiver<JobStreamEvent> {
        self.ensure_job_stream(job_id).subscribe()
    }

    pub fn publish_job_event(&self, job_id: &str, event: JobStreamEvent) {
        let map = self.job_streams.lock().unwrap();
        if let Some(tx) = map.get(job_id) {
            let _ = tx.send(event);
        }
    }

    pub fn close_job_stream(&self, job_id: &str) {
        self.job_streams.lock().unwrap().remove(job_id);
    }

    pub fn register_pty_session(
        &self,
        session_id: &str,
        machine_id: &str,
    ) -> mpsc::UnboundedReceiver<AdminPtyMessage> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.pty_sessions
            .lock()
            .unwrap()
            .insert(session_id.to_string(), (machine_id.to_string(), tx));
        rx
    }

    pub fn has_terminal(&self, machine_id: &str) -> bool {
        let ptys = self.pty_sessions.lock().unwrap();
        ptys.values().any(|(mid, _)| mid == machine_id)
    }

    pub fn forward_pty_to_admin(&self, session_id: &str, msg: AdminPtyMessage) {
        let ptys = self.pty_sessions.lock().unwrap();
        if let Some((_, tx)) = ptys.get(session_id) {
            let _ = tx.send(msg);
        }
    }

    pub fn remove_pty_session(&self, session_id: &str) {
        self.pty_sessions.lock().unwrap().remove(session_id);
    }

    pub fn register_transfer(&self, ticket: TransferTicket) {
        self.transfers
            .lock()
            .unwrap()
            .insert(ticket.transfer_id.clone(), ticket);
    }

    pub fn get_transfer(&self, transfer_id: &str) -> Option<TransferTicket> {
        self.transfers.lock().unwrap().get(transfer_id).cloned()
    }

    pub fn verify_transfer_token(
        &self,
        transfer_id: &str,
        token: &str,
        expected_direction: TransferDirection,
    ) -> Option<TransferTicket> {
        let map = self.transfers.lock().unwrap();
        let ticket = map.get(transfer_id)?;
        if ticket.direction != expected_direction {
            return None;
        }
        if !constant_time_eq(ticket.transfer_token.as_bytes(), token.as_bytes()) {
            return None;
        }
        Some(ticket.clone())
    }

    pub fn update_transfer_pull_result(
        &self,
        transfer_id: &str,
        actual_sha256: String,
        size_bytes: u64,
    ) -> bool {
        let mut map = self.transfers.lock().unwrap();
        if let Some(ticket) = map.get_mut(transfer_id) {
            ticket.actual_sha256 = Some(actual_sha256);
            ticket.size_bytes = size_bytes;
            true
        } else {
            false
        }
    }

    pub fn remove_transfer(&self, transfer_id: &str) -> Option<TransferTicket> {
        self.transfers.lock().unwrap().remove(transfer_id)
    }

    pub fn cleanup_expired_transfers(&self, max_age: Duration) -> Vec<PathBuf> {
        let mut map = self.transfers.lock().unwrap();
        let expired_ids: Vec<String> = map
            .iter()
            .filter_map(|(id, t)| {
                if t.created_at.elapsed() > max_age {
                    Some(id.clone())
                } else {
                    None
                }
            })
            .collect();
        let mut paths = Vec::with_capacity(expired_ids.len());
        for id in expired_ids {
            if let Some(t) = map.remove(&id) {
                paths.push(t.file_path);
            }
        }
        paths
    }
}
