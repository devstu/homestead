use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::games::{GameEvent, GameRule, GameSession};
use crate::os::{Feature, OsType};

/// Hardware, OS, network, security, and user profile reported on enrollment and check-in.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct MachineProfile {
    pub hostname: String,
    pub machine_guid: Option<String>,
    pub os_name: String,
    pub os_version: String,
    pub os_build: Option<String>,
    pub cpu_brand: String,
    pub cpu_cores: u32,
    pub memory_total_mb: u64,
    pub gpus: Vec<GpuInfo>,
    pub disks: Vec<DiskInfo>,
    pub network_adapters: Vec<NetworkAdapterInfo>,
    pub local_users: Vec<String>,
    pub logged_in_user: Option<String>,
    pub uptime_secs: u64,
    pub pending_reboot: bool,
    pub ssh_status: Option<SshStatus>,
    pub agent_version: String,

    // --- Phase 2 deep profiling fields (all serde(default) for Phase 1 JSON compatibility) ---
    #[serde(default)]
    pub system_manufacturer: Option<String>,
    #[serde(default)]
    pub system_model: Option<String>,
    #[serde(default)]
    pub motherboard: Option<String>,
    #[serde(default)]
    pub monitors: Vec<MonitorInfo>,
    #[serde(default)]
    pub admin_users: Vec<String>,
    #[serde(default)]
    pub defender_enabled: Option<bool>,
    #[serde(default)]
    pub realtime_protection: Option<bool>,
    #[serde(default)]
    pub windows_update_pending_count: Option<u32>,
    #[serde(default)]
    pub windows_update_summary: Option<String>,
    #[serde(default)]
    pub installed_apps: Vec<InstalledApp>,

    /// Absent from agents built before Linux and macOS support; treat `None` as Windows.
    #[serde(default)]
    pub os: Option<OsType>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct MonitorInfo {
    pub name: String,
    #[serde(default)]
    pub resolution: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct InstalledApp {
    pub name: String,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub publisher: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct GpuInfo {
    pub name: String,
    pub vram_mb: Option<u64>,
    pub driver_version: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct DiskInfo {
    pub name: String,
    pub mount_point: String,
    pub total_gb: u64,
    pub available_gb: u64,
    pub file_system: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct NetworkAdapterInfo {
    pub name: String,
    pub mac_address: String,
    pub ipv4_addrs: Vec<String>,
    pub ipv6_addrs: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SshStatus {
    pub installed: bool,
    pub running: bool,
    pub port: u16,
    pub note: Option<String>,
}

/// Enrollment request sent by the agent to `POST /api/enroll`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollRequest {
    pub protocol_version: u32,
    pub enrollment_token: String,
    pub machine_id: String,
    pub public_key_b64: String,
    pub label: Option<String>,
    pub profile: MachineProfile,
}

/// Enrollment response from `POST /api/enroll`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub machine_id: String,
    pub enrolled_at: DateTime<Utc>,
    pub server_version: String,
    pub message: String,
    /// The owner must approve this machine before it can connect.
    #[serde(default)]
    pub pending: bool,
}

/// A machine that asked to join and waits for the owner's approval. All of it except `code` and `address`
/// is what the machine says about itself.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingMachine {
    /// Identifies the request. See `auth::approval_code`.
    pub code: String,
    pub machine_id: String,
    pub hostname: String,
    pub label: Option<String>,
    pub os: OsType,
    pub os_name: String,
    pub address: String,
    pub requested_at: DateTime<Utc>,
}

/// Heartbeat payload sent every ~30s by connected agents.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatPayload {
    pub hostname: String,
    pub lan_ip: Option<String>,
    pub tailscale_ip: Option<String>,
    pub logged_in_user: Option<String>,
    pub uptime_secs: u64,
    pub pending_reboot: bool,
    pub ssh_running: Option<bool>,
    pub agent_version: String,
    pub timestamp: DateTime<Utc>,
}

/// Reboot behavior after staging a hostname rename.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RebootPolicy {
    #[default]
    Manual,
    WhenIdle,
    Now,
}

impl std::fmt::Display for RebootPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RebootPolicy::Manual => write!(f, "manual"),
            RebootPolicy::WhenIdle => write!(f, "when-idle"),
            RebootPolicy::Now => write!(f, "now"),
        }
    }
}

impl std::str::FromStr for RebootPolicy {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "manual" => Ok(RebootPolicy::Manual),
            "when-idle" | "when_idle" | "whenidle" | "idle" => Ok(RebootPolicy::WhenIdle),
            "now" | "immediate" => Ok(RebootPolicy::Now),
            other => Err(format!(
                "invalid reboot policy '{other}' (expected: manual, when-idle, now)"
            )),
        }
    }
}

/// OS update job action (Windows Update, apt, or dnf).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WindowsUpdateAction {
    #[default]
    Check,
    Install,
}

impl std::fmt::Display for WindowsUpdateAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WindowsUpdateAction::Check => write!(f, "check"),
            WindowsUpdateAction::Install => write!(f, "install"),
        }
    }
}

impl std::str::FromStr for WindowsUpdateAction {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "check" | "list" | "scan" => Ok(WindowsUpdateAction::Check),
            "install" | "apply" | "upgrade" => Ok(WindowsUpdateAction::Install),
            other => Err(format!(
                "invalid update action '{other}' (expected: check, install)"
            )),
        }
    }
}

/// Winget package manager job action.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WingetAction {
    #[default]
    ListUpgrades,
    UpgradeAll,
    Upgrade,
    Install,
}

impl std::fmt::Display for WingetAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WingetAction::ListUpgrades => write!(f, "list"),
            WingetAction::UpgradeAll => write!(f, "upgrade-all"),
            WingetAction::Upgrade => write!(f, "upgrade"),
            WingetAction::Install => write!(f, "install"),
        }
    }
}

impl std::str::FromStr for WingetAction {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "list" | "list-upgrades" | "list_upgrades" | "check" => Ok(WingetAction::ListUpgrades),
            "upgrade-all" | "upgrade_all" | "all" => Ok(WingetAction::UpgradeAll),
            "upgrade" | "update" => Ok(WingetAction::Upgrade),
            "install" => Ok(WingetAction::Install),
            other => Err(format!(
                "invalid winget action '{other}' (expected: list, upgrade-all, upgrade, install)"
            )),
        }
    }
}

/// Power management job action.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PowerAction {
    Shutdown,
    Sleep,
}

impl std::fmt::Display for PowerAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PowerAction::Shutdown => write!(f, "shutdown"),
            PowerAction::Sleep => write!(f, "sleep"),
        }
    }
}

impl std::str::FromStr for PowerAction {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "shutdown" | "poweroff" | "off" => Ok(PowerAction::Shutdown),
            "sleep" | "suspend" => Ok(PowerAction::Sleep),
            other => Err(format!(
                "invalid power action '{other}' (expected: shutdown, sleep)"
            )),
        }
    }
}

/// Types of jobs dispatched from server to agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum JobKind {
    RunPowershell {
        script: String,
        timeout_secs: Option<u64>,
    },
    SelfUpdate {
        download_url: String,
        expected_sha256: String,
        target_version: Option<String>,
    },
    RefreshProfile,
    Identify {
        #[serde(default)]
        message: Option<String>,
        #[serde(default)]
        duration_secs: Option<u64>,
    },
    RenameHost {
        new_hostname: String,
        #[serde(default)]
        reboot_policy: RebootPolicy,
    },
    SyncSshKeys {
        authorized_keys: Vec<String>,
    },
    Reboot {
        #[serde(default)]
        delay_secs: u64,
        #[serde(default)]
        force: bool,
        #[serde(default)]
        reason: Option<String>,
    },
    WindowsUpdate {
        #[serde(default)]
        action: WindowsUpdateAction,
        #[serde(default)]
        reboot_policy: RebootPolicy,
    },
    Winget {
        #[serde(default)]
        action: WingetAction,
        #[serde(default)]
        package_id: Option<String>,
    },
    FilePush {
        transfer_id: String,
        transfer_path: String,
        transfer_token: String,
        remote_path: String,
        expected_sha256: String,
        size_bytes: u64,
    },
    FilePull {
        transfer_id: String,
        transfer_path: String,
        transfer_token: String,
        remote_path: String,
    },
    Power {
        action: PowerAction,
        #[serde(default)]
        delay_secs: u64,
        #[serde(default)]
        force: bool,
        #[serde(default)]
        reason: Option<String>,
    },
    /// `RunPowershell` for Linux. Only sent to agents that report a non-Windows OS.
    RunBash {
        script: String,
        timeout_secs: Option<u64>,
    },
    /// `WindowsUpdate` for Linux: apt or dnf.
    LinuxUpdate {
        #[serde(default)]
        action: WindowsUpdateAction,
        #[serde(default)]
        reboot_policy: RebootPolicy,
    },
}

impl JobKind {
    /// What a machine must support to run this job.
    pub fn feature(&self) -> Feature {
        match self {
            Self::RunPowershell { .. } | Self::RunBash { .. } => Feature::Exec,
            Self::SelfUpdate { .. } => Feature::SelfUpdate,
            Self::RefreshProfile => Feature::Profile,
            Self::Identify { .. } => Feature::Identify,
            Self::RenameHost { .. } => Feature::Rename,
            Self::SyncSshKeys { .. } => Feature::SyncSshKeys,
            Self::Reboot { .. } => Feature::Reboot,
            Self::WindowsUpdate { .. } | Self::LinuxUpdate { .. } => Feature::OsUpdate,
            Self::Winget { .. } => Feature::Winget,
            Self::FilePush { .. } | Self::FilePull { .. } => Feature::Files,
            Self::Power { action, .. } => match action {
                PowerAction::Shutdown => Feature::Shutdown,
                PowerAction::Sleep => Feature::Sleep,
            },
        }
    }
}

/// Messages sent from the agent to the server over WebSocket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentMessage {
    AgentHello {
        protocol_version: u32,
        machine_id: String,
        agent_version: String,
        hostname: String,
        /// Absent from agents built before Linux and macOS support; treat `None` as Windows.
        #[serde(default)]
        os: Option<OsType>,
        /// Whether remote commands are turned on there. Means nothing on Windows.
        #[serde(default)]
        remote_commands: bool,
    },
    AuthResponse {
        machine_id: String,
        nonce: String,
        signature_b64: String,
    },
    Heartbeat(HeartbeatPayload),
    ProfileReport {
        profile: MachineProfile,
        timestamp: DateTime<Utc>,
    },
    JobOutput {
        job_id: String,
        stream: OutputStream,
        chunk: String,
    },
    JobResult {
        job_id: String,
        success: bool,
        exit_code: Option<i32>,
        stdout: String,
        stderr: String,
        error: Option<String>,
        duration_ms: u64,
    },
    PtyData {
        session_id: String,
        data_b64: String,
    },
    PtyClose {
        session_id: String,
        exit_code: Option<i32>,
        reason: Option<String>,
    },
    /// Sent when something changed, while this machine has a `GameRule`.
    Games {
        sessions: Vec<GameSession>,
        /// What was closed since the last report.
        events: Vec<GameEvent>,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OutputStream {
    Stdout,
    Stderr,
}

/// Messages sent from the server to the agent over WebSocket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    AuthChallenge {
        nonce: String,
    },
    AuthOk {
        server_version: String,
        heartbeat_secs: u64,
    },
    AuthError {
        reason: String,
    },
    HeartbeatAck {
        server_time: DateTime<Utc>,
    },
    JobDispatch {
        job_id: String,
        job: JobKind,
    },
    PtyOpen {
        session_id: String,
        cols: u16,
        rows: u16,
        shell: Option<String>,
    },
    PtyData {
        session_id: String,
        data_b64: String,
    },
    PtyResize {
        session_id: String,
        cols: u16,
        rows: u16,
    },
    PtyClose {
        session_id: String,
        reason: Option<String>,
    },
    /// The rule for games left open on this machine. Sent on every connection and when it changes.
    /// The machine keeps it and follows it on its own, also while the server is away.
    GameRule {
        rule: Option<GameRule>,
    },
}

/// Messages exchanged on the admin interactive shell WebSocket (`/api/admin/machines/{target}/shell`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AdminPtyMessage {
    Open {
        cols: u16,
        rows: u16,
        shell: Option<String>,
    },
    Data {
        data_b64: String,
    },
    Resize {
        cols: u16,
        rows: u16,
    },
    Close {
        exit_code: Option<i32>,
        reason: Option<String>,
    },
    Error {
        message: String,
    },
}

// --- Admin REST API DTOs ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineSummary {
    pub machine_id: String,
    pub hostname: String,
    pub desired_hostname: Option<String>,
    pub label: Option<String>,
    pub online: bool,
    pub lan_ip: Option<String>,
    pub tailscale_ip: Option<String>,
    pub logged_in_user: Option<String>,
    pub uptime_secs: Option<u64>,
    pub pending_reboot: bool,
    pub ssh_running: Option<bool>,
    pub agent_version: Option<String>,
    pub enrolled_at: DateTime<Utc>,
    pub last_seen_at: Option<DateTime<Utc>>,
    // Compact hardware summary populated from latest profile for Fleet Overview
    #[serde(default)]
    pub os_summary: Option<String>,
    #[serde(default)]
    pub cpu_summary: Option<String>,
    #[serde(default)]
    pub gpu_summary: Option<String>,
    #[serde(default)]
    pub memory_total_mb: Option<u64>,
    #[serde(default)]
    pub disk_free_gb: Option<u64>,
    #[serde(default)]
    pub disk_total_gb: Option<u64>,
    #[serde(default)]
    pub mac_address: Option<String>,
    #[serde(default)]
    pub os: OsType,
    #[serde(default)]
    pub group: Option<String>,
    /// `Feature` names this machine's OS supports, so clients can hide the rest. Plain strings,
    /// so an older client can still read a server that knows more features.
    #[serde(default)]
    pub features: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineDetail {
    pub summary: MachineSummary,
    pub public_key_b64: String,
    pub latest_profile: Option<MachineProfile>,
    pub recent_jobs: Vec<JobRunRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileHistoryEntry {
    pub id: i64,
    pub machine_id: String,
    pub recorded_at: DateTime<Utc>,
    pub profile: MachineProfile,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecRequest {
    pub script: String,
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SelfUpdateRequest {
    pub download_url: Option<String>,
    pub expected_sha256: Option<String>,
    pub target_version: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IdentifyRequest {
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub duration_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenameRequest {
    pub new_hostname: String,
    #[serde(default)]
    pub reboot_policy: RebootPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenameResponse {
    pub machine_id: String,
    pub previous_hostname: String,
    pub desired_hostname: String,
    pub reboot_policy: RebootPolicy,
    pub dispatched: bool,
    pub job: Option<JobRunRecord>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LabelUpdateRequest {
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupUpdateRequest {
    /// `None` removes the machine from its group.
    pub group: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SyncSshKeysRequest {
    #[serde(default)]
    pub authorized_keys: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RebootRequest {
    #[serde(default)]
    pub delay_secs: Option<u64>,
    #[serde(default)]
    pub force: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WindowsUpdateRequest {
    #[serde(default)]
    pub action: WindowsUpdateAction,
    #[serde(default)]
    pub reboot_policy: RebootPolicy,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WingetRequest {
    #[serde(default)]
    pub action: WingetAction,
    #[serde(default)]
    pub package_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PowerRequest {
    pub action: PowerAction,
    #[serde(default)]
    pub delay_secs: Option<u64>,
    #[serde(default)]
    pub force: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileTransferResponse {
    pub job_id: String,
    pub machine_id: String,
    pub remote_path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub status: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WakeRequest {
    #[serde(default)]
    pub mac_address: Option<String>,
    #[serde(default)]
    pub broadcast_addr: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WakeResponse {
    pub machine_id: String,
    pub hostname: String,
    pub mac_address: String,
    pub targets_sent: Vec<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteMachineResponse {
    pub machine_id: String,
    pub hostname: String,
    pub was_online: bool,
    pub deleted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertsStatusResponse {
    pub enabled: bool,
    pub webhook_configured: bool,
    pub cooldown_secs: u64,
    pub disk_low_pct_threshold: u8,
    pub pending_updates_threshold: u32,
    pub sent_count: u64,
    pub last_alert_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AlertTestRequest {
    #[serde(default)]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertTestResponse {
    pub sent: bool,
    pub message: String,
}

/// Server-Sent Event (SSE) payload streamed from `GET /api/admin/jobs/{job_id}/stream`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum JobStreamEvent {
    Output {
        job_id: String,
        seq: i64,
        stream: OutputStream,
        chunk: String,
        timestamp: DateTime<Utc>,
    },
    Completed {
        job: JobRunRecord,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetMachineJobResult {
    pub machine_id: String,
    pub hostname: String,
    pub label: Option<String>,
    pub dispatched: bool,
    /// The machine's OS does not support this command, so nothing was sent. `error` says why.
    #[serde(default)]
    pub skipped: bool,
    pub job: Option<JobRunRecord>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetJobResponse {
    pub total_targets: usize,
    pub succeeded: usize,
    pub failed: usize,
    #[serde(default)]
    pub skipped: usize,
    /// Waiting for their machine to come online.
    #[serde(default)]
    pub queued: usize,
    pub results: Vec<FleetMachineJobResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobRunRecord {
    pub job_id: String,
    pub machine_id: String,
    #[serde(default)]
    pub hostname: Option<String>,
    pub kind: String,
    pub command: String,
    pub status: String,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub duration_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenInfo {
    pub id: String,
    pub label: String,
    pub token_preview: String,
    pub active: bool,
    pub created_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenCreateRequest {
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenRotateResponse {
    pub id: String,
    pub token: String,
    pub label: String,
    pub created_at: DateTime<Utc>,
    pub revoked_previous_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerInfoResponse {
    pub server_version: String,
    pub tls_cert_sha256: String,
    pub tls_port: u16,
    pub http_bootstrap_port: Option<u16>,
    pub online_machines: usize,
    pub total_machines: usize,
    #[serde(default)]
    pub public_server_urls: Vec<String>,
    #[serde(default)]
    pub public_download_base_url: Option<String>,
    #[serde(default)]
    pub profile_poll_secs: u64,
    #[serde(default)]
    pub authorized_ssh_keys_count: usize,
    #[serde(default)]
    pub discord_alerts_enabled: bool,
    /// Whether fleet endpoints honor `group` and `os`. Older servers ignore them and would run
    /// on every machine, so clients must check this before sending a filtered command.
    #[serde(default)]
    pub fleet_filters: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_json_roundtrip() {
        let msg = AgentMessage::AgentHello {
            protocol_version: crate::PROTOCOL_VERSION,
            machine_id: "m-123".into(),
            agent_version: "0.1.0".into(),
            hostname: "STUDY-PC".into(),
            os: Some(OsType::Windows),
            remote_commands: false,
        };
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains("\"type\":\"agent_hello\""));
        let parsed: AgentMessage = serde_json::from_str(&json).unwrap();
        match parsed {
            AgentMessage::AgentHello { hostname, .. } => assert_eq!(hostname, "STUDY-PC"),
            _ => panic!("unexpected variant"),
        }
    }

    #[test]
    fn phase1_machine_profile_json_deserializes_with_defaults() {
        // Exact Phase 1 MachineProfile JSON (no Phase 2 fields)
        let phase1_json = r#"{
            "hostname": "OLD-PC",
            "machine_guid": "guid-123",
            "os_name": "Windows 11 Home",
            "os_version": "24H2",
            "os_build": "26100",
            "cpu_brand": "AMD Ryzen 5 5600X",
            "cpu_cores": 12,
            "memory_total_mb": 16384,
            "gpus": [],
            "disks": [],
            "network_adapters": [],
            "local_users": ["kid"],
            "logged_in_user": "OLD-PC\\kid",
            "uptime_secs": 3600,
            "pending_reboot": false,
            "ssh_status": null,
            "agent_version": "0.1.0"
        }"#;
        let parsed: MachineProfile = serde_json::from_str(phase1_json).unwrap();
        assert_eq!(parsed.hostname, "OLD-PC");
        assert!(parsed.system_manufacturer.is_none());
        assert!(parsed.system_model.is_none());
        assert!(parsed.motherboard.is_none());
        assert!(parsed.monitors.is_empty());
        assert!(parsed.admin_users.is_empty());
        assert!(parsed.defender_enabled.is_none());
        assert!(parsed.realtime_protection.is_none());
        assert!(parsed.windows_update_pending_count.is_none());
        assert!(parsed.windows_update_summary.is_none());
        assert!(parsed.installed_apps.is_empty());
        assert!(parsed.os.is_none());
        assert_eq!(parsed.os.unwrap_or_default(), OsType::Windows);
    }

    #[test]
    fn agent_hello_from_an_older_agent_has_no_os() {
        let json = r#"{"type":"agent_hello","protocol_version":1,"machine_id":"m","agent_version":"0.1.0","hostname":"OLD-PC"}"#;
        let AgentMessage::AgentHello { os, .. } = serde_json::from_str(json).unwrap() else {
            panic!("unexpected variant");
        };
        assert_eq!(os.unwrap_or_default(), OsType::Windows);
    }

    #[test]
    fn phase2_job_kinds_roundtrip() {
        let jobs = vec![
            JobKind::Identify {
                message: Some("Desk by window".into()),
                duration_secs: Some(15),
            },
            JobKind::RenameHost {
                new_hostname: "KIDS-PC-01".into(),
                reboot_policy: RebootPolicy::WhenIdle,
            },
            JobKind::SyncSshKeys {
                authorized_keys: vec!["ssh-ed25519 AAAA test@host".into()],
            },
            JobKind::Reboot {
                delay_secs: 30,
                force: true,
                reason: Some("Applying updates".into()),
            },
        ];

        for job in jobs {
            let msg = ServerMessage::JobDispatch {
                job_id: "j-1".into(),
                job,
            };
            let json = serde_json::to_string(&msg).unwrap();
            let parsed: ServerMessage = serde_json::from_str(&json).unwrap();
            assert!(matches!(parsed, ServerMessage::JobDispatch { .. }));
        }

        assert_eq!("manual".parse::<RebootPolicy>().unwrap(), RebootPolicy::Manual);
        assert_eq!("when-idle".parse::<RebootPolicy>().unwrap(), RebootPolicy::WhenIdle);
        assert_eq!("when_idle".parse::<RebootPolicy>().unwrap(), RebootPolicy::WhenIdle);
        assert_eq!("now".parse::<RebootPolicy>().unwrap(), RebootPolicy::Now);
        assert!("bogus".parse::<RebootPolicy>().is_err());
    }

    #[test]
    fn phase3_job_kinds_and_stream_events_roundtrip() {
        let jobs = vec![
            JobKind::WindowsUpdate {
                action: WindowsUpdateAction::Install,
                reboot_policy: RebootPolicy::WhenIdle,
            },
            JobKind::Winget {
                action: WingetAction::Upgrade,
                package_id: Some("Git.Git".into()),
            },
            JobKind::FilePush {
                transfer_id: "tx-1".into(),
                transfer_path: "/api/transfers/tx-1".into(),
                transfer_token: "tok-secret".into(),
                remote_path: r"C:\Users\Public\test.txt".into(),
                expected_sha256: "a".repeat(64),
                size_bytes: 1234,
            },
            JobKind::FilePull {
                transfer_id: "tx-2".into(),
                transfer_path: "/api/transfers/tx-2".into(),
                transfer_token: "tok-secret".into(),
                remote_path: r"C:\Users\Public\log.txt".into(),
            },
            JobKind::Power {
                action: PowerAction::Sleep,
                delay_secs: 3,
                force: false,
                reason: Some("Nightly sleep".into()),
            },
        ];

        for job in jobs {
            let msg = ServerMessage::JobDispatch {
                job_id: "j-p3".into(),
                job,
            };
            let json = serde_json::to_string(&msg).unwrap();
            let parsed: ServerMessage = serde_json::from_str(&json).unwrap();
            assert!(matches!(parsed, ServerMessage::JobDispatch { .. }));
        }

        // Verify serde(default) compatibility on minimal payloads
        let min_wu: JobKind = serde_json::from_str(r#"{"kind":"windows_update"}"#).unwrap();
        assert!(matches!(
            min_wu,
            JobKind::WindowsUpdate {
                action: WindowsUpdateAction::Check,
                reboot_policy: RebootPolicy::Manual
            }
        ));
        let min_wg: JobKind = serde_json::from_str(r#"{"kind":"winget"}"#).unwrap();
        assert!(matches!(
            min_wg,
            JobKind::Winget {
                action: WingetAction::ListUpgrades,
                package_id: None
            }
        ));

        let ev = JobStreamEvent::Output {
            job_id: "j-1".into(),
            seq: 1,
            stream: OutputStream::Stdout,
            chunk: "hello\n".into(),
            timestamp: Utc::now(),
        };
        let ev_json = serde_json::to_string(&ev).unwrap();
        assert!(ev_json.contains("\"event\":\"output\""));
        let ev_parsed: JobStreamEvent = serde_json::from_str(&ev_json).unwrap();
        assert!(matches!(ev_parsed, JobStreamEvent::Output { seq: 1, .. }));

        assert_eq!("check".parse::<WindowsUpdateAction>().unwrap(), WindowsUpdateAction::Check);
        assert_eq!("install".parse::<WindowsUpdateAction>().unwrap(), WindowsUpdateAction::Install);
        assert_eq!("list".parse::<WingetAction>().unwrap(), WingetAction::ListUpgrades);
        assert_eq!("upgrade-all".parse::<WingetAction>().unwrap(), WingetAction::UpgradeAll);
        assert_eq!("upgrade".parse::<WingetAction>().unwrap(), WingetAction::Upgrade);
        assert_eq!("install".parse::<WingetAction>().unwrap(), WingetAction::Install);
        assert_eq!("shutdown".parse::<PowerAction>().unwrap(), PowerAction::Shutdown);
        assert_eq!("sleep".parse::<PowerAction>().unwrap(), PowerAction::Sleep);
    }
}
