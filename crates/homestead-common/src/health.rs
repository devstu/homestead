//! Health check results shared by the server, CLI, and dashboard.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::os::OsType;

/// Ordered worst first, so sorting puts problems at the top and `min` gives the overall grade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Grade {
    Red,
    Yellow,
    Green,
    /// Context only. Never affects the overall grade.
    Info,
}

impl Grade {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Red => "RED",
            Self::Yellow => "YELLOW",
            Self::Green => "GREEN",
            Self::Info => "INFO",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthItem {
    pub grade: Grade,
    pub item: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReport {
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub overall: Grade,
    /// False when the check script did not reach its end. `overall` is then always red.
    pub finished: bool,
    /// Worst first.
    pub items: Vec<HealthItem>,
}

/// One machine's health as shown in the dashboard and CLI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineHealth {
    pub machine_id: String,
    pub hostname: String,
    pub label: Option<String>,
    pub os: OsType,
    pub online: bool,
    /// Whether this machine's OS can run the check.
    pub supported: bool,
    /// A check is in progress now.
    pub running: bool,
    /// The latest report is too old to rely on.
    pub stale: bool,
    pub latest: Option<HealthReport>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthStartState {
    Started,
    AlreadyRunning,
    Offline,
    /// The machine's OS does not support the check.
    Skipped,
}

/// Answer to a "check now" request. Checks run in the background; poll for the report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthStart {
    pub machine_id: String,
    pub hostname: String,
    pub state: HealthStartState,
}
