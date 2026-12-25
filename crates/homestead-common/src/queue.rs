//! Jobs waiting for an offline machine.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::protocol::JobRunRecord;

/// How long a job waits when the request does not say.
pub const DEFAULT_EXPIRES_HOURS: u32 = 24;
/// The longest a job may wait (30 days).
pub const MAX_EXPIRES_HOURS: u32 = 720;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueuedJob {
    pub job: JobRunRecord,
    pub expires_at: DateTime<Utc>,
}
