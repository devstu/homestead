//! `--when-online`, `homestead queue` and `homestead cancel`. Compiled into the CLI, not the server.

use anyhow::Result;
use homestead_common::protocol::JobRunRecord;
use homestead_common::queue::{MAX_EXPIRES_HOURS, QueuedJob};

use super::{ClientCtx, encode_path_segment, truncate};

/// Lets a command wait for machines that are off.
#[derive(Debug, Default, clap::Args)]
pub struct QueueFlags {
    /// If a machine is offline, run this when it is next online instead of failing
    #[arg(long)]
    when_online: bool,
    /// With --when-online, give up after this many hours [default: 24]
    #[arg(long, value_name = "HOURS", requires = "when_online",
          value_parser = clap::value_parser!(u32).range(1..=i64::from(MAX_EXPIRES_HOURS)))]
    expires_hours: Option<u32>,
}

impl QueueFlags {
    /// Add these options to a request path that may already have a query.
    pub fn add_to(&self, path: String) -> String {
        if !self.when_online {
            return path;
        }
        let separator = if path.contains('?') { '&' } else { '?' };
        let expires = match self.expires_hours {
            Some(h) => format!("&expires_hours={h}"),
            None => String::new(),
        };
        format!("{path}{separator}when_online=true{expires}")
    }
}

pub fn is_waiting(job: &JobRunRecord) -> bool {
    job.status == "queued"
}

pub fn print_waiting(job: &JobRunRecord) {
    println!(
        "{} is offline. Job {} will run when it is next online.",
        job.hostname.as_deref().unwrap_or(&job.machine_id),
        job.job_id
    );
    println!("See waiting jobs with `homestead queue`; cancel with `homestead cancel {}`.", job.job_id);
}

pub async fn list(ctx: &ClientCtx) -> Result<()> {
    let waiting: Vec<QueuedJob> = ctx.get_json("/api/admin/queue").await?;
    if waiting.is_empty() {
        println!("No jobs are waiting.");
        return Ok(());
    }
    println!(
        "{:<36} {:<16} {:<15} {:<17} {:<17} COMMAND",
        "JOB ID", "MACHINE", "KIND", "ADDED (UTC)", "EXPIRES (UTC)"
    );
    println!("{}", "-".repeat(140));
    for QueuedJob { job, expires_at } in &waiting {
        println!(
            "{:<36} {:<16} {:<15} {:<17} {:<17} {}",
            job.job_id,
            truncate(job.hostname.as_deref().unwrap_or(&job.machine_id), 16),
            truncate(&job.kind, 15),
            job.created_at.format("%Y-%m-%d %H:%M"),
            expires_at.format("%Y-%m-%d %H:%M"),
            truncate(&job.command.replace('\n', " "), 42),
        );
    }
    Ok(())
}

pub async fn cancel(ctx: &ClientCtx, job_id: &str) -> Result<()> {
    let path = format!("/api/admin/jobs/{}/cancel", encode_path_segment(job_id));
    let job: JobRunRecord = ctx.post_json(&path, &serde_json::json!({})).await?;
    println!("Cancelled job {} ({}).", job.job_id, job.kind);
    Ok(())
}
