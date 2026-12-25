//! `homestead pending`, `approve` and `reject`. Compiled into the CLI, not the server.

use anyhow::Result;
use homestead_common::protocol::PendingMachine;

use super::{ClientCtx, encode_path_segment, truncate};

/// Say on stderr that machines are waiting. Servers before 0.2.0 have no such list, so errors are ignored.
pub async fn print_hint(ctx: &ClientCtx) {
    if let Ok(waiting) = ctx.get_json::<Vec<PendingMachine>>("/api/admin/pending").await {
        if !waiting.is_empty() {
            eprintln!("Waiting for your approval: {}. See them with `homestead pending`.", waiting.len());
        }
    }
}

pub async fn list(ctx: &ClientCtx) -> Result<()> {
    let waiting: Vec<PendingMachine> = ctx.get_json("/api/admin/pending").await?;
    if waiting.is_empty() {
        println!("No machines are waiting for approval.");
        return Ok(());
    }
    println!(
        "{:<10} {:<20} {:<20} {:<8} {:<16} ASKED (UTC)",
        "CODE", "HOSTNAME", "LABEL", "OS", "ADDRESS"
    );
    println!("{}", "-".repeat(96));
    for m in &waiting {
        println!(
            "{:<10} {:<20} {:<20} {:<8} {:<16} {}",
            m.code,
            truncate(&m.hostname, 20),
            truncate(m.label.as_deref().unwrap_or("-"), 20),
            m.os.as_str(),
            m.address,
            m.requested_at.format("%Y-%m-%d %H:%M"),
        );
    }
    println!("Names can be faked. Approve a machine only if its installer showed the same code: homestead approve CODE");
    Ok(())
}

pub async fn approve(ctx: &ClientCtx, code: &str) -> Result<()> {
    let path = format!("/api/admin/pending/{}/approve", encode_path_segment(code));
    let m: PendingMachine = ctx.post_json(&path, &serde_json::json!({})).await?;
    println!("Approved {} ({}). It connects within a minute.", m.hostname, m.code);
    Ok(())
}

/// `None` rejects all of them.
pub async fn reject(ctx: &ClientCtx, code: Option<&str>) -> Result<()> {
    let Some(code) = code else {
        let count: usize = ctx.delete_json("/api/admin/pending").await?;
        println!("Rejected {count} waiting machine(s).");
        return Ok(());
    };
    let path = format!("/api/admin/pending/{}", encode_path_segment(code));
    let m: PendingMachine = ctx.delete_json(&path).await?;
    println!("Rejected {} ({}).", m.hostname, m.code);
    Ok(())
}
