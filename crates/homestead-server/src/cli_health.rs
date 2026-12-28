//! `homestead health`. Compiled into the CLI, not the server.

use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use homestead_common::health::{HealthAccept, HealthStart, HealthStartState, MachineHealth};
use homestead_common::protocol::MachineSummary;

use super::{ClientCtx, FleetFilter, encode_path_segment, truncate};

const LIST: &str = "/api/admin/health";
/// Longer than the server's own limit for one check.
const WAIT: Duration = Duration::from_secs(420);

#[derive(Debug, clap::Args)]
pub struct HealthArgs {
    /// Show details for every machine
    #[arg(long)]
    all: bool,
    #[command(flatten)]
    filter: FleetFilter,
    /// Machine hostname, label, or machine_id (omit when using --all)
    #[arg(conflicts_with = "all")]
    target: Option<String>,
    /// Run a new read-only check first and wait for it (takes a few minutes)
    #[arg(long)]
    run: bool,
    /// Email the latest results of every PC to the address set on the server
    #[arg(long, conflicts_with_all = ["all", "target", "run"])]
    email: bool,
    /// Stop reporting a known warning on this machine, like "Crashes", until it changes
    #[arg(long, value_name = "CHECK", requires = "target", conflicts_with_all = ["run", "unaccept"])]
    accept: Option<String>,
    /// Report an accepted warning again
    #[arg(long, value_name = "CHECK", requires = "target", conflicts_with = "run")]
    unaccept: Option<String>,
}

pub async fn run(ctx: &ClientCtx, args: HealthArgs) -> Result<()> {
    if args.email {
        ctx.post("/api/admin/health/email").await?;
        println!("The mail server accepted the email.");
        return Ok(());
    }
    let one = args
        .target
        .as_deref()
        .map(|t| format!("/api/admin/machines/{}/health", encode_path_segment(t)));
    if let (Some(path), Some(item)) = (&one, args.accept.as_ref().or(args.unaccept.as_ref())) {
        let action = if args.accept.is_some() { "accept" } else { "unaccept" };
        let request = HealthAccept {
            item: item.clone(),
            detail: None,
        };
        print_details(&ctx.post_json(&format!("{path}/{action}"), &request).await?);
        return Ok(());
    }
    if args.run {
        if one.is_none() && !args.all {
            bail!("provide a <target> machine or pass --all");
        }
        return check_now(ctx, one.as_deref(), &args.filter).await;
    }
    if let Some(path) = &one {
        print_details(&ctx.get_json(path).await?);
        return Ok(());
    }
    let machines: Vec<MachineHealth> = ctx.get_json(LIST).await?;
    if args.all {
        filtered(ctx, machines, &args.filter)
            .await?
            .iter()
            .for_each(print_details);
    } else {
        print_overview(&machines);
    }
    Ok(())
}

async fn filtered(
    ctx: &ClientCtx,
    mut machines: Vec<MachineHealth>,
    filter: &FleetFilter,
) -> Result<Vec<MachineHealth>> {
    if let Some(os) = filter.os {
        machines.retain(|m| m.os == os);
    }
    if let Some(group) = &filter.group {
        let group = group.trim().to_ascii_lowercase();
        let summaries: Vec<MachineSummary> = ctx.get_json("/api/admin/machines").await?;
        machines.retain(|m| {
            summaries
                .iter()
                .any(|s| s.machine_id == m.machine_id && s.group.as_ref() == Some(&group))
        });
    }
    if machines.is_empty() {
        bail!("no enrolled machines match");
    }
    Ok(machines)
}

/// Fails if any machine could not be fully checked, so that scripts notice.
async fn check_now(ctx: &ClientCtx, one: Option<&str>, filter: &FleetFilter) -> Result<()> {
    let before: Vec<MachineHealth> = ctx.get_json(LIST).await?;
    let empty = serde_json::json!({});
    let starts: Vec<HealthStart> = match one {
        Some(path) => vec![ctx.post_json(path, &empty).await?],
        None => {
            let path = ctx.fleet_path("health", filter, false).await?;
            ctx.post_json(&path, &empty).await?
        }
    };
    let waiting: Vec<&str> = starts
        .iter()
        .filter(|s| {
            matches!(
                s.state,
                HealthStartState::Started | HealthStartState::AlreadyRunning
            )
        })
        .map(|s| s.machine_id.as_str())
        .collect();
    if !waiting.is_empty() {
        eprintln!("Checking {} machine(s). This can take a few minutes...", waiting.len());
    }
    let deadline = Instant::now() + WAIT;
    let after = loop {
        let now: Vec<MachineHealth> = ctx.get_json(LIST).await?;
        let busy = now
            .iter()
            .any(|m| m.running && waiting.contains(&m.machine_id.as_str()));
        if !busy || Instant::now() > deadline {
            break now;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    };

    let find = |list: &[MachineHealth], id: &str| list.iter().find(|m| m.machine_id == id).cloned();
    let started_at =
        |m: Option<&MachineHealth>| m.and_then(|m| m.latest.as_ref()).map(|r| r.started_at);
    let mut incomplete = 0;
    for s in &starts {
        if s.state == HealthStartState::Skipped {
            println!("{}: skipped, its OS does not support health checks\n", s.hostname);
            continue;
        }
        let old = find(&before, &s.machine_id);
        match find(&after, &s.machine_id) {
            Some(new) if started_at(Some(&new)) != started_at(old.as_ref()) => {
                print_details(&new);
                if !new.latest.as_ref().is_some_and(|r| r.finished) {
                    incomplete += 1;
                }
            }
            _ => {
                println!("{}: not checked, it is offline or did not answer\n", s.hostname);
                incomplete += 1;
            }
        }
    }
    if incomplete > 0 {
        bail!("{incomplete} machine(s) could not be fully checked");
    }
    Ok(())
}

fn grade_text(m: &MachineHealth) -> String {
    if !m.supported {
        return "n/a".into();
    }
    let grade = m.latest.as_ref().map_or("not checked", |r| r.overall.as_str());
    if m.running {
        format!("{grade} (checking)")
    } else if m.stale {
        format!("{grade} (old)")
    } else {
        grade.to_string()
    }
}

fn print_overview(machines: &[MachineHealth]) {
    println!(
        "{:<22} {:<16} {:<20} {:<17} NEEDS ATTENTION",
        "HOSTNAME", "LABEL", "HEALTH", "CHECKED (UTC)"
    );
    println!("{}", "-".repeat(120));
    for m in machines {
        let (checked, problems) = match &m.latest {
            None => ("-".to_string(), String::new()),
            Some(r) => (
                r.finished_at.format("%Y-%m-%d %H:%M").to_string(),
                r.items
                    .iter()
                    .filter(|i| i.needs_attention())
                    .map(|i| i.item.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
        };
        println!(
            "{:<22} {:<16} {:<20} {:<17} {}",
            truncate(&m.hostname, 22),
            truncate(m.label.as_deref().unwrap_or("-"), 16),
            grade_text(m),
            checked,
            truncate(&problems, 90),
        );
    }
}

fn print_details(m: &MachineHealth) {
    let label = m.label.as_deref().map(|l| format!(" ({l})")).unwrap_or_default();
    println!("{}{label}: {}", m.hostname, grade_text(m));
    if let Some(r) = &m.latest {
        println!("  Checked {} UTC", r.finished_at.format("%Y-%m-%d %H:%M"));
        for i in &r.items {
            let accepted = if i.accepted { " [accepted]" } else { "" };
            println!("  {:<7} {:<18} {}{accepted}", i.grade.as_str(), i.item, i.detail);
        }
    }
    println!();
}
