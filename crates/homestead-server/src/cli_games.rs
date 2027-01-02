//! `homestead games`. Compiled into the CLI, not the server.

use anyhow::{Result, bail};
use chrono::{DateTime, Utc};
use homestead_common::games::{GameMode, GameRule, GameSession, GamesOverview, MachineGames, RuleSource};

use super::{ClientCtx, encode_path_segment, truncate};

const LIST: &str = "/api/admin/games";

#[derive(Debug, clap::Args)]
pub struct GamesArgs {
    /// Machine hostname, label, or machine_id (omit for an overview, or when using --group)
    target: Option<String>,
    /// Show or change the rule of a group. A machine's own rule overrules it.
    #[arg(long, conflicts_with = "target")]
    group: Option<String>,
    /// watch: only record what would be closed. close: close it. off: do nothing, whatever the group's rule is.
    #[arg(long, value_name = "MODE", conflicts_with = "clear")]
    set: Option<GameMode>,
    /// Minutes a PC must be locked and awake first
    #[arg(long, value_name = "MINUTES", requires = "set")]
    after: Option<u32>,
    /// Game to close, like "Fortnite", or a program without .exe. "Rob*" matches by beginning, and
    /// "*" means every game. Repeat for more; together they replace the current list.
    #[arg(long = "game", value_name = "NAME", requires = "set")]
    games: Vec<String>,
    /// Remove the rule
    #[arg(long)]
    clear: bool,
}

impl GamesArgs {
    /// What was not given stays as it is now.
    fn rule(&self, mode: GameMode, now: Option<GameRule>) -> GameRule {
        let now = now.unwrap_or_default();
        GameRule {
            mode,
            minutes: self.after.unwrap_or(now.minutes),
            games: if self.games.is_empty() { now.games } else { self.games.clone() },
        }
    }
}

pub async fn run(ctx: &ClientCtx, args: GamesArgs) -> Result<()> {
    let changes = args.set.is_some() || args.clear;
    if let Some(group) = &args.group {
        let name = group.trim().to_ascii_lowercase();
        let path = format!("/api/admin/groups/{}/games", encode_path_segment(&name));
        let mut all: GamesOverview = ctx.get_json(LIST).await?;
        if let Some(mode) = args.set {
            let now = all.groups.into_iter().find(|g| g.group == name).map(|g| g.rule);
            all = ctx.post_json(&path, &args.rule(mode, now)).await?;
        } else if args.clear {
            all = ctx.delete_json(&path).await?;
        }
        all.machines.retain(|m| m.group.as_ref() == Some(&name));
        all.groups.retain(|g| g.group == name);
        if all.machines.is_empty() && !changes {
            bail!("no machine is in group '{name}'");
        }
        print_overview(&all);
        return Ok(());
    }
    let Some(target) = &args.target else {
        if changes {
            bail!("provide a <target> machine or --group");
        }
        print_overview(&ctx.get_json(LIST).await?);
        return Ok(());
    };
    let path = format!("/api/admin/machines/{}/games", encode_path_segment(target));
    let mut machine: MachineGames = if args.clear {
        ctx.delete_json(&path).await?
    } else {
        ctx.get_json(&path).await?
    };
    if let Some(mode) = args.set {
        machine = ctx.post_json(&path, &args.rule(mode, machine.rule)).await?;
    }
    print_details(&machine);
    Ok(())
}

fn rule_text(rule: &GameRule) -> String {
    let games = if rule.games.is_empty() { "no games listed".into() } else { rule.games.join(", ") };
    match rule.mode {
        GameMode::Off => "off".into(),
        mode => format!("{mode} after {} min: {games}", rule.minutes),
    }
}

fn machine_rule_text(m: &MachineGames) -> String {
    match (&m.rule, m.source) {
        _ if !m.supported => "n/a".into(),
        (None, _) => "-".into(),
        (Some(rule), Some(RuleSource::Group)) => format!("{} (group)", rule_text(rule)),
        (Some(rule), _) => rule_text(rule),
    }
}

fn for_how_long(since: DateTime<Utc>) -> String {
    let minutes = (Utc::now() - since).num_minutes().max(0);
    match minutes / 60 {
        0 => format!("{minutes}m"),
        hours => format!("{hours}h {}m", minutes % 60),
    }
}

fn session_text(s: &GameSession) -> String {
    let lock = match s.locked_since {
        Some(since) => format!("locked {}", for_how_long(since)),
        None => "in use".into(),
    };
    let games: Vec<_> = s
        .games
        .iter()
        .map(|g| if g.listed { g.name.clone() } else { format!("{} (not listed)", g.name) })
        .collect();
    let games = if games.is_empty() { "no game open".into() } else { games.join(", ") };
    format!("{}: {lock}, {games}", s.user)
}

fn print_overview(all: &GamesOverview) {
    for g in &all.groups {
        println!("Group {}: {}", g.group, rule_text(&g.rule));
    }
    if !all.groups.is_empty() {
        println!();
    }
    println!("{:<22} {:<16} {:<44} NOW", "HOSTNAME", "LABEL", "RULE");
    println!("{}", "-".repeat(120));
    for m in &all.machines {
        let sessions: Vec<_> = m.sessions.iter().map(session_text).collect();
        println!(
            "{:<22} {:<16} {:<44} {}",
            truncate(&m.hostname, 22),
            truncate(m.label.as_deref().unwrap_or("-"), 16),
            truncate(&machine_rule_text(m), 44),
            sessions.join("; "),
        );
    }
}

fn print_details(m: &MachineGames) {
    let label = m.label.as_deref().map(|l| format!(" ({l})")).unwrap_or_default();
    println!("{}{label}: {}", m.hostname, machine_rule_text(m));
    if !m.online {
        println!("  Offline. It follows the last rule it received.");
    }
    for s in &m.sessions {
        println!("  {}", session_text(s));
    }
    for e in &m.events {
        println!(
            "  {} UTC  {:<15} {} ({}, locked {} min)",
            e.at.format("%Y-%m-%d %H:%M"),
            e.outcome.display_name(),
            e.game,
            e.user,
            e.locked_minutes
        );
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::super::{Cli, Command};
    use super::*;

    fn parse(args: &[&str]) -> Result<GamesArgs, clap::Error> {
        match Cli::try_parse_from(["homestead", "games"].iter().chain(args))?.command {
            Command::Games(args) => Ok(args),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn what_is_not_given_stays_as_it_was() {
        let now = GameRule { mode: GameMode::Watch, minutes: 45, games: vec!["Fortnite".into()] };
        let set = |args: &[&str], now| {
            let args = parse(args).unwrap();
            args.rule(args.set.unwrap(), now)
        };
        let close = set(&["PC", "--set", "close"], Some(now.clone()));
        assert_eq!(close, GameRule { mode: GameMode::Close, ..now.clone() });
        let other = set(&["PC", "--set", "close", "--after", "60", "--game", "Roblox"], Some(now));
        assert_eq!((other.minutes, other.games), (60, vec!["Roblox".to_string()]));
        let first = set(&["--group", "kids", "--set", "watch"], None);
        assert_eq!((first.minutes, first.games.len()), (30, 0));
    }

    #[test]
    fn mixed_up_arguments_are_refused() {
        for bad in [
            &["PC", "--group", "kids"][..],
            &["PC", "--set", "kill"],
            &["PC", "--set", "close", "--clear"],
            &["PC", "--game", "Fortnite"],
            &["PC", "--after", "60"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }
}
