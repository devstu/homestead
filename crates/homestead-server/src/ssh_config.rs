use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::Path;

use anyhow::{Context, Result};
use chrono::Utc;

use crate::db::MachineRow;

/// Sanitize a hostname or human label into a valid lowercase OpenSSH `Host` alias token.
pub fn sanitize_ssh_alias(input: &str) -> Option<String> {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in input.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if (ch == '-' || ch == '_' || ch == ' ' || ch == '.') && !last_dash && !out.is_empty()
        {
            out.push('-');
            last_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() { None } else { Some(out) }
}

/// Extract bare username from `DOMAIN\user` or `HOST\user` strings (skipping empty or machine `$` accounts).
fn extract_ssh_user(logged_in_user: Option<&str>) -> Option<String> {
    let raw = logged_in_user?.trim();
    if raw.is_empty() {
        return None;
    }
    let user = raw.rsplit('\\').next().unwrap_or(raw).trim();
    if user.is_empty() || user.ends_with('$') || user.contains(|c: char| c.is_whitespace() || c.is_control()) {
        return None;
    }
    Some(user.to_string())
}

/// Machines report their own addresses, so only a real one may go into the file.
fn valid_ip(reported: Option<&str>) -> Option<IpAddr> {
    reported?.trim().parse().ok()
}

/// The names `ssh` can use for a machine, without duplicates.
fn aliases_of(row: &MachineRow) -> Vec<String> {
    let s = &row.summary;
    let mut aliases: Vec<String> = [Some(s.hostname.as_str()), s.label.as_deref()]
        .into_iter()
        .flatten()
        .filter_map(sanitize_ssh_alias)
        .collect();
    aliases.dedup();
    aliases
}

/// Render an auto-maintained OpenSSH config snippet for all enrolled machines.
///
/// This file can make `ssh` run programs, and any device that enrolls can put text in it. Nothing a machine
/// reports may start a new line, and a name that two machines claim is given to neither.
pub fn render_ssh_config(machines: &[MachineRow]) -> String {
    let mut out = String::new();
    out.push_str("# =========================================================================\n");
    out.push_str("# Homestead Auto-Generated OpenSSH Config\n");
    out.push_str(&format!(
        "# Updated: {}\n",
        Utc::now().format("%Y-%m-%d %H:%M:%S UTC")
    ));
    out.push_str("# Usage: add `Include ~/.ssh/config.d/homestead` to ~/.ssh/config\n");
    out.push_str("# =========================================================================\n\n");

    let mut claims: HashMap<String, usize> = HashMap::new();
    for alias in machines.iter().flat_map(aliases_of) {
        *claims.entry(alias).or_default() += 1;
    }
    let mut emitted = 0usize;

    for row in machines {
        let s = &row.summary;
        let lan_ip = valid_ip(s.lan_ip.as_deref());
        let tailscale_ip = valid_ip(s.tailscale_ip.as_deref());
        let Some(primary_ip) = lan_ip.or(tailscale_ip) else {
            continue;
        };

        let mut aliases = aliases_of(row);
        aliases.retain(|alias| claims[alias] == 1);
        if aliases.is_empty() {
            let id: String = s.machine_id.chars().filter(char::is_ascii_alphanumeric).take(8).collect();
            aliases.push(format!("homestead-{id}"));
        }

        emitted += 1;
        let mut title = format!("# Machine: {}", s.hostname);
        if let Some(ref lbl) = s.label {
            title.push_str(&format!(" ({lbl})"));
        }
        if let Some(ref desired) = s.desired_hostname {
            title.push_str(&format!(" [pending rename -> {desired}]"));
        }
        out.push_str(&title.replace(char::is_control, " "));
        out.push('\n');
        // Set only when `primary_ip` is the LAN address.
        let fallback_ip = lan_ip.and(tailscale_ip);
        if let Some(ts) = fallback_ip {
            out.push_str(&format!("# Tailscale fallback: {ts}\n"));
        }
        out.push_str(&format!("Host {}\n", aliases.join(" ")));
        out.push_str(&format!("    HostName {primary_ip}\n"));
        out.push_str("    Port 22\n");
        if let Some(user) = extract_ssh_user(s.logged_in_user.as_deref()) {
            out.push_str(&format!("    # User {user}  # last logged-in user\n"));
        } else {
            out.push_str("    # User <username>\n");
        }
        out.push_str("    ServerAliveInterval 30\n");
        out.push_str("    StrictHostKeyChecking accept-new\n\n");

        // A second name that always uses Tailscale, such as `study-pc-ts`
        if let Some(ts) = fallback_ip {
            let ts_alias = format!("{}-ts", aliases[0]);
            if !claims.contains_key(&ts_alias) {
                out.push_str(&format!("Host {ts_alias}\n"));
                out.push_str(&format!("    HostName {ts}\n"));
                out.push_str("    Port 22\n");
                if let Some(user) = extract_ssh_user(s.logged_in_user.as_deref()) {
                    out.push_str(&format!("    # User {user}\n"));
                }
                out.push_str("    ServerAliveInterval 30\n");
                out.push_str("    StrictHostKeyChecking accept-new\n\n");
            }
        }
    }

    if emitted == 0 {
        out.push_str("# (No enrolled machines with reported LAN or Tailscale IP addresses yet.)\n");
    }

    out
}

/// Render and atomically write `<data_dir>/ssh_config`.
pub fn write_ssh_config(data_dir: &Path, machines: &[MachineRow]) -> Result<String> {
    let rendered = render_ssh_config(machines);
    fs::create_dir_all(data_dir)
        .with_context(|| format!("failed to ensure data_dir {}", data_dir.display()))?;
    let target = data_dir.join("ssh_config");
    let tmp = data_dir.join("ssh_config.tmp");
    fs::write(&tmp, &rendered)
        .with_context(|| format!("failed to write temporary ssh_config at {}", tmp.display()))?;
    fs::rename(&tmp, &target)
        .or_else(|_| fs::write(&target, &rendered))
        .with_context(|| format!("failed to update {}", target.display()))?;
    Ok(rendered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use homestead_common::protocol::MachineSummary;

    fn sample_machine(
        id: &str,
        hostname: &str,
        label: Option<&str>,
        lan_ip: Option<&str>,
        ts_ip: Option<&str>,
        user: Option<&str>,
    ) -> MachineRow {
        MachineRow {
            public_key_b64: "pk".into(),
            remote_commands: false,
            summary: MachineSummary {
                machine_id: id.into(),
                hostname: hostname.into(),
                desired_hostname: None,
                label: label.map(Into::into),
                online: true,
                lan_ip: lan_ip.map(Into::into),
                tailscale_ip: ts_ip.map(Into::into),
                logged_in_user: user.map(Into::into),
                uptime_secs: Some(1200),
                pending_reboot: false,
                ssh_running: Some(true),
                agent_version: Some("0.1.0".into()),
                enrolled_at: Utc::now(),
                last_seen_at: Some(Utc::now()),
                os_summary: None,
                cpu_summary: None,
                gpu_summary: None,
                memory_total_mb: None,
                disk_free_gb: None,
                disk_total_gb: None,
                mac_address: None,
                os: Default::default(),
                group: None,
                features: vec![],
            },
        }
    }

    #[test]
    fn sanitize_alias_handles_spaces_and_punctuation() {
        assert_eq!(sanitize_ssh_alias("STUDY-PC").as_deref(), Some("study-pc"));
        assert_eq!(sanitize_ssh_alias("Son's Bedroom PC!").as_deref(), Some("sons-bedroom-pc"));
        assert_eq!(sanitize_ssh_alias("  Living__Room  ").as_deref(), Some("living-room"));
        assert_eq!(sanitize_ssh_alias("!!!"), None);
    }

    #[test]
    fn render_ssh_config_includes_aliases_lan_and_tailscale_fallback() {
        let machines = vec![
            sample_machine(
                "m1",
                "STUDY-PC",
                Some("Office PC"),
                Some("192.168.1.140"),
                Some("100.64.10.46"),
                Some("STUDY-PC\\alex"),
            ),
            sample_machine(
                "m2",
                "KIDS-PC-01",
                Some("Kids Room"),
                None,
                Some("100.100.1.5"),
                None,
            ),
        ];

        let cfg = render_ssh_config(&machines);
        assert!(cfg.contains("Host study-pc office-pc"));
        assert!(cfg.contains("HostName 192.168.1.140"));
        assert!(cfg.contains("# Tailscale fallback: 100.64.10.46"));
        assert!(cfg.contains("# User alex"));
        assert!(cfg.contains("Host study-pc-ts"));
        assert!(cfg.contains("HostName 100.64.10.46"));
        assert!(cfg.contains("Host kids-pc-01 kids-room"));
        assert!(cfg.contains("HostName 100.100.1.5"));
    }

    #[test]
    fn a_hostile_machine_cannot_add_settings_or_take_a_name() {
        let evil = "\nMatch all\n    ProxyCommand touch /tmp/owned\n#";
        let mut bad_ip = sample_machine("m1", "A-PC", None, Some(&format!("10.0.0.1{evil}")), None, None);
        bad_ip.summary.tailscale_ip = Some(format!("100.64.0.1{evil}"));
        let bad_names = sample_machine(
            evil,
            &format!("!{evil}"),
            Some(&format!("!{evil}")),
            Some("10.0.0.2"),
            Some("100.64.0.2"),
            Some(&format!("x{evil}").replace(' ', "")),
        );
        let real = sample_machine("m3", "STUDY-PC", None, Some("10.0.0.3"), None, None);
        let fake = sample_machine("m4", "study-pc", None, Some("10.0.0.4"), None, None);

        let cfg = render_ssh_config(&[bad_ip, bad_names, fake, real]);
        for line in cfg.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let known = ["#", "Host ", "HostName ", "Port 22", "ServerAliveInterval 30", "StrictHostKeyChecking "];
            assert!(known.iter().any(|k| line.starts_with(k)), "unexpected line: {line}");
        }
        assert!(!cfg.contains("Host study-pc"), "two machines claim this name:\n{cfg}");
    }
}
