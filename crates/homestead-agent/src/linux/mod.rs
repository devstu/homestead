//! Linux probes and OS updates.
//!
//! The parsers also build under `cfg(test)`, so their tests run on every development machine.

/// Interface of the default route with the lowest metric, from `/proc/net/route`.
#[cfg(any(target_os = "linux", test))]
fn parse_default_route(table: &str) -> Option<String> {
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let is_default = f.get(1) == Some(&"00000000") && f.get(7) == Some(&"00000000");
            let metric: u32 = f.get(6)?.parse().ok()?;
            is_default.then(|| (metric, f[0].to_string()))
        })
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, name)| name)
}

/// Bridges and veth pairs created by Docker, libvirt, and Kubernetes.
#[cfg(any(target_os = "linux", test))]
pub fn is_container_interface(name: &str) -> bool {
    ["br-", "docker", "veth", "virbr", "vnet", "cni", "flannel", "cali"]
        .iter()
        .any(|p| name.starts_with(p))
}

/// First real user in `loginctl list-sessions`, skipping service and login-screen sessions.
#[cfg(any(target_os = "linux", test))]
fn parse_session_user(sessions: &str) -> Option<String> {
    const NOT_USERS: [&str; 5] = [
        "manager",
        "manager-early",
        "background",
        "greeter",
        "lock-screen",
    ];
    sessions
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .find(|f| f.len() >= 3 && !f.iter().skip(3).any(|c| NOT_USERS.contains(c)))
        .map(|f| f[2].to_string())
}

/// Members of the groups that grant sudo, from `/etc/group`.
#[cfg(any(target_os = "linux", test))]
fn parse_admin_users(group_file: &str) -> Vec<String> {
    let mut users: Vec<String> = group_file
        .lines()
        .map(|l| l.split(':').collect::<Vec<_>>())
        .filter(|f| f.len() == 4 && matches!(f[0], "sudo" | "wheel"))
        .flat_map(|f| f[3].split(','))
        .filter(|u| !u.is_empty())
        .map(str::to_string)
        .collect();
    users.sort();
    users.dedup();
    users
}

#[cfg(target_os = "linux")]
pub use platform::*;

#[cfg(target_os = "linux")]
mod platform {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use anyhow::{Context, Result, bail};
    use homestead_common::protocol::{AgentMessage, RebootPolicy, WindowsUpdateAction};
    use tokio::sync::mpsc;

    use crate::bash::run_bash_script;

    /// Scripts, logs, and the connected marker. Cleared at boot.
    const RUN_DIR: &str = "/run/homestead";

    static DNF_REBOOT_NEEDED: AtomicBool = AtomicBool::new(false);

    /// Seed for this machine's Homestead ID.
    ///
    /// Cloned VMs can share `/etc/machine-id`, so it is combined with the VM's hardware UUID and the
    /// MAC address of the main network card, which a clone must have changed to be on the network.
    pub fn identity_seed() -> Option<String> {
        let read = |p: &str| {
            fs::read_to_string(p)
                .map(|s| s.trim().to_string())
                .unwrap_or_default()
        };
        let mac = default_route_interface()
            .map(|i| read(&format!("/sys/class/net/{i}/address")))
            .unwrap_or_default();
        let parts = [
            read("/etc/machine-id"),
            read("/sys/class/dmi/id/product_uuid"),
            mac,
        ];
        if parts.iter().all(String::is_empty) {
            return None;
        }
        Some(format!("linux:{}", parts.join(":")))
    }

    pub fn default_route_interface() -> Option<String> {
        super::parse_default_route(&fs::read_to_string("/proc/net/route").ok()?)
    }

    fn output_of(program: &str, args: &[&str]) -> Option<String> {
        let out = Command::new(program).args(args).output().ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    }

    pub fn logged_in_user() -> Option<String> {
        super::parse_session_user(&output_of(
            "loginctl",
            &["list-sessions", "--no-legend", "--no-pager"],
        )?)
    }

    pub fn admin_users() -> Vec<String> {
        super::parse_admin_users(&fs::read_to_string("/etc/group").unwrap_or_default())
    }

    /// A hardware name from the firmware tables, such as `sys_vendor`.
    pub fn dmi(field: &str) -> Option<String> {
        fs::read_to_string(format!("/sys/class/dmi/id/{field}"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    /// Pending update count. `None` when the package manager cannot answer. Takes a few seconds.
    pub fn pending_updates() -> Option<u32> {
        // dnf has no reboot flag file, and asking is too slow for a heartbeat, so remember the answer.
        if !Path::new("/usr/bin/apt-get").exists() {
            let needed = output_of(
                "bash",
                &["-c", "LC_ALL=C timeout 60 dnf -q needs-restarting -r 2>/dev/null; true"],
            )
            .is_some_and(|s| s.contains("Reboot is required"));
            DNF_REBOOT_NEEDED.store(needed, Ordering::Relaxed);
        }
        output_of(
            "timeout",
            &["60", "bash", "-c", include_str!("pending-updates.sh")],
        )?
        .trim()
        .parse()
        .ok()
    }

    pub fn reboot_needed() -> bool {
        Path::new("/run/reboot-required").exists() || DNF_REBOOT_NEEDED.load(Ordering::Relaxed)
    }

    /// sshd as `(installed, running)`. Debian names the service `ssh`, Fedora `sshd`.
    pub fn ssh_state() -> (bool, bool) {
        let installed = Path::new("/usr/sbin/sshd").exists();
        let running = Command::new("systemctl")
            .args(["is-active", "ssh.service", "sshd.service", "ssh.socket"])
            .output()
            .is_ok_and(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .any(|l| l == "active")
            });
        (installed, installed && running)
    }

    fn connected_marker() -> PathBuf {
        Path::new(RUN_DIR).join("connected")
    }

    /// Record that this agent has authenticated. The installer waits for it.
    pub fn mark_connected() {
        let _ = fs::create_dir_all(RUN_DIR);
        let _ = fs::write(connected_marker(), "");
    }

    pub fn clear_connected() {
        let _ = fs::remove_file(connected_marker());
    }

    pub fn wait_until_connected(timeout: Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            if connected_marker().exists() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        false
    }

    fn write_script(name: &str, body: &str) -> Result<PathBuf> {
        fs::create_dir_all(RUN_DIR).with_context(|| format!("failed to create {RUN_DIR}"))?;
        let path = Path::new(RUN_DIR).join(name);
        fs::write(&path, body).with_context(|| format!("failed to write {}", path.display()))?;
        Ok(path)
    }

    /// Check for or install apt/dnf updates, streaming the output.
    pub async fn run_os_update(
        job_id: &str,
        action: WindowsUpdateAction,
        reboot_policy: RebootPolicy,
        out_tx: &mpsc::UnboundedSender<AgentMessage>,
    ) -> Result<(i32, String, String)> {
        if reboot_policy == RebootPolicy::WhenIdle {
            bail!("reboot policy 'when-idle' is not supported on Linux; use 'manual' or 'now'");
        }
        let script = write_script("os-update.sh", include_str!("os-update.sh"))?;
        let log = Path::new(RUN_DIR).join("os-update.log");
        // Just under the server's own limits, so this message arrives first.
        let timeout = Duration::from_secs(match action {
            WindowsUpdateAction::Check => 290,
            WindowsUpdateAction::Install => 1790,
        });
        run_bash_script(
            job_id,
            include_str!("run-os-update.sh"),
            &[
                &script.to_string_lossy(),
                &log.to_string_lossy(),
                &action.to_string(),
                &reboot_policy.to_string(),
            ],
            timeout,
            out_tx,
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e}. The update itself keeps running; its output is in {}", log.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_route_uses_the_lowest_metric_and_ignores_docker_bridges() {
        let table = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
            br-116fd31f63b0\t000013AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n\
            wlp2s0\t00000000\t0157A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
            enp1s0\t00000000\t0157A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
            tun0\t00000000\t0157A8C0\t0003\t0\t0\t0\t00000080\t0\t0\t0\n";
        assert_eq!(parse_default_route(table).as_deref(), Some("enp1s0"));
        assert_eq!(parse_default_route("Iface\tDestination\n"), None);
    }

    #[test]
    fn container_interfaces_are_recognized() {
        for name in ["br-21b5f39298b7", "docker0", "veth114a0a9", "virbr0"] {
            assert!(is_container_interface(name), "{name}");
        }
        for name in ["enp1s0", "eth0", "wlp2s0", "br0", "bond0", "tailscale0"] {
            assert!(!is_container_interface(name), "{name}");
        }
    }

    #[test]
    fn session_user_works_with_old_and_new_loginctl_columns() {
        let new = "  c1 1003 morgan - 1234 manager - no -\n  12 1003 morgan - 1300 user pts/0 no -\n";
        assert_eq!(parse_session_user(new).as_deref(), Some("morgan"));
        assert_eq!(
            parse_session_user("12 1000 kid seat0 tty2\n").as_deref(),
            Some("kid")
        );
        assert_eq!(
            parse_session_user("c1 120 gdm seat0 900 greeter tty1 no -\n"),
            None
        );
        assert_eq!(parse_session_user(""), None);
    }

    #[test]
    fn admin_users_come_from_sudo_and_wheel() {
        let groups = "root:x:0:\nadm:x:4:syslog\nsudo:x:27:morgan,claude\nwheel:x:10:morgan\n";
        assert_eq!(parse_admin_users(groups), ["claude", "morgan"]);
    }
}
