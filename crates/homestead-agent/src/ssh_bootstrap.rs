use homestead_common::protocol::SshStatus;
use tracing::{info, warn};

/// Probe current OpenSSH server (`sshd`) status without modifying anything.
pub fn probe_ssh_status() -> SshStatus {
    #[cfg(windows)]
    {
        let out = std::process::Command::new("sc.exe")
            .args(["query", "sshd"])
            .output();
        match out {
            Ok(o) if o.status.success() => {
                let text = String::from_utf8_lossy(&o.stdout);
                let running = text.contains("RUNNING");
                SshStatus {
                    installed: true,
                    running,
                    port: 22,
                    note: None,
                }
            }
            _ => SshStatus {
                installed: false,
                running: false,
                port: 22,
                note: Some("sshd service not installed".into()),
            },
        }
    }
    #[cfg(target_os = "linux")]
    {
        let (installed, running) = crate::linux::ssh_state();
        SshStatus {
            installed,
            running,
            port: 22,
            note: None,
        }
    }
    #[cfg(target_os = "macos")]
    {
        SshStatus {
            installed: true,
            running: crate::macos::ssh_enabled(),
            port: 22,
            note: None,
        }
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        SshStatus {
            installed: false,
            running: false,
            port: 22,
            note: Some("non-Windows host".into()),
        }
    }
}

/// Pragmatic best-effort Windows OpenSSH Server bootstrap.
///
/// Never fails installation: if any step hits a Windows Update / Home edition / permission snag,
/// it logs a warning and returns the resulting `SshStatus` so the Homestead agent always registers
/// and stays reachable (and can fix `sshd` remotely later).
pub fn bootstrap_openssh_best_effort(authorized_keys: &[String]) -> SshStatus {
    #[cfg(not(windows))]
    {
        let _ = authorized_keys;
        return probe_ssh_status();
    }

    #[cfg(windows)]
    {
        let mut notes: Vec<String> = Vec::new();
        let initial = probe_ssh_status();

        if !initial.installed {
            info!("OpenSSH Server (sshd) not found; attempting best-effort Windows Capability install...");
            let install_cmd = "Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 -ErrorAction Stop";
            match run_ps_short(install_cmd) {
                Ok((0, _, _)) => info!("OpenSSH.Server capability installed"),
                Ok((code, _, stderr)) => {
                    let msg = format!(
                        "OpenSSH.Server capability install returned exit {code}: {}",
                        stderr.trim()
                    );
                    warn!("{msg}");
                    notes.push(msg);
                }
                Err(e) => {
                    let msg = format!("failed to launch OpenSSH.Server install: {e}");
                    warn!("{msg}");
                    notes.push(msg);
                }
            }
        }

        // Set sshd startup to Automatic and start it
        let start_cmd = r#"
$svc = Get-Service -Name sshd -ErrorAction SilentlyContinue
if ($null -eq $svc) { exit 2 }
Set-Service -Name sshd -StartupType Automatic -ErrorAction Stop
if ($svc.Status -ne 'Running') { Start-Service -Name sshd -ErrorAction Stop }
"#;
        match run_ps_short(start_cmd) {
            Ok((0, _, _)) => info!("sshd service configured as Automatic and running"),
            Ok((code, _, stderr)) => {
                let msg = format!("sshd start/configure returned exit {code}: {}", stderr.trim());
                warn!("{msg}");
                notes.push(msg);
            }
            Err(e) => {
                let msg = format!("failed to configure sshd service: {e}");
                warn!("{msg}");
                notes.push(msg);
            }
        }

        // Write authorized SSH keys to C:\ProgramData\ssh\administrators_authorized_keys with required ACL
        if !authorized_keys.is_empty() {
            if let Err(e) = sync_admin_authorized_keys(authorized_keys) {
                let msg = format!("failed to sync administrators_authorized_keys: {e}");
                warn!("{msg}");
                notes.push(msg);
            } else {
                info!(count = authorized_keys.len(), "synced administrators_authorized_keys");
            }
        }

        // Ensure inbound TCP 22 firewall rule on Private/Domain profiles
        let fw_cmd = r#"
if (-not (Get-NetFirewallRule -Name 'Homestead-OpenSSH-LAN' -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -Name 'Homestead-OpenSSH-LAN' `
        -DisplayName 'Homestead OpenSSH Server (LAN/Private)' `
        -Enabled True -Direction Inbound -Protocol TCP -Action Allow `
        -LocalPort 22 -Profile Private,Domain -ErrorAction Stop | Out-Null
}
"#;
        match run_ps_short(fw_cmd) {
            Ok((0, _, _)) => info!("verified Windows Firewall inbound TCP 22 rule (Private/Domain)"),
            Ok((code, _, stderr)) => {
                let msg = format!("firewall rule setup returned exit {code}: {}", stderr.trim());
                warn!("{msg}");
                notes.push(msg);
            }
            Err(e) => {
                let msg = format!("failed to configure firewall rule: {e}");
                warn!("{msg}");
                notes.push(msg);
            }
        }

        let mut status = probe_ssh_status();
        if !notes.is_empty() {
            status.note = Some(notes.join("; "));
        }
        status
    }
}

/// Merge and deduplicate SSH public keys into an authorized_keys file (preserving existing entries).
/// Returns `(total_keys, added_keys)`.
pub fn merge_authorized_keys_file(
    auth_path: &std::path::Path,
    keys: &[String],
) -> anyhow::Result<(usize, usize)> {
    use std::fs;

    if let Some(parent) = auth_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let existing = fs::read_to_string(auth_path).unwrap_or_default();
    let mut lines: Vec<String> = existing
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    let initial_len = lines.len();

    for key in keys {
        let trimmed = key.trim();
        if !trimmed.is_empty() && !lines.iter().any(|l| l == trimmed) {
            lines.push(trimmed.to_string());
        }
    }

    let added = lines.len().saturating_sub(initial_len);
    let mut content = lines.join("\r\n");
    if !content.is_empty() {
        content.push_str("\r\n");
    }
    fs::write(auth_path, content)?;
    Ok((lines.len(), added))
}

/// Sync authorized SSH keys into `C:\ProgramData\ssh\administrators_authorized_keys` and apply
/// the required Windows OpenSSH ACL (`SYSTEM` + `Administrators` only).
#[cfg(windows)]
pub fn sync_admin_authorized_keys(keys: &[String]) -> anyhow::Result<(usize, usize)> {
    use std::path::Path;

    let auth_path = Path::new(r"C:\ProgramData\ssh\administrators_authorized_keys");
    let counts = merge_authorized_keys_file(auth_path, keys)?;

    // Required OpenSSH on Windows ACL for administrators_authorized_keys:
    // remove inherited permissions and grant only SYSTEM + Administrators
    let icacls = std::process::Command::new("icacls")
        .arg(auth_path)
        .args([
            "/inheritance:r",
            "/grant",
            "*S-1-5-18:F",
            "/grant",
            "*S-1-5-32-544:F",
        ])
        .output()?;
    if !icacls.status.success() {
        anyhow::bail!(
            "icacls failed: {}",
            String::from_utf8_lossy(&icacls.stderr)
        );
    }
    Ok(counts)
}

#[cfg(not(windows))]
pub fn sync_admin_authorized_keys(keys: &[String]) -> anyhow::Result<(usize, usize)> {
    let _ = keys;
    anyhow::bail!("sync_admin_authorized_keys is only supported on Windows")
}

#[cfg(windows)]
fn run_ps_short(script: &str) -> anyhow::Result<(i32, String, String)> {
    let out = std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ])
        .output()?;
    Ok((
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}
