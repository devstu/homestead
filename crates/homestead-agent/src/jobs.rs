use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use futures_util::stream;
use homestead_common::auth::{constant_time_eq, normalize_sha256, sha256_hex};
use homestead_common::hostname::validate_windows_hostname;
use homestead_common::protocol::{
    AgentMessage, JobKind, OutputStream, PowerAction, RebootPolicy, WindowsUpdateAction,
    WingetAction,
};
use homestead_common::tls::build_client_tls_config;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::profile;
use crate::ssh_bootstrap;

/// Maximum local file size allowed for `FilePull` (256 MiB).
pub const MAX_FILE_PULL_BYTES: u64 = 256 * 1024 * 1024;

/// Winget exit code when no applicable update is found (`0x8A15002B`).
const WINGET_NO_APPLICABLE_UPDATE: i32 = -1978335189;

/// Execute a dispatched job asynchronously and send `JobOutput` / `JobResult` back over `out_tx`.
pub async fn execute_job(
    job_id: String,
    job: JobKind,
    server_base_url: String,
    tls_cert_sha256: Option<String>,
    agent_label: Option<String>,
    out_tx: mpsc::UnboundedSender<AgentMessage>,
) {
    let started = Instant::now();
    match job {
        JobKind::RunPowershell {
            script,
            timeout_secs,
        } => {
            let timeout = Duration::from_secs(timeout_secs.unwrap_or(60).clamp(1, 3600));
            match run_powershell_script(&job_id, &script, timeout, &out_tx).await {
                Ok((exit_code, stdout, stderr)) => {
                    let _ = out_tx.send(AgentMessage::JobResult {
                        job_id,
                        success: exit_code == 0,
                        exit_code: Some(exit_code),
                        stdout,
                        stderr,
                        error: None,
                        duration_ms: started.elapsed().as_millis() as u64,
                    });
                }
                Err(e) => {
                    let _ = out_tx.send(AgentMessage::JobResult {
                        job_id,
                        success: false,
                        exit_code: None,
                        stdout: String::new(),
                        stderr: String::new(),
                        error: Some(e.to_string()),
                        duration_ms: started.elapsed().as_millis() as u64,
                    });
                }
            }
        }
        JobKind::SelfUpdate {
            download_url,
            expected_sha256,
            target_version,
        } => {
            #[cfg(windows)]
            let res =
                run_self_update(&download_url, &expected_sha256, tls_cert_sha256.as_deref()).await;
            #[cfg(not(windows))]
            let res: Result<String> =
                unsupported(&(download_url, expected_sha256)).map(|(_, out, _)| out);
            match res {
                Ok(msg) => {
                    let _ = out_tx.send(AgentMessage::JobResult {
                        job_id,
                        success: true,
                        exit_code: Some(0),
                        stdout: format!(
                            "{msg}{}",
                            target_version
                                .map(|v| format!(" (target v{v})"))
                                .unwrap_or_default()
                        ),
                        stderr: String::new(),
                        error: None,
                        duration_ms: started.elapsed().as_millis() as u64,
                    });
                }
                Err(e) => {
                    let _ = out_tx.send(AgentMessage::JobResult {
                        job_id,
                        success: false,
                        exit_code: Some(1),
                        stdout: String::new(),
                        stderr: String::new(),
                        error: Some(e.to_string()),
                        duration_ms: started.elapsed().as_millis() as u64,
                    });
                }
            }
        }
        JobKind::RefreshProfile => {
            let p = tokio::task::spawn_blocking(profile::collect_profile)
                .await
                .unwrap_or_default();
            let _ = out_tx.send(AgentMessage::ProfileReport {
                profile: p,
                timestamp: chrono::Utc::now(),
            });
            let _ = out_tx.send(AgentMessage::JobResult {
                job_id,
                success: true,
                exit_code: Some(0),
                stdout: "profile refreshed".into(),
                stderr: String::new(),
                error: None,
                duration_ms: started.elapsed().as_millis() as u64,
            });
        }
        JobKind::Identify {
            message,
            duration_secs,
        } => {
            let hostname = profile::current_hostname();
            let secs = duration_secs.unwrap_or(15).clamp(3, 120);
            match run_identify(&hostname, agent_label.as_deref(), message.as_deref(), secs) {
                Ok(stdout) => {
                    let _ = out_tx.send(AgentMessage::JobResult {
                        job_id,
                        success: true,
                        exit_code: Some(0),
                        stdout,
                        stderr: String::new(),
                        error: None,
                        duration_ms: started.elapsed().as_millis() as u64,
                    });
                }
                Err(e) => {
                    let _ = out_tx.send(AgentMessage::JobResult {
                        job_id,
                        success: false,
                        exit_code: Some(1),
                        stdout: String::new(),
                        stderr: String::new(),
                        error: Some(e.to_string()),
                        duration_ms: started.elapsed().as_millis() as u64,
                    });
                }
            }
        }
        JobKind::RenameHost {
            new_hostname,
            reboot_policy,
        } => {
            match run_rename_host(&job_id, &new_hostname, reboot_policy, &out_tx).await {
                Ok((stdout, stderr)) => {
                    // Send an immediate heartbeat so server observes updated pending_reboot state
                    if let Ok(hb) = tokio::task::spawn_blocking(profile::collect_heartbeat).await {
                        let _ = out_tx.send(AgentMessage::Heartbeat(hb));
                    }
                    let _ = out_tx.send(AgentMessage::JobResult {
                        job_id,
                        success: true,
                        exit_code: Some(0),
                        stdout,
                        stderr,
                        error: None,
                        duration_ms: started.elapsed().as_millis() as u64,
                    });
                }
                Err(e) => {
                    let _ = out_tx.send(AgentMessage::JobResult {
                        job_id,
                        success: false,
                        exit_code: Some(1),
                        stdout: String::new(),
                        stderr: String::new(),
                        error: Some(e.to_string()),
                        duration_ms: started.elapsed().as_millis() as u64,
                    });
                }
            }
        }
        JobKind::SyncSshKeys { authorized_keys } => {
            if authorized_keys.is_empty() {
                let _ = out_tx.send(AgentMessage::JobResult {
                    job_id,
                    success: false,
                    exit_code: Some(1),
                    stdout: String::new(),
                    stderr: String::new(),
                    error: Some("no authorized SSH keys provided".into()),
                    duration_ms: started.elapsed().as_millis() as u64,
                });
                return;
            }
            let res = tokio::task::spawn_blocking(move || {
                let (total, added) = ssh_bootstrap::sync_admin_authorized_keys(&authorized_keys)?;
                let status = ssh_bootstrap::probe_ssh_status();
                Ok::<String, anyhow::Error>(format!(
                    "Synced administrators_authorized_keys ({added} new, {total} total). sshd installed={} running={}",
                    status.installed, status.running
                ))
            })
            .await;

            match res {
                Ok(Ok(stdout)) => {
                    let _ = out_tx.send(AgentMessage::JobResult {
                        job_id,
                        success: true,
                        exit_code: Some(0),
                        stdout,
                        stderr: String::new(),
                        error: None,
                        duration_ms: started.elapsed().as_millis() as u64,
                    });
                }
                Ok(Err(e)) => {
                    let _ = out_tx.send(AgentMessage::JobResult {
                        job_id,
                        success: false,
                        exit_code: Some(1),
                        stdout: String::new(),
                        stderr: String::new(),
                        error: Some(e.to_string()),
                        duration_ms: started.elapsed().as_millis() as u64,
                    });
                }
                Err(e) => {
                    let _ = out_tx.send(AgentMessage::JobResult {
                        job_id,
                        success: false,
                        exit_code: Some(1),
                        stdout: String::new(),
                        stderr: String::new(),
                        error: Some(format!("task join error: {e}")),
                        duration_ms: started.elapsed().as_millis() as u64,
                    });
                }
            }
        }
        JobKind::Reboot {
            delay_secs,
            force,
            reason,
        } => {
            match run_reboot(delay_secs, force, reason.as_deref()) {
                Ok(stdout) => {
                    let _ = out_tx.send(AgentMessage::JobResult {
                        job_id,
                        success: true,
                        exit_code: Some(0),
                        stdout,
                        stderr: String::new(),
                        error: None,
                        duration_ms: started.elapsed().as_millis() as u64,
                    });
                }
                Err(e) => {
                    let _ = out_tx.send(AgentMessage::JobResult {
                        job_id,
                        success: false,
                        exit_code: Some(1),
                        stdout: String::new(),
                        stderr: String::new(),
                        error: Some(e.to_string()),
                        duration_ms: started.elapsed().as_millis() as u64,
                    });
                }
            }
        }
        JobKind::WindowsUpdate {
            action,
            reboot_policy,
        } => {
            match run_windows_update(&job_id, action, reboot_policy, &out_tx).await {
                Ok((exit_code, stdout, stderr)) => {
                    let _ = out_tx.send(AgentMessage::JobResult {
                        job_id,
                        success: exit_code == 0,
                        exit_code: Some(exit_code),
                        stdout,
                        stderr,
                        error: None,
                        duration_ms: started.elapsed().as_millis() as u64,
                    });
                }
                Err(e) => {
                    let _ = out_tx.send(AgentMessage::JobResult {
                        job_id,
                        success: false,
                        exit_code: None,
                        stdout: String::new(),
                        stderr: String::new(),
                        error: Some(e.to_string()),
                        duration_ms: started.elapsed().as_millis() as u64,
                    });
                }
            }
        }
        JobKind::RunBash {
            script,
            timeout_secs,
        } => {
            let timeout = Duration::from_secs(timeout_secs.unwrap_or(60).clamp(1, 3600));
            #[cfg(unix)]
            let res = crate::bash::run_bash_script(&job_id, &script, &[], timeout, &out_tx).await;
            #[cfg(not(unix))]
            let res = unsupported(&(script, timeout));
            send_command_result(&out_tx, job_id, started, res);
        }
        JobKind::LinuxUpdate {
            action,
            reboot_policy,
        } => {
            #[cfg(target_os = "linux")]
            let res = crate::linux::run_os_update(&job_id, action, reboot_policy, &out_tx).await;
            #[cfg(not(target_os = "linux"))]
            let res = unsupported(&(action, reboot_policy));
            send_command_result(&out_tx, job_id, started, res);
        }
        JobKind::Winget { action, package_id } => {
            match run_winget(&job_id, action, package_id.as_deref(), &out_tx).await {
                Ok((exit_code, stdout, stderr)) => {
                    let success = exit_code == 0 || exit_code == WINGET_NO_APPLICABLE_UPDATE;
                    let _ = out_tx.send(AgentMessage::JobResult {
                        job_id,
                        success,
                        exit_code: Some(if success { 0 } else { exit_code }),
                        stdout,
                        stderr,
                        error: None,
                        duration_ms: started.elapsed().as_millis() as u64,
                    });
                }
                Err(e) => {
                    let _ = out_tx.send(AgentMessage::JobResult {
                        job_id,
                        success: false,
                        exit_code: Some(1),
                        stdout: String::new(),
                        stderr: String::new(),
                        error: Some(e.to_string()),
                        duration_ms: started.elapsed().as_millis() as u64,
                    });
                }
            }
        }
        JobKind::FilePush {
            transfer_id,
            transfer_path,
            transfer_token,
            remote_path,
            expected_sha256,
            size_bytes,
        } => {
            match run_file_push(
                &job_id,
                &server_base_url,
                tls_cert_sha256.as_deref(),
                &transfer_id,
                &transfer_path,
                &transfer_token,
                &remote_path,
                &expected_sha256,
                size_bytes,
                &out_tx,
            )
            .await
            {
                Ok(stdout) => {
                    let _ = out_tx.send(AgentMessage::JobResult {
                        job_id,
                        success: true,
                        exit_code: Some(0),
                        stdout,
                        stderr: String::new(),
                        error: None,
                        duration_ms: started.elapsed().as_millis() as u64,
                    });
                }
                Err(e) => {
                    let _ = out_tx.send(AgentMessage::JobResult {
                        job_id,
                        success: false,
                        exit_code: Some(1),
                        stdout: String::new(),
                        stderr: String::new(),
                        error: Some(e.to_string()),
                        duration_ms: started.elapsed().as_millis() as u64,
                    });
                }
            }
        }
        JobKind::FilePull {
            transfer_id,
            transfer_path,
            transfer_token,
            remote_path,
        } => {
            match run_file_pull(
                &job_id,
                &server_base_url,
                tls_cert_sha256.as_deref(),
                &transfer_id,
                &transfer_path,
                &transfer_token,
                &remote_path,
                &out_tx,
            )
            .await
            {
                Ok(stdout) => {
                    let _ = out_tx.send(AgentMessage::JobResult {
                        job_id,
                        success: true,
                        exit_code: Some(0),
                        stdout,
                        stderr: String::new(),
                        error: None,
                        duration_ms: started.elapsed().as_millis() as u64,
                    });
                }
                Err(e) => {
                    let _ = out_tx.send(AgentMessage::JobResult {
                        job_id,
                        success: false,
                        exit_code: Some(1),
                        stdout: String::new(),
                        stderr: String::new(),
                        error: Some(e.to_string()),
                        duration_ms: started.elapsed().as_millis() as u64,
                    });
                }
            }
        }
        JobKind::Power {
            action,
            delay_secs,
            force,
            reason,
        } => {
            match run_power(action, delay_secs, force, reason.as_deref()) {
                Ok(stdout) => {
                    emit_output(&out_tx, &job_id, OutputStream::Stdout, format!("{stdout}\n"));
                    let _ = out_tx.send(AgentMessage::JobResult {
                        job_id,
                        success: true,
                        exit_code: Some(0),
                        stdout,
                        stderr: String::new(),
                        error: None,
                        duration_ms: started.elapsed().as_millis() as u64,
                    });
                }
                Err(e) => {
                    let _ = out_tx.send(AgentMessage::JobResult {
                        job_id,
                        success: false,
                        exit_code: Some(1),
                        stdout: String::new(),
                        stderr: String::new(),
                        error: Some(e.to_string()),
                        duration_ms: started.elapsed().as_millis() as u64,
                    });
                }
            }
        }
    }
}

fn unsupported<T>(_job: &T) -> Result<(i32, String, String)> {
    bail!("this agent's OS does not support that job")
}

fn send_command_result(
    out_tx: &mpsc::UnboundedSender<AgentMessage>,
    job_id: String,
    started: Instant,
    res: Result<(i32, String, String)>,
) {
    let (exit_code, stdout, stderr, error) = match res {
        Ok((code, stdout, stderr)) => (Some(code), stdout, stderr, None),
        Err(e) => (None, String::new(), String::new(), Some(e.to_string())),
    };
    let _ = out_tx.send(AgentMessage::JobResult {
        job_id,
        success: exit_code == Some(0),
        exit_code,
        stdout,
        stderr,
        error,
        duration_ms: started.elapsed().as_millis() as u64,
    });
}

fn emit_output(
    out_tx: &mpsc::UnboundedSender<AgentMessage>,
    job_id: &str,
    stream: OutputStream,
    chunk: String,
) {
    let _ = out_tx.send(AgentMessage::JobOutput {
        job_id: job_id.to_string(),
        stream,
        chunk,
    });
}

/// Encode a PowerShell script as UTF-16LE base64 for `-EncodedCommand` (immune to quoting/escaping bugs).
pub fn encode_powershell_command(script: &str) -> String {
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    B64.encode(bytes)
}

/// Run a PowerShell script with timeout, streaming chunks and returning `(exit_code, stdout, stderr)`.
pub async fn run_powershell_script(
    job_id: &str,
    script: &str,
    timeout: Duration,
    out_tx: &mpsc::UnboundedSender<AgentMessage>,
) -> Result<(i32, String, String)> {
    // Suppress PowerShell 5.1 CLIXML progress noise on stderr while preserving real error streams.
    let wrapped = format!("$ProgressPreference = 'SilentlyContinue'\n{script}");
    let encoded = encode_powershell_command(&wrapped);

    #[cfg(windows)]
    let mut cmd = {
        let mut c = Command::new("powershell.exe");
        c.args([
            "-NoProfile",
            "-NonInteractive",
            "-InputFormat",
            "None",
            "-OutputFormat",
            "Text",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            &encoded,
        ]);
        c
    };

    #[cfg(not(windows))]
    let mut cmd = {
        let _ = encoded;
        let mut c = Command::new("pwsh");
        c.args(["-NoProfile", "-NonInteractive", "-Command", script]);
        c
    };

    cmd.stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd.spawn().context("failed to spawn powershell.exe")?;
    let child_stdout = child.stdout.take().context("missing stdout pipe")?;
    let child_stderr = child.stderr.take().context("missing stderr pipe")?;

    let job_id_out = job_id.to_string();
    let tx_out = out_tx.clone();
    let stdout_task = tokio::spawn(async move {
        let mut reader = BufReader::new(child_stdout).lines();
        let mut acc = String::new();
        while let Ok(Some(line)) = reader.next_line().await {
            acc.push_str(&line);
            acc.push('\n');
            let _ = tx_out.send(AgentMessage::JobOutput {
                job_id: job_id_out.clone(),
                stream: OutputStream::Stdout,
                chunk: format!("{line}\n"),
            });
        }
        acc
    });

    let job_id_err = job_id.to_string();
    let tx_err = out_tx.clone();
    let stderr_task = tokio::spawn(async move {
        let mut reader = BufReader::new(child_stderr).lines();
        let mut acc = String::new();
        while let Ok(Some(line)) = reader.next_line().await {
            acc.push_str(&line);
            acc.push('\n');
            let _ = tx_err.send(AgentMessage::JobOutput {
                job_id: job_id_err.clone(),
                stream: OutputStream::Stderr,
                chunk: format!("{line}\n"),
            });
        }
        acc
    });

    let status = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(res) => res.context("failed waiting for powershell.exe")?,
        Err(_) => {
            let _ = child.kill().await;
            bail!("PowerShell script timed out after {}s", timeout.as_secs());
        }
    };

    let stdout = stdout_task.await.unwrap_or_default();
    let stderr = stderr_task.await.unwrap_or_default();
    Ok((status.code().unwrap_or(-1), stdout, stderr))
}

/// Download updated binary, verify SHA-256, smoke-test `--version`, atomically swap with `.bak` backup,
/// and schedule a service restart with automatic rollback on startup failure.
///
/// Windows only. It runs whatever program the server names, so other machines are updated by running
/// the installer there.
#[cfg(windows)]
async fn run_self_update(
    download_url: &str,
    expected_sha256: &str,
    tls_cert_sha256: Option<&str>,
) -> Result<String> {
    let expected = normalize_sha256(expected_sha256)?;
    let tls_cfg = build_client_tls_config(tls_cert_sha256)?;
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(tls_cfg)
        .timeout(Duration::from_secs(60))
        .build()?;

    info!(url = %download_url, "downloading self-update binary");
    let resp = client.get(download_url).send().await?;
    if !resp.status().is_success() {
        bail!("self_update download failed with HTTP {}", resp.status());
    }
    let bytes = resp.bytes().await?;
    let actual = sha256_hex(&bytes);
    if !constant_time_eq(actual.as_bytes(), expected.as_bytes()) {
        bail!(
            "self_update SHA-256 mismatch: expected {}, got {}",
            expected,
            actual
        );
    }

    let current_exe = std::env::current_exe().context("cannot determine current exe path")?;
    let staged_exe = PathBuf::from(format!("{}.new", current_exe.display()));
    fs::write(&staged_exe, &bytes)
        .with_context(|| format!("failed to write staged update to {}", staged_exe.display()))?;

    // Smoke-test the new binary before swapping
    let check = std::process::Command::new(&staged_exe)
        .arg("--version")
        .output()
        .context("failed to execute staged binary --version smoke test")?;
    if !check.status.success() {
        let _ = fs::remove_file(&staged_exe);
        bail!(
            "staged binary failed --version check (exit {:?})",
            check.status.code()
        );
    }

    let backup_exe = atomic_swap_binary(&current_exe, &staged_exe, &expected)?;
    info!(
        current = %current_exe.display(),
        backup = %backup_exe.display(),
        "atomically swapped agent binary"
    );

    schedule_service_restart_with_rollback(&current_exe, &backup_exe);

    Ok(format!(
        "verified SHA-256 {} and swapped binary; service restart scheduled",
        &expected[..16]
    ))
}

/// Verify `staged` matches `expected_sha256`, move `current` to `<current>.bak`, and move `staged` to `current`.
/// Returns the backup path. If moving `staged` into place fails, restores `backup` -> `current`.
pub fn atomic_swap_binary(
    current: &Path,
    staged: &Path,
    expected_sha256: &str,
) -> Result<PathBuf> {
    let expected = normalize_sha256(expected_sha256)?;
    let staged_bytes = fs::read(staged)
        .with_context(|| format!("failed to read staged binary {}", staged.display()))?;
    let actual = sha256_hex(&staged_bytes);
    if !constant_time_eq(actual.as_bytes(), expected.as_bytes()) {
        bail!(
            "SHA-256 verification failed: expected {}, got {}",
            expected,
            actual
        );
    }

    let backup = PathBuf::from(format!("{}.bak", current.display()));
    if backup.exists() {
        let _ = fs::remove_file(&backup);
    }

    // On Windows, renaming a running executable is allowed!
    fs::rename(current, &backup).with_context(|| {
        format!(
            "failed to move current binary {} to backup {}",
            current.display(),
            backup.display()
        )
    })?;

    if let Err(e) = fs::rename(staged, current) {
        warn!(error = %e, "failed to move staged binary into place; rolling back");
        let _ = fs::rename(&backup, current);
        return Err(e).context("failed to move staged binary into place (rolled back)");
    }

    Ok(backup)
}

/// Restore `<current>.bak` back to `current` (rollback helper).
pub fn rollback_binary(current: &Path, backup: &Path) -> Result<()> {
    if !backup.exists() {
        bail!("backup binary {} does not exist", backup.display());
    }
    if current.exists() {
        let failed = PathBuf::from(format!("{}.failed", current.display()));
        let _ = fs::remove_file(&failed);
        let _ = fs::rename(current, &failed);
    }
    fs::rename(backup, current)?;
    Ok(())
}

#[cfg(windows)]
fn schedule_service_restart_with_rollback(current_exe: &Path, backup_exe: &Path) {
    let cur = current_exe.display().to_string().replace('\'', "''");
    let bak = backup_exe.display().to_string().replace('\'', "''");
    let helper = format!(
        r#"
Start-Sleep -Seconds 2
$svc = Get-Service -Name 'HomesteadAgent' -ErrorAction SilentlyContinue
if ($null -eq $svc) {{ exit 0 }}
try {{
    Restart-Service -Name 'HomesteadAgent' -Force -ErrorAction Stop
    Start-Sleep -Seconds 5
    $svc = Get-Service -Name 'HomesteadAgent' -ErrorAction SilentlyContinue
    if ($svc.Status -ne 'Running') {{ throw 'Service not running after update' }}
}} catch {{
    Stop-Service -Name 'HomesteadAgent' -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    if (Test-Path '{bak}') {{
        Move-Item -Path '{cur}' -Destination '{cur}.failed' -Force -ErrorAction SilentlyContinue
        Move-Item -Path '{bak}' -Destination '{cur}' -Force -ErrorAction SilentlyContinue
    }}
    Start-Service -Name 'HomesteadAgent' -ErrorAction SilentlyContinue
}}
"#
    );
    if let Err(e) = spawn_detached_powershell(&helper) {
        warn!(error = %e, "could not start the service restart helper");
    }
}

/// Format the identify banner text displayed on the target PC.
pub fn build_identify_banner(
    hostname: &str,
    label: Option<&str>,
    message: Option<&str>,
) -> String {
    let header = match label.map(str::trim).filter(|s| !s.is_empty()) {
        Some(lbl) => format!("HOMESTEAD IDENTIFY: {hostname} ({lbl})"),
        None => format!("HOMESTEAD IDENTIFY: {hostname}"),
    };
    match message.map(str::trim).filter(|s| !s.is_empty()) {
        Some(msg) => format!("{header}\n\n{msg}"),
        None => header,
    }
}

/// Build a non-blocking PowerShell script that triggers a harmless on-screen Windows notification/dialog.
pub fn build_identify_script(banner: &str, duration_secs: u64) -> String {
    let secs = duration_secs.clamp(3, 120);
    // Join lines with PowerShell's double-quoted newline (`n) while keeping each line single-quoted (literal & injection-safe)
    let ps_text_expr = banner
        .split('\n')
        .map(|line| format!("'{}'", line.replace('\'', "''")))
        .collect::<Vec<_>>()
        .join(" + \"`n\" + ");
    let single_line = banner.replace('\n', " - ").replace('\'', "''");
    format!(
        r#"
$ErrorActionPreference = 'SilentlyContinue'
$text = {ps_text_expr}
$msgLine = '{single_line}'
$msgExe = Get-Command msg.exe -ErrorAction SilentlyContinue
if ($msgExe) {{
    Start-Process -FilePath $msgExe.Source -ArgumentList @('*', "/TIME:{secs}", $msgLine) -WindowStyle Hidden
}}
try {{
    $wshell = New-Object -ComObject WScript.Shell
    $null = $wshell.Popup($text, {secs}, 'Homestead Identify', 64)
}} catch {{}}
"#
    )
}

fn run_identify(
    hostname: &str,
    label: Option<&str>,
    message: Option<&str>,
    duration_secs: u64,
) -> Result<String> {
    let banner = build_identify_banner(hostname, label, message);
    let script = build_identify_script(&banner, duration_secs);

    #[cfg(windows)]
    {
        spawn_detached_powershell(&script)?;
        Ok(format!(
            "Identify notification displayed ({duration_secs}s): {}",
            banner.replace('\n', " | ")
        ))
    }
    #[cfg(not(windows))]
    {
        let _ = script;
        Ok(format!(
            "Identify notification simulated ({duration_secs}s): {}",
            banner.replace('\n', " | ")
        ))
    }
}

/// Build the validated PowerShell script to stage a Windows hostname rename.
pub fn build_rename_script(new_hostname: &str) -> Result<String> {
    validate_windows_hostname(new_hostname)
        .map_err(|e| anyhow::anyhow!("invalid target hostname '{new_hostname}': {e}"))?;
    let safe = new_hostname.replace('\'', "''");
    Ok(format!(
        r#"
$target = '{safe}'
if ($env:COMPUTERNAME -ieq $target) {{
    Write-Output "Hostname is already '$env:COMPUTERNAME'; no rename needed."
    exit 0
}}
Rename-Computer -NewName $target -Force -ErrorAction Stop
Write-Output "Staged hostname rename from '$env:COMPUTERNAME' to '$target' (reboot required)."
"#
    ))
}

/// Build the detached PowerShell idle-watcher script for `RebootPolicy::WhenIdle`.
/// Checks Win32 `GetLastInputInfo` (>= 15 minutes idle) or no active logged-in user before rebooting.
pub fn build_when_idle_reboot_script(new_hostname: &str, idle_threshold_secs: u64) -> Result<String> {
    validate_windows_hostname(new_hostname)
        .map_err(|e| anyhow::anyhow!("invalid target hostname '{new_hostname}': {e}"))?;
    let safe = new_hostname.replace('\'', "''");
    let threshold_ms = idle_threshold_secs.max(60) * 1000;
    Ok(format!(
        r#"
$ErrorActionPreference = 'SilentlyContinue'
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class HomesteadIdleCheck {{
    [StructLayout(LayoutKind.Sequential)]
    public struct LASTINPUTINFO {{
        public uint cbSize;
        public uint dwTime;
    }}
    [DllImport("user32.dll")]
    public static extern bool GetLastInputInfo(ref LASTINPUTINFO plii);
    public static uint GetIdleMilliseconds() {{
        LASTINPUTINFO lii = new LASTINPUTINFO();
        lii.cbSize = (uint)Marshal.SizeOf(typeof(LASTINPUTINFO));
        if (!GetLastInputInfo(ref lii)) {{ return 0; }}
        return unchecked((uint)Environment.TickCount - lii.dwTime);
    }}
}}
"@
$target = '{safe}'
$deadline = (Get-Date).AddHours(24)
$noUserStreak = 0
while ((Get-Date) -lt $deadline) {{
    Start-Sleep -Seconds 30
    if ($env:COMPUTERNAME -ieq $target) {{ exit 0 }}
    $user = (Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue).UserName
    if ([string]::IsNullOrWhiteSpace($user)) {{
        $noUserStreak++
        if ($noUserStreak -ge 2) {{
            & shutdown.exe /r /t 30 /c "Homestead: idle reboot to apply hostname $target"
            exit 0
        }}
    }} else {{
        $noUserStreak = 0
        $idleMs = [HomesteadIdleCheck]::GetIdleMilliseconds()
        if ($idleMs -ge {threshold_ms}) {{
            & shutdown.exe /r /t 30 /c "Homestead: idle reboot to apply hostname $target"
            exit 0
        }}
    }}
}}
"#
    ))
}

/// Build `shutdown.exe` command arguments for a Windows reboot.
pub fn build_reboot_args(delay_secs: u64, force: bool, reason: Option<&str>) -> Vec<String> {
    let clamped = delay_secs.min(86_400);
    let mut args = vec!["/r".to_string(), "/t".to_string(), clamped.to_string()];
    if force {
        args.push("/f".to_string());
    }
    if let Some(r) = reason.map(str::trim).filter(|s| !s.is_empty()) {
        // Keep comment concise and strip newlines/control chars for shutdown.exe
        let clean: String = r
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(200)
            .collect();
        args.push("/c".to_string());
        args.push(clean);
    }
    args
}

async fn run_rename_host(
    job_id: &str,
    new_hostname: &str,
    reboot_policy: RebootPolicy,
    out_tx: &mpsc::UnboundedSender<AgentMessage>,
) -> Result<(String, String)> {
    let rename_script = build_rename_script(new_hostname)?;
    let (exit_code, mut stdout, stderr) =
        run_powershell_script(job_id, &rename_script, Duration::from_secs(60), out_tx).await?;
    if exit_code != 0 {
        bail!(
            "Rename-Computer failed with exit code {exit_code}: {}",
            stderr.trim()
        );
    }

    match reboot_policy {
        RebootPolicy::Manual => {
            stdout.push_str("Reboot policy: manual (no automatic reboot scheduled).\n");
        }
        RebootPolicy::WhenIdle => {
            let idle_script = build_when_idle_reboot_script(new_hostname, 900)?;
            // Not started on purpose: GetLastInputInfo from the SYSTEM service always reports
            // "idle", so this watcher would restart a PC that someone is using.
            let _ = idle_script;
            stdout.push_str(
                "Reboot policy: when-idle is turned off (its idle check is unreliable). No reboot scheduled; restart the PC by hand.\n",
            );
        }
        RebootPolicy::Now => {
            let reason = format!("Homestead: rebooting to apply hostname {new_hostname}");
            let msg = run_reboot(15, false, Some(&reason))?;
            stdout.push_str(&format!("Reboot policy: now ({msg}).\n"));
        }
    }

    Ok((stdout, stderr))
}

fn run_reboot(delay_secs: u64, force: bool, reason: Option<&str>) -> Result<String> {
    let args = build_reboot_args(delay_secs, force, reason);
    #[cfg(windows)]
    {
        let out = std::process::Command::new("shutdown.exe")
            .args(&args)
            .output()
            .context("failed to execute shutdown.exe")?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            let out_s = String::from_utf8_lossy(&out.stdout);
            bail!(
                "shutdown.exe exited with {:?}: {} {}",
                out.status.code(),
                out_s.trim(),
                err.trim()
            );
        }
        Ok(format!(
            "Scheduled Windows reboot: shutdown.exe {}",
            args.join(" ")
        ))
    }
    #[cfg(not(windows))]
    {
        Ok(format!(
            "Reboot command prepared (non-Windows): shutdown {}",
            args.join(" ")
        ))
    }
}

/// `CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP`. Do not use `DETACHED_PROCESS` (0x8) here:
/// without a console, powershell.exe exits with code 0 and never runs the script.
#[cfg(windows)]
const BACKGROUND_POWERSHELL_FLAGS: u32 = 0x0800_0000 | 0x0000_0200;

#[cfg(windows)]
fn spawn_detached_powershell(script: &str) -> Result<()> {
    use std::os::windows::process::CommandExt;

    std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            &encode_powershell_command(script),
        ])
        .creation_flags(BACKGROUND_POWERSHELL_FLAGS)
        .spawn()
        .context("failed to spawn detached powershell.exe")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Windows Update (built-in Microsoft.Update.Session COM API)
// ---------------------------------------------------------------------------

/// Build a self-contained PowerShell script using the built-in Windows Update COM API
/// (`Microsoft.Update.Session`) with zero external module dependencies.
pub fn build_windows_update_script(action: WindowsUpdateAction) -> String {
    match action {
        WindowsUpdateAction::Check => r#"
$ErrorActionPreference = 'Stop'
try {
    Write-Output "Scanning Windows Update for pending software updates..."
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $result = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0")
    $updates = $result.Updates
    $count = $updates.Count
    Write-Output "Pending Windows Updates: $count"
    for ($i = 0; $i -lt $count; $i++) {
        $u = $updates.Item($i)
        $kbs = @()
        foreach ($kb in $u.KBArticleIDs) { $kbs += "KB$kb" }
        $kbText = if ($kbs.Count -gt 0) { " [" + ($kbs -join ', ') + "]" } else { "" }
        $sizeMb = [math]::Round(($u.MaxDownloadSize / 1MB), 1)
        $dl = if ($u.IsDownloaded) { "downloaded" } else { "not-downloaded" }
        $rb = if ($u.RebootRequired) { "reboot-required" } else { "no-reboot" }
        Write-Output ("  [{0}/{1}] {2}{3} - {4} MB ({5}, {6})" -f ($i + 1), $count, $u.Title, $kbText, $sizeMb, $dl, $rb)
    }
    $sysInfo = New-Object -ComObject Microsoft.Update.SystemInfo
    $rebootFlag = if ($sysInfo.RebootRequired) { "true" } else { "false" }
    Write-Output "HOMESTEAD_REBOOT_REQUIRED=$rebootFlag"
} catch {
    [Console]::Error.WriteLine("Windows Update check failed: $($_.Exception.Message)")
    exit 1
}
"#
        .trim_start()
        .to_string(),
        WindowsUpdateAction::Install => r#"
$ErrorActionPreference = 'Stop'
function Format-WuResultCode([int]$code) {
    switch ($code) {
        0 { "NotStarted (0)" }
        1 { "InProgress (1)" }
        2 { "Succeeded (2)" }
        3 { "SucceededWithErrors (3)" }
        4 { "Failed (4)" }
        5 { "Aborted (5)" }
        default { "Unknown ($code)" }
    }
}
try {
    Write-Output "Searching for pending Windows Updates..."
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $searchResult = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0")
    $updates = $searchResult.Updates
    $count = $updates.Count
    Write-Output "Found $count pending update(s)."
    if ($count -eq 0) {
        $sysInfo = New-Object -ComObject Microsoft.Update.SystemInfo
        $rebootFlag = if ($sysInfo.RebootRequired) { "true" } else { "false" }
        Write-Output "No updates to install."
        Write-Output "HOMESTEAD_REBOOT_REQUIRED=$rebootFlag"
        exit 0
    }

    $toDownload = New-Object -ComObject Microsoft.Update.UpdateColl
    $toInstall = New-Object -ComObject Microsoft.Update.UpdateColl

    for ($i = 0; $i -lt $count; $i++) {
        $u = $updates.Item($i)
        $kbs = @()
        foreach ($kb in $u.KBArticleIDs) { $kbs += "KB$kb" }
        $kbText = if ($kbs.Count -gt 0) { " [" + ($kbs -join ', ') + "]" } else { "" }
        $sizeMb = [math]::Round(($u.MaxDownloadSize / 1MB), 1)
        Write-Output ("  [{0}/{1}] {2}{3} ({4} MB)" -f ($i + 1), $count, $u.Title, $kbText, $sizeMb)
        if (-not $u.EulaAccepted) {
            Write-Output "    Accepting EULA for: $($u.Title)"
            $u.AcceptEula()
        }
        if (-not $u.IsDownloaded) {
            $null = $toDownload.Add($u)
        }
        $null = $toInstall.Add($u)
    }

    if ($toDownload.Count -gt 0) {
        Write-Output "Downloading $($toDownload.Count) update(s)..."
        $downloader = $session.CreateUpdateDownloader()
        $downloader.Updates = $toDownload
        $dlResult = $downloader.Download()
        Write-Output ("Download completed: ResultCode={0}" -f (Format-WuResultCode $dlResult.ResultCode))
        if ($dlResult.ResultCode -eq 4 -or $dlResult.ResultCode -eq 5) {
            [Console]::Error.WriteLine("Windows Update download failed with ResultCode $($dlResult.ResultCode)")
            exit 1
        }
    } else {
        Write-Output "All updates are already downloaded."
    }

    Write-Output "Installing $($toInstall.Count) update(s)..."
    $installer = $session.CreateUpdateInstaller()
    $installer.Updates = $toInstall
    $installResult = $installer.Install()
    Write-Output ("Install completed: ResultCode={0}" -f (Format-WuResultCode $installResult.ResultCode))

    for ($i = 0; $i -lt $toInstall.Count; $i++) {
        $u = $toInstall.Item($i)
        $ur = $installResult.GetUpdateResult($i)
        Write-Output ("  Result [{0}/{1}] {2}: {3} (RebootRequired={4})" -f ($i + 1), $toInstall.Count, $u.Title, (Format-WuResultCode $ur.ResultCode), $ur.RebootRequired)
    }

    $sysInfo = New-Object -ComObject Microsoft.Update.SystemInfo
    $rebootNeeded = $installResult.RebootRequired -or $sysInfo.RebootRequired
    $rebootFlag = if ($rebootNeeded) { "true" } else { "false" }
    Write-Output "HOMESTEAD_REBOOT_REQUIRED=$rebootFlag"

    if ($installResult.ResultCode -eq 4 -or $installResult.ResultCode -eq 5) {
        [Console]::Error.WriteLine("Windows Update install failed with ResultCode $($installResult.ResultCode)")
        exit 1
    }
} catch {
    [Console]::Error.WriteLine("Windows Update install failed: $($_.Exception.Message)")
    exit 1
}
"#
        .trim_start()
        .to_string(),
    }
}

/// Parse the `HOMESTEAD_REBOOT_REQUIRED=true` marker emitted by Windows Update scripts.
pub fn detect_reboot_required_marker(stdout: &str) -> bool {
    stdout
        .lines()
        .any(|line| line.trim().eq_ignore_ascii_case("HOMESTEAD_REBOOT_REQUIRED=true"))
}

/// Build a generic detached PowerShell idle-reboot watcher script (not tied to a hostname rename).
/// Reboots after `idle_threshold_secs` of user inactivity or 2 consecutive checks with no logged-in user.
pub fn build_when_idle_reboot_script_generic(idle_threshold_secs: u64, reason: &str) -> String {
    let threshold_ms = idle_threshold_secs.max(60) * 1000;
    let clean_reason: String = reason
        .trim()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(200)
        .collect();
    let safe_reason = if clean_reason.is_empty() {
        "Homestead: idle reboot".to_string()
    } else {
        clean_reason.replace('\'', "''")
    };
    format!(
        r#"
$ErrorActionPreference = 'SilentlyContinue'
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class HomesteadIdleCheck {{
    [StructLayout(LayoutKind.Sequential)]
    public struct LASTINPUTINFO {{
        public uint cbSize;
        public uint dwTime;
    }}
    [DllImport("user32.dll")]
    public static extern bool GetLastInputInfo(ref LASTINPUTINFO plii);
    public static uint GetIdleMilliseconds() {{
        LASTINPUTINFO lii = new LASTINPUTINFO();
        lii.cbSize = (uint)Marshal.SizeOf(typeof(LASTINPUTINFO));
        if (!GetLastInputInfo(ref lii)) {{ return 0; }}
        return unchecked((uint)Environment.TickCount - lii.dwTime);
    }}
}}
"@
$reason = '{safe_reason}'
$deadline = (Get-Date).AddHours(24)
$noUserStreak = 0
while ((Get-Date) -lt $deadline) {{
    Start-Sleep -Seconds 30
    $user = (Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue).UserName
    if ([string]::IsNullOrWhiteSpace($user)) {{
        $noUserStreak++
        if ($noUserStreak -ge 2) {{
            & shutdown.exe /r /t 30 /c $reason
            exit 0
        }}
    }} else {{
        $noUserStreak = 0
        $idleMs = [HomesteadIdleCheck]::GetIdleMilliseconds()
        if ($idleMs -ge {threshold_ms}) {{
            & shutdown.exe /r /t 30 /c $reason
            exit 0
        }}
    }}
}}
"#
    )
}

async fn run_windows_update(
    job_id: &str,
    action: WindowsUpdateAction,
    reboot_policy: RebootPolicy,
    out_tx: &mpsc::UnboundedSender<AgentMessage>,
) -> Result<(i32, String, String)> {
    let script = build_windows_update_script(action);
    let timeout = match action {
        WindowsUpdateAction::Check => Duration::from_secs(300),
        WindowsUpdateAction::Install => Duration::from_secs(3600),
    };

    let (exit_code, mut stdout, stderr) =
        run_powershell_script(job_id, &script, timeout, out_tx).await?;

    if action == WindowsUpdateAction::Install && exit_code == 0 {
        let marker_reboot = detect_reboot_required_marker(&stdout);
        let hb_pending = match tokio::task::spawn_blocking(profile::collect_heartbeat).await {
            Ok(hb) => {
                let pending = hb.pending_reboot;
                let _ = out_tx.send(AgentMessage::Heartbeat(hb));
                pending
            }
            Err(_) => profile::check_pending_reboot(),
        };

        let reboot_required = marker_reboot || hb_pending;
        if reboot_required {
            let note = match reboot_policy {
                RebootPolicy::Manual => {
                    "Reboot required after Windows Updates (policy: manual; no automatic reboot scheduled).\n"
                        .to_string()
                }
                RebootPolicy::WhenIdle => {
                    let idle_script = build_when_idle_reboot_script_generic(
                        900,
                        "Homestead: idle reboot after Windows Updates",
                    );
                    // Not started on purpose: GetLastInputInfo from the SYSTEM service always reports
                    // "idle", so this watcher would restart a PC that someone is using.
                    let _ = idle_script;
                    "Reboot required after Windows Updates (policy: when-idle is turned off because its idle check is unreliable; no reboot scheduled, restart the PC by hand).\n"
                        .to_string()
                }
                RebootPolicy::Now => {
                    let msg = run_reboot(
                        30,
                        false,
                        Some("Homestead: rebooting after Windows Updates"),
                    )?;
                    format!("Reboot required after Windows Updates (policy: now; {msg}).\n")
                }
            };
            emit_output(out_tx, job_id, OutputStream::Stdout, note.clone());
            stdout.push_str(&note);
        }
    }

    Ok((exit_code, stdout, stderr))
}

// ---------------------------------------------------------------------------
// Winget Package Management
// ---------------------------------------------------------------------------

/// Validate a winget package identifier (`[A-Za-z0-9._+-]`, non-empty, max 128 chars,
/// no leading hyphen or shell metacharacters).
pub fn validate_winget_package_id(id: &str) -> Result<()> {
    if id.is_empty() {
        bail!("winget package_id must not be empty");
    }
    if id.len() > 128 {
        bail!("winget package_id exceeds maximum length of 128 characters");
    }
    if id.starts_with('-') {
        bail!("winget package_id must not start with '-'");
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
    {
        bail!(
            "winget package_id '{id}' contains disallowed characters (allowed: [A-Za-z0-9._+-])"
        );
    }
    Ok(())
}

/// Build a PowerShell script that resolves `winget.exe` (including under `NT AUTHORITY\SYSTEM`)
/// and runs the requested `WingetAction`.
pub fn build_winget_script(action: WingetAction, package_id: Option<&str>) -> Result<String> {
    let args_ps = match action {
        WingetAction::ListUpgrades => {
            "@('upgrade', '--accept-source-agreements', '--disable-interactivity')".to_string()
        }
        WingetAction::UpgradeAll => {
            "@('upgrade', '--all', '--silent', '--accept-package-agreements', '--accept-source-agreements', '--disable-interactivity')"
                .to_string()
        }
        WingetAction::Upgrade => {
            let pkg = package_id
                .context("package_id is required for winget upgrade action")?;
            validate_winget_package_id(pkg)?;
            format!(
                "@('upgrade', '--id', '{pkg}', '--exact', '--silent', '--accept-package-agreements', '--accept-source-agreements', '--disable-interactivity')"
            )
        }
        WingetAction::Install => {
            let pkg = package_id
                .context("package_id is required for winget install action")?;
            validate_winget_package_id(pkg)?;
            format!(
                "@('install', '--id', '{pkg}', '--exact', '--silent', '--accept-package-agreements', '--accept-source-agreements', '--disable-interactivity')"
            )
        }
    };

    Ok(format!(
        r#"
$ErrorActionPreference = 'Continue'
try {{ [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 }} catch {{}}

function Resolve-WingetPath {{
    $cmd = Get-Command winget.exe -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source -and (Test-Path $cmd.Source)) {{
        return $cmd.Source
    }}
    $patterns = @(
        "$env:ProgramFiles\WindowsApps\Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe\winget.exe",
        "$env:ProgramFiles\WindowsApps\Microsoft.DesktopAppInstaller_*\winget.exe"
    )
    foreach ($pattern in $patterns) {{
        $candidates = @(Get-ChildItem -Path $pattern -ErrorAction SilentlyContinue)
        if ($candidates.Count -gt 0) {{
            $best = $candidates | Sort-Object -Descending -Property @{{
                Expression = {{
                    if ($_.Directory.Name -match 'Microsoft\.DesktopAppInstaller_([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)_') {{
                        [version]$Matches[1]
                    }} else {{
                        [version]'0.0.0.0'
                    }}
                }}
            }}, FullName | Select-Object -First 1
            if ($best) {{ return $best.FullName }}
        }}
    }}
    $localApp = "$env:LOCALAPPDATA\Microsoft\WindowsApps\winget.exe"
    if ($env:LOCALAPPDATA -and (Test-Path $localApp)) {{
        return $localApp
    }}
    return $null
}}

$winget = Resolve-WingetPath
if (-not $winget) {{
    [Console]::Error.WriteLine("winget.exe was not found (searched PATH, ProgramFiles\WindowsApps, and LOCALAPPDATA\Microsoft\WindowsApps).")
    exit 1
}}

Write-Output "Using winget: $winget"
$wingetArgs = {args_ps}
& $winget @wingetArgs
$code = $LASTEXITCODE
if ($code -eq -1978335189) {{
    Write-Output "No applicable update found (winget exit code -1978335189 / 0x8A15002B)."
    exit 0
}}
exit $code
"#
    ))
}

async fn run_winget(
    job_id: &str,
    action: WingetAction,
    package_id: Option<&str>,
    out_tx: &mpsc::UnboundedSender<AgentMessage>,
) -> Result<(i32, String, String)> {
    let script = build_winget_script(action, package_id)?;
    let timeout = match action {
        WingetAction::ListUpgrades => Duration::from_secs(120),
        WingetAction::UpgradeAll => Duration::from_secs(1800),
        WingetAction::Upgrade | WingetAction::Install => Duration::from_secs(600),
    };
    run_powershell_script(job_id, &script, timeout, out_tx).await
}

// ---------------------------------------------------------------------------
// File Transfer (FilePush / FilePull over pinned TLS)
// ---------------------------------------------------------------------------

/// Join the connected server base URL with a server-provided transfer path.
pub fn build_transfer_url(server_base_url: &str, transfer_path: &str) -> Result<String> {
    let base = server_base_url.trim().trim_end_matches('/');
    let path = transfer_path.trim();
    if base.is_empty() {
        bail!("server_base_url must not be empty");
    }
    if path.is_empty() {
        bail!("transfer_path must not be empty");
    }
    if path.starts_with('/') {
        Ok(format!("{base}{path}"))
    } else {
        Ok(format!("{base}/{path}"))
    }
}

/// Ensure the parent directory for `dest_path` exists and build a sibling temporary file path.
pub fn prepare_push_temp_path(dest_path: &Path, transfer_id: &str) -> Result<PathBuf> {
    let file_name = dest_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .context("remote_path must point to a file with a valid file name")?;
    let parent = match dest_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => std::env::current_dir().context("cannot resolve current directory")?,
    };
    fs::create_dir_all(&parent).with_context(|| {
        format!(
            "failed to create destination parent directory {}",
            parent.display()
        )
    })?;
    let safe_id: String = transfer_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(32)
        .collect();
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    Ok(parent.join(format!(".{file_name}.{safe_id}.{suffix}.homestead.tmp")))
}

/// Verify that `actual_sha256` matches `expected_sha256` in constant time, and atomically
/// replace `dest_path` with `tmp_path`. On mismatch or failure, cleans up `tmp_path`.
pub fn finalize_verified_temp_file(
    tmp_path: &Path,
    dest_path: &Path,
    actual_sha256: &str,
    expected_sha256: &str,
) -> Result<()> {
    let expected = normalize_sha256(expected_sha256)?;
    let actual = normalize_sha256(actual_sha256)?;
    if !constant_time_eq(actual.as_bytes(), expected.as_bytes()) {
        let _ = fs::remove_file(tmp_path);
        bail!("file push SHA-256 mismatch: expected {expected}, got {actual}");
    }

    if dest_path.is_dir() {
        let _ = fs::remove_file(tmp_path);
        bail!(
            "destination path '{}' is an existing directory",
            dest_path.display()
        );
    }

    if let Err(first_err) = fs::rename(tmp_path, dest_path) {
        if dest_path.exists() {
            // Safe Windows overwrite fallback: move existing file aside, rename temp into place, then remove backup.
            let backup = PathBuf::from(format!(
                "{}.{}.homestead.bak",
                dest_path.display(),
                uuid::Uuid::new_v4().simple()
            ));
            fs::rename(dest_path, &backup).with_context(|| {
                let _ = fs::remove_file(tmp_path);
                format!(
                    "failed to replace existing destination {} (initial rename error: {first_err})",
                    dest_path.display()
                )
            })?;
            if let Err(rename_err) = fs::rename(tmp_path, dest_path) {
                let _ = fs::rename(&backup, dest_path);
                let _ = fs::remove_file(tmp_path);
                return Err(rename_err).with_context(|| {
                    format!(
                        "failed to move verified file into {} (rolled back)",
                        dest_path.display()
                    )
                });
            }
            let _ = fs::remove_file(&backup);
        } else {
            let _ = fs::remove_file(tmp_path);
            return Err(first_err).with_context(|| {
                format!(
                    "failed to move verified file into {}",
                    dest_path.display()
                )
            });
        }
    }

    Ok(())
}

/// Validate a local file for `FilePull` (exists, regular file, <= `max_bytes`) and compute its SHA-256
/// using streaming buffered reads.
pub fn validate_and_hash_local_file(path: &Path, max_bytes: u64) -> Result<(u64, String)> {
    let meta = fs::metadata(path)
        .with_context(|| format!("file '{}' does not exist or is inaccessible", path.display()))?;
    if !meta.is_file() {
        bail!("path '{}' is not a regular file", path.display());
    }
    if meta.len() > max_bytes {
        bail!(
            "file '{}' is {} bytes, exceeding maximum allowed pull size of {} bytes",
            path.display(),
            meta.len(),
            max_bytes
        );
    }

    let mut file = fs::File::open(path)
        .with_context(|| format!("failed to open '{}' for reading", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("failed reading '{}'", path.display()))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > max_bytes {
            bail!(
                "file '{}' grew past maximum allowed pull size of {} bytes",
                path.display(),
                max_bytes
            );
        }
        hasher.update(&buf[..n]);
    }
    Ok((total, hex::encode(hasher.finalize())))
}

#[allow(clippy::too_many_arguments)]
async fn run_file_push(
    job_id: &str,
    server_base_url: &str,
    tls_cert_sha256: Option<&str>,
    transfer_id: &str,
    transfer_path: &str,
    transfer_token: &str,
    remote_path: &str,
    expected_sha256: &str,
    size_bytes: u64,
    out_tx: &mpsc::UnboundedSender<AgentMessage>,
) -> Result<String> {
    let dest_trimmed = remote_path.trim();
    if dest_trimmed.is_empty() {
        bail!("remote_path must not be empty");
    }
    let expected = normalize_sha256(expected_sha256)?;
    let url = build_transfer_url(server_base_url, transfer_path)?;

    let tls_cfg = build_client_tls_config(tls_cert_sha256)?;
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(tls_cfg)
        .timeout(Duration::from_secs(600))
        .build()?;

    info!(
        %job_id,
        %transfer_id,
        remote_path = %dest_trimmed,
        size_bytes,
        "starting file push download"
    );
    emit_output(
        out_tx,
        job_id,
        OutputStream::Stdout,
        format!("Downloading {size_bytes} bytes to {dest_trimmed}...\n"),
    );

    let mut resp = client
        .get(&url)
        .header("X-Transfer-Token", transfer_token)
        .send()
        .await
        .with_context(|| format!("GET {url} failed"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        bail!("file push download failed with HTTP {status}: {body}");
    }

    let dest_path = PathBuf::from(dest_trimmed);
    let tmp_path = prepare_push_temp_path(&dest_path, transfer_id)?;

    let stream_res: Result<(u64, String)> = async {
        let mut file = tokio::fs::File::create(&tmp_path).await.with_context(|| {
            format!("failed to create temp file {}", tmp_path.display())
        })?;
        let mut hasher = Sha256::new();
        let mut written = 0u64;
        let mut last_report_bytes = 0u64;
        let mut last_report_time = Instant::now();

        while let Some(chunk) = resp.chunk().await.context("error reading download stream")? {
            file.write_all(&chunk)
                .await
                .with_context(|| format!("failed writing to {}", tmp_path.display()))?;
            hasher.update(&chunk);
            written += chunk.len() as u64;

            if written.saturating_sub(last_report_bytes) >= 4 * 1024 * 1024
                || last_report_time.elapsed() >= Duration::from_secs(2)
            {
                let pct = if size_bytes > 0 {
                    format!(" ({}%)", ((written.min(size_bytes) * 100) / size_bytes))
                } else {
                    String::new()
                };
                emit_output(
                    out_tx,
                    job_id,
                    OutputStream::Stdout,
                    format!("Downloaded {written} bytes{pct}...\n"),
                );
                last_report_bytes = written;
                last_report_time = Instant::now();
            }
        }

        file.flush().await.context("failed flushing temp file")?;
        drop(file);
        Ok((written, hex::encode(hasher.finalize())))
    }
    .await;

    let (written, actual_sha) = match stream_res {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
    };

    finalize_verified_temp_file(&tmp_path, &dest_path, &actual_sha, &expected)?;

    let summary = format!("Pushed {written} bytes to {dest_trimmed} (sha256: {actual_sha})");
    emit_output(out_tx, job_id, OutputStream::Stdout, format!("{summary}\n"));
    Ok(summary)
}

#[allow(clippy::too_many_arguments)]
async fn run_file_pull(
    job_id: &str,
    server_base_url: &str,
    tls_cert_sha256: Option<&str>,
    transfer_id: &str,
    transfer_path: &str,
    transfer_token: &str,
    remote_path: &str,
    out_tx: &mpsc::UnboundedSender<AgentMessage>,
) -> Result<String> {
    let src_trimmed = remote_path.trim();
    if src_trimmed.is_empty() {
        bail!("remote_path must not be empty");
    }
    let url = build_transfer_url(server_base_url, transfer_path)?;

    let path_for_hash = PathBuf::from(src_trimmed);
    let (size, sha256) = tokio::task::spawn_blocking(move || {
        validate_and_hash_local_file(&path_for_hash, MAX_FILE_PULL_BYTES)
    })
    .await
    .context("file hash task failed")??;

    info!(
        %job_id,
        %transfer_id,
        remote_path = %src_trimmed,
        size_bytes = size,
        %sha256,
        "starting file pull upload"
    );
    emit_output(
        out_tx,
        job_id,
        OutputStream::Stdout,
        format!("Uploading {size} bytes from {src_trimmed} (sha256: {sha256})...\n"),
    );

    let tls_cfg = build_client_tls_config(tls_cert_sha256)?;
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(tls_cfg)
        .timeout(Duration::from_secs(600))
        .build()?;

    let file = tokio::fs::File::open(src_trimmed)
        .await
        .with_context(|| format!("failed to open '{src_trimmed}' for upload"))?;
    let tx_progress = out_tx.clone();
    let job_id_progress = job_id.to_string();
    let body_stream = stream::try_unfold(
        (file, 0u64, 0u64, Instant::now()),
        move |(mut f, mut sent, mut last_bytes, mut last_time)| {
            let tx = tx_progress.clone();
            let jid = job_id_progress.clone();
            async move {
                let mut buf = vec![0u8; 64 * 1024];
                let n = f.read(&mut buf).await?;
                if n == 0 {
                    return Ok::<_, std::io::Error>(None);
                }
                buf.truncate(n);
                sent += n as u64;
                if sent.saturating_sub(last_bytes) >= 4 * 1024 * 1024
                    || last_time.elapsed() >= Duration::from_secs(2)
                {
                    let pct = if size > 0 {
                        format!(" ({}%)", ((sent.min(size) * 100) / size))
                    } else {
                        String::new()
                    };
                    emit_output(
                        &tx,
                        &jid,
                        OutputStream::Stdout,
                        format!("Uploaded {sent} bytes{pct}...\n"),
                    );
                    last_bytes = sent;
                    last_time = Instant::now();
                }
                Ok(Some((buf, (f, sent, last_bytes, last_time))))
            }
        },
    );

    let resp = client
        .put(&url)
        .header("X-Transfer-Token", transfer_token)
        .header("X-Homestead-SHA256", &sha256)
        .header("Content-Type", "application/octet-stream")
        .header("Content-Length", size)
        .body(reqwest::Body::wrap_stream(body_stream))
        .send()
        .await
        .with_context(|| format!("PUT {url} failed"))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        bail!("file pull upload failed with HTTP {status}: {body}");
    }

    let summary = format!("Pulled {size} bytes from {src_trimmed} (sha256: {sha256})");
    emit_output(out_tx, job_id, OutputStream::Stdout, format!("{summary}\n"));
    Ok(summary)
}

// ---------------------------------------------------------------------------
// Power Actions (Shutdown / Sleep)
// ---------------------------------------------------------------------------

/// Build `shutdown.exe` command arguments for a Windows shutdown.
pub fn build_shutdown_args(delay_secs: u64, force: bool, reason: Option<&str>) -> Vec<String> {
    let clamped = delay_secs.min(86_400);
    let mut args = vec!["/s".to_string(), "/t".to_string(), clamped.to_string()];
    if force {
        args.push("/f".to_string());
    }
    if let Some(r) = reason.map(str::trim).filter(|s| !s.is_empty()) {
        let clean: String = r
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(200)
            .collect();
        args.push("/c".to_string());
        args.push(clean);
    }
    args
}

/// Build a detached PowerShell script that waits `delay_secs` (clamped 1..=3600) so the WebSocket
/// reply can flush, then suspends Windows with `powrprof.dll!SetSuspendState`.
///
/// The agent runs as SYSTEM, whose token holds `SeShutdownPrivilege` but leaves it disabled.
/// `SetSuspendState` fails without it, so the script enables it first (privilege 19).
/// There is no `rundll32` fallback: rundll32 cannot pass the numeric arguments and hibernates
/// instead. Failures go to the Application event log (source `HomesteadSleep`).
pub fn build_sleep_script(delay_secs: u64) -> String {
    let secs = delay_secs.clamp(1, 3600);
    format!(
        r#"
Start-Sleep -Seconds {secs}
try {{
    Add-Type -Namespace Homestead -Name Power -ErrorAction Stop -MemberDefinition @'
[DllImport("ntdll.dll")]
public static extern int RtlAdjustPrivilege(int privilege, bool enable, bool currentThread, out bool wasEnabled);
[DllImport("powrprof.dll", SetLastError = true)]
[return: MarshalAs(UnmanagedType.U1)]
public static extern bool SetSuspendState([MarshalAs(UnmanagedType.U1)] bool hibernate, [MarshalAs(UnmanagedType.U1)] bool force, [MarshalAs(UnmanagedType.U1)] bool wakeupEventsDisabled);
'@
    $was = $false
    $status = [Homestead.Power]::RtlAdjustPrivilege(19, $true, $false, [ref]$was)
    if ($status -ne 0) {{ throw "could not enable SeShutdownPrivilege (NTSTATUS $status)" }}
    if (-not [Homestead.Power]::SetSuspendState($false, $false, $false)) {{
        $code = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        throw "SetSuspendState failed (Win32 error $code)"
    }}
}} catch {{
    eventcreate.exe /L APPLICATION /T ERROR /SO HomesteadSleep /ID 1 /D "Homestead sleep failed: $_" | Out-Null
}}
"#
    )
}

fn run_power(
    action: PowerAction,
    delay_secs: u64,
    force: bool,
    reason: Option<&str>,
) -> Result<String> {
    match action {
        PowerAction::Shutdown => {
            let args = build_shutdown_args(delay_secs, force, reason);
            #[cfg(windows)]
            {
                let out = std::process::Command::new("shutdown.exe")
                    .args(&args)
                    .output()
                    .context("failed to execute shutdown.exe")?;
                if !out.status.success() {
                    let err = String::from_utf8_lossy(&out.stderr);
                    let out_s = String::from_utf8_lossy(&out.stdout);
                    bail!(
                        "shutdown.exe exited with {:?}: {} {}",
                        out.status.code(),
                        out_s.trim(),
                        err.trim()
                    );
                }
                Ok(format!(
                    "Scheduled Windows shutdown: shutdown.exe {}",
                    args.join(" ")
                ))
            }
            #[cfg(not(windows))]
            {
                Ok(format!(
                    "Shutdown command prepared (non-Windows): shutdown {}",
                    args.join(" ")
                ))
            }
        }
        PowerAction::Sleep => {
            let effective_delay = delay_secs.max(2).clamp(1, 3600);
            let script = build_sleep_script(effective_delay);
            #[cfg(windows)]
            {
                spawn_detached_powershell(&script)?;
                Ok(format!(
                    "Scheduled Windows sleep in {effective_delay}s"
                ))
            }
            #[cfg(not(windows))]
            {
                let _ = script;
                Ok(format!(
                    "Sleep command prepared (non-Windows) with {effective_delay}s delay"
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_swap_and_rollback_work() {
        let dir = tempfile::tempdir().unwrap();
        let current = dir.path().join("homestead-agent.exe");
        let staged = dir.path().join("homestead-agent.exe.new");

        fs::write(&current, b"old-binary-v1").unwrap();
        fs::write(&staged, b"new-binary-v2").unwrap();

        let bad_hash = sha256_hex(b"wrong");
        assert!(atomic_swap_binary(&current, &staged, &bad_hash).is_err());
        assert_eq!(fs::read(&current).unwrap(), b"old-binary-v1");

        let good_hash = sha256_hex(b"new-binary-v2");
        let backup = atomic_swap_binary(&current, &staged, &good_hash).unwrap();
        assert_eq!(fs::read(&current).unwrap(), b"new-binary-v2");
        assert_eq!(fs::read(&backup).unwrap(), b"old-binary-v1");

        rollback_binary(&current, &backup).unwrap();
        assert_eq!(fs::read(&current).unwrap(), b"old-binary-v1");
    }

    #[test]
    fn identify_banner_and_script_generation() {
        let banner = build_identify_banner("KIDS-PC", Some("Upstairs Desk"), Some("Wave hello!"));
        assert!(banner.contains("HOMESTEAD IDENTIFY: KIDS-PC (Upstairs Desk)"));
        assert!(banner.contains("Wave hello!"));

        let script = build_identify_script(&banner, 20);
        assert!(script.contains("/TIME:20"));
        assert!(script.contains("WScript.Shell"));
        assert!(script.contains("Homestead Identify"));
    }

    #[test]
    fn rename_and_reboot_command_builders_validate_and_construct() {
        assert!(build_rename_script("bad host name").is_err());
        assert!(build_rename_script("this-hostname-is-way-too-long").is_err());
        assert!(build_rename_script("123456").is_err());

        let rename_ps = build_rename_script("KIDS-PC-01").unwrap();
        assert!(rename_ps.contains("Rename-Computer -NewName $target -Force"));
        assert!(rename_ps.contains("KIDS-PC-01"));

        let idle_ps = build_when_idle_reboot_script("KIDS-PC-01", 900).unwrap();
        assert!(idle_ps.contains("GetLastInputInfo"));
        assert!(idle_ps.contains("Win32_ComputerSystem"));
        assert!(idle_ps.contains("shutdown.exe /r /t 30"));
        assert!(idle_ps.contains("900000"));

        let args = build_reboot_args(30, true, Some("Maintenance\nreboot"));
        assert_eq!(
            args,
            vec!["/r", "/t", "30", "/f", "/c", "Maintenance reboot"]
        );

        let args_no_force = build_reboot_args(15, false, None);
        assert_eq!(args_no_force, vec!["/r", "/t", "15"]);
    }

    #[test]
    fn merge_authorized_keys_deduplicates_and_preserves() {
        let dir = tempfile::tempdir().unwrap();
        let auth_file = dir.path().join("ssh").join("administrators_authorized_keys");
        let (total1, added1) = ssh_bootstrap::merge_authorized_keys_file(
            &auth_file,
            &[
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAKey1 alex@mac".into(),
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAKey2 kim@tower".into(),
            ],
        )
        .unwrap();
        assert_eq!((total1, added1), (2, 2));

        let (total2, added2) = ssh_bootstrap::merge_authorized_keys_file(
            &auth_file,
            &[
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAKey1 alex@mac".into(),
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAKey3 alex@gaming".into(),
            ],
        )
        .unwrap();
        assert_eq!((total2, added2), (3, 1));
    }

    #[test]
    #[cfg(windows)]
    fn background_powershell_really_runs_the_script() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("ran.txt");
        spawn_detached_powershell(&format!("Set-Content -Path '{}' -Value ok", marker.display()))
            .unwrap();
        for _ in 0..150 {
            if marker.exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        panic!("background PowerShell never ran the script");
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn run_powershell_executes_and_captures_output() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (code, stdout, stderr) = run_powershell_script(
            "test-job",
            "Write-Output 'hello-homestead'; [Console]::Error.WriteLine('warn-line')",
            Duration::from_secs(15),
            &tx,
        )
        .await
        .unwrap();
        assert_eq!(code, 0);
        assert!(stdout.contains("hello-homestead"));
        assert!(stderr.contains("warn-line"));
        assert!(rx.try_recv().is_ok());
    }

    #[test]
    fn windows_update_scripts_use_builtin_com_without_pswindowsupdate() {
        let check_ps = build_windows_update_script(WindowsUpdateAction::Check);
        assert!(check_ps.contains("Microsoft.Update.Session"));
        assert!(check_ps.contains("IsInstalled=0 and Type='Software' and IsHidden=0"));
        assert!(check_ps.contains("HOMESTEAD_REBOOT_REQUIRED="));
        assert!(!check_ps.contains("PSWindowsUpdate"));
        assert!(!check_ps.contains("Install-Module"));

        let install_ps = build_windows_update_script(WindowsUpdateAction::Install);
        assert!(install_ps.contains("Microsoft.Update.Session"));
        assert!(install_ps.contains("CreateUpdateDownloader"));
        assert!(install_ps.contains("AcceptEula()"));
        assert!(install_ps.contains("CreateUpdateInstaller"));
        assert!(install_ps.contains("HOMESTEAD_REBOOT_REQUIRED="));
        assert!(!install_ps.contains("PSWindowsUpdate"));
        assert!(!install_ps.contains("Install-Module"));

        assert!(detect_reboot_required_marker(
            "line 1\nHOMESTEAD_REBOOT_REQUIRED=true\n"
        ));
        assert!(!detect_reboot_required_marker(
            "line 1\nHOMESTEAD_REBOOT_REQUIRED=false\n"
        ));

        let idle_generic = build_when_idle_reboot_script_generic(900, "Homestead: update reboot");
        assert!(idle_generic.contains("GetLastInputInfo"));
        assert!(idle_generic.contains("900000"));
        assert!(idle_generic.contains("shutdown.exe /r /t 30 /c $reason"));
        assert!(!idle_generic.contains("$env:COMPUTERNAME -ieq"));
    }

    #[test]
    fn winget_package_id_validation() {
        for valid in [
            "Git.Git",
            "Microsoft.VisualStudioCode",
            "7zip.7zip",
            "Notepad++.Notepad++",
            "Python.Python.3.12",
            "Valve.Steam_Beta-1",
        ] {
            assert!(
                validate_winget_package_id(valid).is_ok(),
                "expected '{valid}' to be valid"
            );
        }

        let too_long = "a".repeat(129);
        for invalid in [
            "",
            " ",
            "Git.Git; calc.exe",
            "Git.Git | whoami",
            "$(whoami)",
            "Git Git",
            "-flag",
            "Git.Git\nwhoami",
            "Git.Git&dir",
            &too_long,
        ] {
            assert!(
                validate_winget_package_id(invalid).is_err(),
                "expected '{invalid}' to be rejected"
            );
        }
    }

    #[test]
    fn winget_script_generation_all_actions() {
        let list_ps = build_winget_script(WingetAction::ListUpgrades, None).unwrap();
        assert!(list_ps.contains("Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe\\winget.exe"));
        assert!(list_ps.contains("Microsoft.DesktopAppInstaller_*\\winget.exe"));
        assert!(list_ps.contains("$env:LOCALAPPDATA\\Microsoft\\WindowsApps\\winget.exe"));
        assert!(list_ps.contains("--accept-source-agreements"));
        assert!(list_ps.contains("--disable-interactivity"));
        assert!(list_ps.contains("-1978335189"));

        let all_ps = build_winget_script(WingetAction::UpgradeAll, None).unwrap();
        assert!(all_ps.contains("'--all'"));
        assert!(all_ps.contains("'--silent'"));
        assert!(all_ps.contains("'--accept-package-agreements'"));
        assert!(all_ps.contains("'--accept-source-agreements'"));

        let upg_ps = build_winget_script(WingetAction::Upgrade, Some("Git.Git")).unwrap();
        assert!(upg_ps.contains("'upgrade', '--id', 'Git.Git', '--exact'"));
        assert!(upg_ps.contains("'--accept-package-agreements'"));

        let inst_ps =
            build_winget_script(WingetAction::Install, Some("Microsoft.VisualStudioCode")).unwrap();
        assert!(inst_ps.contains("'install', '--id', 'Microsoft.VisualStudioCode', '--exact'"));
        assert!(inst_ps.contains("'--accept-source-agreements'"));

        assert!(build_winget_script(WingetAction::Upgrade, None).is_err());
        assert!(build_winget_script(WingetAction::Install, None).is_err());
        assert!(build_winget_script(WingetAction::Install, Some("bad;id")).is_err());
    }

    #[test]
    fn power_shutdown_args_and_sleep_script() {
        let args = build_shutdown_args(45, true, Some("Nightly\npower\toff"));
        assert_eq!(args, vec!["/s", "/t", "45", "/f", "/c", "Nightly power off"]);

        let args_clamped = build_shutdown_args(999_999, false, None);
        assert_eq!(args_clamped, vec!["/s", "/t", "86400"]);

        let sleep_ps = build_sleep_script(0);
        assert!(sleep_ps.contains("Start-Sleep -Seconds 1"));
        let enable = sleep_ps.find("::RtlAdjustPrivilege(19, $true").unwrap();
        let suspend = sleep_ps.find("::SetSuspendState($false, $false, $false)").unwrap();
        assert!(enable < suspend, "privilege must be enabled before suspending");
        assert!(sleep_ps.contains("HomesteadSleep"));
        assert!(!sleep_ps.contains("rundll32"), "rundll32 would hibernate");

        let sleep_ps_clamped = build_sleep_script(99_999);
        assert!(sleep_ps_clamped.contains("Start-Sleep -Seconds 3600"));
    }

    #[test]
    fn file_push_and_pull_helpers_verify_hash_overwrite_and_reject_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("nested").join("config.txt");

        // 1. Transfer URL join
        assert_eq!(
            build_transfer_url("https://192.168.1.50:8443/", "/api/transfers/abc").unwrap(),
            "https://192.168.1.50:8443/api/transfers/abc"
        );
        assert_eq!(
            build_transfer_url("https://192.168.1.50:8443", "api/transfers/abc").unwrap(),
            "https://192.168.1.50:8443/api/transfers/abc"
        );
        assert!(build_transfer_url("", "/api/transfers/abc").is_err());

        // 2. Push to new file in missing nested directory
        let payload_v1 = b"homestead-file-payload-v1";
        let sha_v1 = sha256_hex(payload_v1);
        let tmp1 = prepare_push_temp_path(&dest, "tx-001").unwrap();
        fs::write(&tmp1, payload_v1).unwrap();
        finalize_verified_temp_file(&tmp1, &dest, &sha_v1, &sha_v1).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), payload_v1);
        assert!(!tmp1.exists());

        // 3. Push with SHA-256 mismatch rejects, cleans temp file, and preserves existing file
        let bad_payload = b"corrupted-payload";
        let bad_sha = sha256_hex(bad_payload);
        let tmp_bad = prepare_push_temp_path(&dest, "tx-002").unwrap();
        fs::write(&tmp_bad, bad_payload).unwrap();
        assert!(finalize_verified_temp_file(&tmp_bad, &dest, &bad_sha, &sha_v1).is_err());
        assert!(!tmp_bad.exists());
        assert_eq!(fs::read(&dest).unwrap(), payload_v1);

        // 4. Push with matching SHA-256 atomically overwrites existing file
        let payload_v2 = b"homestead-file-payload-v2-updated";
        let sha_v2 = sha256_hex(payload_v2);
        let tmp2 = prepare_push_temp_path(&dest, "tx-003").unwrap();
        fs::write(&tmp2, payload_v2).unwrap();
        finalize_verified_temp_file(&tmp2, &dest, &sha_v2, &sha_v2).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), payload_v2);
        assert!(!tmp2.exists());

        // 5. FilePull local validation & streaming hash
        let (size, pulled_sha) = validate_and_hash_local_file(&dest, MAX_FILE_PULL_BYTES).unwrap();
        assert_eq!(size, payload_v2.len() as u64);
        assert_eq!(pulled_sha, sha_v2);

        // Rejects file exceeding max size
        assert!(validate_and_hash_local_file(&dest, 5).is_err());
        // Rejects directory
        assert!(validate_and_hash_local_file(dir.path(), MAX_FILE_PULL_BYTES).is_err());
        // Rejects missing file
        assert!(
            validate_and_hash_local_file(&dir.path().join("does-not-exist.bin"), MAX_FILE_PULL_BYTES)
                .is_err()
        );
    }
}
