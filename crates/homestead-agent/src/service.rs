use std::path::Path;

use anyhow::Result;

#[cfg(windows)]
pub const SERVICE_NAME: &str = "HomesteadAgent";
#[cfg(not(windows))]
pub const SERVICE_NAME: &str = "homestead-agent";
pub const SERVICE_DISPLAY_NAME: &str = "Homestead Fleet Agent";
pub const SERVICE_DESCRIPTION: &str =
    "Homestead household Windows fleet management agent (outbound phone-home, PowerShell, ConPTY shell).";

#[cfg(windows)]
pub mod win {
    use super::*;
    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::sync::OnceLock;
    use std::time::Duration;

    use anyhow::{Context, bail};
    use tokio::sync::watch;
    use tracing::{error, info};
    use windows_service::service::{
        ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
        ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
        ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    use windows_service::{define_windows_service, service_dispatcher};

    use crate::client;
    use crate::state::AgentPaths;

    const ADMINISTRATORS: &str = "*S-1-5-32-544";

    static SERVICE_DATA_DIR: OnceLock<PathBuf> = OnceLock::new();

    pub fn install_and_start_service(exe_path: &Path, data_dir: &Path) -> Result<()> {
        let manager = ServiceManager::local_computer(
            None::<&str>,
            ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
        )
        .context("failed to open Windows Service Control Manager (run as Administrator)")?;

        let launch_args = vec![
            OsString::from("run"),
            OsString::from("--data-dir"),
            data_dir.as_os_str().to_os_string(),
        ];

        let service_info = ServiceInfo {
            name: OsString::from(SERVICE_NAME),
            display_name: OsString::from(SERVICE_DISPLAY_NAME),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: exe_path.to_path_buf(),
            launch_arguments: launch_args,
            dependencies: vec![],
            account_name: None, // LocalSystem
            account_password: None,
        };

        let service = match manager.open_service(
            SERVICE_NAME,
            ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::STOP | ServiceAccess::QUERY_STATUS,
        ) {
            Ok(existing) => {
                // Stop if running before reconfiguring
                if let Ok(st) = existing.query_status() {
                    if st.current_state != ServiceState::Stopped {
                        let _ = existing.stop();
                        std::thread::sleep(Duration::from_secs(2));
                    }
                }
                existing
                    .change_config(&service_info)
                    .context("failed to update existing HomesteadAgent service config")?;
                existing
            }
            Err(_) => manager
                .create_service(
                    &service_info,
                    ServiceAccess::CHANGE_CONFIG
                        | ServiceAccess::START
                        | ServiceAccess::QUERY_STATUS,
                )
                .context("failed to create HomesteadAgent Windows service")?,
        };

        let _ = service.set_description(SERVICE_DESCRIPTION);

        // Configure automatic restart on failure
        let failure_actions = ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![
                ServiceAction {
                    action_type: ServiceActionType::Restart,
                    delay: Duration::from_secs(5),
                },
                ServiceAction {
                    action_type: ServiceActionType::Restart,
                    delay: Duration::from_secs(15),
                },
                ServiceAction {
                    action_type: ServiceActionType::Restart,
                    delay: Duration::from_secs(60),
                },
            ]),
        };
        let _ = service.update_failure_actions(failure_actions);
        let _ = service.set_failure_actions_on_non_crash_failures(true);

        service
            .start(&[] as &[&std::ffi::OsStr])
            .context("failed to start HomesteadAgent Windows service")?;

        // Wait up to 10s for Running state
        for _ in 0..20 {
            if let Ok(st) = service.query_status() {
                if st.current_state == ServiceState::Running {
                    info!("HomesteadAgent Windows Service is RUNNING");
                    return Ok(());
                }
            }
            std::thread::sleep(Duration::from_millis(500));
        }

        let st = service.query_status().ok().map(|s| s.current_state);
        bail!("HomesteadAgent service did not reach Running state (state={st:?})");
    }

    pub fn uninstall_service() -> Result<()> {
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .context("failed to open Windows Service Control Manager (run as Administrator)")?;

        let service = match manager.open_service(
            SERVICE_NAME,
            ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS,
        ) {
            Ok(s) => s,
            Err(_) => {
                info!("HomesteadAgent service is not installed");
                return Ok(());
            }
        };

        if let Ok(st) = service.query_status() {
            if st.current_state != ServiceState::Stopped {
                let _ = service.stop();
                for _ in 0..20 {
                    if let Ok(cur) = service.query_status() {
                        if cur.current_state == ServiceState::Stopped {
                            break;
                        }
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
        }

        service
            .delete()
            .context("failed to delete HomesteadAgent Windows service")?;
        info!("HomesteadAgent service deleted");
        Ok(())
    }

    pub fn query_service_state() -> String {
        let Ok(manager) =
            ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        else {
            return "unknown (cannot access SCM)".into();
        };
        let Ok(svc) = manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) else {
            return "not installed".into();
        };
        match svc.query_status() {
            Ok(st) => format!("{:?}", st.current_state),
            Err(e) => format!("error ({e})"),
        }
    }

    pub fn run_as_windows_service(data_dir: PathBuf) -> Result<()> {
        let _ = SERVICE_DATA_DIR.set(data_dir);
        service_dispatcher::start(SERVICE_NAME, ffi_service_main).context(
            "failed to connect to Windows Service Control Manager (use `run --foreground` when running from a terminal)",
        )
    }

    define_windows_service!(ffi_service_main, service_main);

    fn service_main(_arguments: Vec<OsString>) {
        if let Err(e) = run_service_inner() {
            error!(error = %e, "HomesteadAgent service exited with error");
        }
    }

    /// The service runs programs from its own folder as SYSTEM, and Windows lets every account add files to a new
    /// folder in ProgramData. Let only SYSTEM and administrators in. The installer does this too; doing it at each
    /// start also fixes PCs that were set up before.
    fn lock_down(dir: &Path) -> Result<()> {
        // Full path: a planted icacls.exe in the folder would otherwise be the one that runs.
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let icacls = Path::new(&system_root).join(r"System32\icacls.exe");
        let run = |target: &Path, args: &[&str]| -> Result<()> {
            let out = std::process::Command::new(&icacls)
                .arg(target)
                .args(args)
                .args(["/L", "/Q"])
                .output()?;
            if !out.status.success() {
                bail!("icacls {args:?}: {}", String::from_utf8_lossy(&out.stderr).trim());
            }
            Ok(())
        };
        // The folder first, so that nothing can be added while its files are done.
        run(dir, &["/setowner", ADMINISTRATORS])?;
        run(dir, &["/reset"])?;
        run(
            dir,
            &[
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                &format!("{ADMINISTRATORS}:(OI)(CI)F"),
            ],
        )?;
        let files = dir.join("*");
        run(&files, &["/setowner", ADMINISTRATORS])?;
        run(&files, &["/reset"])
    }

    fn run_service_inner() -> Result<()> {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let event_handler = move |control_event| -> ServiceControlHandlerResult {
            match control_event {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    let _ = shutdown_tx.send(true);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        };

        let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)?;
        status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        })?;

        let data_dir = SERVICE_DATA_DIR
            .get()
            .cloned()
            .unwrap_or_else(|| PathBuf::from(crate::state::DEFAULT_DATA_DIR));
        if let Err(e) = lock_down(&data_dir) {
            error!(error = %e, "could not restrict who can change the agent's folder");
        }

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;

        let run_result = rt.block_on(async move {
            let paths = AgentPaths::from_data_dir(&data_dir);
            client::run_agent_loop(&paths, shutdown_rx).await
        });

        status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: if run_result.is_ok() {
                ServiceExitCode::Win32(0)
            } else {
                ServiceExitCode::Win32(1)
            },
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        })?;

        run_result
    }
}

#[cfg(target_os = "linux")]
pub mod linux {
    use super::*;
    use std::fs;
    use std::process::Command;

    use anyhow::{Context, bail};

    const UNIT: &str = "homestead-agent.service";
    const UNIT_PATH: &str = "/etc/systemd/system/homestead-agent.service";
    /// Where to read the agent's log.
    pub const LOG: &str = "`journalctl -u homestead-agent`";

    fn unit_file(exe_path: &Path, data_dir: &Path) -> String {
        format!(
            r#"[Unit]
Description=Homestead fleet agent
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=0

[Service]
ExecStart="{exe}" run --foreground --data-dir "{data}"
Restart=always
RestartSec=5
TimeoutStopSec=20
# A command run through the agent can run out of memory without taking the agent down.
OOMPolicy=continue

[Install]
WantedBy=multi-user.target
"#,
            exe = exe_path.display(),
            data = data_dir.display(),
        )
    }

    fn systemctl(args: &[&str]) -> Result<()> {
        let out = Command::new("systemctl")
            .args(args)
            .output()
            .context("failed to run systemctl (is this a systemd machine?)")?;
        if !out.status.success() {
            bail!(
                "systemctl {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    }

    pub fn install_and_start_service(exe_path: &Path, data_dir: &Path) -> Result<()> {
        // systemd starts the service from "/", so a relative path would not work.
        let data_dir = fs::canonicalize(data_dir)?;
        fs::write(UNIT_PATH, unit_file(exe_path, &data_dir))
            .with_context(|| format!("failed to write {UNIT_PATH} (run as root)"))?;
        systemctl(&["daemon-reload"])?;
        systemctl(&["enable", UNIT])?;
        crate::connected::clear();
        restart_service()
    }

    pub fn restart_service() -> Result<()> {
        systemctl(&["restart", UNIT])
    }

    pub fn uninstall_service() -> Result<()> {
        if !Path::new(UNIT_PATH).exists() {
            return Ok(());
        }
        systemctl(&["disable", "--now", UNIT])?;
        fs::remove_file(UNIT_PATH)?;
        systemctl(&["daemon-reload"])
    }

    pub fn query_service_state() -> String {
        if !Path::new(UNIT_PATH).exists() {
            return "not installed".into();
        }
        Command::new("systemctl")
            .args(["is-active", UNIT])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_else(|e| format!("unknown ({e})"))
    }
}

#[cfg(target_os = "macos")]
pub mod macos {
    use super::*;
    use std::fs;
    use std::process::Command;
    use std::time::Duration;

    use anyhow::{Context, bail};

    const LABEL: &str = "homestead-agent";
    const TARGET: &str = "system/homestead-agent";
    const PLIST: &str = "/Library/LaunchDaemons/homestead-agent.plist";
    pub const LOG: &str = "/var/log/homestead-agent.log";

    fn xml(path: &Path) -> String {
        path.display()
            .to_string()
            .replace('&', "&amp;")
            .replace('<', "&lt;")
    }

    fn plist(exe_path: &Path, data_dir: &Path) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>{LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe}</string>
        <string>run</string>
        <string>--foreground</string>
        <string>--data-dir</string>
        <string>{data}</string>
    </array>
    <key>RunAtLoad</key><true/>
    <key>KeepAlive</key><true/>
    <key>EnvironmentVariables</key><dict><key>NO_COLOR</key><string>1</string></dict>
    <key>StandardOutPath</key><string>{LOG}</string>
    <key>StandardErrorPath</key><string>{LOG}</string>
</dict>
</plist>
"#,
            exe = xml(exe_path),
            data = xml(data_dir),
        )
    }

    fn launchctl(args: &[&str]) -> Result<()> {
        let out = Command::new("/bin/launchctl")
            .args(args)
            .output()
            .context("failed to run launchctl")?;
        if !out.status.success() {
            bail!(
                "launchctl {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    }

    fn is_loaded() -> bool {
        launchctl(&["print", TARGET]).is_ok()
    }

    /// `bootout` can return before the service is gone, and loading it again then fails.
    fn unload() -> Result<()> {
        if !is_loaded() {
            return Ok(());
        }
        let _ = launchctl(&["bootout", TARGET]);
        for _ in 0..80 {
            if !is_loaded() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        bail!("the old agent did not stop")
    }

    pub fn install_and_start_service(exe_path: &Path, data_dir: &Path) -> Result<()> {
        // launchd starts the service from "/", so a relative path would not work.
        let data_dir = fs::canonicalize(data_dir)?;
        unload()?;
        fs::write(PLIST, plist(exe_path, &data_dir))
            .with_context(|| format!("failed to write {PLIST} (run as root)"))?;
        crate::connected::clear();
        launchctl(&["enable", TARGET])?;
        launchctl(&["bootstrap", "system", PLIST])
    }

    pub fn restart_service() -> Result<()> {
        launchctl(&["kickstart", "-k", TARGET])
    }

    pub fn uninstall_service() -> Result<()> {
        unload()?;
        for file in [PLIST, LOG] {
            if Path::new(file).exists() {
                fs::remove_file(file)?;
            }
        }
        Ok(())
    }

    pub fn query_service_state() -> String {
        if !Path::new(PLIST).exists() {
            "not installed".into()
        } else if is_loaded() {
            "active".into()
        } else {
            "inactive".into()
        }
    }

    /// Empty the log when it gets large. launchd does not rotate it, and an agent that cannot reach
    /// the server writes to it all day. launchd opens it for appending, so writing continues at the start.
    pub fn trim_log() {
        const MAX_BYTES: u64 = 5 * 1024 * 1024;
        if fs::metadata(LOG).is_ok_and(|m| m.len() > MAX_BYTES) {
            let _ = fs::OpenOptions::new().write(true).truncate(true).open(LOG);
        }
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub mod unsupported {
    use super::*;

    pub fn install_and_start_service(_exe_path: &Path, _data_dir: &Path) -> Result<()> {
        anyhow::bail!("service installation is not supported on this OS yet")
    }

    pub fn restart_service() -> Result<()> {
        anyhow::bail!("restart the agent yourself; services are not supported on this OS yet")
    }

    pub fn uninstall_service() -> Result<()> {
        anyhow::bail!("service removal is not supported on this OS yet")
    }

    pub fn query_service_state() -> String {
        "n/a".into()
    }
}

#[cfg(target_os = "linux")]
pub use linux as platform;
#[cfg(target_os = "macos")]
pub use macos as platform;
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub use unsupported as platform;
#[cfg(windows)]
pub use win as platform;
