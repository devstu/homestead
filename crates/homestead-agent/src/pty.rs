use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use anyhow::Result;
#[cfg(windows)]
use anyhow::bail;
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use homestead_common::protocol::AgentMessage;
use tokio::sync::mpsc;
#[cfg(windows)]
use tracing::debug;
use tracing::{info, warn};

/// Manages active interactive shell sessions: ConPTY on Windows, a pseudo-terminal elsewhere.
#[derive(Clone, Default)]
pub struct PtyManager {
    sessions: Arc<Mutex<HashMap<String, PtySessionHandle>>>,
}

struct PtySessionHandle {
    write_tx: std::sync::mpsc::Sender<PtyControl>,
}

enum PtyControl {
    Input(Vec<u8>),
    Resize(u16, u16),
    Close,
    ProcessExited,
}

impl PtyManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn open_session(
        &self,
        session_id: String,
        cols: u16,
        rows: u16,
        shell: Option<String>,
        out_tx: mpsc::UnboundedSender<AgentMessage>,
    ) -> Result<()> {
        let (ctrl_tx, ctrl_rx) = std::sync::mpsc::channel::<PtyControl>();
        let sessions_ref = self.sessions.clone();
        let sid_clone = session_id.clone();

        #[cfg(windows)]
        {
            spawn_windows_conpty(
                session_id.clone(),
                cols.max(20),
                rows.max(5),
                shell.unwrap_or_else(|| "powershell.exe -NoLogo".to_string()),
                ctrl_tx.clone(),
                ctrl_rx,
                out_tx,
                sessions_ref,
            )?;
        }

        #[cfg(unix)]
        {
            spawn_unix_pty(
                session_id,
                cols.max(20),
                rows.max(5),
                shell,
                ctrl_tx.clone(),
                ctrl_rx,
                out_tx,
                sessions_ref,
            )?;
        }

        self.sessions
            .lock()
            .unwrap()
            .insert(sid_clone, PtySessionHandle { write_tx: ctrl_tx });
        Ok(())
    }

    pub fn write_data(&self, session_id: &str, data_b64: &str) {
        let Ok(bytes) = B64.decode(data_b64) else {
            return;
        };
        if let Some(h) = self.sessions.lock().unwrap().get(session_id) {
            let _ = h.write_tx.send(PtyControl::Input(bytes));
        }
    }

    pub fn resize(&self, session_id: &str, cols: u16, rows: u16) {
        if let Some(h) = self.sessions.lock().unwrap().get(session_id) {
            let _ = h.write_tx.send(PtyControl::Resize(cols.max(20), rows.max(5)));
        }
    }

    pub fn close_session(&self, session_id: &str) {
        if let Some(h) = self.sessions.lock().unwrap().remove(session_id) {
            let _ = h.write_tx.send(PtyControl::Close);
        }
    }

    pub fn close_all(&self) {
        let drained: Vec<PtySessionHandle> = self
            .sessions
            .lock()
            .unwrap()
            .drain()
            .map(|(_, v)| v)
            .collect();
        for h in drained {
            let _ = h.write_tx.send(PtyControl::Close);
        }
    }
}

#[cfg(windows)]
fn spawn_windows_conpty(
    session_id: String,
    cols: u16,
    rows: u16,
    command_line: String,
    ctrl_tx: std::sync::mpsc::Sender<PtyControl>,
    ctrl_rx: std::sync::mpsc::Receiver<PtyControl>,
    out_tx: mpsc::UnboundedSender<AgentMessage>,
    sessions: Arc<Mutex<HashMap<String, PtySessionHandle>>>,
) -> Result<()> {
    use std::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
    use windows_sys::Win32::System::Console::{
        COORD, ClosePseudoConsole, CreatePseudoConsole, HPCON, ResizePseudoConsole,
    };
    use windows_sys::Win32::System::Pipes::CreatePipe;
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
        GetExitCodeProcess, INFINITE, InitializeProcThreadAttributeList,
        LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, PROCESS_INFORMATION,
        STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute,
        WaitForSingleObject,
    };

    // Wrapper so raw HANDLE / HPCON pointers can move cleanly into dedicated OS threads.
    #[derive(Clone, Copy)]
    struct SendHandle(HANDLE);
    impl SendHandle {
        fn raw(self) -> HANDLE {
            self.0
        }
    }
    unsafe impl Send for SendHandle {}

    #[derive(Clone, Copy)]
    struct SendHpcon(HPCON);
    impl SendHpcon {
        fn raw(self) -> HPCON {
            self.0
        }
    }
    unsafe impl Send for SendHpcon {}

    let (hpc, pipe_in_write, pipe_out_read, h_process, h_thread) = unsafe {
        let mut pty_in_read: HANDLE = INVALID_HANDLE_VALUE;
        let mut pty_in_write: HANDLE = INVALID_HANDLE_VALUE;
        let mut pty_out_read: HANDLE = INVALID_HANDLE_VALUE;
        let mut pty_out_write: HANDLE = INVALID_HANDLE_VALUE;

        if CreatePipe(&mut pty_in_read, &mut pty_in_write, ptr::null(), 0) == 0 {
            bail!("CreatePipe (in) failed");
        }
        if CreatePipe(&mut pty_out_read, &mut pty_out_write, ptr::null(), 0) == 0 {
            CloseHandle(pty_in_read);
            CloseHandle(pty_in_write);
            bail!("CreatePipe (out) failed");
        }

        let size = COORD {
            X: cols as i16,
            Y: rows as i16,
        };
        let mut hpc: HPCON = 0;
        let hr = CreatePseudoConsole(size, pty_in_read, pty_out_write, 0, &mut hpc);
        // Close the child ends now that ConPTY owns duplicates of them.
        CloseHandle(pty_in_read);
        CloseHandle(pty_out_write);

        if hr != 0 || hpc == 0 {
            CloseHandle(pty_in_write);
            CloseHandle(pty_out_read);
            bail!("CreatePseudoConsole failed with HRESULT 0x{hr:08x}");
        }

        // Prepare STARTUPINFOEXW with PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE
        let mut attr_size: usize = 0;
        InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut attr_size);
        let mut attr_buf = vec![0u8; attr_size.max(64)];
        let attr_list = attr_buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;

        if InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size) == 0 {
            ClosePseudoConsole(hpc);
            CloseHandle(pty_in_write);
            CloseHandle(pty_out_read);
            bail!("InitializeProcThreadAttributeList failed");
        }

        if UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
            hpc as *const std::ffi::c_void,
            std::mem::size_of::<HPCON>(),
            ptr::null_mut(),
            ptr::null_mut(),
        ) == 0
        {
            DeleteProcThreadAttributeList(attr_list);
            ClosePseudoConsole(hpc);
            CloseHandle(pty_in_write);
            CloseHandle(pty_out_read);
            bail!("UpdateProcThreadAttribute failed");
        }

        let mut si: STARTUPINFOEXW = std::mem::zeroed();
        si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        // Force child stdio onto the attached ConPTY instead of inheriting the parent's
        // redirected pipes (critical when running under a Windows Service or piped harness).
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = ptr::null_mut();
        si.StartupInfo.hStdOutput = ptr::null_mut();
        si.StartupInfo.hStdError = ptr::null_mut();
        si.lpAttributeList = attr_list;

        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        let mut cmd_wide: Vec<u16> = command_line
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let created = CreateProcessW(
            ptr::null(),
            cmd_wide.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            EXTENDED_STARTUPINFO_PRESENT,
            ptr::null(),
            ptr::null(),
            &si.StartupInfo,
            &mut pi,
        );

        DeleteProcThreadAttributeList(attr_list);

        if created == 0 {
            ClosePseudoConsole(hpc);
            CloseHandle(pty_in_write);
            CloseHandle(pty_out_read);
            bail!("CreateProcessW failed to launch '{command_line}'");
        }

        (
            SendHpcon(hpc),
            SendHandle(pty_in_write),
            SendHandle(pty_out_read),
            SendHandle(pi.hProcess),
            SendHandle(pi.hThread),
        )
    };

    info!(session_id = %session_id, cols, rows, "opened ConPTY session");

    // Thread 1: read output from ConPTY pipe and stream back over WS
    let sid_read = session_id.clone();
    let tx_read = out_tx.clone();
    let reader_handle = std::thread::spawn(move || {
        let pipe_out_read = pipe_out_read;
        let mut buf = [0u8; 4096];
        loop {
            let mut bytes_read: u32 = 0;
            let ok = unsafe {
                ReadFile(
                    pipe_out_read.raw(),
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &mut bytes_read,
                    ptr::null_mut(),
                )
            };
            if ok == 0 || bytes_read == 0 {
                break;
            }
            let data_b64 = B64.encode(&buf[..bytes_read as usize]);
            if tx_read
                .send(AgentMessage::PtyData {
                    session_id: sid_read.clone(),
                    data_b64,
                })
                .is_err()
            {
                break;
            }
        }
        unsafe {
            CloseHandle(pipe_out_read.raw());
        }
        debug!(session_id = %sid_read, "ConPTY reader thread ended");
    });

    // Thread 2: watch for natural child process exit (e.g. user typed `exit`) and wake control thread
    let waiter_handle = {
        let h_proc_wait = h_process;
        let ctrl_tx_wait = ctrl_tx;
        std::thread::spawn(move || {
            unsafe {
                WaitForSingleObject(h_proc_wait.raw(), INFINITE);
            }
            let _ = ctrl_tx_wait.send(PtyControl::ProcessExited);
        })
    };

    // Thread 3: process input/resize/close controls and cleanup ConPTY
    let sid_ctrl = session_id.clone();
    let sessions_cleanup = sessions.clone();
    std::thread::spawn(move || {
        let pipe_in_write = pipe_in_write;
        let hpc = hpc;
        let h_process = h_process;
        let h_thread = h_thread;
        let mut close_reason = "process exited";
        while let Ok(ctrl) = ctrl_rx.recv() {
            match ctrl {
                PtyControl::Input(bytes) => {
                    let mut written: u32 = 0;
                    let ok = unsafe {
                        WriteFile(
                            pipe_in_write.raw(),
                            bytes.as_ptr(),
                            bytes.len() as u32,
                            &mut written,
                            ptr::null_mut(),
                        )
                    };
                    if ok == 0 {
                        break;
                    }
                }
                PtyControl::Resize(c, r) => {
                    let coord = COORD {
                        X: c as i16,
                        Y: r as i16,
                    };
                    unsafe {
                        let _ = ResizePseudoConsole(hpc.raw(), coord);
                    }
                }
                PtyControl::Close => {
                    close_reason = "closed by admin";
                    unsafe {
                        let _ = TerminateProcess(h_process.raw(), 0);
                    }
                    break;
                }
                PtyControl::ProcessExited => {
                    break;
                }
            }
        }

        // Wait briefly for process exit, close ConPTY so reader flushes & sees EOF, then join reader/waiter
        unsafe {
            CloseHandle(pipe_in_write.raw());
            WaitForSingleObject(h_process.raw(), 2000);
            ClosePseudoConsole(hpc.raw());
        }
        let _ = reader_handle.join();
        let _ = waiter_handle.join();
        unsafe {
            let mut code: u32 = 0;
            let exit_code = if GetExitCodeProcess(h_process.raw(), &mut code) != 0 {
                Some(code as i32)
            } else {
                None
            };
            CloseHandle(h_thread.raw());
            CloseHandle(h_process.raw());
            sessions_cleanup.lock().unwrap().remove(&sid_ctrl);
            let _ = out_tx.send(AgentMessage::PtyClose {
                session_id: sid_ctrl.clone(),
                exit_code,
                reason: Some(close_reason.into()),
            });
            warn!(session_id = %sid_ctrl, ?exit_code, reason = %close_reason, "ConPTY session closed");
        }
    });

    Ok(())
}

/// Start a login shell (or `shell`, a command line) on a new pseudo-terminal.
#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn spawn_unix_pty(
    session_id: String,
    cols: u16,
    rows: u16,
    shell: Option<String>,
    ctrl_tx: std::sync::mpsc::Sender<PtyControl>,
    ctrl_rx: std::sync::mpsc::Receiver<PtyControl>,
    out_tx: mpsc::UnboundedSender<AgentMessage>,
    sessions: Arc<Mutex<HashMap<String, PtySessionHandle>>>,
) -> Result<()> {
    use std::fs::File;
    use std::io::{ErrorKind, Read, Write};
    use std::os::fd::BorrowedFd;
    use std::os::unix::process::CommandExt;
    use std::process::Command;
    use std::time::Duration;

    use anyhow::Context;
    use rustix::fs::{Mode, OFlags};
    use rustix::process::{Pid, Signal, ioctl_tiocsctty, kill_process_group, setsid};
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    use rustix::termios::{Winsize, tcsetwinsize};

    let size = |cols, rows| Winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };

    // Close-on-exec keeps other commands the agent starts from holding this terminal open.
    let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY;
    #[cfg(target_os = "linux")]
    let flags = flags | OpenptFlags::CLOEXEC;
    let master = openpt(flags).context("failed to open a pseudo-terminal")?;
    #[cfg(not(target_os = "linux"))]
    rustix::io::fcntl_setfd(&master, rustix::io::FdFlags::CLOEXEC)?;
    grantpt(&master)?;
    unlockpt(&master)?;
    let terminal = File::from(rustix::fs::open(
        ptsname(&master, Vec::new())?.as_c_str(),
        OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    tcsetwinsize(&terminal, size(cols, rows))?;

    let mut cmd = Command::new("/bin/bash");
    match shell {
        Some(s) => cmd.arg("-c").arg(format!("exec {s}")),
        None => cmd.arg("-l"),
    };
    cmd.envs(crate::bash::login_env())
        .env("TERM", "xterm-256color")
        .stdin(terminal.try_clone()?)
        .stdout(terminal.try_clone()?)
        .stderr(terminal);
    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".into());
    if std::path::Path::new(&home).is_dir() {
        cmd.current_dir(home);
    }
    // SAFETY: both calls are async-signal-safe, and fd 0 is the terminal by the time this runs.
    unsafe {
        cmd.pre_exec(|| {
            setsid()?;
            ioctl_tiocsctty(BorrowedFd::borrow_raw(0))?;
            Ok(())
        });
    }
    let mut child = cmd.spawn().context("failed to start the shell")?;
    // The parent's copies of the terminal would keep the reader from seeing end of file.
    drop(cmd);
    let group = Pid::from_raw(child.id() as i32);

    info!(session_id = %session_id, cols, rows, "opened shell session");

    let mut writer = File::from(master);
    let mut reader = writer.try_clone()?;
    let (drained_tx, drained_rx) = std::sync::mpsc::channel::<()>();
    let sid_read = session_id.clone();
    let tx_read = out_tx.clone();
    std::thread::spawn(move || {
        let _drained_tx = drained_tx;
        let mut buf = [0u8; 4096];
        loop {
            let n = match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => break, // Linux reports EIO once the shell is gone.
            };
            let data_b64 = B64.encode(&buf[..n]);
            let session_id = sid_read.clone();
            if tx_read
                .send(AgentMessage::PtyData {
                    session_id,
                    data_b64,
                })
                .is_err()
            {
                break;
            }
        }
    });

    let waiter = std::thread::spawn(move || {
        let status = child.wait();
        let _ = ctrl_tx.send(PtyControl::ProcessExited);
        status.ok().and_then(|s| s.code())
    });

    std::thread::spawn(move || {
        let mut close_reason = "process exited";
        let mut exited = false;
        while let Ok(ctrl) = ctrl_rx.recv() {
            match ctrl {
                PtyControl::Input(bytes) => {
                    if writer.write_all(&bytes).is_err() {
                        break;
                    }
                }
                PtyControl::Resize(c, r) => {
                    let _ = tcsetwinsize(&writer, size(c, r));
                }
                PtyControl::Close => {
                    close_reason = "closed by admin";
                    break;
                }
                PtyControl::ProcessExited => {
                    exited = true;
                    break;
                }
            }
        }

        if let Some(group) = group.filter(|_| !exited) {
            // Like closing a terminal window. A shell that ignores it is killed.
            let _ = kill_process_group(group, Signal::HUP);
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while !waiter.is_finished() && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            if !waiter.is_finished() {
                let _ = kill_process_group(group, Signal::KILL);
            }
        }
        let exit_code = waiter.join().ok().flatten();
        // Returns as soon as the reader has forwarded everything and stopped.
        let _ = drained_rx.recv_timeout(Duration::from_secs(1));
        sessions.lock().unwrap().remove(&session_id);
        warn!(session_id = %session_id, ?exit_code, reason = %close_reason, "shell session closed");
        let _ = out_tx.send(AgentMessage::PtyClose {
            session_id,
            exit_code,
            reason: Some(close_reason.into()),
        });
    });

    Ok(())
}

#[cfg(test)]
#[cfg(unix)]
mod unix_tests {
    use super::*;
    use std::time::Duration;

    /// Collect output until `marker` appears or the session closes.
    async fn read_until(
        rx: &mut mpsc::UnboundedReceiver<AgentMessage>,
        marker: &str,
    ) -> (String, Option<Option<i32>>) {
        let mut text = String::new();
        loop {
            match tokio::time::timeout(Duration::from_secs(10), rx.recv()).await {
                Ok(Some(AgentMessage::PtyData { data_b64, .. })) => {
                    text.push_str(&String::from_utf8_lossy(&B64.decode(data_b64).unwrap()));
                    if text.contains(marker) {
                        return (text, None);
                    }
                }
                Ok(Some(AgentMessage::PtyClose { exit_code, .. })) => return (text, Some(exit_code)),
                other => panic!("no {marker:?} in {text:?} ({other:?})"),
            }
        }
    }

    #[tokio::test]
    async fn shell_is_a_real_terminal_with_input_resize_and_exit_code() {
        let mgr = PtyManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let send = |s: &str| mgr.write_data("s", &B64.encode(s));
        mgr.open_session("s".into(), 100, 30, Some("/bin/bash --norc".into()), tx)
            .unwrap();

        // Job control only works with a controlling terminal.
        send("test -t 0 && set -o | grep monitor; stty size; echo READY$((40+2))\n");
        let (text, _) = read_until(&mut rx, "READY42").await;
        assert!(text.contains("30 100"), "{text}");
        assert!(text.contains("on"), "{text}");

        mgr.resize("s", 132, 43);
        send("stty size; echo SIZED$((1+1))\n");
        let (text, _) = read_until(&mut rx, "SIZED2").await;
        assert!(text.contains("43 132"), "{text}");

        send("sleep 60\n");
        tokio::time::sleep(Duration::from_millis(300)).await;
        send("\x03");
        send("exit 7\n");
        let (_, closed) = read_until(&mut rx, "\0never").await;
        assert_eq!(closed, Some(Some(7)));
        assert!(mgr.sessions.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn closing_the_session_kills_a_shell_that_ignores_hangup() {
        let mgr = PtyManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let shell = "/bin/bash -c 'trap \"\" HUP; echo UP; while :; do sleep 0.1; done'";
        mgr.open_session("s".into(), 80, 24, Some(shell.into()), tx)
            .unwrap();
        read_until(&mut rx, "UP").await;
        mgr.close_session("s");
        let (_, closed) = read_until(&mut rx, "\0never").await;
        assert_eq!(closed, Some(None));
    }
}

#[cfg(test)]
#[cfg(windows)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn conpty_runs_command_and_returns_output() {
        let mgr = PtyManager::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        mgr.open_session(
            "pty-test-1".into(),
            100,
            30,
            Some("cmd.exe /c echo CONPTY_OK_12345".into()),
            tx,
        )
        .unwrap();

        let mut collected = String::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(500), rx.recv()).await {
                Ok(Some(AgentMessage::PtyData { data_b64, .. })) => {
                    if let Ok(bytes) = B64.decode(data_b64) {
                        collected.push_str(&String::from_utf8_lossy(&bytes));
                        if collected.contains("CONPTY_OK_12345") {
                            break;
                        }
                    }
                }
                Ok(Some(AgentMessage::PtyClose { .. })) => break,
                _ => {}
            }
        }
        mgr.close_all();
        assert!(
            collected.contains("CONPTY_OK_12345"),
            "expected ConPTY output to contain marker, got: {collected:?}"
        );
    }
}
