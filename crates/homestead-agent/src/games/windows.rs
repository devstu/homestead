//! Who is signed in, whether their screen is locked, and the programs they have open.

use std::ffi::c_void;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INVALID_PARAMETER, FILETIME, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTS_CURRENT_SERVER_HANDLE, WTS_INFO_CLASS, WTS_SESSION_INFOW,
    WTSDisconnected, WTSEnumerateSessionsW, WTSFreeMemory, WTSINFOEXW,
    WTSQuerySessionInformationW, WTSSessionInfoEx, WTSUserName,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, QueryFullProcessImageNameW, TerminateProcess,
    WaitForSingleObject,
};

use super::{Desktop, Program, Session};

/// `WTS_SESSIONSTATE_LOCK`. It was the other way round before Windows 8.
const LOCKED: i32 = 0;
const CLOSE_WAIT: Duration = Duration::from_secs(5);

pub struct ThisPc;

impl Desktop for ThisPc {
    fn sessions(&self) -> Vec<Session> {
        let mut list: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
        let mut count = 0u32;
        if unsafe { WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut list, &mut count) } == 0 {
            return Vec::new();
        }
        let memory = WtsMemory(list.cast());
        let sessions = unsafe { std::slice::from_raw_parts(list, count as usize) };
        let found = sessions
            .iter()
            .filter_map(|s| {
                // Services and the sign-in screen have sessions too, but no user.
                let user = user_name(s.SessionId).filter(|u| !u.is_empty())?;
                Some(Session {
                    id: s.SessionId,
                    user,
                    // Disconnected: someone else is using the PC in their own session.
                    locked: s.State == WTSDisconnected || is_locked(s.SessionId),
                })
            })
            .collect();
        drop(memory);
        found
    }

    fn programs(&self, session: u32) -> Vec<Program> {
        all_pids()
            .into_iter()
            .filter(|pid| {
                let mut of = 0;
                unsafe { ProcessIdToSessionId(*pid, &mut of) != 0 && of == session }
            })
            .filter_map(|pid| {
                let process = Handle::open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
                Some(Program {
                    pid,
                    path: process.path()?,
                    since: process.started(),
                })
            })
            .collect()
    }

    fn close(&self, programs: &[Program]) -> bool {
        const ACCESS: u32 = PROCESS_TERMINATE | PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION;
        let mut all_gone = true;
        let mut closing = Vec::new();
        for program in programs {
            let Some(process) = Handle::open(program.pid, ACCESS) else {
                // This error means that there is no such process any more.
                all_gone &= unsafe { GetLastError() } == ERROR_INVALID_PARAMETER;
                continue;
            };
            // Windows gives the number of an ended program to a new one.
            if process.path().as_ref() != Some(&program.path) || process.started() != program.since {
                continue;
            }
            unsafe { TerminateProcess(process.0, 1) };
            closing.push(process);
        }
        let deadline = Instant::now() + CLOSE_WAIT;
        for process in closing {
            let left = deadline.saturating_duration_since(Instant::now()).as_millis() as u32;
            all_gone &= unsafe { WaitForSingleObject(process.0, left) } == WAIT_OBJECT_0;
        }
        all_gone
    }
}

fn all_pids() -> Vec<u32> {
    let mut pids = Vec::new();
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return pids;
        }
        let snapshot = Handle(snapshot);
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(snapshot.0, &mut entry) != 0;
        while more {
            pids.push(entry.th32ProcessID);
            more = Process32NextW(snapshot.0, &mut entry) != 0;
        }
    }
    pids
}

fn is_locked(session: u32) -> bool {
    query(session, WTSSessionInfoEx, |data, len| {
        if len < size_of::<WTSINFOEXW>() {
            return false;
        }
        let info = unsafe { &*data.cast::<WTSINFOEXW>() };
        info.Level == 1 && unsafe { info.Data.WTSInfoExLevel1.SessionFlags } == LOCKED
    })
    .unwrap_or(false)
}

fn user_name(session: u32) -> Option<String> {
    query(session, WTSUserName, |data, len| {
        let text = unsafe { std::slice::from_raw_parts(data.cast::<u16>(), len / 2) };
        let end = text.iter().position(|c| *c == 0).unwrap_or(text.len());
        String::from_utf16_lossy(&text[..end])
    })
}

/// `read` gets the answer and its length in bytes.
fn query<T>(session: u32, what: WTS_INFO_CLASS, read: impl Fn(*const c_void, usize) -> T) -> Option<T> {
    let mut data: *mut u16 = std::ptr::null_mut();
    let mut len = 0u32;
    let ok = unsafe {
        WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session, what, &mut data, &mut len)
    };
    if ok == 0 || data.is_null() {
        return None;
    }
    let memory = WtsMemory(data.cast());
    let value = read(memory.0, len as usize);
    drop(memory);
    Some(value)
}

struct WtsMemory(*mut c_void);

impl Drop for WtsMemory {
    fn drop(&mut self) {
        unsafe { WTSFreeMemory(self.0) };
    }
}

struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

impl Handle {
    fn open(pid: u32, access: u32) -> Option<Self> {
        let handle = unsafe { OpenProcess(access, 0, pid) };
        (!handle.is_null()).then_some(Self(handle))
    }

    fn path(&self) -> Option<String> {
        let mut text = [0u16; 1024];
        let mut len = text.len() as u32;
        let ok = unsafe {
            QueryFullProcessImageNameW(self.0, PROCESS_NAME_WIN32, text.as_mut_ptr(), &mut len)
        };
        (ok != 0).then(|| String::from_utf16_lossy(&text[..len as usize]))
    }

    fn started(&self) -> Option<DateTime<Utc>> {
        const NONE: FILETIME = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        /// Seconds from 1601, where Windows starts counting, to 1970.
        const TO_1970: i64 = 11_644_473_600;
        let (mut created, mut a, mut b, mut c) = (NONE, NONE, NONE, NONE);
        if unsafe { GetProcessTimes(self.0, &mut created, &mut a, &mut b, &mut c) } == 0 {
            return None;
        }
        let ticks = (i64::from(created.dwHighDateTime) << 32) | i64::from(created.dwLowDateTime);
        DateTime::from_timestamp(ticks / 10_000_000 - TO_1970, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use homestead_common::games::{GameMode, GameRule};

    fn own_session() -> u32 {
        let mut id = 0;
        assert_ne!(unsafe { ProcessIdToSessionId(std::process::id(), &mut id) }, 0);
        id
    }

    /// A real program in a folder like a store's, found and closed the way a game would be.
    #[test]
    fn a_real_program_is_found_by_its_folder_and_closed() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join(r"Epic Games\Test Game\Binaries");
        std::fs::create_dir_all(&folder).unwrap();
        let exe = folder.join("TestGame-Win64-Shipping.exe");
        std::fs::copy(r"C:\Windows\System32\PING.EXE", &exe).unwrap();
        let start = || {
            std::process::Command::new(&exe)
                .args(["-n", "120", "127.0.0.1"])
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap()
        };
        let (mut first, mut second) = (start(), start());

        let rule = GameRule { mode: GameMode::Close, minutes: 30, games: vec!["test game".into()] };
        let open = || -> Vec<Program> {
            ThisPc
                .programs(own_session())
                .into_iter()
                .filter(|p| rule.covers(&p.path) == Some(("Test Game".into(), true)))
                .collect()
        };
        let found = open();
        let mut pids: Vec<u32> = found.iter().map(|p| p.pid).collect();
        pids.sort();
        let mut expected = [first.id(), second.id()];
        expected.sort();
        assert_eq!(pids, expected);
        let age = Utc::now() - found[0].since.unwrap();
        assert!((-2..60).contains(&age.num_seconds()), "{age}");

        // The same number, but not the program that was found.
        let stale = Program { since: None, ..found[0].clone() };
        ThisPc.close(&[stale]);
        assert_eq!(open().len(), 2);

        assert!(ThisPc.close(&found));
        first.wait().unwrap();
        second.wait().unwrap();
        assert!(open().is_empty());
        // Already gone counts as closed.
        assert!(ThisPc.close(&found));
    }

    #[test]
    fn sessions_without_a_user_are_left_out() {
        for s in ThisPc.sessions() {
            assert!(!s.user.is_empty() && s.id != 0, "{s:?}");
        }
    }
}
