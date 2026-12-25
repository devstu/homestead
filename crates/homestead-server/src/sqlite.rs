//! Cross-platform SQLite 3 connection wrapper.
//!
//! - On Unix/Linux (the Docker image) or when the `bundled-sqlite`
//!   feature is enabled, this delegates directly to `rusqlite` (bundled SQLite 3).
//! - On Windows without `bundled-sqlite`, this dynamically loads Microsoft's system
//!   `winsqlite3.dll` (`C:\Windows\System32\winsqlite3.dll`) via `LoadLibraryA` / `GetProcAddress`,
//!   allowing full real SQLite 3 execution with zero C compiler dependencies on `x86_64-pc-windows-gnu`.

use anyhow::{Result, bail};
use std::path::Path;

#[derive(Debug, Clone, PartialEq)]
pub enum SqlValue {
    Null,
    Int(i64),
    Text(String),
}

impl From<String> for SqlValue {
    fn from(v: String) -> Self {
        Self::Text(v)
    }
}

impl From<&str> for SqlValue {
    fn from(v: &str) -> Self {
        Self::Text(v.to_string())
    }
}

impl From<i64> for SqlValue {
    fn from(v: i64) -> Self {
        Self::Int(v)
    }
}

impl From<i32> for SqlValue {
    fn from(v: i32) -> Self {
        Self::Int(v as i64)
    }
}

impl From<u64> for SqlValue {
    fn from(v: u64) -> Self {
        Self::Int(v as i64)
    }
}

impl From<bool> for SqlValue {
    fn from(v: bool) -> Self {
        Self::Int(if v { 1 } else { 0 })
    }
}

impl<T: Into<SqlValue>> From<Option<T>> for SqlValue {
    fn from(v: Option<T>) -> Self {
        match v {
            Some(inner) => inner.into(),
            None => Self::Null,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SqlRow {
    cols: Vec<SqlValue>,
}

impl SqlRow {
    pub fn get_text(&self, idx: usize) -> Result<String> {
        match self.cols.get(idx) {
            Some(SqlValue::Text(s)) => Ok(s.clone()),
            other => bail!("column {idx}: expected TEXT, got {other:?}"),
        }
    }

    pub fn get_opt_text(&self, idx: usize) -> Result<Option<String>> {
        match self.cols.get(idx) {
            Some(SqlValue::Null) => Ok(None),
            Some(SqlValue::Text(s)) => Ok(Some(s.clone())),
            other => bail!("column {idx}: expected nullable TEXT, got {other:?}"),
        }
    }

    pub fn get_i64(&self, idx: usize) -> Result<i64> {
        match self.cols.get(idx) {
            Some(SqlValue::Int(i)) => Ok(*i),
            other => bail!("column {idx}: expected INTEGER, got {other:?}"),
        }
    }

    pub fn get_opt_i64(&self, idx: usize) -> Result<Option<i64>> {
        match self.cols.get(idx) {
            Some(SqlValue::Null) => Ok(None),
            Some(SqlValue::Int(i)) => Ok(Some(*i)),
            other => bail!("column {idx}: expected nullable INTEGER, got {other:?}"),
        }
    }

    pub fn get_bool(&self, idx: usize) -> Result<bool> {
        Ok(self.get_i64(idx)? != 0)
    }

    pub fn get_opt_bool(&self, idx: usize) -> Result<Option<bool>> {
        Ok(self.get_opt_i64(idx)?.map(|v| v != 0))
    }
}

#[cfg(any(not(windows), feature = "bundled-sqlite"))]
mod backend {
    use super::*;
    use anyhow::Context;
    use rusqlite::{Connection, types::ValueRef};

    pub struct SqliteConn {
        conn: Connection,
    }

    impl SqliteConn {
        pub fn open(path: &Path) -> Result<Self> {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            let conn = Connection::open(path)
                .with_context(|| format!("failed to open SQLite database at {}", path.display()))?;
            conn.busy_timeout(std::time::Duration::from_secs(5))?;
            Ok(Self { conn })
        }

        pub fn open_in_memory() -> Result<Self> {
            let conn = Connection::open_in_memory()?;
            conn.busy_timeout(std::time::Duration::from_secs(5))?;
            Ok(Self { conn })
        }

        pub fn execute_batch(&self, sql: &str) -> Result<()> {
            self.conn.execute_batch(sql).context("SQLite execute_batch failed")
        }

        pub fn execute(&self, sql: &str, params: &[SqlValue]) -> Result<usize> {
            let mut stmt = self.conn.prepare(sql)?;
            bind_rusqlite(&mut stmt, params)?;
            let changed = stmt.raw_execute()?;
            Ok(changed)
        }

        pub fn query_all(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<SqlRow>> {
            let mut stmt = self.conn.prepare(sql)?;
            let col_count = stmt.column_count();
            bind_rusqlite(&mut stmt, params)?;
            let mut rows = stmt.raw_query();
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                let mut cols = Vec::with_capacity(col_count);
                for i in 0..col_count {
                    let val = match row.get_ref(i)? {
                        ValueRef::Null => SqlValue::Null,
                        ValueRef::Integer(n) => SqlValue::Int(n),
                        ValueRef::Text(b) => SqlValue::Text(String::from_utf8_lossy(b).into_owned()),
                        ValueRef::Real(f) => SqlValue::Text(f.to_string()),
                        ValueRef::Blob(b) => SqlValue::Text(hex::encode(b)),
                    };
                    cols.push(val);
                }
                out.push(SqlRow { cols });
            }
            Ok(out)
        }
    }

    fn bind_rusqlite(stmt: &mut rusqlite::Statement<'_>, params: &[SqlValue]) -> Result<()> {
        for (i, val) in params.iter().enumerate() {
            let idx = i + 1;
            match val {
                SqlValue::Null => stmt.raw_bind_parameter(idx, rusqlite::types::Null)?,
                SqlValue::Int(n) => stmt.raw_bind_parameter(idx, *n)?,
                SqlValue::Text(s) => stmt.raw_bind_parameter(idx, s.as_str())?,
            }
        }
        Ok(())
    }
}

#[cfg(all(windows, not(feature = "bundled-sqlite")))]
mod backend {
    use super::*;
    use anyhow::{Context, anyhow};
    use std::ffi::{CStr, CString, c_char, c_int, c_void};
    use std::ptr;
    use std::sync::OnceLock;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};

    const SQLITE_OK: c_int = 0;
    const SQLITE_ROW: c_int = 100;
    const SQLITE_DONE: c_int = 101;
    const SQLITE_OPEN_READWRITE: c_int = 0x00000002;
    const SQLITE_OPEN_CREATE: c_int = 0x00000004;
    const SQLITE_OPEN_FULLMUTEX: c_int = 0x00010000;
    const SQLITE_INTEGER: c_int = 1;
    const SQLITE_FLOAT: c_int = 2;
    const SQLITE_TEXT: c_int = 3;
    const SQLITE_NULL: c_int = 5;

    #[repr(C)]
    struct Sqlite3Handle {
        _private: [u8; 0],
    }

    #[repr(C)]
    struct Sqlite3Stmt {
        _private: [u8; 0],
    }

    type FnOpenV2 = unsafe extern "C" fn(
        *const c_char,
        *mut *mut Sqlite3Handle,
        c_int,
        *const c_char,
    ) -> c_int;
    type FnCloseV2 = unsafe extern "C" fn(*mut Sqlite3Handle) -> c_int;
    type FnBusyTimeout = unsafe extern "C" fn(*mut Sqlite3Handle, c_int) -> c_int;
    type FnExec = unsafe extern "C" fn(
        *mut Sqlite3Handle,
        *const c_char,
        *const c_void,
        *mut c_void,
        *mut *mut c_char,
    ) -> c_int;
    type FnFree = unsafe extern "C" fn(*mut c_void);
    type FnErrmsg = unsafe extern "C" fn(*mut Sqlite3Handle) -> *const c_char;
    type FnPrepareV2 = unsafe extern "C" fn(
        *mut Sqlite3Handle,
        *const c_char,
        c_int,
        *mut *mut Sqlite3Stmt,
        *mut *const c_char,
    ) -> c_int;
    type FnStep = unsafe extern "C" fn(*mut Sqlite3Stmt) -> c_int;
    type FnFinalize = unsafe extern "C" fn(*mut Sqlite3Stmt) -> c_int;
    type FnBindNull = unsafe extern "C" fn(*mut Sqlite3Stmt, c_int) -> c_int;
    type FnBindInt64 = unsafe extern "C" fn(*mut Sqlite3Stmt, c_int, i64) -> c_int;
    type FnBindText = unsafe extern "C" fn(
        *mut Sqlite3Stmt,
        c_int,
        *const c_char,
        c_int,
        isize,
    ) -> c_int;
    type FnColumnCount = unsafe extern "C" fn(*mut Sqlite3Stmt) -> c_int;
    type FnColumnType = unsafe extern "C" fn(*mut Sqlite3Stmt, c_int) -> c_int;
    type FnColumnInt64 = unsafe extern "C" fn(*mut Sqlite3Stmt, c_int) -> i64;
    type FnColumnText = unsafe extern "C" fn(*mut Sqlite3Stmt, c_int) -> *const u8;
    type FnColumnBytes = unsafe extern "C" fn(*mut Sqlite3Stmt, c_int) -> c_int;
    type FnChanges = unsafe extern "C" fn(*mut Sqlite3Handle) -> c_int;

    struct WinSqliteApi {
        open_v2: FnOpenV2,
        close_v2: FnCloseV2,
        busy_timeout: FnBusyTimeout,
        exec: FnExec,
        free: FnFree,
        errmsg: FnErrmsg,
        prepare_v2: FnPrepareV2,
        step: FnStep,
        finalize: FnFinalize,
        bind_null: FnBindNull,
        bind_int64: FnBindInt64,
        bind_text: FnBindText,
        column_count: FnColumnCount,
        column_type: FnColumnType,
        column_int64: FnColumnInt64,
        column_text: FnColumnText,
        column_bytes: FnColumnBytes,
        changes: FnChanges,
    }

    unsafe impl Send for WinSqliteApi {}
    unsafe impl Sync for WinSqliteApi {}

    static API: OnceLock<Result<WinSqliteApi, String>> = OnceLock::new();

    fn get_api() -> Result<&'static WinSqliteApi> {
        let res = API.get_or_init(|| unsafe {
            let dll_name = CString::new("winsqlite3.dll").unwrap();
            let module = LoadLibraryA(dll_name.as_ptr() as *const u8);
            if module.is_null() {
                return Err("failed to load System32\\winsqlite3.dll".into());
            }
            macro_rules! load_sym {
                ($name:literal, $ty:ty) => {{
                    let sym = CString::new($name).unwrap();
                    let ptr = GetProcAddress(module, sym.as_ptr() as *const u8);
                    match ptr {
                        Some(f) => std::mem::transmute::<_, $ty>(f),
                        None => return Err(format!("winsqlite3.dll missing symbol {}", $name)),
                    }
                }};
            }
            Ok(WinSqliteApi {
                open_v2: load_sym!("sqlite3_open_v2", FnOpenV2),
                close_v2: load_sym!("sqlite3_close_v2", FnCloseV2),
                busy_timeout: load_sym!("sqlite3_busy_timeout", FnBusyTimeout),
                exec: load_sym!("sqlite3_exec", FnExec),
                free: load_sym!("sqlite3_free", FnFree),
                errmsg: load_sym!("sqlite3_errmsg", FnErrmsg),
                prepare_v2: load_sym!("sqlite3_prepare_v2", FnPrepareV2),
                step: load_sym!("sqlite3_step", FnStep),
                finalize: load_sym!("sqlite3_finalize", FnFinalize),
                bind_null: load_sym!("sqlite3_bind_null", FnBindNull),
                bind_int64: load_sym!("sqlite3_bind_int64", FnBindInt64),
                bind_text: load_sym!("sqlite3_bind_text", FnBindText),
                column_count: load_sym!("sqlite3_column_count", FnColumnCount),
                column_type: load_sym!("sqlite3_column_type", FnColumnType),
                column_int64: load_sym!("sqlite3_column_int64", FnColumnInt64),
                column_text: load_sym!("sqlite3_column_text", FnColumnText),
                column_bytes: load_sym!("sqlite3_column_bytes", FnColumnBytes),
                changes: load_sym!("sqlite3_changes", FnChanges),
            })
        });
        res.as_ref().map_err(|e| anyhow!("{e}"))
    }

    pub struct SqliteConn {
        handle: *mut Sqlite3Handle,
        api: &'static WinSqliteApi,
    }

    // Protected by std::sync::Mutex in Database; opened with SQLITE_OPEN_FULLMUTEX.
    unsafe impl Send for SqliteConn {}

    impl Drop for SqliteConn {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe {
                    (self.api.close_v2)(self.handle);
                }
                self.handle = ptr::null_mut();
            }
        }
    }

    struct StmtGuard {
        stmt: *mut Sqlite3Stmt,
        api: &'static WinSqliteApi,
    }

    impl Drop for StmtGuard {
        fn drop(&mut self) {
            if !self.stmt.is_null() {
                unsafe {
                    (self.api.finalize)(self.stmt);
                }
            }
        }
    }

    impl SqliteConn {
        pub fn open(path: &Path) -> Result<Self> {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            let path_str = path.to_string_lossy();
            Self::open_raw(&path_str)
                .with_context(|| format!("failed to open SQLite database at {}", path.display()))
        }

        pub fn open_in_memory() -> Result<Self> {
            Self::open_raw(":memory:")
        }

        fn open_raw(target: &str) -> Result<Self> {
            let api = get_api()?;
            let c_path = CString::new(target)?;
            let mut handle: *mut Sqlite3Handle = ptr::null_mut();
            let flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX;
            let rc = unsafe { (api.open_v2)(c_path.as_ptr(), &mut handle, flags, ptr::null()) };
            if rc != SQLITE_OK || handle.is_null() {
                let msg = if !handle.is_null() {
                    let s = unsafe { CStr::from_ptr((api.errmsg)(handle)) }
                        .to_string_lossy()
                        .into_owned();
                    unsafe { (api.close_v2)(handle) };
                    s
                } else {
                    format!("sqlite3_open_v2 returned code {rc}")
                };
                bail!("SQLite open failed: {msg}");
            }
            unsafe {
                (api.busy_timeout)(handle, 5000);
            }
            Ok(Self { handle, api })
        }

        fn last_err(&self) -> String {
            unsafe {
                let p = (self.api.errmsg)(self.handle);
                if p.is_null() {
                    "unknown SQLite error".into()
                } else {
                    CStr::from_ptr(p).to_string_lossy().into_owned()
                }
            }
        }

        pub fn execute_batch(&self, sql: &str) -> Result<()> {
            let c_sql = CString::new(sql)?;
            let mut errmsg: *mut c_char = ptr::null_mut();
            let rc = unsafe {
                (self.api.exec)(
                    self.handle,
                    c_sql.as_ptr(),
                    ptr::null(),
                    ptr::null_mut(),
                    &mut errmsg,
                )
            };
            if rc != SQLITE_OK {
                let msg = if !errmsg.is_null() {
                    let s = unsafe { CStr::from_ptr(errmsg) }
                        .to_string_lossy()
                        .into_owned();
                    unsafe { (self.api.free)(errmsg as *mut c_void) };
                    s
                } else {
                    self.last_err()
                };
                bail!("SQLite execute_batch failed ({rc}): {msg}");
            }
            Ok(())
        }

        fn prepare_and_bind(&self, sql: &str, params: &[SqlValue]) -> Result<StmtGuard> {
            let mut stmt: *mut Sqlite3Stmt = ptr::null_mut();
            let rc = unsafe {
                (self.api.prepare_v2)(
                    self.handle,
                    sql.as_ptr() as *const c_char,
                    sql.len() as c_int,
                    &mut stmt,
                    ptr::null_mut(),
                )
            };
            if rc != SQLITE_OK || stmt.is_null() {
                bail!("SQLite prepare failed ({rc}): {} | SQL: {sql}", self.last_err());
            }
            let guard = StmtGuard {
                stmt,
                api: self.api,
            };

            const SQLITE_TRANSIENT: isize = -1;
            for (i, val) in params.iter().enumerate() {
                let idx = (i + 1) as c_int;
                let brc = unsafe {
                    match val {
                        SqlValue::Null => (self.api.bind_null)(guard.stmt, idx),
                        SqlValue::Int(n) => (self.api.bind_int64)(guard.stmt, idx, *n),
                        SqlValue::Text(s) => (self.api.bind_text)(
                            guard.stmt,
                            idx,
                            s.as_ptr() as *const c_char,
                            s.len() as c_int,
                            SQLITE_TRANSIENT,
                        ),
                    }
                };
                if brc != SQLITE_OK {
                    bail!("SQLite bind param {idx} failed ({brc}): {}", self.last_err());
                }
            }
            Ok(guard)
        }

        pub fn execute(&self, sql: &str, params: &[SqlValue]) -> Result<usize> {
            let guard = self.prepare_and_bind(sql, params)?;
            let rc = unsafe { (self.api.step)(guard.stmt) };
            if rc != SQLITE_DONE && rc != SQLITE_ROW {
                bail!("SQLite execute failed ({rc}): {}", self.last_err());
            }
            let changed = unsafe { (self.api.changes)(self.handle) };
            Ok(changed.max(0) as usize)
        }

        pub fn query_all(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<SqlRow>> {
            let guard = self.prepare_and_bind(sql, params)?;
            let col_count = unsafe { (self.api.column_count)(guard.stmt) };
            let mut out = Vec::new();
            loop {
                let rc = unsafe { (self.api.step)(guard.stmt) };
                if rc == SQLITE_ROW {
                    let mut cols = Vec::with_capacity(col_count as usize);
                    for i in 0..col_count {
                        let col_type = unsafe { (self.api.column_type)(guard.stmt, i) };
                        let val = match col_type {
                            SQLITE_NULL => SqlValue::Null,
                            SQLITE_INTEGER => {
                                let n = unsafe { (self.api.column_int64)(guard.stmt, i) };
                                SqlValue::Int(n)
                            }
                            SQLITE_TEXT | SQLITE_FLOAT | _ => {
                                let ptr = unsafe { (self.api.column_text)(guard.stmt, i) };
                                let len = unsafe { (self.api.column_bytes)(guard.stmt, i) };
                                if ptr.is_null() || len <= 0 {
                                    SqlValue::Text(String::new())
                                } else {
                                    let slice =
                                        unsafe { std::slice::from_raw_parts(ptr, len as usize) };
                                    SqlValue::Text(String::from_utf8_lossy(slice).into_owned())
                                }
                            }
                        };
                        cols.push(val);
                    }
                    out.push(SqlRow { cols });
                } else if rc == SQLITE_DONE {
                    break;
                } else {
                    bail!("SQLite step failed ({rc}): {}", self.last_err());
                }
            }
            Ok(out)
        }
    }
}

pub use backend::SqliteConn;

impl SqliteConn {
    pub fn query_opt(&self, sql: &str, params: &[SqlValue]) -> Result<Option<SqlRow>> {
        let mut rows = self.query_all(sql, params)?;
        Ok(if rows.is_empty() {
            None
        } else {
            Some(rows.remove(0))
        })
    }
}
