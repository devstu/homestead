//! A file that says the agent has authenticated. The installer waits for it. Cleared at boot.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
pub const RUN_DIR: &str = "/var/run/homestead";
#[cfg(not(target_os = "macos"))]
pub const RUN_DIR: &str = "/run/homestead";

fn marker() -> PathBuf {
    Path::new(RUN_DIR).join("connected")
}

pub fn mark() {
    let _ = fs::create_dir_all(RUN_DIR);
    let _ = fs::write(marker(), "");
}

pub fn clear() {
    let _ = fs::remove_file(marker());
}

pub fn wait(timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if marker().exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    false
}
