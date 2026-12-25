use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use ed25519_dalek::{SigningKey, VerifyingKey};
use homestead_common::auth::{
    derive_machine_id, generate_ed25519_keypair, signing_key_from_pem, signing_key_to_pem,
    verifying_key_to_b64,
};
use homestead_common::config::AgentConfig;
use uuid::Uuid;

#[cfg(windows)]
pub const DEFAULT_DATA_DIR: &str = r"C:\ProgramData\Homestead";
#[cfg(target_os = "macos")]
pub const DEFAULT_DATA_DIR: &str = "/Library/Application Support/Homestead";
#[cfg(not(any(windows, target_os = "macos")))]
pub const DEFAULT_DATA_DIR: &str = "/var/lib/homestead";

#[derive(Clone)]
pub struct AgentIdentity {
    pub machine_id: String,
    pub signing_key: SigningKey,
    pub verifying_key: VerifyingKey,
    pub public_key_b64: String,
}

pub struct AgentPaths {
    pub data_dir: PathBuf,
    pub config_path: PathBuf,
    pub key_path: PathBuf,
    pub machine_id_path: PathBuf,
}

impl AgentPaths {
    pub fn from_data_dir(data_dir: &Path) -> Self {
        Self {
            data_dir: data_dir.to_path_buf(),
            config_path: data_dir.join("homestead.toml"),
            key_path: data_dir.join("agent.key"),
            machine_id_path: data_dir.join("machine_id"),
        }
    }

    pub fn ensure_dir(&self) -> Result<()> {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        // Holds the agent's private key and, until enrollment, the household token.
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder
            .create(&self.data_dir)
            .with_context(|| format!("failed to create data dir {}", self.data_dir.display()))
    }
}

/// Load or create persistent `machine_id` (seeded from the OS or hardware) and Ed25519 keypair.
pub fn load_or_create_identity(paths: &AgentPaths) -> Result<AgentIdentity> {
    paths.ensure_dir()?;

    let machine_id = if paths.machine_id_path.exists() {
        fs::read_to_string(&paths.machine_id_path)?
            .trim()
            .to_string()
    } else {
        let id = match identity_seed() {
            Some(guid) if !guid.trim().is_empty() => derive_machine_id(&guid),
            _ => Uuid::new_v4().to_string(),
        };
        fs::write(&paths.machine_id_path, format!("{id}\n"))?;
        id
    };

    let signing_key = if paths.key_path.exists() {
        let pem = fs::read_to_string(&paths.key_path)
            .with_context(|| format!("failed to read {}", paths.key_path.display()))?;
        signing_key_from_pem(&pem)?
    } else {
        let (sk, _vk) = generate_ed25519_keypair();
        let pem = signing_key_to_pem(&sk)?;
        fs::write(&paths.key_path, pem)
            .with_context(|| format!("failed to write {}", paths.key_path.display()))?;
        restrict_key_permissions(&paths.key_path);
        sk
    };

    let verifying_key = signing_key.verifying_key();
    let public_key_b64 = verifying_key_to_b64(&verifying_key);

    Ok(AgentIdentity {
        machine_id,
        signing_key,
        verifying_key,
        public_key_b64,
    })
}

fn identity_seed() -> Option<String> {
    #[cfg(target_os = "linux")]
    return crate::linux::identity_seed();
    #[cfg(target_os = "macos")]
    return crate::macos::identity_seed();
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    read_windows_machine_guid()
}

pub fn load_config(paths: &AgentPaths) -> Result<AgentConfig> {
    AgentConfig::load(&paths.config_path)
}

pub fn save_config(paths: &AgentPaths, cfg: &AgentConfig) -> Result<()> {
    paths.ensure_dir()?;
    cfg.save(&paths.config_path)
}

#[cfg(windows)]
pub fn read_windows_machine_guid() -> Option<String> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, REG_SZ, RegCloseKey, RegOpenKeyExW,
        RegQueryValueExW,
    };

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe {
        let subkey = to_wide(r"SOFTWARE\Microsoft\Cryptography");
        let mut hkey: HKEY = std::ptr::null_mut();
        let status = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut hkey,
        );
        if status != 0 {
            return None;
        }
        let val_name = to_wide("MachineGuid");
        let mut data_type: u32 = 0;
        let mut buf = [0u16; 128];
        let mut buf_bytes = (buf.len() * 2) as u32;
        let qstatus = RegQueryValueExW(
            hkey,
            val_name.as_ptr(),
            std::ptr::null_mut(),
            &mut data_type,
            buf.as_mut_ptr() as *mut u8,
            &mut buf_bytes,
        );
        RegCloseKey(hkey);
        if qstatus != 0 || data_type != REG_SZ {
            return None;
        }
        let wide_len = (buf_bytes as usize / 2).min(buf.len());
        let trimmed = &buf[..wide_len];
        let nul_pos = trimmed.iter().position(|&c| c == 0).unwrap_or(trimmed.len());
        let s = OsString::from_wide(&trimmed[..nul_pos])
            .to_string_lossy()
            .trim()
            .to_string();
        if s.is_empty() { None } else { Some(s) }
    }
}

#[cfg(not(windows))]
pub fn read_windows_machine_guid() -> Option<String> {
    std::fs::read_to_string("/etc/machine-id")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn restrict_key_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(windows)]
    {
        // Restrict key ACL to SYSTEM, Administrators, and the current user (so both the
        // LocalSystem Windows Service and non-elevated --foreground dev/test runs can read it).
        let mut args: Vec<String> = vec![
            "/inheritance:r".into(),
            "/grant:r".into(),
            "*S-1-5-18:(F)".into(),
            "/grant:r".into(),
            "*S-1-5-32-544:(F)".into(),
        ];
        if let Ok(user) = std::env::var("USERNAME") {
            let trimmed = user.trim();
            if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("SYSTEM") && !trimmed.ends_with('$') {
                args.push("/grant:r".into());
                args.push(format!("{trimmed}:(F)"));
            }
        }
        let _ = std::process::Command::new("icacls")
            .arg(path)
            .args(&args)
            .output();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_persists_across_loads() {
        let dir = tempfile::tempdir().unwrap();
        let paths = AgentPaths::from_data_dir(dir.path());
        let id1 = load_or_create_identity(&paths).unwrap();
        let id2 = load_or_create_identity(&paths).unwrap();
        assert_eq!(id1.machine_id, id2.machine_id);
        assert_eq!(id1.public_key_b64, id2.public_key_b64);
    }
}
