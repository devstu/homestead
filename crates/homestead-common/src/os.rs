//! Machine operating systems and the single list of what each one supports.

use serde::{Deserialize, Serialize};

/// Operating system family reported by an agent.
///
/// An agent that reports no OS predates this type and is treated as Windows (the `Default`).
/// An OS name this build does not know becomes `Unknown`, which supports nothing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
pub enum OsType {
    #[default]
    Windows,
    Linux,
    Macos,
    Unknown,
}

impl OsType {
    /// The OS this binary was built for.
    pub const fn current() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else if cfg!(target_os = "linux") {
            Self::Linux
        } else if cfg!(target_os = "macos") {
            Self::Macos
        } else {
            Self::Unknown
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Linux => "linux",
            Self::Macos => "macos",
            Self::Unknown => "unknown",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Windows => "Windows",
            Self::Linux => "Linux",
            Self::Macos => "macOS",
            Self::Unknown => "an unrecognized OS",
        }
    }

    /// File name of this OS's agent in the server's `downloads` folder.
    pub const fn agent_file_name(self) -> Option<&'static str> {
        match self {
            Self::Windows => Some("homestead-agent.exe"),
            Self::Linux => Some("homestead-agent-linux"),
            Self::Macos => Some("homestead-agent-macos"),
            Self::Unknown => None,
        }
    }

    /// The support list. The server checks it before sending anything to a machine.
    ///
    /// Add a feature here only once that OS's agent implements it.
    pub const fn supports(self, feature: Feature) -> bool {
        match self {
            Self::Windows => true,
            Self::Linux => matches!(
                feature,
                Feature::Profile | Feature::Exec | Feature::Shell | Feature::OsUpdate
            ),
            Self::Macos => matches!(feature, Feature::Profile),
            Self::Unknown => false,
        }
    }

    /// Whether `feature` stays off until someone turns on remote commands on the machine itself.
    ///
    /// Outside Windows this is everything except reports and OS updates, so that neither a stolen
    /// admin token nor a hacked server can take over the machine.
    pub const fn needs_opt_in(self, feature: Feature) -> bool {
        !matches!(self, Self::Windows) && !matches!(feature, Feature::Profile | Feature::OsUpdate)
    }

    /// Whether the server may use `feature` on a machine. The agent enforces this itself, using its
    /// own setting. The server checks what the agent reported, only to give a clear answer early.
    pub const fn allows(self, feature: Feature, remote_commands: bool) -> bool {
        self.supports(feature) && (remote_commands || !self.needs_opt_in(feature))
    }

    pub fn features(self, remote_commands: bool) -> Vec<Feature> {
        Feature::ALL
            .into_iter()
            .filter(|f| self.allows(*f, remote_commands))
            .collect()
    }
}

impl From<String> for OsType {
    fn from(s: String) -> Self {
        s.parse().unwrap_or(Self::Unknown)
    }
}

impl From<OsType> for String {
    fn from(os: OsType) -> Self {
        os.as_str().to_string()
    }
}

impl std::fmt::Display for OsType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Strict parsing for user input. Agent-reported values go through `From<String>` instead.
impl std::str::FromStr for OsType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "windows" => Ok(Self::Windows),
            "linux" => Ok(Self::Linux),
            "macos" | "mac" => Ok(Self::Macos),
            other => Err(format!(
                "invalid OS '{other}' (expected: windows, linux, macos)"
            )),
        }
    }
}

/// Something the server can ask of a machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Feature {
    Profile,
    Exec,
    Shell,
    SelfUpdate,
    Identify,
    Rename,
    SyncSshKeys,
    OsUpdate,
    Winget,
    Files,
    Reboot,
    Shutdown,
    Sleep,
    Wake,
    HealthCheck,
    CloseGames,
}

impl Feature {
    pub const ALL: [Self; 16] = [
        Self::Profile,
        Self::Exec,
        Self::Shell,
        Self::SelfUpdate,
        Self::Identify,
        Self::Rename,
        Self::SyncSshKeys,
        Self::OsUpdate,
        Self::Winget,
        Self::Files,
        Self::Reboot,
        Self::Shutdown,
        Self::Sleep,
        Self::Wake,
        Self::HealthCheck,
        Self::CloseGames,
    ];

    /// Reads after "does not support" in messages.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Profile => "profile refresh",
            Self::Exec => "remote commands",
            Self::Shell => "the remote shell",
            Self::SelfUpdate => "agent self-update",
            Self::Identify => "identify",
            Self::Rename => "rename",
            Self::SyncSshKeys => "SSH key sync",
            Self::OsUpdate => "OS updates",
            Self::Winget => "winget",
            Self::Files => "file transfer",
            Self::Reboot => "reboot",
            Self::Shutdown => "shutdown",
            Self::Sleep => "sleep",
            Self::Wake => "wake",
            Self::HealthCheck => "health checks",
            Self::CloseGames => "closing games",
        }
    }
}

impl Feature {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Profile => "profile",
            Self::Exec => "exec",
            Self::Shell => "shell",
            Self::SelfUpdate => "self_update",
            Self::Identify => "identify",
            Self::Rename => "rename",
            Self::SyncSshKeys => "sync_ssh_keys",
            Self::OsUpdate => "os_update",
            Self::Winget => "winget",
            Self::Files => "files",
            Self::Reboot => "reboot",
            Self::Shutdown => "shutdown",
            Self::Sleep => "sleep",
            Self::Wake => "wake",
            Self::HealthCheck => "health_check",
            Self::CloseGames => "close_games",
        }
    }
}

/// Longest group name accepted by [`normalize_group`].
pub const MAX_GROUP_LEN: usize = 32;

/// Clean a group name. Names are stored lowercase, so "Family" and "family" are one group.
pub fn normalize_group(raw: &str) -> Result<String, String> {
    let name = raw.trim().to_ascii_lowercase();
    if name.is_empty() {
        return Err("group name is empty".into());
    }
    if name.len() > MAX_GROUP_LEN {
        return Err(format!("group name is longer than {MAX_GROUP_LEN} characters"));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ' '))
    {
        return Err("group names may use only letters, digits, spaces, '-' and '_'".into());
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unrecognized_os_is_unknown_and_supports_nothing() {
        let os: OsType = serde_json::from_str(r#""freebsd""#).unwrap();
        assert_eq!(os, OsType::Unknown);
        assert!(os.features(true).is_empty());
        assert!(os.agent_file_name().is_none());
        // User input is strict, so a typo is an error rather than an empty match.
        assert!("freebsd".parse::<OsType>().is_err());
        assert!("unknown".parse::<OsType>().is_err());
    }

    #[test]
    fn os_names_roundtrip() {
        for os in [OsType::Windows, OsType::Linux, OsType::Macos, OsType::Unknown] {
            let json = serde_json::to_string(&os).unwrap();
            assert_eq!(serde_json::from_str::<OsType>(&json).unwrap(), os);
        }
    }

    #[test]
    fn remote_commands_are_off_outside_windows_until_turned_on() {
        assert_eq!(OsType::Windows.features(false), Feature::ALL);
        assert_eq!(OsType::Linux.features(false), [Feature::Profile, Feature::OsUpdate]);
        assert_eq!(
            OsType::Linux.features(true),
            [Feature::Profile, Feature::Exec, Feature::Shell, Feature::OsUpdate]
        );
        for on in [false, true] {
            assert_eq!(OsType::Macos.features(on), [Feature::Profile]);
        }
    }

    #[test]
    fn group_names_are_cleaned_and_validated() {
        assert_eq!(normalize_group("  Family PCs ").unwrap(), "family pcs");
        assert!(normalize_group("   ").is_err());
        assert!(normalize_group("a<b>").is_err());
        assert!(normalize_group(&"x".repeat(33)).is_err());
    }
}
