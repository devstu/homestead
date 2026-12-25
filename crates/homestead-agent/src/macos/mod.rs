//! macOS probes. The Mac agent only reports; it runs nothing the server sends.
//!
//! The parsers also build under `cfg(test)`, so their tests run on every development machine.

/// The `IOPlatformUUID` value in `ioreg` output.
#[cfg(any(target_os = "macos", test))]
fn parse_platform_uuid(ioreg: &str) -> Option<String> {
    ioreg
        .lines()
        .find(|l| l.contains("\"IOPlatformUUID\""))?
        .split('"')
        .nth(3)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// The interface in `route -n get default` output. A VPN's tunnel does not count: the LAN IP is wanted.
#[cfg(any(target_os = "macos", test))]
fn parse_default_route(route: &str) -> Option<String> {
    route
        .lines()
        .find_map(|l| l.trim().strip_prefix("interface:"))
        .map(str::trim)
        .filter(|name| !name.starts_with("utun"))
        .map(str::to_string)
}

/// Whether to report an interface: Wi-Fi, Ethernet, and Tailscale, but not the many internal ones.
#[cfg(any(target_os = "macos", test))]
pub fn is_reported_interface(name: &str, has_tailscale_ip: bool) -> bool {
    name.starts_with("en") || has_tailscale_ip
}

/// Members of the admin group in `dscl` output, without system accounts.
#[cfg(any(target_os = "macos", test))]
fn parse_admin_users(dscl: &str) -> Vec<String> {
    let mut users: Vec<String> = dscl
        .split_whitespace()
        .skip(1)
        .filter(|u| *u != "root" && !u.starts_with('_'))
        .map(str::to_string)
        .collect();
    users.sort();
    users
}

/// Owner of the screen. At the login window that is root.
#[cfg(any(target_os = "macos", test))]
fn parse_console_user(owner: &str) -> Option<String> {
    let owner = owner.trim();
    (!owner.is_empty() && owner != "root" && !owner.starts_with('_')).then(|| owner.to_string())
}

#[cfg(target_os = "macos")]
pub use platform::*;

#[cfg(target_os = "macos")]
mod platform {
    use std::process::Command;

    fn output_of(program: &str, args: &[&str]) -> Option<String> {
        let out = Command::new(program).args(args).output().ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn line_of(program: &str, args: &[&str]) -> Option<String> {
        output_of(program, args)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    /// Seed for this machine's Homestead ID.
    pub fn identity_seed() -> Option<String> {
        super::parse_platform_uuid(&output_of(
            "/usr/sbin/ioreg",
            &["-rd1", "-c", "IOPlatformExpertDevice"],
        )?)
        .map(|uuid| format!("macos:{uuid}"))
    }

    /// The Mac's own name. The Unix hostname can change with the network a laptop is on.
    pub fn computer_name() -> Option<String> {
        line_of("/usr/sbin/scutil", &["--get", "LocalHostName"])
    }

    pub fn build() -> Option<String> {
        line_of("/usr/bin/sw_vers", &["-buildVersion"])
    }

    pub fn model() -> Option<String> {
        line_of("/usr/sbin/sysctl", &["-n", "hw.model"])
    }

    pub fn default_route_interface() -> Option<String> {
        super::parse_default_route(&output_of("/sbin/route", &["-n", "get", "default"])?)
    }

    pub fn logged_in_user() -> Option<String> {
        super::parse_console_user(&output_of("/usr/bin/stat", &["-f", "%Su", "/dev/console"])?)
    }

    pub fn admin_users() -> Vec<String> {
        output_of(
            "/usr/bin/dscl",
            &[".", "-read", "/Groups/admin", "GroupMembership"],
        )
        .map(|s| super::parse_admin_users(&s))
        .unwrap_or_default()
    }

    /// Update count from the Mac's own last check, so nothing is downloaded or searched here.
    pub fn pending_updates() -> Option<u32> {
        line_of(
            "/usr/bin/plutil",
            &[
                "-extract",
                "LastUpdatesAvailable",
                "raw",
                "/Library/Preferences/com.apple.SoftwareUpdate.plist",
            ],
        )?
        .parse()
        .ok()
    }

    /// Whether Remote Login is on. launchd holds the port, so there is no sshd process to look for.
    pub fn ssh_enabled() -> bool {
        output_of("/bin/launchctl", &["print", "system/com.openssh.sshd"]).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_uuid_is_read_from_ioreg() {
        let ioreg = "+-o Mac15,9  <class IOPlatformExpertDevice>\n    {\n      \"model\" = <\"Mac15,9\">\n      \
            \"IOPlatformUUID\" = \"00000000-1111-2222-3333-444444444444\"\n    }\n";
        assert_eq!(
            parse_platform_uuid(ioreg).as_deref(),
            Some("00000000-1111-2222-3333-444444444444")
        );
        assert_eq!(parse_platform_uuid(""), None);
    }

    #[test]
    fn default_route_ignores_vpn_tunnels() {
        let route = "   route to: default\n    gateway: 192.168.1.1\n  interface: en0\n      flags: <UP>\n";
        assert_eq!(parse_default_route(route).as_deref(), Some("en0"));
        assert_eq!(parse_default_route("  interface: utun4\n"), None);
        assert_eq!(parse_default_route(""), None);
    }

    #[test]
    fn internal_interfaces_are_not_reported() {
        assert!(is_reported_interface("en0", false));
        assert!(is_reported_interface("utun4", true));
        for name in ["utun0", "bridge0", "awdl0", "llw0", "anpi0", "ap1", "vmenet0"] {
            assert!(!is_reported_interface(name, false), "{name}");
        }
    }

    #[test]
    fn admin_and_console_users_leave_out_system_accounts() {
        assert_eq!(
            parse_admin_users("GroupMembership: root morgan _mbsetupuser alex\n"),
            ["alex", "morgan"]
        );
        assert_eq!(parse_console_user("morgan\n").as_deref(), Some("morgan"));
        assert_eq!(parse_console_user("root\n"), None);
        assert_eq!(parse_console_user("_mbsetupuser\n"), None);
    }
}
