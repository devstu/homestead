use std::collections::BTreeSet;

use chrono::Utc;
use homestead_common::os::OsType;
use homestead_common::protocol::{
    DiskInfo, GpuInfo, HeartbeatPayload, InstalledApp, MachineProfile, MonitorInfo,
    NetworkAdapterInfo, SshStatus,
};
use sysinfo::{Disks, Networks, System, Users};

use crate::ssh_bootstrap;
use crate::state::read_windows_machine_guid;

/// Collect initial hardware, OS, disk, network, user, and SSH profile.
pub fn collect_profile() -> MachineProfile {
    let mut sys = System::new_all();
    sys.refresh_all();

    let hostname = current_hostname();
    let machine_guid = read_windows_machine_guid();

    let (os_name, os_version, os_build) = collect_os_details();

    let cpu_brand = sys
        .cpus()
        .first()
        .map(|c| c.brand().trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Unknown CPU".into());
    let cpu_cores = sys.cpus().len() as u32;
    let memory_total_mb = sys.total_memory() / (1024 * 1024);

    let disks_info = Disks::new_with_refreshed_list();
    let disks: Vec<DiskInfo> = real_disks(&disks_info)
        .into_iter()
        .map(|d| DiskInfo {
            name: d.name().to_string_lossy().into_owned(),
            mount_point: d.mount_point().to_string_lossy().into_owned(),
            total_gb: d.total_space() / (1024 * 1024 * 1024),
            available_gb: d.available_space() / (1024 * 1024 * 1024),
            file_system: d.file_system().to_string_lossy().into_owned(),
        })
        .collect();

    let network_adapters = collect_network_adapters();

    let users_info = Users::new_with_refreshed_list();
    let mut local_users: Vec<String> = users_info
        .list()
        .iter()
        .filter(|u| is_person(u))
        .map(|u| u.name().to_string())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if local_users.is_empty() {
        if let Ok(u) = std::env::var("USERNAME") {
            local_users.push(u);
        }
    }

    let deep = collect_windows_deep_details();
    let uptime_secs = System::uptime();
    let pending_reboot = check_pending_reboot();
    let ssh_status = Some(ssh_bootstrap::probe_ssh_status());

    MachineProfile {
        hostname,
        machine_guid,
        os_name,
        os_version,
        os_build,
        cpu_brand,
        cpu_cores,
        memory_total_mb,
        gpus: deep.gpus,
        disks,
        network_adapters,
        local_users,
        logged_in_user: deep.logged_in_user,
        uptime_secs,
        pending_reboot,
        ssh_status,
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        system_manufacturer: deep.system_manufacturer,
        system_model: deep.system_model,
        motherboard: deep.motherboard,
        monitors: deep.monitors,
        admin_users: deep.admin_users,
        defender_enabled: deep.defender_enabled,
        realtime_protection: deep.realtime_protection,
        windows_update_pending_count: deep.windows_update_pending_count,
        windows_update_summary: deep.windows_update_summary,
        installed_apps: deep.installed_apps,
        os: Some(OsType::current()),
    }
}

/// Collect lightweight heartbeat payload (sent every ~30s).
pub fn collect_heartbeat() -> HeartbeatPayload {
    let adapters = collect_network_adapters();
    let (lan_ip, tailscale_ip) = extract_ips_from_adapters(&adapters);
    let logged_in_user = probe_logged_in_user_fast();
    let ssh_running = Some(ssh_bootstrap::probe_ssh_status().running);

    HeartbeatPayload {
        hostname: current_hostname(),
        lan_ip,
        tailscale_ip,
        logged_in_user,
        uptime_secs: System::uptime(),
        pending_reboot: check_pending_reboot(),
        ssh_running,
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        timestamp: Utc::now(),
    }
}

pub fn current_hostname() -> String {
    #[cfg(target_os = "macos")]
    if let Some(name) = crate::macos::computer_name() {
        return name;
    }
    System::host_name()
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "UNKNOWN".to_string())
}

fn collect_network_adapters() -> Vec<NetworkAdapterInfo> {
    let networks = Networks::new_with_refreshed_list();
    let mut out = Vec::new();
    for (name, data) in networks.list() {
        let mut ipv4 = Vec::new();
        let mut ipv6 = Vec::new();
        for ip_net in data.ip_networks() {
            match ip_net.addr {
                std::net::IpAddr::V4(v4) => {
                    if !v4.is_loopback() && !v4.is_link_local() {
                        ipv4.push(v4.to_string());
                    }
                }
                std::net::IpAddr::V6(v6) => {
                    if !v6.is_loopback() {
                        ipv6.push(v6.to_string());
                    }
                }
            }
        }
        if ipv4.is_empty() && ipv6.is_empty() {
            continue;
        }
        ipv4.sort();
        ipv6.sort();
        out.push(NetworkAdapterInfo {
            name: name.clone(),
            mac_address: data.mac_address().to_string(),
            ipv4_addrs: ipv4,
            ipv6_addrs: ipv6,
        });
    }

    // The server takes the LAN IP from the first adapter. On Linux and macOS that is the default route's.
    #[cfg(target_os = "linux")]
    let default_route = crate::linux::default_route_interface();
    #[cfg(target_os = "macos")]
    let default_route = crate::macos::default_route_interface();
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let default_route: Option<String> = None;
    let is_default = |name: &str| default_route.as_deref() == Some(name);
    #[cfg(target_os = "linux")]
    out.retain(|a| is_default(&a.name) || !crate::linux::is_container_interface(&a.name));
    #[cfg(target_os = "macos")]
    out.retain(|a| {
        let tailscale = a.ipv4_addrs.iter().any(|ip| is_tailscale_ipv4(ip));
        is_default(&a.name) || crate::macos::is_reported_interface(&a.name, tailscale)
    });

    // Sort deterministically: prefer real LAN adapters (Ethernet/Wi-Fi) before virtual/hypervisor switches.
    out.sort_by(|a, b| {
        is_default(&b.name)
            .cmp(&is_default(&a.name))
            .then_with(|| adapter_priority(&a.name).cmp(&adapter_priority(&b.name)))
            .then_with(|| a.name.cmp(&b.name))
    });

    // Ensure Tailscale Wintun IPv4 (100.64.0.0/10) is captured even if sysinfo skips tunnel adapters.
    let has_ts = out.iter().any(|a| {
        a.ipv4_addrs.iter().any(|ip| is_tailscale_ipv4(ip))
    });
    if !has_ts {
        if let Some(ts_ip) = probe_tailscale_ipv4() {
            out.push(NetworkAdapterInfo {
                name: "Tailscale".into(),
                mac_address: String::new(),
                ipv4_addrs: vec![ts_ip],
                ipv6_addrs: Vec::new(),
            });
        }
    }

    out
}

/// Skip system accounts, which on Linux and macOS share the user list with people.
fn is_person(user: &sysinfo::User) -> bool {
    #[cfg(target_os = "linux")]
    return matches!(**user.id(), 0 | 1000..=60000);
    // `nobody` is -2, which reads as a huge number here.
    #[cfg(target_os = "macos")]
    return (501..0x8000_0000).contains(&**user.id()) && !user.name().starts_with('_');
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = user;
        true
    }
}

/// Mounted disks. On Linux, leaves out virtual filesystems and repeat mounts of the same device.
/// On macOS, leaves out the system's own volumes, which share the main disk's space.
fn real_disks(disks: &Disks) -> Vec<&sysinfo::Disk> {
    let list = disks.list().iter();
    #[cfg(target_os = "linux")]
    {
        let mut real: Vec<_> = list
            .filter(|d| {
                let fs = d.file_system().to_string_lossy();
                !matches!(&*fs, "overlay" | "tmpfs" | "squashfs" | "ramfs" | "nsfs" | "efivarfs")
                    && !fs.starts_with("fuse")
            })
            .collect();
        real.sort_by_key(|d| d.mount_point().as_os_str().len());
        let mut seen = BTreeSet::new();
        real.retain(|d| seen.insert(d.name().to_os_string()));
        real
    }
    #[cfg(target_os = "macos")]
    return list
        .filter(|d| !d.mount_point().starts_with("/System"))
        .collect();
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    list.collect()
}

fn adapter_priority(name: &str) -> u8 {
    let lower = name.to_ascii_lowercase();
    if lower.contains("vethernet")
        || lower.contains("wsl")
        || lower.contains("hyper-v")
        || lower.contains("vmware")
        || lower.contains("virtual")
        || lower.contains("docker")
        || lower.contains("tailscale")
        || lower.contains("loopback")
    {
        2
    } else if lower.contains("ethernet") || lower.contains("wi-fi") || lower.contains("wlan") {
        0
    } else {
        1
    }
}

fn is_tailscale_ipv4(ip: &str) -> bool {
    if let Ok(addr) = ip.parse::<std::net::Ipv4Addr>() {
        let [o1, o2, ..] = addr.octets();
        return o1 == 100 && (64..=127).contains(&o2);
    }
    false
}

fn probe_tailscale_ipv4() -> Option<String> {
    #[cfg(windows)]
    {
        if let Ok(out) = std::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceAlias -like '*Tailscale*' -or $_.IPAddress -like '100.*' } | Select-Object -First 1 -ExpandProperty IPAddress)",
            ])
            .output()
        {
            if out.status.success() {
                let ip = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if is_tailscale_ipv4(&ip) {
                    return Some(ip);
                }
            }
        }
    }
    None
}

fn extract_ips_from_adapters(adapters: &[NetworkAdapterInfo]) -> (Option<String>, Option<String>) {
    let mut lan = None;
    let mut ts = None;
    for a in adapters {
        for ip in &a.ipv4_addrs {
            if is_tailscale_ipv4(ip) {
                if ts.is_none() {
                    ts = Some(ip.clone());
                }
            } else if lan.is_none() {
                lan = Some(ip.clone());
            }
        }
    }
    (lan, ts)
}

#[cfg(windows)]
fn collect_os_details() -> (String, String, Option<String>) {
    let product = read_reg_sz(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "ProductName",
    );
    let display_ver = read_reg_sz(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "DisplayVersion",
    )
    .or_else(|| {
        read_reg_sz(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "ReleaseId",
        )
    });
    let build = read_reg_sz(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "CurrentBuildNumber",
    );

    // Windows 11 still reports "Windows 10 ..." in ProductName for legacy compat; normalize when build >= 22000
    let mut os_name = product.unwrap_or_else(|| System::name().unwrap_or_else(|| "Windows".into()));
    if let Some(ref b) = build {
        if let Ok(bn) = b.parse::<u32>() {
            if bn >= 22000 && os_name.contains("Windows 10") {
                os_name = os_name.replace("Windows 10", "Windows 11");
            }
        }
    }
    let os_version = display_ver
        .or_else(System::os_version)
        .unwrap_or_else(|| "unknown".into());
    (os_name, os_version, build)
}

#[cfg(target_os = "macos")]
fn collect_os_details() -> (String, String, Option<String>) {
    (
        "macOS".into(),
        System::os_version().unwrap_or_else(|| "unknown".into()),
        crate::macos::build(),
    )
}

#[cfg(not(any(windows, target_os = "macos")))]
fn collect_os_details() -> (String, String, Option<String>) {
    (
        System::name().unwrap_or_else(|| "Unknown OS".into()),
        System::os_version().unwrap_or_else(|| "unknown".into()),
        System::kernel_version(),
    )
}

#[cfg(windows)]
pub fn check_pending_reboot() -> bool {
    let cbs_or_wu = reg_key_exists(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
    ) || reg_key_exists(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
    );
    if cbs_or_wu {
        return true;
    }
    // Also detect pending computer rename (ActiveComputerName != ComputerName)
    let active = read_reg_sz(
        r"SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName",
        "ComputerName",
    );
    let pending = read_reg_sz(
        r"SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName",
        "ComputerName",
    );
    match (active, pending) {
        (Some(a), Some(p)) => !a.eq_ignore_ascii_case(&p),
        _ => false,
    }
}

#[cfg(not(windows))]
pub fn check_pending_reboot() -> bool {
    #[cfg(target_os = "linux")]
    return crate::linux::reboot_needed();
    #[cfg(not(target_os = "linux"))]
    false
}

#[derive(Default)]
struct DeepWindowsDetails {
    gpus: Vec<GpuInfo>,
    logged_in_user: Option<String>,
    system_manufacturer: Option<String>,
    system_model: Option<String>,
    motherboard: Option<String>,
    monitors: Vec<MonitorInfo>,
    admin_users: Vec<String>,
    defender_enabled: Option<bool>,
    realtime_protection: Option<bool>,
    windows_update_pending_count: Option<u32>,
    windows_update_summary: Option<String>,
    installed_apps: Vec<InstalledApp>,
}

#[cfg(windows)]
fn collect_windows_deep_details() -> DeepWindowsDetails {
    // Single PowerShell invocation to gather hardware, monitors, admins, Defender/WU health, and installed apps.
    let script = r#"
$ProgressPreference = 'SilentlyContinue'
$cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue | Select-Object -First 1
$bb = Get-CimInstance Win32_BaseBoard -ErrorAction SilentlyContinue | Select-Object -First 1
$vcs = @(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue)
$gpus = @($vcs | ForEach-Object {
    @{
        name = [string]$_.Name
        vram_mb = if ($_.AdapterRAM) { [uint64]([math]::Round($_.AdapterRAM / 1MB)) } else { $null }
        driver_version = if ($_.DriverVersion) { [string]$_.DriverVersion } else { $null }
    }
})
$resList = @($vcs | Where-Object { $_.CurrentHorizontalResolution -and $_.CurrentVerticalResolution } | ForEach-Object { "$($_.CurrentHorizontalResolution)x$($_.CurrentVerticalResolution)" })
$mons = @()
try {
    $wmiMons = @(Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorID -ErrorAction Stop)
    for ($i = 0; $i -lt $wmiMons.Count; $i++) {
        $m = $wmiMons[$i]
        $n = ''
        if ($m.UserFriendlyName) {
            $n = (-join ($m.UserFriendlyName | Where-Object { $_ -ne 0 } | ForEach-Object { [char]$_ })).Trim()
        }
        if (-not $n -and $m.ManufacturerName) {
            $n = (-join ($m.ManufacturerName | Where-Object { $_ -ne 0 } | ForEach-Object { [char]$_ })).Trim()
        }
        if (-not $n) { $n = "Monitor $($i + 1)" }
        $res = if ($i -lt $resList.Count) { $resList[$i] } elseif ($resList.Count -gt 0) { $resList[0] } else { $null }
        $mons += @{ name = $n; resolution = $res }
    }
} catch {}
if ($mons.Count -eq 0 -and $resList.Count -gt 0) {
    for ($i = 0; $i -lt $resList.Count; $i++) {
        $mons += @{ name = "Display $($i + 1)"; resolution = $resList[$i] }
    }
}
$admins = @()
try {
    $grp = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction Stop
    $admins = @(Get-LocalGroupMember -Group $grp.Name -ErrorAction Stop | ForEach-Object { [string]$_.Name })
} catch {
    try {
        $admins = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop | ForEach-Object { [string]$_.Name })
    } catch {}
}
$defEnabled = $null
$rtProt = $null
try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    $defEnabled = [bool]$mp.AntivirusEnabled
    $rtProt = [bool]$mp.RealTimeProtectionEnabled
} catch {}
$wuCount = $null
$wuSummary = $null
try {
    $sess = New-Object -ComObject Microsoft.Update.Session
    $searcher = $sess.CreateUpdateSearcher()
    $searcher.Online = $false
    $res = $searcher.Search("IsInstalled=0 and IsHidden=0")
    $wuCount = [int]$res.Updates.Count
    $wuSummary = if ($wuCount -eq 0) { "Up to date" } else { "$wuCount pending update(s)" }
} catch {
    $wuSummary = "Unavailable"
}
$appsMap = @{}
foreach ($p in @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
)) {
    Get-ItemProperty $p -ErrorAction SilentlyContinue | ForEach-Object {
        if ($_.DisplayName -and $_.SystemComponent -ne 1 -and -not $_.ParentKeyName) {
            $dn = ([string]$_.DisplayName).Trim()
            if ($dn -and -not $appsMap.ContainsKey($dn)) {
                $ver = if ($_.DisplayVersion) { ([string]$_.DisplayVersion).Trim() } else { $null }
                $pub = if ($_.Publisher) { ([string]$_.Publisher).Trim() } else { $null }
                if ($ver -eq '') { $ver = $null }
                if ($pub -eq '') { $pub = $null }
                $appsMap[$dn] = @{ name = $dn; version = $ver; publisher = $pub }
            }
        }
    }
}
$apps = @($appsMap.Keys | Sort-Object | Select-Object -First 200 | ForEach-Object { $appsMap[$_] })
$mbParts = @()
if ($bb -and $bb.Manufacturer) { $mbParts += ([string]$bb.Manufacturer).Trim() }
if ($bb -and $bb.Product) { $mbParts += ([string]$bb.Product).Trim() }
$mbStr = ($mbParts | Where-Object { $_ -ne '' }) -join ' '
@{
    gpus = $gpus
    user = if ($cs -and $cs.UserName) { [string]$cs.UserName } else { $null }
    system_manufacturer = if ($cs -and $cs.Manufacturer) { ([string]$cs.Manufacturer).Trim() } else { $null }
    system_model = if ($cs -and $cs.Model) { ([string]$cs.Model).Trim() } else { $null }
    motherboard = if ($mbStr) { $mbStr } else { $null }
    monitors = $mons
    admin_users = $admins
    defender_enabled = $defEnabled
    realtime_protection = $rtProt
    windows_update_pending_count = $wuCount
    windows_update_summary = $wuSummary
    installed_apps = $apps
} | ConvertTo-Json -Depth 5 -Compress
"#;

    let mut details = DeepWindowsDetails::default();
    let output = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output();

    if let Ok(out) = output {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(text.trim()) {
                if let Some(arr) = val.get("gpus").and_then(|v| v.as_array()) {
                    for g in arr {
                        if let Some(name) = g.get("name").and_then(|v| v.as_str()) {
                            details.gpus.push(GpuInfo {
                                name: name.to_string(),
                                vram_mb: g.get("vram_mb").and_then(|v| v.as_u64()),
                                driver_version: g
                                    .get("driver_version")
                                    .and_then(|v| v.as_str())
                                    .map(|s| s.to_string()),
                            });
                        }
                    }
                }
                details.logged_in_user = non_empty_str(val.get("user"));
                details.system_manufacturer = non_empty_str(val.get("system_manufacturer"));
                details.system_model = non_empty_str(val.get("system_model"));
                details.motherboard = non_empty_str(val.get("motherboard"));

                if let Some(arr) = val.get("monitors").and_then(|v| v.as_array()) {
                    for m in arr {
                        if let Some(name) = non_empty_str(m.get("name")) {
                            details.monitors.push(MonitorInfo {
                                name,
                                resolution: non_empty_str(m.get("resolution")),
                            });
                        }
                    }
                }
                if let Some(arr) = val.get("admin_users").and_then(|v| v.as_array()) {
                    for a in arr {
                        if let Some(s) = a.as_str().map(|x| x.trim()).filter(|x| !x.is_empty()) {
                            details.admin_users.push(s.to_string());
                        }
                    }
                }
                details.defender_enabled = val.get("defender_enabled").and_then(|v| v.as_bool());
                details.realtime_protection =
                    val.get("realtime_protection").and_then(|v| v.as_bool());
                details.windows_update_pending_count = val
                    .get("windows_update_pending_count")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as u32);
                details.windows_update_summary = non_empty_str(val.get("windows_update_summary"));

                if let Some(arr) = val.get("installed_apps").and_then(|v| v.as_array()) {
                    for app in arr {
                        if let Some(name) = non_empty_str(app.get("name")) {
                            details.installed_apps.push(InstalledApp {
                                name,
                                version: non_empty_str(app.get("version")),
                                publisher: non_empty_str(app.get("publisher")),
                            });
                        }
                    }
                }
            }
        }
    }

    if details.logged_in_user.is_none() {
        details.logged_in_user = probe_logged_in_user_fast();
    }
    details
}

#[cfg(windows)]
fn non_empty_str(v: Option<&serde_json::Value>) -> Option<String> {
    v.and_then(|x| x.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(target_os = "linux")]
fn collect_windows_deep_details() -> DeepWindowsDetails {
    use crate::linux;

    let pending = linux::pending_updates();
    let board = [linux::dmi("board_vendor"), linux::dmi("board_name")]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" ");
    DeepWindowsDetails {
        logged_in_user: linux::logged_in_user(),
        system_manufacturer: linux::dmi("sys_vendor"),
        system_model: linux::dmi("product_name"),
        motherboard: Some(board).filter(|b| !b.is_empty()),
        admin_users: linux::admin_users(),
        windows_update_pending_count: pending,
        windows_update_summary: Some(update_summary(pending)),
        ..Default::default()
    }
}

#[cfg(target_os = "macos")]
fn collect_windows_deep_details() -> DeepWindowsDetails {
    use crate::macos;

    let pending = macos::pending_updates();
    DeepWindowsDetails {
        logged_in_user: macos::logged_in_user(),
        system_manufacturer: Some("Apple".into()),
        system_model: macos::model(),
        admin_users: macos::admin_users(),
        windows_update_pending_count: pending,
        windows_update_summary: Some(update_summary(pending)),
        ..Default::default()
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn update_summary(pending: Option<u32>) -> String {
    match pending {
        Some(0) => "Up to date".into(),
        Some(n) => format!("{n} pending update(s)"),
        None => "Unavailable".into(),
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn collect_windows_deep_details() -> DeepWindowsDetails {
    DeepWindowsDetails {
        logged_in_user: probe_logged_in_user_fast(),
        ..Default::default()
    }
}

fn probe_logged_in_user_fast() -> Option<String> {
    #[cfg(windows)]
    {
        // Fast check using query user / env fallback
        if let Ok(out) = std::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "(Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue).UserName",
            ])
            .output()
        {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !s.is_empty() {
                    return Some(s);
                }
            }
        }
        std::env::var("USERNAME")
            .ok()
            .filter(|u| !u.is_empty() && !u.ends_with('$'))
    }
    #[cfg(target_os = "linux")]
    {
        crate::linux::logged_in_user()
    }
    #[cfg(target_os = "macos")]
    {
        crate::macos::logged_in_user()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        std::env::var("USER").ok().filter(|u| !u.is_empty())
    }
}

#[cfg(windows)]
fn read_reg_sz(subkey: &str, value: &str) -> Option<String> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, REG_SZ, RegCloseKey, RegOpenKeyExW,
        RegQueryValueExW,
    };

    let subkey_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let value_w: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let mut hkey: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey_w.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut hkey,
        ) != 0
        {
            return None;
        }
        let mut data_type = 0u32;
        let mut buf = [0u16; 256];
        let mut bytes = (buf.len() * 2) as u32;
        let rc = RegQueryValueExW(
            hkey,
            value_w.as_ptr(),
            std::ptr::null_mut(),
            &mut data_type,
            buf.as_mut_ptr() as *mut u8,
            &mut bytes,
        );
        RegCloseKey(hkey);
        if rc != 0 || data_type != REG_SZ {
            return None;
        }
        let len = (bytes as usize / 2).min(buf.len());
        let end = buf[..len].iter().position(|&c| c == 0).unwrap_or(len);
        let s = OsString::from_wide(&buf[..end])
            .to_string_lossy()
            .trim()
            .to_string();
        if s.is_empty() { None } else { Some(s) }
    }
}

#[cfg(windows)]
fn reg_key_exists(subkey: &str) -> bool {
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, RegCloseKey, RegOpenKeyExW,
    };
    let subkey_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey_w.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut hkey,
        );
        if rc == 0 {
            RegCloseKey(hkey);
            true
        } else {
            false
        }
    }
}

#[allow(dead_code)]
fn _assert_ssh_type(_: SshStatus) {}
