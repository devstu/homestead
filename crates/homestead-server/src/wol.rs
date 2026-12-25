use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};

use anyhow::{Context, Result, anyhow, bail};
use homestead_common::protocol::MachineProfile;

use crate::db::is_tailscale_ip;

const VIRTUAL_ADAPTER_KEYWORDS: &[&str] = &[
    "tailscale",
    "loopback",
    "hyper-v",
    "vethernet",
    "vmware",
    "virtualbox",
    "vbox",
    "bluetooth",
    "teredo",
    "isatap",
    "wsl",
    "docker",
    "zerotier",
    "wireguard",
    "nordlynx",
    "tap-windows",
    "openvpn",
    "virtual",
    "npcap",
    "pseudo",
];

/// Parse a MAC address string (`AA:BB:CC:DD:EE:FF`, `AA-BB-CC-DD-EE-FF`, `aabb.ccdd.eeff`, or `AABBCCDDEEFF`).
pub fn parse_mac_address(mac: &str) -> Result<[u8; 6]> {
    let trimmed = mac.trim();
    if trimmed.is_empty() {
        bail!("MAC address is empty");
    }

    let hex_str: String = if trimmed.contains(':') {
        let parts: Vec<&str> = trimmed.split(':').collect();
        if parts.len() != 6 || parts.iter().any(|p| p.len() != 2) {
            bail!("invalid colon-separated MAC address '{trimmed}'");
        }
        parts.concat()
    } else if trimmed.contains('-') {
        let parts: Vec<&str> = trimmed.split('-').collect();
        if parts.len() != 6 || parts.iter().any(|p| p.len() != 2) {
            bail!("invalid dash-separated MAC address '{trimmed}'");
        }
        parts.concat()
    } else if trimmed.contains('.') {
        let parts: Vec<&str> = trimmed.split('.').collect();
        if parts.len() != 3 || parts.iter().any(|p| p.len() != 4) {
            bail!("invalid dot-separated MAC address '{trimmed}'");
        }
        parts.concat()
    } else {
        if trimmed.len() != 12 {
            bail!("invalid MAC address '{trimmed}' (expected 12 hex digits)");
        }
        trimmed.to_string()
    };

    let bytes = hex::decode(&hex_str)
        .with_context(|| format!("invalid hex in MAC address '{trimmed}'"))?;
    let arr: [u8; 6] = bytes
        .try_into()
        .map_err(|_| anyhow!("MAC address '{trimmed}' must be 6 bytes"))?;

    if arr == [0u8; 6] {
        bail!("MAC address cannot be all zeros");
    }
    if arr == [0xFFu8; 6] {
        bail!("MAC address cannot be broadcast FF:FF:FF:FF:FF:FF");
    }
    Ok(arr)
}

/// Format a 6-byte MAC address as uppercase colon-separated hex (`AA:BB:CC:DD:EE:FF`).
pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Build a standard 102-byte Wake-on-LAN magic packet (6x `0xFF` followed by 16x MAC address).
pub fn build_magic_packet(mac: [u8; 6]) -> [u8; 102] {
    let mut packet = [0u8; 102];
    packet[..6].fill(0xFF);
    for i in 0..16 {
        let start = 6 + i * 6;
        packet[start..start + 6].copy_from_slice(&mac);
    }
    packet
}

fn is_virtual_adapter(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    VIRTUAL_ADAPTER_KEYWORDS
        .iter()
        .any(|kw| lower.contains(kw))
}

fn is_usable_lan_ipv4(ip: &str) -> bool {
    if ip.starts_with("127.") || ip.starts_with("169.254.") || is_tailscale_ip(ip) {
        return false;
    }
    ip.parse::<Ipv4Addr>().is_ok()
}

/// Select the best physical LAN adapter MAC address from a machine's profile.
///
/// Prefers a non-virtual adapter matching `lan_ip`, then any non-virtual adapter with a LAN IPv4,
/// then any non-virtual adapter, avoiding Tailscale/Loopback/Hyper-V/vEthernet/VMware/Bluetooth
/// whenever a physical adapter exists.
pub fn select_physical_lan_mac(profile: &MachineProfile, lan_ip: Option<&str>) -> Option<String> {
    let valid: Vec<(&homestead_common::protocol::NetworkAdapterInfo, [u8; 6])> = profile
        .network_adapters
        .iter()
        .filter_map(|a| parse_mac_address(&a.mac_address).ok().map(|m| (a, m)))
        .collect();

    if valid.is_empty() {
        return None;
    }

    // 1. Non-virtual adapter matching lan_ip
    if let Some(ip) = lan_ip {
        if let Some((_, mac)) = valid
            .iter()
            .find(|(a, _)| !is_virtual_adapter(&a.name) && a.ipv4_addrs.iter().any(|v| v == ip))
        {
            return Some(format_mac(*mac));
        }
    }

    // 2. Non-virtual adapter with any usable private/LAN IPv4
    if let Some((_, mac)) = valid
        .iter()
        .find(|(a, _)| !is_virtual_adapter(&a.name) && a.ipv4_addrs.iter().any(|v| is_usable_lan_ipv4(v)))
    {
        return Some(format_mac(*mac));
    }

    // 3. Any non-virtual adapter
    if let Some((_, mac)) = valid.iter().find(|(a, _)| !is_virtual_adapter(&a.name)) {
        return Some(format_mac(*mac));
    }

    // 4. Fallback: adapter matching lan_ip even if name looks virtual
    if let Some(ip) = lan_ip {
        if let Some((_, mac)) = valid
            .iter()
            .find(|(a, _)| a.ipv4_addrs.iter().any(|v| v == ip))
        {
            return Some(format_mac(*mac));
        }
    }

    // 5. Last resort: first valid MAC
    Some(format_mac(valid[0].1))
}

fn parse_broadcast_target(raw: &str) -> Result<SocketAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("broadcast address is empty");
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return Ok(sock);
    }
    if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
        return Ok(SocketAddr::V4(SocketAddrV4::new(ip, 9)));
    }
    bail!("invalid broadcast target '{trimmed}' (expected IPv4 or IPv4:port)")
}

/// Broadcast a Wake-on-LAN magic packet over UDP port 9.
///
/// Sends to `255.255.255.255:9`, plus a directed `/24` broadcast derived from `lan_ip`,
/// plus `explicit_broadcast` if provided. Returns the list of target addresses successfully sent to.
pub fn send_wol_packet(
    mac: [u8; 6],
    lan_ip: Option<&str>,
    explicit_broadcast: Option<&str>,
) -> Result<Vec<String>> {
    let packet = build_magic_packet(mac);
    let mut targets: Vec<SocketAddr> = Vec::new();
    let mut explicit_target: Option<SocketAddr> = None;

    if let Some(raw) = explicit_broadcast.map(str::trim).filter(|s| !s.is_empty()) {
        let addr = parse_broadcast_target(raw)?;
        explicit_target = Some(addr);
        targets.push(addr);
    }

    let global_bcast = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, 9));
    if !targets.contains(&global_bcast) {
        targets.push(global_bcast);
    }

    if let Some(ip_str) = lan_ip {
        if is_usable_lan_ipv4(ip_str) {
            if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
                let [a, b, c, _] = ip.octets();
                let directed = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(a, b, c, 255), 9));
                if !targets.contains(&directed) {
                    targets.push(directed);
                }
            }
        }
    }

    let socket = UdpSocket::bind("0.0.0.0:0").context("failed to bind UDP socket for Wake-on-LAN")?;
    socket
        .set_broadcast(true)
        .context("failed to enable SO_BROADCAST on UDP socket")?;

    let mut sent = Vec::new();
    let mut last_err: Option<std::io::Error> = None;

    for target in targets {
        match socket.send_to(&packet, target) {
            Ok(_) => sent.push(target.to_string()),
            Err(e) => {
                if explicit_target == Some(target) {
                    return Err(anyhow!("failed to send WoL packet to explicit target {target}: {e}"));
                }
                last_err = Some(e);
            }
        }
    }

    if sent.is_empty() {
        bail!(
            "failed to send Wake-on-LAN packet to any broadcast target: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "no targets".into())
        );
    }

    Ok(sent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use homestead_common::protocol::NetworkAdapterInfo;

    #[test]
    fn parses_various_mac_formats_and_rejects_invalid() {
        let expected = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        assert_eq!(parse_mac_address("aa:bb:cc:dd:ee:ff").unwrap(), expected);
        assert_eq!(parse_mac_address("AA-BB-CC-DD-EE-FF").unwrap(), expected);
        assert_eq!(parse_mac_address("aabb.ccdd.eeff").unwrap(), expected);
        assert_eq!(parse_mac_address("AABBCCDDEEFF").unwrap(), expected);
        assert_eq!(format_mac(expected), "AA:BB:CC:DD:EE:FF");

        assert!(parse_mac_address("").is_err());
        assert!(parse_mac_address("00:00:00:00:00:00").is_err());
        assert!(parse_mac_address("FF:FF:FF:FF:FF:FF").is_err());
        assert!(parse_mac_address("AA:BB:CC:DD:EE").is_err());
        assert!(parse_mac_address("ZZ:BB:CC:DD:EE:FF").is_err());
    }

    #[test]
    fn magic_packet_layout_is_standard_102_bytes() {
        let mac = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];
        let pkt = build_magic_packet(mac);
        assert_eq!(pkt.len(), 102);
        assert_eq!(&pkt[..6], &[0xFF; 6]);
        for i in 0..16 {
            let start = 6 + i * 6;
            assert_eq!(&pkt[start..start + 6], &mac);
        }
    }

    #[test]
    fn select_physical_lan_mac_skips_virtual_adapters() {
        let profile = MachineProfile {
            network_adapters: vec![
                NetworkAdapterInfo {
                    name: "Tailscale".into(),
                    mac_address: "00:11:22:33:44:01".into(),
                    ipv4_addrs: vec!["100.64.10.46".into()],
                    ipv6_addrs: vec![],
                },
                NetworkAdapterInfo {
                    name: "vEthernet (WSL (Hyper-V firewall))".into(),
                    mac_address: "00:15:5D:11:22:33".into(),
                    ipv4_addrs: vec!["172.24.0.1".into()],
                    ipv6_addrs: vec![],
                },
                NetworkAdapterInfo {
                    name: "Bluetooth Network Connection".into(),
                    mac_address: "AA:11:22:33:44:55".into(),
                    ipv4_addrs: vec![],
                    ipv6_addrs: vec![],
                },
                NetworkAdapterInfo {
                    name: "Ethernet".into(),
                    mac_address: "d8-5e-d3-12-34-56".into(),
                    ipv4_addrs: vec!["192.168.1.140".into()],
                    ipv6_addrs: vec![],
                },
                NetworkAdapterInfo {
                    name: "Wi-Fi".into(),
                    mac_address: "11:22:33:44:55:66".into(),
                    ipv4_addrs: vec!["192.168.1.141".into()],
                    ipv6_addrs: vec![],
                },
            ],
            ..Default::default()
        };

        assert_eq!(
            select_physical_lan_mac(&profile, Some("192.168.1.140")).as_deref(),
            Some("D8:5E:D3:12:34:56")
        );
        assert_eq!(
            select_physical_lan_mac(&profile, Some("192.168.1.141")).as_deref(),
            Some("11:22:33:44:55:66")
        );
        assert_eq!(
            select_physical_lan_mac(&profile, None).as_deref(),
            Some("D8:5E:D3:12:34:56")
        );
    }

    #[test]
    fn send_wol_packet_delivers_magic_packet_to_loopback_listener() {
        let listener = UdpSocket::bind("127.0.0.1:0").unwrap();
        listener
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let mac = parse_mac_address("DE:AD:BE:EF:01:02").unwrap();
        let targets = send_wol_packet(mac, Some("192.168.1.55"), Some(&addr)).unwrap();
        assert!(targets.contains(&addr));

        let mut buf = [0u8; 256];
        let (n, _) = listener.recv_from(&mut buf).unwrap();
        assert_eq!(n, 102);
        assert_eq!(&buf[..102], &build_magic_packet(mac));
    }
}
