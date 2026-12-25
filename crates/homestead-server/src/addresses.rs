//! Works out the addresses other machines use to reach this server.
//!
//! The server cannot guess them: in a container it sees only its own interfaces. A wrong address
//! would be copied into every installer, so a missing one stops the server instead.

use anyhow::{Context, Result, bail};
use url::{Host, Url};

#[derive(Debug, PartialEq, Eq)]
pub struct Addresses {
    /// HTTPS addresses agents connect to, tried in order.
    pub server_urls: Vec<String>,
    /// Where PCs download the installer. `None` means the first server URL.
    pub download_base_url: Option<String>,
    /// Names and IPs for a newly generated TLS certificate.
    pub cert_sans: Vec<String>,
}

pub fn resolve_addresses(
    server_urls: &[String],
    download_base_url: Option<&str>,
    extra_sans: &[String],
    http_bootstrap_port: Option<u16>,
) -> Result<Addresses> {
    let server_urls = non_blank(server_urls);
    if server_urls.is_empty() {
        bail!(
            "HOMESTEAD_PUBLIC_URLS is not set. Set it to the address your PCs use to reach this \
             server, like https://192.168.1.10:8743 (separate several with commas)."
        );
    }

    let mut cert_sans = vec!["localhost".to_string(), "127.0.0.1".to_string()];
    for raw in &server_urls {
        let url = parse(raw, "HOMESTEAD_PUBLIC_URLS")?;
        if url.scheme() != "https" {
            bail!("HOMESTEAD_PUBLIC_URLS: '{raw}' must start with https://");
        }
        cert_sans.push(match url.host() {
            Some(Host::Ipv6(ip)) => ip.to_string(),
            Some(host) => host.to_string(),
            None => bail!("HOMESTEAD_PUBLIC_URLS: '{raw}' has no host name or IP address"),
        });
    }
    cert_sans.extend(non_blank(extra_sans));
    let mut seen = std::collections::HashSet::new();
    cert_sans.retain(|san| seen.insert(san.clone()));

    let download_base_url = match download_base_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let url = parse(raw, "HOMESTEAD_DOWNLOAD_BASE_URL")?;
            if !matches!(url.scheme(), "http" | "https") {
                bail!("HOMESTEAD_DOWNLOAD_BASE_URL: '{raw}' must start with http:// or https://");
            }
            Some(raw.to_string())
        }
        None => match (http_bootstrap_port, lan_host(&server_urls)) {
            (Some(port), Some(host)) => Some(format!("http://{host}:{port}")),
            _ => None,
        },
    };

    Ok(Addresses { server_urls, download_base_url, cert_sans })
}

/// The host to use for plain-HTTP downloads: the first IPv4 address, since it works on a PC with
/// custom DNS, or else the first host.
pub fn lan_host(server_urls: &[String]) -> Option<String> {
    let hosts: Vec<Host<String>> = server_urls
        .iter()
        .filter_map(|u| Url::parse(u).ok())
        .filter_map(|u| u.host().map(|h| h.to_owned()))
        .collect();
    hosts
        .iter()
        .find(|h| matches!(h, Host::Ipv4(_)))
        .or(hosts.first())
        .map(|h| h.to_string())
}

fn parse(raw: &str, setting: &str) -> Result<Url> {
    Url::parse(raw).with_context(|| {
        format!("{setting}: '{raw}' is not a full address like https://192.168.1.10:8743")
    })
}

fn non_blank(values: &[String]) -> Vec<String> {
    values
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn urls(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_missing_or_blank_address_is_refused() {
        // An unset Docker variable reaches the server as one empty value.
        for given in [urls(&[]), urls(&[""]), urls(&[" ", ""])] {
            let err = resolve_addresses(&given, None, &[], Some(8744)).unwrap_err();
            assert!(err.to_string().contains("HOMESTEAD_PUBLIC_URLS is not set"), "{err}");
        }
    }

    #[test]
    fn a_malformed_address_is_refused() {
        for bad in ["192.168.1.10:8743", "tower", "http://192.168.1.10:8743", "wss://tower:8743"] {
            let given = urls(&["https://192.168.1.10:8743", bad]);
            assert!(resolve_addresses(&given, None, &[], None).is_err(), "accepted {bad}");
        }
        let good = urls(&["https://192.168.1.10:8743"]);
        assert!(resolve_addresses(&good, Some("tower:8744"), &[], None).is_err());
    }

    #[test]
    fn one_address_is_enough() {
        let got = resolve_addresses(&urls(&["https://192.168.1.10:8743"]), Some(""), &urls(&[""]), Some(8744))
            .unwrap();
        assert_eq!(got.server_urls, ["https://192.168.1.10:8743"]);
        assert_eq!(got.download_base_url.as_deref(), Some("http://192.168.1.10:8744"));
        assert_eq!(got.cert_sans, ["localhost", "127.0.0.1", "192.168.1.10"]);
    }

    #[test]
    fn explicit_settings_win_and_names_are_not_repeated() {
        let got = resolve_addresses(
            &urls(&["https://tower.example.net:8743", " https://192.168.1.10:8743 "]),
            Some("https://homestead.example.com"),
            &urls(&["tower", "192.168.1.10"]),
            Some(8744),
        )
        .unwrap();
        assert_eq!(got.download_base_url.as_deref(), Some("https://homestead.example.com"));
        assert_eq!(
            got.cert_sans,
            ["localhost", "127.0.0.1", "tower.example.net", "192.168.1.10", "tower"]
        );
    }

    #[test]
    fn downloads_prefer_an_ipv4_address_and_follow_the_bootstrap_port() {
        let mixed = urls(&["https://tower.example.net:8743", "https://192.168.1.10:8743"]);
        let got = resolve_addresses(&mixed, None, &[], Some(9000)).unwrap();
        assert_eq!(got.download_base_url.as_deref(), Some("http://192.168.1.10:9000"));
        assert_eq!(resolve_addresses(&mixed, None, &[], None).unwrap().download_base_url, None);

        let v6 = resolve_addresses(&urls(&["https://[fd00::10]:8743"]), None, &[], Some(8744)).unwrap();
        assert_eq!(v6.download_base_url.as_deref(), Some("http://[fd00::10]:8744"));
        assert!(v6.cert_sans.contains(&"fd00::10".to_string()));
    }
}
