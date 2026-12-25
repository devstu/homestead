//! Tells the owner when a newer Homestead has been published. It only looks: the owner updates the server.

use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use homestead_common::tls::build_client_tls_config;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

const LATEST_RELEASE_URL: &str = "https://api.github.com/repos/devstu/homestead/releases/latest";
const RELEASE_PAGE_URL: &str = "https://github.com/devstu/homestead/releases/tag/";
const MAX_NOTES_CHARS: usize = 4000;
const CHECK_EVERY: Duration = Duration::from_secs(24 * 3600);
const RETRY_AFTER: Duration = Duration::from_secs(3600);

/// A version like 1.2.3. Anything else is not a Homestead release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version([u32; 3]);

impl Version {
    pub fn of_this_server() -> Self {
        env!("CARGO_PKG_VERSION").parse().expect("the version in Cargo.toml is like 1.2.3")
    }
}

impl FromStr for Version {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let parts: Vec<u32> = s
            .split('.')
            .map(|part| part.parse())
            .collect::<Result<_, _>>()
            .with_context(|| format!("'{s}' is not a version like 1.2.3"))?;
        match parts.try_into() {
            Ok(parts) => Ok(Self(parts)),
            Err(_) => bail!("'{s}' is not a version like 1.2.3"),
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [major, minor, patch] = self.0;
        write!(f, "{major}.{minor}.{patch}")
    }
}

/// A published version newer than this server.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct NewRelease {
    pub version: String,
    /// Plain text or Markdown, written on GitHub.
    pub notes: String,
    pub url: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ReleaseStatus {
    pub new_release: Option<NewRelease>,
    pub checked_at: Option<DateTime<Utc>>,
    /// Why the last check failed.
    pub error: Option<String>,
}

pub struct ReleaseCheck {
    http: reqwest::Client,
    url: String,
    status: Mutex<ReleaseStatus>,
}

impl ReleaseCheck {
    pub fn new() -> Result<Self> {
        Self::with_url(LATEST_RELEASE_URL)
    }

    fn with_url(url: &str) -> Result<Self> {
        let http = reqwest::Client::builder()
            .use_preconfigured_tls(build_client_tls_config(None)?)
            // GitHub refuses requests without a name.
            .user_agent("homestead-server")
            .timeout(Duration::from_secs(20))
            .build()?;
        Ok(Self {
            http,
            url: url.into(),
            status: Mutex::default(),
        })
    }

    pub fn status(&self) -> ReleaseStatus {
        self.status.lock().unwrap().clone()
    }

    /// Returns when to look again.
    async fn check(&self) -> Duration {
        let found = self.fetch().await;
        let mut status = self.status.lock().unwrap();
        status.checked_at = Some(Utc::now());
        match found {
            Ok(found) => {
                if let Some(new) = &found
                    && status.new_release.as_ref() != Some(new)
                {
                    info!(version = %new.version, url = %new.url, "a new version of Homestead is available");
                }
                status.new_release = found;
                status.error = None;
                CHECK_EVERY
            }
            Err(e) => {
                warn!(error = %format!("{e:#}"), "could not check for a new version; trying again in an hour");
                status.error = Some(format!("{e:#}"));
                RETRY_AFTER
            }
        }
    }

    async fn fetch(&self) -> Result<Option<NewRelease>> {
        let resp = self
            .http
            .get(&self.url)
            .header("Accept", "application/vnd.github+json")
            .send()
            .await
            .context("could not reach GitHub")?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None); // Nothing published yet.
        }
        let release: GithubRelease = resp
            .error_for_status()?
            .json()
            .await
            .context("GitHub sent an answer this server cannot read")?;
        newer_than(Version::of_this_server(), release)
    }
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    body: Option<String>,
}

fn newer_than(current: Version, release: GithubRelease) -> Result<Option<NewRelease>> {
    let version: Version = release.tag_name.trim_start_matches('v').parse()?;
    Ok((version.cmp(&current) == Ordering::Greater).then(|| NewRelease {
        version: version.to_string(),
        notes: release.body.unwrap_or_default().trim().chars().take(MAX_NOTES_CHARS).collect(),
        // Built here, so the dashboard never links to an address from the answer.
        url: format!("{RELEASE_PAGE_URL}v{version}"),
    }))
}

/// Look now, then once a day.
pub fn spawn_release_check(check: std::sync::Arc<ReleaseCheck>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let wait = check.check().await;
            tokio::time::sleep(wait).await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(tag: &str) -> GithubRelease {
        GithubRelease {
            tag_name: tag.into(),
            body: Some(" Fixes. ".into()),
        }
    }

    #[test]
    fn versions_compare_as_numbers() {
        let v = |s: &str| s.parse::<Version>().unwrap();
        assert!(v("0.10.0") > v("0.9.9"));
        assert!(v("1.0.0") > v("0.99.99"));
        assert_eq!(v("0.2.0").to_string(), "0.2.0");
        for bad in ["", "1.2", "1.2.3.4", "1.2.x", "1.2.3-beta", "-1.2.3"] {
            assert!(bad.parse::<Version>().is_err(), "{bad}");
        }
    }

    #[test]
    fn only_a_newer_release_is_shown() {
        let current: Version = "0.9.0".parse().unwrap();
        let new = newer_than(current, release("v0.10.0")).unwrap().unwrap();
        assert_eq!((new.version.as_str(), new.notes.as_str()), ("0.10.0", "Fixes."));
        assert_eq!(new.url, "https://github.com/devstu/homestead/releases/tag/v0.10.0");
        assert_eq!(newer_than(current, release("v0.9.0")).unwrap(), None);
        assert_eq!(newer_than(current, release("v0.8.7")).unwrap(), None);
        assert!(newer_than(current, release("v9<script>")).is_err());
    }

    #[tokio::test]
    async fn a_failed_check_keeps_the_last_answer_and_is_tried_again_sooner() {
        use axum::{Router, http::StatusCode, routing::get};
        let answer = std::sync::Arc::new(Mutex::new((StatusCode::OK, r#"{"tag_name":"v999.0.0","body":null}"#)));
        let served = answer.clone();
        let app = Router::new().route("/", get(move || async move { *served.lock().unwrap() }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        homestead_common::tls::install_crypto_provider();
        let check = ReleaseCheck::with_url(&url).unwrap();
        let version = |check: &ReleaseCheck| check.status().new_release.map(|r| r.version);

        assert_eq!(check.check().await, CHECK_EVERY);
        assert_eq!(version(&check).as_deref(), Some("999.0.0"));

        *answer.lock().unwrap() = (StatusCode::FORBIDDEN, "slow down");
        assert_eq!(check.check().await, RETRY_AFTER);
        assert_eq!(version(&check).as_deref(), Some("999.0.0"));
        assert!(check.status().error.is_some());

        *answer.lock().unwrap() = (StatusCode::NOT_FOUND, "{}");
        assert_eq!(check.check().await, CHECK_EVERY);
        assert_eq!(version(&check), None);
        assert!(check.status().error.is_none());
    }
}
