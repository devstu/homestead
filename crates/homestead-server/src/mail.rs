//! Sends plain-text email through an SMTP relay, using the `curl` program.

use std::process::Stdio;

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

#[derive(Debug, Clone)]
pub struct Mailer {
    url: String,
    /// False only for a relay on this computer.
    require_tls: bool,
    from: String,
    to: Vec<String>,
}

impl Mailer {
    /// `None` when all three settings are blank. `to` may list several addresses, separated by commas.
    pub fn new(url: &str, from: &str, to: &str) -> Result<Option<Self>> {
        let (url, from) = (url.trim(), from.trim());
        let to: Vec<String> = to
            .split(',')
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty())
            .collect();
        if url.is_empty() && from.is_empty() && to.is_empty() {
            return Ok(None);
        }
        ensure!(
            !url.is_empty() && !from.is_empty() && !to.is_empty(),
            "email needs an SMTP URL, a from address and a to address; at least one is missing"
        );
        for address in to.iter().map(String::as_str).chain([from]) {
            ensure!(
                address.contains('@')
                    && !address.contains(|c: char| c.is_whitespace() || c.is_control() || "<>".contains(c)),
                "'{address}' is not a plain email address"
            );
        }
        let parsed = url::Url::parse(url).context("invalid SMTP URL")?;
        ensure!(
            matches!(parsed.scheme(), "smtp" | "smtps"),
            "the SMTP URL must start with smtp:// or smtps://"
        );
        let local = matches!(parsed.host_str(), Some("localhost" | "127.0.0.1"));
        Ok(Some(Self {
            url: url.to_string(),
            require_tls: !local,
            from: from.to_string(),
            to,
        }))
    }

    /// `subject` must be ASCII without line breaks.
    pub async fn send(&self, subject: &str, text: &str) -> Result<()> {
        let mut cmd = Command::new("curl");
        // -q ignores any curlrc file, and must come first.
        cmd.args(["-q", "--silent", "--show-error", "--max-time", "60"]);
        if self.require_tls {
            cmd.arg("--ssl-reqd");
        }
        cmd.args(["--url", &self.url, "--mail-from", &self.from]);
        for to in &self.to {
            cmd.args(["--mail-rcpt", to]);
        }
        let mut child = cmd
            .args(["--upload-file", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .context("could not start curl")?;
        // If curl gave up early this write fails, but curl's own message says why.
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(self.message(subject, text).as_bytes()).await;
        }
        let out = child.wait_with_output().await?;
        if !out.status.success() {
            bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
        }
        Ok(())
    }

    fn message(&self, subject: &str, text: &str) -> String {
        let domain = self.from.rsplit('@').next().unwrap_or("homestead");
        let mut msg = format!(
            "From: Homestead <{}>\r\nTo: {}\r\nSubject: {subject}\r\nDate: {}\r\n\
             Message-ID: <{}@{domain}>\r\nMIME-Version: 1.0\r\n\
             Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n",
            self.from,
            self.to.join(", "),
            Utc::now().to_rfc2822(),
            uuid::Uuid::new_v4(),
        );
        for line in B64.encode(text).as_bytes().chunks(76) {
            msg.extend(line.iter().map(|b| *b as char));
            msg.push_str("\r\n");
        }
        msg
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::fake_mail;

    #[test]
    fn settings_are_all_or_nothing() {
        const URL: &str = "smtp://relay.example:587/example.com";
        assert!(Mailer::new("", " ", "").unwrap().is_none());
        assert!(Mailer::new(URL, "a@example.com", "").is_err());
        assert!(Mailer::new(URL, "not an address", "b@example.com").is_err());
        assert!(Mailer::new("https://relay.example", "a@example.com", "b@example.com").is_err());
        let mailer = Mailer::new(URL, "a@example.com", "b@example.com, c@example.com")
            .unwrap()
            .unwrap();
        assert!(mailer.require_tls);
        assert_eq!(mailer.to.len(), 2);
    }

    #[tokio::test]
    async fn sends_unicode_text_and_reports_failure() {
        let (mailer, seen) = fake_mail().await;
        let text = "🔴 KIDS-PC: 2 GB free\n.\n".repeat(20);
        mailer.send("Weekly PC health", &text).await.unwrap();
        {
            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].subject, "Weekly PC health");
            assert_eq!(seen[0].text, text);
            assert_eq!(seen[0].to, ["me@example.com"]);
        }
        // Nothing listens on port 1.
        let dead = Mailer::new("smtp://127.0.0.1:1", "a@example.com", "b@example.com")
            .unwrap()
            .unwrap();
        let err = dead.send("x", "y").await.unwrap_err().to_string();
        assert!(err.contains("curl"), "{err}");
    }
}
