use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use homestead_common::games::{GameEvent, GameOutcome};
use homestead_common::os::OsType;
use homestead_common::protocol::{AlertTestResponse, AlertsStatusResponse, MachineProfile};
use homestead_common::tls::build_client_tls_config;
use serde_json::json;
use tracing::{debug, warn};

pub const DISK_LOW_PCT_THRESHOLD: u8 = 15;
pub const PENDING_UPDATES_THRESHOLD: u32 = 1;

const COLOR_GREEN: u32 = 0x22C55E;
const COLOR_AMBER: u32 = 0xF59E0B;
const COLOR_RED: u32 = 0xEF4444;

#[derive(Debug, Default)]
struct AlertStats {
    sent_count: u64,
    last_alert_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
}

pub struct AlertManager {
    webhook_url: Option<String>,
    cooldown_secs: u64,
    http: Option<reqwest::Client>,
    cooldowns: Mutex<HashMap<String, Instant>>,
    stats: Mutex<AlertStats>,
}

impl AlertManager {
    pub fn new(webhook_url: Option<String>, cooldown_secs: u64) -> Self {
        let cleaned = webhook_url
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty());

        let http = cleaned.as_ref().and_then(|_| {
            match build_client_tls_config(None).and_then(|tls| {
                reqwest::Client::builder()
                    .use_preconfigured_tls(tls)
                    .timeout(Duration::from_secs(10))
                    .build()
                    .context("failed to build Discord webhook HTTP client")
            }) {
                Ok(client) => Some(client),
                Err(e) => {
                    warn!(error = %e, "failed to initialize Discord alert HTTP client");
                    None
                }
            }
        });

        Self {
            webhook_url: cleaned,
            cooldown_secs,
            http,
            cooldowns: Mutex::new(HashMap::new()),
            stats: Mutex::new(AlertStats::default()),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.webhook_url.is_some() && self.http.is_some()
    }

    pub fn status(&self) -> AlertsStatusResponse {
        let stats = self.stats.lock().unwrap();
        AlertsStatusResponse {
            enabled: self.is_enabled(),
            webhook_configured: self.webhook_url.is_some(),
            cooldown_secs: self.cooldown_secs,
            disk_low_pct_threshold: DISK_LOW_PCT_THRESHOLD,
            pending_updates_threshold: PENDING_UPDATES_THRESHOLD,
            sent_count: stats.sent_count,
            last_alert_at: stats.last_alert_at,
            last_error: stats.last_error.clone(),
        }
    }

    fn check_and_record_cooldown(&self, machine_id: &str, alert_key: &str) -> bool {
        if !self.is_enabled() {
            return false;
        }
        let key = format!("{machine_id}:{alert_key}");
        let mut map = self.cooldowns.lock().unwrap();
        let now = Instant::now();
        if self.cooldown_secs > 0 {
            if let Some(prev) = map.get(&key) {
                if now.duration_since(*prev) < Duration::from_secs(self.cooldown_secs) {
                    debug!(key = %key, "skipping duplicate alert within cooldown window");
                    return false;
                }
            }
        }
        map.insert(key, now);
        true
    }

    fn format_machine_name(hostname: &str, label: Option<&str>) -> String {
        match label.map(str::trim).filter(|s| !s.is_empty()) {
            Some(l) => format!("{hostname} ({l})"),
            None => hostname.to_string(),
        }
    }

    async fn post_embed(
        &self,
        title: String,
        description: String,
        color: u32,
        fields: Vec<(&str, String, bool)>,
    ) -> Result<()> {
        let Some(url) = self.webhook_url.as_deref() else {
            bail!("Discord webhook URL is not configured");
        };
        let Some(client) = self.http.as_ref() else {
            bail!("Discord alert HTTP client is unavailable");
        };

        let embed_fields: Vec<serde_json::Value> = fields
            .into_iter()
            .map(|(name, value, inline)| {
                json!({
                    "name": name,
                    "value": value,
                    "inline": inline,
                })
            })
            .collect();

        let payload = json!({
            "username": "Homestead Fleet",
            "embeds": [{
                "title": title,
                "description": description,
                "color": color,
                "fields": embed_fields,
                "timestamp": Utc::now().to_rfc3339(),
                "footer": {
                    "text": "Homestead Fleet Control"
                }
            }]
        });

        let result = client.post(url).json(&payload).send().await;
        match result {
            Ok(resp) if resp.status().is_success() => {
                let mut stats = self.stats.lock().unwrap();
                stats.sent_count += 1;
                stats.last_alert_at = Some(Utc::now());
                stats.last_error = None;
                Ok(())
            }
            Ok(resp) => {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                let msg = format!("Discord webhook returned HTTP {status}: {body}");
                self.stats.lock().unwrap().last_error = Some(msg.clone());
                warn!(error = %msg, "Discord webhook alert delivery failed");
                bail!(msg);
            }
            Err(e) => {
                let msg = format!("Discord webhook request failed: {e}");
                self.stats.lock().unwrap().last_error = Some(msg.clone());
                warn!(error = %msg, "Discord webhook alert delivery failed");
                bail!(msg);
            }
        }
    }

    fn spawn_embed(
        self: &Arc<Self>,
        title: String,
        description: String,
        color: u32,
        fields: Vec<(String, String, bool)>,
    ) {
        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            let borrowed: Vec<(&str, String, bool)> = fields
                .iter()
                .map(|(k, v, i)| (k.as_str(), v.clone(), *i))
                .collect();
            let _ = mgr.post_embed(title, description, color, borrowed).await;
        });
    }

    pub fn notify_online(self: &Arc<Self>, machine_id: &str, hostname: &str, label: Option<&str>) {
        if !self.check_and_record_cooldown(machine_id, "online") {
            return;
        }
        let name = Self::format_machine_name(hostname, label);
        self.spawn_embed(
            format!("Machine Online: {hostname}"),
            format!("**{name}** connected to Homestead."),
            COLOR_GREEN,
            vec![
                ("Machine".into(), hostname.to_string(), true),
                (
                    "Label".into(),
                    label.unwrap_or("-").to_string(),
                    true,
                ),
            ],
        );
    }

    pub fn notify_offline(self: &Arc<Self>, machine_id: &str, hostname: &str, label: Option<&str>) {
        if !self.check_and_record_cooldown(machine_id, "offline") {
            return;
        }
        let name = Self::format_machine_name(hostname, label);
        self.spawn_embed(
            format!("Machine Offline: {hostname}"),
            format!("**{name}** disconnected from Homestead."),
            COLOR_RED,
            vec![
                ("Machine".into(), hostname.to_string(), true),
                (
                    "Label".into(),
                    label.unwrap_or("-").to_string(),
                    true,
                ),
            ],
        );
    }

    /// Say that a game was closed, or would not close. What is only watched is not worth a message.
    pub fn notify_game(
        self: &Arc<Self>,
        machine_id: &str,
        hostname: &str,
        label: Option<&str>,
        event: &GameEvent,
    ) {
        let GameEvent { user, game, locked_minutes, .. } = event;
        let (title, what, color) = match event.outcome {
            GameOutcome::LeftOpen | GameOutcome::WouldClose => return,
            GameOutcome::Closed => ("Game Closed", "Homestead closed it", COLOR_GREEN),
            GameOutcome::NotClosed => ("Game Still Open", "Homestead could not close it", COLOR_AMBER),
        };
        if !self.check_and_record_cooldown(machine_id, &format!("game:{title}:{game}")) {
            return;
        }
        let name = Self::format_machine_name(hostname, label);
        self.spawn_embed(
            format!("{title}: {hostname}"),
            format!("**{name}** was locked for {locked_minutes} minutes with **{game}** open. {what}."),
            color,
            vec![
                ("Game".into(), game.clone(), true),
                ("Signed in".into(), user.clone(), true),
            ],
        );
    }

    pub fn evaluate_profile(
        self: &Arc<Self>,
        machine_id: &str,
        hostname: &str,
        label: Option<&str>,
        profile: &MachineProfile,
    ) {
        if !self.is_enabled() {
            return;
        }
        let name = Self::format_machine_name(hostname, label);

        // 1. Low disk space (< 15% free)
        for disk in &profile.disks {
            if disk.total_gb > 0 {
                let free_pct = (disk.available_gb.saturating_mul(100)) / disk.total_gb;
                if free_pct < u64::from(DISK_LOW_PCT_THRESHOLD) {
                    let key = format!("low_disk:{}", disk.mount_point);
                    if self.check_and_record_cooldown(machine_id, &key) {
                        self.spawn_embed(
                            format!("Low Disk Space: {hostname} ({})", disk.mount_point),
                            format!(
                                "**{name}** has only **{} GB** free out of **{} GB** ({free_pct}%) on `{}`.",
                                disk.available_gb, disk.total_gb, disk.mount_point
                            ),
                            COLOR_AMBER,
                            vec![
                                ("Mount".into(), disk.mount_point.clone(), true),
                                (
                                    "Free / Total".into(),
                                    format!("{} / {} GB ({free_pct}%)", disk.available_gb, disk.total_gb),
                                    true,
                                ),
                            ],
                        );
                    }
                }
            }
        }

        // 2. Windows Defender disabled or real-time protection off
        if profile.defender_enabled == Some(false) || profile.realtime_protection == Some(false) {
            if self.check_and_record_cooldown(machine_id, "defender_disabled") {
                let def_str = match profile.defender_enabled {
                    Some(true) => "Enabled",
                    Some(false) => "Disabled",
                    None => "Unknown",
                };
                let rt_str = match profile.realtime_protection {
                    Some(true) => "Enabled",
                    Some(false) => "Disabled",
                    None => "Unknown",
                };
                self.spawn_embed(
                    format!("Windows Defender Alert: {hostname}"),
                    format!("**{name}** reported Windows Defender protection disabled."),
                    COLOR_RED,
                    vec![
                        ("Defender Enabled".into(), def_str.into(), true),
                        ("Real-time Protection".into(), rt_str.into(), true),
                    ],
                );
            }
        }

        // 3. Pending OS updates or pending reboot
        let pending_count = profile.windows_update_pending_count.unwrap_or(0);
        let kind = match profile.os.unwrap_or_default() {
            OsType::Windows => "Windows ",
            _ => "",
        };
        if pending_count >= PENDING_UPDATES_THRESHOLD || profile.pending_reboot {
            if self.check_and_record_cooldown(machine_id, "updates_or_reboot") {
                let mut notes = Vec::new();
                if pending_count >= PENDING_UPDATES_THRESHOLD {
                    notes.push(format!("{pending_count} pending {kind}update(s)"));
                }
                if profile.pending_reboot {
                    notes.push("reboot pending".into());
                }
                let summary = profile
                    .windows_update_summary
                    .clone()
                    .unwrap_or_else(|| notes.join(", "));
                self.spawn_embed(
                    format!("{kind}Updates / Reboot: {hostname}"),
                    format!("**{name}**: {}.", notes.join(" and ")),
                    COLOR_AMBER,
                    vec![
                        ("Pending Updates".into(), pending_count.to_string(), true),
                        (
                            "Pending Reboot".into(),
                            if profile.pending_reboot { "Yes" } else { "No" }.into(),
                            true,
                        ),
                        ("Summary".into(), summary, false),
                    ],
                );
            }
        }
    }

    pub async fn send_test_alert(&self, message: Option<&str>) -> Result<AlertTestResponse> {
        if !self.is_enabled() {
            bail!("Discord webhook is not configured (set HOMESTEAD_DISCORD_WEBHOOK)");
        }
        let body = message
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Test alert from Homestead Fleet Control — Discord webhook integration is working!");
        self.post_embed(
            "Homestead Test Alert".into(),
            body.to_string(),
            COLOR_GREEN,
            vec![("Status", "Webhook delivery verified".into(), true)],
        )
        .await?;
        Ok(AlertTestResponse {
            sent: true,
            message: "Test alert sent to Discord webhook.".into(),
        })
    }
}
