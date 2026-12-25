use std::sync::Mutex;

use axum::body::Body;
use axum::http::Request;
use homestead_common::os::OsType;
use homestead_common::protocol::ServerMessage;
use tokio::sync::mpsc;
use tower::ServiceExt;

use super::*;
use crate::state::JobOutcome;
use crate::test_support::{enroll, fake_mail, state_with};

const GOOD: &str = "INFO|System|Windows 11\r\nGREEN|Defender|on\r\nMETA|done|1\r\n";

/// Bring a machine online. It answers the check script with `script_output` and counts the checks.
fn connect(state: &AppState, host: &str, script_output: &'static str) -> Arc<Mutex<usize>> {
    let (tx, mut rx) = mpsc::unbounded_channel();
    state.live.register_agent(host, tx);
    let checks = Arc::new(Mutex::new(0));
    let (live, count) = (state.live.clone(), checks.clone());
    tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            let ServerMessage::JobDispatch { job_id, job } = msg else {
                continue;
            };
            let stdout = match job {
                JobKind::RunPowershell { script, .. } => {
                    assert!(script.contains("META|done|1") && !script.contains('\r'));
                    *count.lock().unwrap() += 1;
                    script_output
                }
                JobKind::WindowsUpdate { action, .. } => {
                    assert_eq!(action, WindowsUpdateAction::Check);
                    "Pending Windows Updates: 0"
                }
                JobKind::Winget { action, .. } => {
                    assert_eq!(action, WingetAction::ListUpgrades);
                    "2 upgrades available."
                }
                other => panic!("a health check must not send {other:?}"),
            };
            live.complete_job_waiter(
                &job_id,
                JobOutcome {
                    success: true,
                    exit_code: Some(0),
                    stdout: stdout.into(),
                    stderr: String::new(),
                    error: None,
                    duration_ms: 1,
                },
            );
        }
    });
    checks
}

async fn settle(state: &AppState) {
    for _ in 0..500 {
        if state.live.health_running.lock().unwrap().is_empty() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("health checks did not finish");
}

/// Runs ticks at chosen times against a schedule whose time is the current minute.
struct Week {
    schedule: WeeklyTime,
    now: DateTime<Utc>,
    retry: DateTime<Utc>,
}

impl Week {
    fn new() -> Self {
        let now = Utc::now();
        Self {
            schedule: WeeklyTime {
                weekday: now.weekday(),
                time: NaiveTime::parse_from_str(&now.format("%H:%M").to_string(), "%H:%M").unwrap(),
            },
            now,
            retry: DateTime::<Utc>::MIN_UTC,
        }
    }

    async fn tick(&mut self, state: &AppState, offset: TimeDelta) {
        tick(state, self.schedule, self.now + offset, &mut self.retry)
            .await
            .unwrap();
        settle(state).await;
    }
}

fn rec(status: &str, stdout: &str, error: Option<&str>) -> Result<JobRunRecord, ApiError> {
    Ok(JobRunRecord {
        job_id: "j".into(),
        machine_id: "m".into(),
        hostname: None,
        kind: "k".into(),
        command: "c".into(),
        status: status.into(),
        exit_code: None,
        stdout: stdout.into(),
        stderr: String::new(),
        error: error.map(str::to_string),
        created_at: Utc::now(),
        finished_at: None,
        duration_ms: None,
    })
}

#[test]
fn a_check_that_did_not_finish_is_red() {
    let overall = |result| {
        let out = script_items(&result);
        build_report(Utc::now(), out.done, out.items).overall
    };
    assert_eq!(overall(rec("completed", GOOD, None)), Grade::Green);
    // Everything it managed to report was fine, but it stopped early.
    assert_eq!(overall(rec("completed", "GREEN|Defender|on\n", None)), Grade::Red);
    assert_eq!(overall(rec("failed", "", Some("agent disconnected"))), Grade::Red);
    assert_eq!(overall(Err((StatusCode::GATEWAY_TIMEOUT, "timed out".into()))), Grade::Red);
    // It claims to be done but checked nothing.
    assert_eq!(overall(rec("completed", "META|done|1", None)), Grade::Red);
}

#[test]
fn script_output_is_parsed_and_sorted_worst_first() {
    let out = parse_script_output(
        "noise\nGREEN|Firewall|on\nRED|Free space C:|2 GB | almost full\nMETA|agentsha|ABC\nMETA|done|1",
    );
    assert!(out.done);
    assert_eq!(out.agent_sha256.as_deref(), Some("abc"));
    let report = build_report(Utc::now(), true, out.items);
    assert_eq!(report.overall, Grade::Red);
    assert_eq!(report.items[0].detail, "2 GB | almost full");
    assert_eq!(report.items[1].item, "Firewall");
}

#[test]
fn update_results_are_graded() {
    let some = windows_update_item(&rec(
        "completed",
        "Scanning...\nPending Windows Updates: 1\n  [1/1] 2026-12 Update - Preview [KB1] - 5.1 MB (downloaded, no-reboot)",
        None,
    ));
    assert_eq!(some.grade, Grade::Yellow);
    assert_eq!(some.detail, "1 pending: 2026-12 Update - Preview [KB1]");
    const DEFS: &str = "[1/2] Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.4) - Current Channel (Broad) [KB2267602] - 900 MB (downloaded, no-reboot)";
    let updates = |n, lines: &str| {
        let out = format!("Pending Windows Updates: {n}\n  {lines}");
        windows_update_item(&rec("completed", &out, None))
    };
    assert_eq!(updates(1, DEFS).grade, Grade::Green);
    let mixed = updates(2, &format!("{DEFS}\n  [2/2] Real Update [KB1] - 5 MB (x, y)"));
    assert_eq!(mixed.grade, Grade::Yellow);
    assert_eq!(mixed.detail, "1 pending: Real Update [KB1]");
    // The second update's line is missing, but the total says it exists.
    assert_eq!(updates(2, DEFS).grade, Grade::Yellow);
    let none = windows_update_item(&rec("completed", "Pending Windows Updates: 0", None));
    assert_eq!(none.grade, Grade::Green);
    let broken = windows_update_item(&rec("failed", "Pending Windows Updates: 0", Some("boom")));
    assert_eq!(broken.grade, Grade::Yellow);
    assert!(broken.detail.contains("boom"));

    let apps = |out| winget_item(&rec("completed", out, None)).detail;
    assert_eq!(apps("Name Id\n12 upgrades available."), "12 available");
    assert_eq!(apps("1 upgrade available."), "1 available");
    assert_eq!(apps("No applicable update found (winget exit code 1)."), "0 available");
    assert_eq!(apps("???"), "count unavailable");
}

#[test]
fn weekly_time_parses_and_finds_the_latest_slot() {
    let at = |s: &str| s.parse::<DateTime<Utc>>().unwrap();
    let sat: WeeklyTime = "Sat 17:00".parse().unwrap();
    // 2026-12-26 is a Saturday.
    assert_eq!(sat.latest(at("2026-12-26T17:00:00Z")), at("2026-12-26T17:00:00Z"));
    assert_eq!(sat.latest(at("2026-12-26T16:59:59Z")), at("2026-12-19T17:00:00Z"));
    assert_eq!(sat.latest(at("2026-12-28T01:00:00Z")), at("2026-12-26T17:00:00Z"));
    for bad in ["", "sat", "17:00", "someday 17:00", "sat 25:00"] {
        assert!(bad.parse::<WeeklyTime>().is_err(), "{bad}");
    }
}

#[tokio::test]
async fn weekly_round_waits_for_offline_pcs_survives_a_restart_and_reports_once() {
    let (mailer, mails) = fake_mail().await;
    let db = Database::open_in_memory().unwrap();
    let state = state_with(db.clone(), Some(mailer.clone()));
    enroll(&state, "ON-PC", OsType::Windows);
    enroll(&state, "OFF-PC", OsType::Windows);
    enroll(&state, "LINUX", OsType::Linux);
    let on = connect(&state, "ON-PC", GOOD);
    let linux = connect(&state, "LINUX", GOOD);
    let mut week = Week::new();

    // First start, before the scheduled time: nothing runs.
    week.tick(&state, TimeDelta::hours(-1)).await;
    assert_eq!(*on.lock().unwrap(), 0);

    week.tick(&state, TimeDelta::zero()).await;
    week.tick(&state, TimeDelta::hours(2)).await;
    assert_eq!(*on.lock().unwrap(), 1, "checked once a week");
    assert_eq!(*linux.lock().unwrap(), 0);
    assert!(mails.lock().unwrap().is_empty(), "OFF-PC still has time to appear");

    // The server restarts, then OFF-PC comes online.
    let state = state_with(db, Some(mailer));
    let on = connect(&state, "ON-PC", GOOD);
    let off = connect(&state, "OFF-PC", "RED|Free space C:|2 GB free\nMETA|done|1");
    week.tick(&state, TimeDelta::hours(3)).await;
    assert_eq!((*on.lock().unwrap(), *off.lock().unwrap()), (0, 1));

    week.tick(&state, TimeDelta::hours(4)).await;
    week.tick(&state, TimeDelta::hours(30)).await;
    let sent = mails.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0].subject,
        "Weekly PC health: 1 red, 0 yellow, 1 green, 0 not checked"
    );
    let text = &sent[0].text;
    assert!(text.starts_with("🔴 OFF-PC: Free space C:: 2 GB free"), "{text}");
    assert!(!text.contains("LINUX"));
}

#[tokio::test]
async fn summary_lists_pcs_that_stayed_off_and_they_are_still_checked_later() {
    let (mailer, mails) = fake_mail().await;
    let state = state_with(Database::open_in_memory().unwrap(), Some(mailer));
    enroll(&state, "ON-PC", OsType::Windows);
    enroll(&state, "OFF-PC", OsType::Windows);
    connect(&state, "ON-PC", GOOD);
    let mut week = Week::new();
    week.tick(&state, TimeDelta::hours(-1)).await;
    week.tick(&state, TimeDelta::zero()).await;
    week.tick(&state, TimeDelta::hours(23)).await;
    assert!(mails.lock().unwrap().is_empty());
    week.tick(&state, TimeDelta::hours(24)).await;
    {
        let sent = mails.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(
            sent[0].subject,
            "Weekly PC health: 0 red, 0 yellow, 1 green, 1 not checked"
        );
        let text = &sent[0].text;
        assert!(text.contains("⚪ OFF-PC: not checked this week"), "{text}");
    }

    let off = connect(&state, "OFF-PC", GOOD);
    week.tick(&state, TimeDelta::hours(48)).await;
    week.tick(&state, TimeDelta::hours(49)).await;
    assert_eq!(*off.lock().unwrap(), 1);
    assert_eq!(mails.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn unfinished_checks_are_retried_hourly_up_to_a_limit() {
    let (mailer, mails) = fake_mail().await;
    let state = state_with(Database::open_in_memory().unwrap(), Some(mailer));
    enroll(&state, "BAD-PC", OsType::Windows);
    let checks = connect(&state, "BAD-PC", "GREEN|Defender|on");
    let mut week = Week::new();
    week.tick(&state, TimeDelta::hours(-1)).await;
    week.tick(&state, TimeDelta::zero()).await;
    week.tick(&state, TimeDelta::minutes(30)).await;
    assert_eq!(*checks.lock().unwrap(), 1);
    for hours in 2..8 {
        week.tick(&state, TimeDelta::hours(hours)).await;
    }
    assert_eq!(*checks.lock().unwrap(), MAX_ATTEMPTS);
    week.tick(&state, TimeDelta::hours(24)).await;
    let sent = mails.lock().unwrap();
    let text = &sent[0].text;
    assert!(text.contains("the check did not finish"), "{text}");
}

#[tokio::test]
async fn api_starts_checks_and_returns_results() {
    let state = state_with(Database::open_in_memory().unwrap(), None);
    enroll(&state, "PC", OsType::Windows);
    enroll(&state, "OFF-PC", OsType::Windows);
    enroll(&state, "LINUX", OsType::Linux);
    connect(&state, "PC", GOOD);
    let app = crate::http::build_main_router(state.clone());
    let call = |method: &str, path: &str, token: &str| {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header("Authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let app = app.clone();
        async move {
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status();
            let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            (status, body)
        }
    };

    for (method, path) in [
        ("GET", "/api/admin/health"),
        ("GET", "/api/admin/machines/PC/health"),
        ("POST", "/api/admin/machines/PC/health"),
        ("POST", "/api/admin/fleet/health"),
    ] {
        assert_eq!(call(method, path, "wrong").await.0, StatusCode::UNAUTHORIZED);
    }
    let post_status = |target: &str| {
        let fut = call("POST", &format!("/api/admin/machines/{target}/health"), "secret");
        async move { fut.await.0 }
    };
    assert_eq!(post_status("OFF-PC").await, StatusCode::CONFLICT);
    assert_eq!(post_status("LINUX").await, StatusCode::BAD_REQUEST);
    assert_eq!(post_status("NOPE").await, StatusCode::NOT_FOUND);
    assert_eq!(post_status("PC").await, StatusCode::ACCEPTED);
    settle(&state).await;

    let (_, body) = call("GET", "/api/admin/machines/PC/health", "secret").await;
    let health: MachineHealth = serde_json::from_slice(&body).unwrap();
    let report = health.latest.unwrap();
    assert!(report.finished && !health.running && !health.stale);
    assert_eq!(report.overall, Grade::Green);
    assert!(report.items.iter().any(|i| i.item == "App updates" && i.detail == "2 available"));

    let (status, body) = call("POST", "/api/admin/fleet/health", "secret").await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let mut starts: Vec<HealthStart> = serde_json::from_slice(&body).unwrap();
    starts.sort_by(|a, b| a.hostname.cmp(&b.hostname));
    assert_eq!(
        starts.iter().map(|s| s.state).collect::<Vec<_>>(),
        [
            HealthStartState::Skipped,
            HealthStartState::Offline,
            HealthStartState::Started
        ]
    );
    settle(&state).await;
}

#[tokio::test]
async fn a_second_check_does_not_overlap_the_first() {
    let state = state_with(Database::open_in_memory().unwrap(), None);
    enroll(&state, "PC", OsType::Windows);
    connect(&state, "PC", GOOD);
    let row = state.db.find_machine("PC").unwrap().unwrap();
    assert_eq!(start_check(&state, row.clone()).state, HealthStartState::Started);
    assert_eq!(start_check(&state, row.clone()).state, HealthStartState::AlreadyRunning);
    settle(&state).await;
    assert_eq!(start_check(&state, row).state, HealthStartState::Started);
    settle(&state).await;
}

#[tokio::test]
async fn latest_results_can_be_emailed_on_request() {
    let (mailer, mails) = fake_mail().await;
    let state = state_with(Database::open_in_memory().unwrap(), Some(mailer));
    enroll(&state, "PC", OsType::Windows);
    enroll(&state, "NEW-PC", OsType::Windows);
    connect(&state, "PC", GOOD);
    let row = state.db.find_machine("PC").unwrap().unwrap();
    start_check(&state, row);
    settle(&state).await;
    let send = |state: AppState| async move {
        let req = Request::post("/api/admin/health/email")
            .header("Authorization", "Bearer secret")
            .body(Body::empty())
            .unwrap();
        crate::http::build_main_router(state).oneshot(req).await.unwrap().status()
    };
    assert_eq!(send(state.clone()).await, StatusCode::NO_CONTENT);
    assert_eq!(mails.lock().unwrap()[0].text, "⚪ NEW-PC: not checked this week\n🟢 PC");
    let no_email = state_with(Database::open_in_memory().unwrap(), None);
    assert_eq!(send(no_email).await, StatusCode::BAD_REQUEST);
}
