use axum::body::Body;
use axum::http::Request;
use chrono::Utc;
use homestead_common::health::HealthItem;
use homestead_common::os::OsType;
use serde_json::json;
use tower::ServiceExt;

use super::*;
use crate::test_support::{enroll, fake_mail, state_with};

const CRASHES: &str = "2 unexpected shutdowns, 0 blue screens in 30 days; latest 2026-12-10 18:39";
const NO_BACKUP: &str = "no backup tool found";

fn item(grade: Grade, item: &str, detail: &str) -> HealthItem {
    HealthItem {
        grade,
        item: item.into(),
        detail: detail.into(),
        accepted: false,
    }
}

fn save(state: &AppState, finished: bool, items: Vec<HealthItem>) {
    let report = HealthReport {
        started_at: Utc::now(),
        finished_at: Utc::now(),
        overall: items.iter().map(|i| i.grade).min().unwrap(),
        finished,
        items,
    };
    state.db.save_health_report("PC", &report).unwrap();
}

async fn call(
    state: &AppState,
    action: &str,
    token: &str,
    body: serde_json::Value,
) -> (StatusCode, Option<HealthReport>) {
    let req = Request::post(format!("/api/admin/machines/PC/health/{action}"))
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let app = crate::http::build_main_router(state.clone());
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let health = serde_json::from_slice::<MachineHealth>(&bytes).ok();
    (status, health.and_then(|h| h.latest))
}

fn latest(state: &AppState) -> HealthReport {
    state.db.latest_health("PC").unwrap().unwrap()
}

#[test]
fn old_events_may_drop_out_but_new_ones_are_not_covered() {
    let crashes = |now: &str| covers(CRASHES, now);
    assert!(crashes(CRASHES));
    assert!(crashes("1 unexpected shutdowns, 0 blue screens in 30 days; latest 2026-12-10 18:39"));
    // A new shutdown, even if an old one dropped out and the count is the same.
    assert!(!crashes("2 unexpected shutdowns, 0 blue screens in 30 days; latest 2026-12-29 08:00"));
    assert!(!crashes("3 unexpected shutdowns, 0 blue screens in 30 days; latest 2026-12-10 18:39"));
    assert!(!crashes("1 unexpected shutdowns, 1 blue screens in 30 days; latest 2026-12-10 18:39"));

    let disk = |now: &str| covers("10 in 30 days on disk 4 (external), latest 2026-12-13", now);
    assert!(disk("3 in 30 days on disk 4 (external), latest 2026-12-13"));
    assert!(!disk("11 in 30 days on disk 4 (external), latest 2026-12-13"));
    assert!(!disk("3 in 30 days on disk 3 (external), latest 2026-12-12"));
    assert!(!disk("3 in 30 days on disk 4 (internal, D:), latest 2026-12-13"));

    // Anything else must read the same.
    assert!(covers(NO_BACKUP, NO_BACKUP));
    assert!(!covers("definitions 4 days old", "definitions 3 days old"));
    assert!(!covers("5 logged in 30 days", "4 logged in 30 days"));
}

#[tokio::test]
async fn an_accepted_warning_leaves_the_grade_and_returns_when_something_new_happens() {
    let state = state_with(Database::open_in_memory().unwrap(), None);
    enroll(&state, "PC", OsType::Windows);
    let with_crashes = |detail: &str| {
        vec![
            item(Grade::Yellow, "Crashes", detail),
            item(Grade::Yellow, "Backup", NO_BACKUP),
            item(Grade::Green, "Defender", "on"),
        ]
    };
    save(&state, true, with_crashes(CRASHES));

    let (status, report) = call(&state, "accept", "secret", json!({"item": "crashes"})).await;
    assert_eq!(status, StatusCode::OK);
    let report = report.unwrap();
    assert_eq!(report.overall, Grade::Yellow, "Backup is still open");
    let order: Vec<_> = report.items.iter().map(|i| (i.item.as_str(), i.accepted)).collect();
    assert_eq!(order, [("Backup", false), ("Crashes", true), ("Defender", false)]);

    let exact = json!({"item": "Backup", "detail": NO_BACKUP});
    let (_, report) = call(&state, "accept", "secret", exact).await;
    assert_eq!(report.unwrap().overall, Grade::Green);

    // The next check finds the same, then a new shutdown.
    save(&state, true, with_crashes(CRASHES));
    assert_eq!(latest(&state).overall, Grade::Green);
    save(
        &state,
        true,
        with_crashes("2 unexpected shutdowns, 0 blue screens in 30 days; latest 2026-12-30 09:00"),
    );
    let report = latest(&state);
    assert_eq!(report.overall, Grade::Yellow);
    assert_eq!(report.items[0].item, "Crashes");
    assert!(report.items[0].needs_attention());

    let (_, report) = call(&state, "unaccept", "secret", json!({"item": "Backup"})).await;
    assert_eq!(report.unwrap().items.iter().filter(|i| i.needs_attention()).count(), 2);
}

#[tokio::test]
async fn undo_works_after_some_events_dropped_out() {
    let state = state_with(Database::open_in_memory().unwrap(), None);
    enroll(&state, "PC", OsType::Windows);
    save(&state, true, vec![item(Grade::Yellow, "Crashes", CRASHES)]);
    call(&state, "accept", "secret", json!({"item": "Crashes"})).await;
    let fewer = "1 unexpected shutdowns, 0 blue screens in 30 days; latest 2026-12-10 18:39";
    save(&state, true, vec![item(Grade::Yellow, "Crashes", fewer)]);
    assert_eq!(latest(&state).overall, Grade::Green);
    let body = json!({"item": "Crashes", "detail": fewer});
    let (status, report) = call(&state, "unaccept", "secret", body).await;
    assert_eq!((status, report.unwrap().overall), (StatusCode::OK, Grade::Yellow));
}

#[tokio::test]
async fn requests_that_match_no_warning_are_refused() {
    let state = state_with(Database::open_in_memory().unwrap(), None);
    enroll(&state, "PC", OsType::Windows);
    let accept = |token: &'static str, body| {
        let state = state.clone();
        async move { call(&state, "accept", token, body).await.0 }
    };
    let backup = json!({"item": "Backup"});
    assert_eq!(accept("secret", backup.clone()).await, StatusCode::NOT_FOUND, "never checked");
    save(
        &state,
        false,
        vec![
            item(Grade::Red, UNFINISHED_CHECK, "did not finish: x"),
            item(Grade::Yellow, "Backup", NO_BACKUP),
            item(Grade::Green, "Defender", "on"),
        ],
    );
    assert_eq!(accept("wrong", backup.clone()).await, StatusCode::UNAUTHORIZED);
    assert_eq!(accept("secret", json!({"item": "Defender"})).await, StatusCode::NOT_FOUND);
    let changed = json!({"item": "Backup", "detail": "other text"});
    assert_eq!(accept("secret", changed).await, StatusCode::NOT_FOUND);
    assert_eq!(accept("secret", json!({"item": "check"})).await, StatusCode::BAD_REQUEST);
    assert_eq!(accept("secret", backup).await, StatusCode::OK);
    assert_eq!(latest(&state).overall, Grade::Red, "an unfinished check stays red");
}

#[tokio::test]
async fn the_email_leaves_out_accepted_warnings() {
    let (mailer, mails) = fake_mail().await;
    let state = state_with(Database::open_in_memory().unwrap(), Some(mailer));
    enroll(&state, "PC", OsType::Windows);
    save(
        &state,
        true,
        vec![
            item(Grade::Red, "Lost writes", "2 events in 30 days on D:, latest 2026-12-05"),
            item(Grade::Yellow, "Crashes", CRASHES),
            item(Grade::Yellow, "Backup", NO_BACKUP),
        ],
    );
    for name in ["Lost writes", "Crashes"] {
        call(&state, "accept", "secret", json!({"item": name})).await;
    }
    let req = Request::post("/api/admin/health/email")
        .header("Authorization", "Bearer secret")
        .body(Body::empty())
        .unwrap();
    let app = crate::http::build_main_router(state.clone());
    assert_eq!(app.oneshot(req).await.unwrap().status(), StatusCode::NO_CONTENT);
    assert_eq!(mails.lock().unwrap()[0].text, "🟡 PC: Backup");
}
