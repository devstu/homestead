use axum::body::Body;
use axum::http::Request;
use homestead_common::os::OsType;
use homestead_common::protocol::{FleetJobResponse, PowerAction, WindowsUpdateAction};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use tower::ServiceExt;

use super::*;
use crate::state::JobOutcome;
use crate::test_support::{enroll, state_with};

fn new_state() -> AppState {
    state_with(Database::open_in_memory().unwrap(), None)
}

fn script(text: &str) -> JobKind {
    JobKind::RunPowershell {
        script: text.into(),
        timeout_secs: None,
    }
}

/// Queue a script directly and return its job ID.
fn wait_for(state: &AppState, host: &str, text: &str) -> String {
    let row = state.db.find_machine(host).unwrap().unwrap();
    let timeout = Duration::from_secs(60);
    enqueue(state, &row, "run_powershell", text, &script(text), timeout, None)
        .unwrap()
        .job_id
}

/// Bring a machine online and return what the server sends it.
fn connect(state: &AppState, host: &str) -> UnboundedReceiver<ServerMessage> {
    let (tx, rx) = unbounded_channel();
    state.live.register_agent(host, tx);
    deliver(state, host);
    rx
}

/// The next job sent to a machine: its ID and script.
async fn next(rx: &mut UnboundedReceiver<ServerMessage>) -> (String, String) {
    let msg = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await;
    match msg.expect("no job was sent").unwrap() {
        ServerMessage::JobDispatch {
            job_id,
            job: JobKind::RunPowershell { script, .. },
        } => (job_id, script),
        other => panic!("unexpected {other:?}"),
    }
}

/// Give background work time to do something it should not.
async fn pause() {
    tokio::time::sleep(Duration::from_millis(50)).await;
}

/// What the connection handler does when a machine reports a result.
fn finish(state: &AppState, host: &str, job_id: &str) {
    state
        .db
        .complete_job_run(job_id, host, "completed", Some(0), "done", "", None, 5)
        .unwrap();
    let outcome = JobOutcome {
        success: true,
        exit_code: Some(0),
        stdout: "done".into(),
        stderr: String::new(),
        error: None,
        duration_ms: 5,
    };
    state.live.complete_job_waiter(job_id, outcome);
}

fn status(state: &AppState, job_id: &str) -> String {
    state.db.get_job_run(job_id).unwrap().unwrap().status
}

async fn call(state: &AppState, method: &str, path: &str, body: &str) -> (StatusCode, Vec<u8>) {
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("Authorization", "Bearer secret")
        .header("Content-Type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let app = crate::http::build_main_router(state.clone());
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    (status, body.to_vec())
}

#[tokio::test]
async fn waiting_jobs_run_one_at_a_time_in_order_after_a_server_restart() {
    let db = Database::open_in_memory().unwrap();
    let state = state_with(db.clone(), None);
    enroll(&state, "PC", OsType::Windows);
    enroll(&state, "OTHER", OsType::Windows);
    let first = wait_for(&state, "PC", "one");
    let second = wait_for(&state, "PC", "two");

    // What a restart does.
    db.fail_all_running_jobs("server restarted").unwrap();
    let state = state_with(db, None);
    tick(&state, Utc::now()).unwrap();
    let mut other = connect(&state, "OTHER");
    assert_eq!(status(&state, &first), "queued");

    let mut pc = connect(&state, "PC");
    assert_eq!(next(&mut pc).await, (first.clone(), "one".into()));
    assert_eq!(status(&state, &first), "running");
    // Neither a tick nor a second connection starts the next job early.
    tick(&state, Utc::now()).unwrap();
    deliver(&state, "PC");
    pause().await;
    assert!(pc.try_recv().is_err());
    assert_eq!(status(&state, &second), "queued");

    finish(&state, "PC", &first);
    assert_eq!(next(&mut pc).await, (second.clone(), "two".into()));
    finish(&state, "PC", &second);
    pause().await;
    assert!(pc.try_recv().is_err() && other.try_recv().is_err());
    assert_eq!(status(&state, &second), "completed");
    tick(&state, Utc::now()).unwrap();
    assert!(state.live.queue_running.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_job_is_not_sent_twice_when_the_machine_drops_off() {
    let state = new_state();
    enroll(&state, "PC", OsType::Windows);
    let job = wait_for(&state, "PC", "once");
    let mut pc = connect(&state, "PC");
    next(&mut pc).await;
    // What the connection handler does on a disconnect.
    state.live.disconnect_agent("PC");
    state.db.fail_running_jobs_for_machine("PC", "disconnected").unwrap();
    state.live.complete_job_waiter(
        &job,
        JobOutcome {
            success: false,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            error: None,
            duration_ms: 0,
        },
    );
    pause().await;
    let mut pc = connect(&state, "PC");
    tick(&state, Utc::now()).unwrap();
    pause().await;
    assert!(pc.try_recv().is_err());
    assert_eq!(status(&state, &job), "failed");
}

#[tokio::test]
async fn a_job_that_could_not_be_sent_keeps_waiting() {
    let state = new_state();
    enroll(&state, "PC", OsType::Windows);
    let job = wait_for(&state, "PC", "x");
    // Registered, but its connection is already closed.
    drop(connect(&state, "PC"));
    pause().await;
    assert_eq!(status(&state, &job), "queued");
    let mut pc = connect(&state, "PC");
    assert_eq!(next(&mut pc).await.0, job);
}

#[tokio::test]
async fn expired_and_cancelled_jobs_never_run() {
    let state = new_state();
    enroll(&state, "PC", OsType::Windows);
    let expired = wait_for(&state, "PC", "old");
    tick(&state, Utc::now() + TimeDelta::hours(23)).unwrap();
    assert_eq!(status(&state, &expired), "queued");
    tick(&state, Utc::now() + TimeDelta::hours(25)).unwrap();
    assert_eq!(status(&state, &expired), "expired");

    // Past its time, but the machine appears before the next tick.
    let late = wait_for(&state, "PC", "late");
    state
        .db
        .conn
        .lock()
        .unwrap()
        .execute("UPDATE queued_jobs SET expires_at = 1", &[])
        .unwrap();
    let cancelled = wait_for(&state, "PC", "no");
    let mut events = state.live.subscribe_job_stream(&cancelled);
    let path = format!("/api/admin/jobs/{cancelled}/cancel");
    assert_eq!(call(&state, "POST", &path, "").await.0, StatusCode::OK);
    assert!(matches!(
        events.recv().await.unwrap(),
        JobStreamEvent::Completed { job } if job.status == "cancelled"
    ));
    assert_eq!(call(&state, "POST", &path, "").await.0, StatusCode::CONFLICT);
    let missing = call(&state, "POST", "/api/admin/jobs/nope/cancel", "").await.0;
    assert_eq!(missing, StatusCode::NOT_FOUND);

    let mut pc = connect(&state, "PC");
    pause().await;
    assert!(pc.try_recv().is_err());
    tick(&state, Utc::now()).unwrap();
    assert_eq!(status(&state, &late), "expired");
}

#[test]
fn restarts_and_power_actions_cannot_wait() {
    let update = |reboot_policy| JobKind::WindowsUpdate {
        action: WindowsUpdateAction::Install,
        reboot_policy,
    };
    assert!(check_can_wait(&update(RebootPolicy::WhenIdle)).is_ok());
    assert!(check_can_wait(&update(RebootPolicy::Now)).is_err());
    let linux = JobKind::LinuxUpdate {
        action: WindowsUpdateAction::Install,
        reboot_policy: RebootPolicy::Now,
    };
    assert!(check_can_wait(&linux).is_err());
    let sleep = JobKind::Power {
        action: PowerAction::Sleep,
        delay_secs: 0,
        force: false,
        reason: None,
    };
    assert!(check_can_wait(&sleep).is_err());
}

#[tokio::test]
async fn api_queues_only_when_asked_and_only_for_offline_machines() {
    let state = new_state();
    enroll(&state, "ON", OsType::Windows);
    enroll(&state, "OFF", OsType::Windows);
    enroll(&state, "LINUX", OsType::Linux);
    let mut on = connect(&state, "ON");
    const EXEC: &str = r#"{"script":"hi","timeout_secs":5}"#;

    let (code, _) = call(&state, "POST", "/api/admin/machines/OFF/exec", EXEC).await;
    assert_eq!(code, StatusCode::CONFLICT);
    let (code, _) = call(&state, "POST", "/api/admin/machines/LINUX/winget?when_online=true", "{}").await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    // Refused for a machine that is online too.
    let now = r#"{"action":"install","reboot_policy":"now"}"#;
    let (code, _) = call(&state, "POST", "/api/admin/machines/ON/updates?when_online=true", now).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);

    let path = "/api/admin/fleet/exec?async=true&when_online=true&expires_hours=2&os=windows";
    let (_, body) = call(&state, "POST", path, EXEC).await;
    let resp: FleetJobResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!((resp.succeeded, resp.queued, resp.failed), (1, 1, 0));
    assert_eq!(next(&mut on).await.1, "hi");

    let (code, body) = call(&state, "POST", "/api/admin/machines/OFF/exec?when_online=true", EXEC).await;
    assert_eq!(code, StatusCode::ACCEPTED);
    let rec: JobRunRecord = serde_json::from_slice(&body).unwrap();
    assert_eq!(rec.status, "queued");

    let (_, body) = call(&state, "GET", "/api/admin/queue", "").await;
    let waiting: Vec<QueuedJob> = serde_json::from_slice(&body).unwrap();
    assert_eq!(waiting.len(), 2);
    let hours = |q: &QueuedJob| (q.expires_at - Utc::now()).num_minutes() as f64 / 60.0;
    assert!((1.9..=2.0).contains(&hours(&waiting[0])));
    assert!((23.9..=24.0).contains(&hours(&waiting[1])));
    assert_eq!(waiting[1].job.job_id, rec.job_id);

    // A Linux machine takes scripts only if it reported that it allows them, and gets its own kind.
    let (code, _) = call(&state, "POST", "/api/admin/machines/LINUX/exec?when_online=true", EXEC).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    let id = state.db.find_machine("LINUX").unwrap().unwrap().summary.machine_id;
    state.db.record_connection(&id, "LINUX", "0.1.0", Some(OsType::Linux), true).unwrap();
    let (code, body) = call(&state, "POST", "/api/admin/machines/LINUX/exec?when_online=true", EXEC).await;
    assert_eq!(code, StatusCode::ACCEPTED);
    let rec: JobRunRecord = serde_json::from_slice(&body).unwrap();
    assert_eq!((rec.status.as_str(), rec.kind.as_str()), ("queued", "run_bash"));
}
