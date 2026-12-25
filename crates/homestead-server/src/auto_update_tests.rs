use homestead_common::protocol::ServerMessage;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

use super::*;
use crate::state::JobOutcome;
use crate::test_support::{enroll, state_with};

struct Home {
    state: AppState,
    now: DateTime<Utc>,
    _agents: tempfile::TempDir,
}

/// An agent's connection.
struct Agent {
    generation: u64,
    rx: UnboundedReceiver<ServerMessage>,
}

impl Home {
    fn new(pcs: &[&str]) -> Self {
        let agents = tempfile::tempdir().unwrap();
        std::fs::write(agents.path().join("homestead-agent.exe"), "new agent").unwrap();
        let mut state = state_with(Database::open_in_memory().unwrap(), None);
        state.bundled_agents_dir = Some(agents.path().into());
        for pc in pcs {
            enroll(&state, pc, OsType::Windows);
        }
        Self {
            state,
            now: Utc::now(),
            _agents: agents,
        }
    }

    fn connect(&self, pc: &str, version: &str) -> Agent {
        self.state
            .db
            .record_connection(pc, pc, version, Some(OsType::Windows), false)
            .unwrap();
        let (tx, rx) = unbounded_channel();
        let generation = self.state.live.register_agent(pc, tx);
        Agent { generation, rx }
    }

    fn later(&mut self, by: TimeDelta) {
        self.now += by;
    }

    fn start_tick(&self) -> tokio::task::JoinHandle<()> {
        let (state, now) = (self.state.clone(), self.now);
        tokio::spawn(async move { tick(&state, Version::of_this_server(), now).await.unwrap() })
    }

    /// One tick in which no PC may be sent anything.
    async fn quiet_tick(&self, agents: &mut [&mut Agent]) {
        self.start_tick().await.unwrap();
        for agent in agents {
            assert!(agent.rx.try_recv().is_err(), "a PC was sent something");
        }
    }

    /// The agent answers the update and, if it succeeded, disconnects to restart.
    async fn answer(&self, pc: &str, agent: &mut Agent, error: Option<&str>) {
        let msg = tokio::time::timeout(Duration::from_secs(5), agent.rx.recv()).await;
        let Some(ServerMessage::JobDispatch { job_id, job }) = msg.expect("no update was sent") else {
            panic!("not a job");
        };
        let JobKind::SelfUpdate { expected_sha256, .. } = job else {
            panic!("not an update");
        };
        assert_eq!(expected_sha256, homestead_common::auth::sha256_hex(b"new agent"));
        let (status, code) = if error.is_none() { ("completed", 0) } else { ("failed", 1) };
        self.state
            .db
            .complete_job_run(&job_id, pc, status, Some(code), "", "", error, 5)
            .unwrap();
        self.state.live.complete_job_waiter(
            &job_id,
            JobOutcome {
                success: error.is_none(),
                exit_code: Some(code),
                stdout: String::new(),
                stderr: String::new(),
                error: error.map(Into::into),
                duration_ms: 5,
            },
        );
        if error.is_none() {
            self.state.live.unregister_agent(pc, agent.generation);
        }
    }

    fn look(&self) -> Fleet {
        look(&self.state, Version::of_this_server(), self.now).unwrap()
    }

    fn stuck(&self) -> Option<String> {
        self.look().stuck.map(|(row, _)| row.summary.hostname)
    }
}

const NEW: &str = env!("CARGO_PKG_VERSION");
const OLD: &str = "0.0.9";

#[tokio::test]
async fn pcs_are_updated_one_at_a_time_after_the_last_one_is_back() {
    let home = Home::new(&["A", "B", "OFF"]);
    let mut a = home.connect("A", OLD);
    let mut b = home.connect("B", OLD);
    home.state
        .db
        .record_connection("OFF", "OFF", OLD, Some(OsType::Windows), false)
        .unwrap();

    let running = home.start_tick();
    home.answer("A", &mut a, None).await;
    running.await.unwrap();
    assert_eq!(home.look().updating.as_deref(), Some("A"));
    home.quiet_tick(&mut [&mut b]).await;

    let mut a = home.connect("A", NEW);
    let running = home.start_tick();
    home.answer("B", &mut b, None).await;
    running.await.unwrap();
    let mut b = home.connect("B", NEW);

    // The third PC is off, so it is updated when it is next on.
    home.quiet_tick(&mut [&mut a, &mut b]).await;
    assert_eq!((home.look().current, home.look().old.len()), (2, 1));
    let mut off = home.connect("OFF", OLD);
    let running = home.start_tick();
    home.answer("OFF", &mut off, None).await;
    running.await.unwrap();
}

#[tokio::test]
async fn a_pc_that_does_not_come_back_stops_the_updates_until_it_does() {
    let mut home = Home::new(&["A", "B"]);
    let mut a = home.connect("A", OLD);
    let mut b = home.connect("B", OLD);
    let running = home.start_tick();
    home.answer("A", &mut a, None).await;
    running.await.unwrap();

    home.later(TimeDelta::days(30));
    assert_eq!(home.stuck().as_deref(), Some("A"));
    home.quiet_tick(&mut [&mut b]).await;

    // Back with the old agent: the new one did not work there.
    let mut a = home.connect("A", OLD);
    home.quiet_tick(&mut [&mut a, &mut b]).await;
    assert_eq!(home.stuck().as_deref(), Some("A"));

    // Back with the new one, for example after someone fixed it by hand.
    home.connect("A", NEW);
    assert_eq!(home.stuck(), None);
    let running = home.start_tick();
    home.answer("B", &mut b, None).await;
    running.await.unwrap();
}

#[tokio::test]
async fn the_owner_can_go_on_without_a_stuck_pc() {
    let mut home = Home::new(&["A", "B"]);
    let mut a = home.connect("A", OLD);
    let mut b = home.connect("B", OLD);
    let headers = || HeaderMap::from_iter([("authorization".parse().unwrap(), "Bearer secret".parse().unwrap())]);
    let not_stuck = go_on(headers(), State(home.state.clone())).await;
    assert_eq!(not_stuck.unwrap_err().0, StatusCode::CONFLICT);

    // The API uses the real time, so this update was sent a while ago.
    home.later(TimeDelta::minutes(-10));
    let running = home.start_tick();
    home.answer("A", &mut a, None).await;
    running.await.unwrap();
    home.later(TimeDelta::minutes(10));
    assert_eq!(go_on(HeaderMap::new(), State(home.state.clone())).await.unwrap_err().0, StatusCode::UNAUTHORIZED);
    assert_eq!(home.stuck().as_deref(), Some("A"));
    go_on(headers(), State(home.state.clone())).await.unwrap();

    let running = home.start_tick();
    home.answer("B", &mut b, None).await;
    running.await.unwrap();
}

#[tokio::test]
async fn a_pc_that_reports_a_failure_is_tried_again_the_next_day_and_holds_up_no_one() {
    let mut home = Home::new(&["A", "B"]);
    let mut a = home.connect("A", OLD);
    let mut b = home.connect("B", OLD);
    let running = home.start_tick();
    home.answer("A", &mut a, Some("disk full")).await;
    running.await.unwrap();
    assert_eq!(home.look().failed[0].error.as_deref(), Some("disk full"));

    let running = home.start_tick();
    home.answer("B", &mut b, None).await;
    running.await.unwrap();
    let mut b = home.connect("B", NEW);

    home.later(TimeDelta::hours(23));
    home.quiet_tick(&mut [&mut a, &mut b]).await;
    home.later(TimeDelta::hours(2));
    let running = home.start_tick();
    home.answer("A", &mut a, None).await;
    running.await.unwrap();
}

#[tokio::test]
async fn a_pc_that_sleeps_during_its_update_does_not_stop_the_updates_once_it_is_back() {
    let mut home = Home::new(&["A", "B"]);
    let mut a = home.connect("A", OLD);
    let mut b = home.connect("B", OLD);
    let running = home.start_tick();
    let Some(ServerMessage::JobDispatch { job_id, .. }) = a.rx.recv().await else {
        panic!("not a job");
    };
    // What the connection handler does when a PC goes silent.
    home.state.live.unregister_agent("A", a.generation);
    home.state.db.fail_running_jobs_for_machine("A", "gone").unwrap();
    home.state.live.complete_job_waiter(
        &job_id,
        JobOutcome {
            success: false,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            error: Some("gone".into()),
            duration_ms: 5,
        },
    );
    running.await.unwrap();

    // While it is away, the new agent may be what broke it.
    home.later(TimeDelta::hours(1));
    home.quiet_tick(&mut [&mut b]).await;
    assert_eq!(home.stuck().as_deref(), Some("A"));

    let mut a = home.connect("A", OLD);
    home.quiet_tick(&mut [&mut a, &mut b]).await;
    let running = home.start_tick();
    home.answer("B", &mut b, None).await;
    running.await.unwrap();
}

#[tokio::test]
async fn a_busy_pc_is_left_alone() {
    let home = Home::new(&["A"]);
    let mut a = home.connect("A", OLD);
    let live = &home.state.live;

    let _terminal = live.register_pty_session("session", "A");
    home.quiet_tick(&mut [&mut a]).await;
    live.remove_pty_session("session");

    home.state.db.create_job_run("job", "A", "winget", "").unwrap();
    home.quiet_tick(&mut [&mut a]).await;
    home.state.db.fail_running_jobs_for_machine("A", "done").unwrap();

    live.health_running.lock().unwrap().insert("A".into());
    home.quiet_tick(&mut [&mut a]).await;
    live.health_running.lock().unwrap().clear();

    let guard = DeliveryGuard::acquire(&home.state, "A");
    home.quiet_tick(&mut [&mut a]).await;
    drop(guard);

    let running = home.start_tick();
    home.answer("A", &mut a, None).await;
    running.await.unwrap();
}

#[tokio::test]
async fn nothing_is_updated_when_it_is_off_or_the_agent_is_not_the_bundled_one() {
    let mut home = Home::new(&["A", "NEWER", "LINUX"]);
    let mut a = home.connect("A", OLD);
    let mut newer = home.connect("NEWER", "999.0.0");
    let mut linux = home.connect("LINUX", OLD);
    home.state
        .db
        .record_connection("LINUX", "LINUX", OLD, Some(OsType::Linux), true)
        .unwrap();

    home.state.auto_update_agents = false;
    assert_eq!(mode(&home.state), Mode::Off);
    home.quiet_tick(&mut [&mut a, &mut newer, &mut linux]).await;
    home.state.auto_update_agents = true;

    let data = tempfile::tempdir().unwrap();
    home.state.data_dir = data.path().into();
    std::fs::create_dir(data.path().join("downloads")).unwrap();
    let own = data.path().join("downloads/homestead-agent.exe");
    std::fs::write(&own, "my own build").unwrap();
    assert_eq!(mode(&home.state), Mode::OwnFile);
    home.quiet_tick(&mut [&mut a, &mut newer, &mut linux]).await;
    std::fs::remove_file(&own).unwrap();

    let running = home.start_tick();
    home.answer("A", &mut a, None).await;
    running.await.unwrap();
    let mut a = home.connect("A", NEW);
    home.quiet_tick(&mut [&mut a, &mut newer, &mut linux]).await;
}
