use super::*;

const FORTNITE: &str = r"C:\Program Files\Epic Games\Fortnite\Win64\FortniteClient.exe";
const ROBLOX: &str = r"C:\Users\kid\AppData\Local\Roblox\Versions\v1\RobloxPlayerBeta.exe";
const EXCEL: &str = r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE";

/// A pretend PC. Each session's programs are paths; `stuck` ones survive being closed.
#[derive(Default)]
struct Pc {
    sessions: Mutex<Vec<Session>>,
    open: Mutex<Vec<(u32, &'static str)>>,
    stuck: Mutex<Vec<&'static str>>,
    /// Unlock the PC as soon as its programs have been listed.
    unlock_after_listing: Mutex<bool>,
}

impl Pc {
    fn locked_with(open: &[&'static str]) -> Arc<Self> {
        let pc = Self::default();
        pc.sign_in(1, "Kid", true);
        pc.open.lock().unwrap().extend(open.iter().map(|p| (1, *p)));
        Arc::new(pc)
    }

    fn sign_in(&self, id: u32, user: &str, locked: bool) {
        let mut sessions = self.sessions.lock().unwrap();
        sessions.retain(|s| s.id != id);
        sessions.push(Session { id, user: user.into(), locked });
    }

    fn open(&self) -> Vec<&'static str> {
        self.open.lock().unwrap().iter().map(|(_, p)| *p).collect()
    }
}

impl Desktop for Pc {
    fn sessions(&self) -> Vec<Session> {
        self.sessions.lock().unwrap().clone()
    }

    fn programs(&self, session: u32) -> Vec<Program> {
        let open = self.open.lock().unwrap();
        let found = open.iter().enumerate().filter(|(_, (s, _))| *s == session);
        let found = found
            .map(|(pid, (_, path))| Program { pid: pid as u32, path: path.to_string(), since: None })
            .collect();
        if *self.unlock_after_listing.lock().unwrap() {
            self.sessions.lock().unwrap().iter_mut().for_each(|s| s.locked = false);
        }
        found
    }

    fn close(&self, programs: &[Program]) -> bool {
        let stuck = self.stuck.lock().unwrap();
        let closes = |path: &str| programs.iter().any(|p| p.path == path) && !stuck.contains(&path);
        self.open.lock().unwrap().retain(|(_, path)| !closes(path));
        !programs.iter().any(|p| stuck.contains(&p.path.as_str()))
    }
}

fn rule(mode: GameMode, games: &[&str]) -> GameRule {
    GameRule { mode, minutes: 30, games: games.iter().map(|g| g.to_string()).collect() }
}

/// Check every 15 seconds for this many minutes and return what was reported.
fn run(tracker: &mut Tracker, pc: &Pc, rule: &GameRule, minutes: u32) -> Vec<(String, GameOutcome)> {
    (0..minutes * 4)
        .flat_map(|_| tracker.check(pc, rule, Utc::now(), CHECK_EVERY).1)
        .map(|e| {
            assert!(e.locked_minutes >= rule.minutes, "{e:?}");
            (e.game, e.outcome)
        })
        .collect()
}

#[test]
fn a_listed_game_is_closed_after_the_time_and_nothing_else_is() {
    let pc = Pc::locked_with(&[FORTNITE, ROBLOX, EXCEL]);
    let rule = rule(GameMode::Close, &["Fortnite"]);
    let mut tracker = Tracker::default();
    assert!(run(&mut tracker, &pc, &rule, 30).is_empty());
    assert_eq!(pc.open().len(), 3);
    assert_eq!(
        run(&mut tracker, &pc, &rule, 60),
        [("Fortnite".into(), GameOutcome::Closed), ("Roblox".into(), GameOutcome::LeftOpen)]
    );
    assert_eq!(pc.open(), [ROBLOX, EXCEL]);
}

#[test]
fn watching_closes_nothing_and_reports_once_per_lock() {
    let pc = Pc::locked_with(&[FORTNITE]);
    let rule = rule(GameMode::Watch, &["Fortnite"]);
    let mut tracker = Tracker::default();
    let once = [("Fortnite".to_string(), GameOutcome::WouldClose)];
    assert_eq!(run(&mut tracker, &pc, &rule, 600), once);
    assert_eq!(pc.open(), [FORTNITE]);

    pc.sign_in(1, "Kid", false);
    assert!(run(&mut tracker, &pc, &rule, 600).is_empty());
    pc.sign_in(1, "Kid", true);
    assert!(run(&mut tracker, &pc, &rule, 30).is_empty());
    assert_eq!(run(&mut tracker, &pc, &rule, 600), once);
}

#[test]
fn unlocking_starts_the_count_again() {
    let pc = Pc::locked_with(&[FORTNITE]);
    let rule = rule(GameMode::Close, &["*"]);
    let mut tracker = Tracker::default();
    for _ in 0..5 {
        pc.sign_in(1, "Kid", true);
        assert!(run(&mut tracker, &pc, &rule, 29).is_empty());
        pc.sign_in(1, "Kid", false);
        assert!(run(&mut tracker, &pc, &rule, 1).is_empty());
    }
    assert_eq!(pc.open(), [FORTNITE]);
}

#[test]
fn time_asleep_does_not_count() {
    let pc = Pc::locked_with(&[FORTNITE]);
    let rule = rule(GameMode::Close, &["Fortnite"]);
    let mut tracker = Tracker::default();
    run(&mut tracker, &pc, &rule, 10);
    let night = Duration::from_secs(9 * 3600);
    let (_, events) = tracker.check(&*pc, &rule, Utc::now(), night);
    assert!(events.is_empty());
    assert!(run(&mut tracker, &pc, &rule, 15).is_empty());
    assert_eq!(pc.open(), [FORTNITE]);
    assert_eq!(run(&mut tracker, &pc, &rule, 10).len(), 1);
}

#[test]
fn someone_who_just_came_back_keeps_their_game() {
    let pc = Pc::locked_with(&[FORTNITE]);
    let rule = rule(GameMode::Close, &["Fortnite"]);
    let mut tracker = Tracker::default();
    run(&mut tracker, &pc, &rule, 30);
    *pc.unlock_after_listing.lock().unwrap() = true;
    assert!(run(&mut tracker, &pc, &rule, 60).is_empty());
    assert_eq!(pc.open(), [FORTNITE]);
}

#[test]
fn a_game_that_will_not_close_is_reported_once_but_tried_again() {
    let pc = Pc::locked_with(&[FORTNITE]);
    pc.stuck.lock().unwrap().push(FORTNITE);
    let rule = rule(GameMode::Close, &["Fortnite"]);
    let mut tracker = Tracker::default();
    assert_eq!(
        run(&mut tracker, &pc, &rule, 120),
        [("Fortnite".into(), GameOutcome::NotClosed)]
    );
    pc.stuck.lock().unwrap().clear();
    assert_eq!(run(&mut tracker, &pc, &rule, 1), [("Fortnite".into(), GameOutcome::Closed)]);
}

/// One person switched away with a game open while another is playing the same game.
#[test]
fn people_sharing_a_pc_are_counted_separately() {
    let pc = Pc::locked_with(&[FORTNITE]);
    pc.sign_in(2, "Sister", false);
    pc.open.lock().unwrap().push((2, ROBLOX));
    let rule = rule(GameMode::Close, &["*"]);
    let mut tracker = Tracker::default();
    assert_eq!(run(&mut tracker, &pc, &rule, 60), [("Fortnite".into(), GameOutcome::Closed)]);
    assert_eq!(pc.open(), [ROBLOX]);
    let (sessions, _) = tracker.check(&*pc, &rule, Utc::now(), CHECK_EVERY);
    assert_eq!(sessions.len(), 2);
    assert!(sessions[0].locked_since.is_some() && sessions[0].games.is_empty());
    assert!(sessions[1].locked_since.is_none());
    assert_eq!(sessions[1].games[0].name, "Roblox");

    // Someone else gets the same session number.
    pc.sign_in(2, "Sister", true);
    run(&mut tracker, &pc, &rule, 29);
    pc.sign_in(2, "Brother", true);
    assert!(run(&mut tracker, &pc, &rule, 30).is_empty());
}

#[test]
fn the_rule_survives_a_restart_and_bad_ones_are_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let paths = AgentPaths::from_data_dir(dir.path());
    let current = || Games::load(&paths).rule.borrow().clone();
    assert_eq!(current(), None);

    let good = rule(GameMode::Close, &["Fortnite"]);
    let games = Games::load(&paths);
    games.set_rule(Some(good.clone()));
    assert_eq!(current(), Some(good.clone()));
    // Zero minutes would close a game the moment the PC is locked.
    games.set_rule(Some(GameRule { minutes: 0, ..good.clone() }));
    assert_eq!(current(), Some(good.clone()));
    games.set_rule(Some(GameRule { mode: GameMode::Off, ..good.clone() }));
    assert_eq!(current(), None);
    games.set_rule(Some(good));
    games.set_rule(None);
    assert_eq!(current(), None);
    std::fs::write(dir.path().join("games.json"), "{").unwrap();
    assert_eq!(current(), None);
}

/// Closed while the server was away, then reported on the next connection, and only once.
#[tokio::test(start_paused = true)]
async fn what_happened_while_the_server_was_away_is_reported_later() {
    let dir = tempfile::tempdir().unwrap();
    let games = Games::load(&AgentPaths::from_data_dir(dir.path()));
    let pc = Pc::locked_with(&[FORTNITE]);
    let watcher = tokio::spawn(games.clone().watch(pc.clone()));
    tokio::time::sleep(Duration::from_secs(3600)).await;
    // Without a rule, nobody is watched.
    assert!(games.sessions.borrow().is_empty());
    assert_eq!(pc.open(), [FORTNITE]);

    games.set_rule(Some(rule(GameMode::Close, &["Fortnite"])));
    tokio::time::sleep(Duration::from_secs(25 * 60)).await;
    assert_eq!(pc.open(), [FORTNITE]);
    tokio::time::sleep(Duration::from_secs(10 * 60)).await;
    assert!(pc.open().is_empty());

    let connect = || {
        let (tx, rx) = mpsc::unbounded_channel();
        (tokio::spawn(games.clone().report(tx)), rx)
    };
    let (task, mut rx) = connect();
    let Some(AgentMessage::Games { sessions, events }) = rx.recv().await else { panic!() };
    assert_eq!(sessions[0].user, "Kid");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].outcome, GameOutcome::Closed);
    // Nothing changed, so nothing more is sent.
    assert!(tokio::time::timeout(Duration::from_secs(3600), rx.recv()).await.is_err());
    task.abort();

    let (_task, mut rx) = connect();
    let Some(AgentMessage::Games { events, .. }) = rx.recv().await else { panic!() };
    assert!(events.is_empty());
    games.set_rule(None);
    let Some(AgentMessage::Games { sessions, .. }) = rx.recv().await else { panic!() };
    assert!(sessions.is_empty());
    watcher.abort();
}
