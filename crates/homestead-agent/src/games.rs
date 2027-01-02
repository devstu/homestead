//! Closes games that were left open on a locked PC, following the rule the server last sent.
//!
//! The rule is kept on disk and followed here, so it also works while the server is away.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use homestead_common::games::{
    GameEvent, GameMode, GameOutcome, GameRule, GameSession, OpenGame,
};
use homestead_common::protocol::AgentMessage;
use tokio::sync::{mpsc, watch};
use tracing::{info, warn};

use crate::state::AgentPaths;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::ThisPc;

pub const CHECK_EVERY: Duration = Duration::from_secs(15);
/// Reports kept while the server is away.
const MAX_WAITING_EVENTS: usize = 100;

/// Someone signed in to this PC.
#[derive(Debug, Clone, PartialEq)]
pub struct Session {
    pub id: u32,
    pub user: String,
    pub locked: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Program {
    pub pid: u32,
    pub path: String,
    pub since: Option<DateTime<Utc>>,
}

/// What this needs from the OS.
pub trait Desktop: Send + Sync + 'static {
    fn sessions(&self) -> Vec<Session>;
    fn programs(&self, session: u32) -> Vec<Program>;
    /// Stop these programs. Returns whether all of them are gone.
    fn close(&self, programs: &[Program]) -> bool;
}

/// How long one person's session has been locked, and what was already reported about it.
struct Locked {
    since: DateTime<Utc>,
    /// Without the time the PC was asleep. Otherwise a game would close the moment someone wakes
    /// the PC to play on.
    awake: Duration,
    reported: HashSet<(String, GameOutcome)>,
}

#[derive(Default)]
struct Tracker {
    locked: HashMap<(u32, String), Locked>,
}

impl Tracker {
    /// `passed` is the time since the last check.
    fn check(
        &mut self,
        desktop: &impl Desktop,
        rule: &GameRule,
        now: DateTime<Utc>,
        passed: Duration,
    ) -> (Vec<GameSession>, Vec<GameEvent>) {
        // A longer gap means the PC was asleep.
        let passed = passed.min(CHECK_EVERY * 2);
        let limit = Duration::from_secs(u64::from(rule.minutes) * 60);
        let sessions = desktop.sessions();
        // Unlocking starts the count again.
        self.locked.retain(|(id, user), _| {
            sessions.iter().any(|s| s.locked && s.id == *id && s.user == *user)
        });

        let (mut report, mut events) = (Vec::new(), Vec::new());
        for session in sessions {
            let mut games: BTreeMap<String, (bool, Vec<Program>)> = BTreeMap::new();
            for program in desktop.programs(session.id) {
                if let Some((name, listed)) = rule.covers(&program.path) {
                    let game = games.entry(name).or_default();
                    game.0 |= listed;
                    game.1.push(program);
                }
            }

            let mut locked_since = None;
            if session.locked {
                let locked = self
                    .locked
                    .entry((session.id, session.user.clone()))
                    .and_modify(|l| l.awake += passed)
                    .or_insert_with(|| Locked {
                        since: now,
                        awake: Duration::ZERO,
                        reported: HashSet::new(),
                    });
                locked_since = Some(locked.since);
                if locked.awake >= limit {
                    games.retain(|name, (listed, programs)| {
                        let outcome = if !*listed {
                            GameOutcome::LeftOpen
                        } else if rule.mode != GameMode::Close {
                            GameOutcome::WouldClose
                        } else if !still_locked(desktop, &session) {
                            return true;
                        } else if desktop.close(programs) {
                            GameOutcome::Closed
                        } else {
                            GameOutcome::NotClosed
                        };
                        // Once per lock, though a game that will not close is tried every time.
                        if locked.reported.insert((name.clone(), outcome)) {
                            info!(game = %name, outcome = outcome.display_name(), "this PC is locked with a game open");
                            events.push(GameEvent {
                                at: now,
                                user: session.user.clone(),
                                game: name.clone(),
                                locked_minutes: (locked.awake.as_secs() / 60) as u32,
                                outcome,
                            });
                        }
                        outcome != GameOutcome::Closed
                    });
                }
            }
            report.push(GameSession {
                user: session.user,
                locked_since,
                games: games
                    .into_iter()
                    .map(|(name, (listed, programs))| OpenGame {
                        name,
                        since: programs.iter().filter_map(|p| p.since).min(),
                        listed,
                    })
                    .collect(),
            });
        }
        (report, events)
    }
}

/// Listing programs takes a moment, and someone may have come back in the meantime.
fn still_locked(desktop: &impl Desktop, session: &Session) -> bool {
    desktop.sessions().contains(session)
}

/// The watcher, shared between the connection to the server and the loop that checks this PC.
pub struct Games {
    /// Where the rule is kept.
    file: PathBuf,
    rule: watch::Sender<Option<GameRule>>,
    sessions: watch::Sender<Vec<GameSession>>,
    events: Mutex<VecDeque<GameEvent>>,
}

impl Games {
    /// Continue with the rule from before the restart.
    pub fn load(paths: &AgentPaths) -> Arc<Self> {
        let file = paths.data_dir.join("games.json");
        let rule = std::fs::read(&file).ok().and_then(|json| {
            serde_json::from_slice(&json)
                .inspect_err(|e| warn!(error = %e, "ignoring an unreadable games.json"))
                .ok()
        });
        Arc::new(Self {
            file,
            rule: watch::Sender::new(rule),
            sessions: watch::Sender::new(Vec::new()),
            events: Mutex::default(),
        })
    }

    /// Follow the rule the server sent. `None` stops watching.
    pub fn set_rule(&self, rule: Option<GameRule>) {
        let rule = match rule.map(GameRule::checked).transpose() {
            Ok(rule) => rule.filter(|r| r.mode != GameMode::Off),
            Err(reason) => {
                warn!(%reason, "ignoring a rule for games that makes no sense");
                return;
            }
        };
        if *self.rule.borrow() == rule {
            return;
        }
        let saved = match &rule {
            Some(rule) => serde_json::to_vec(rule)
                .map_err(Into::into)
                .and_then(|json| std::fs::write(&self.file, json)),
            None => std::fs::remove_file(&self.file).or_else(|e| match e.kind() {
                std::io::ErrorKind::NotFound => Ok(()),
                _ => Err(e),
            }),
        };
        if let Err(e) = saved {
            warn!(error = %e, "the rule for games will not survive a restart");
        }
        info!(?rule, "new rule for games");
        self.rule.send_replace(rule);
    }

    /// Check this PC for as long as there is a rule. Never returns.
    pub async fn watch(self: Arc<Self>, desktop: Arc<impl Desktop>) {
        let mut rule = self.rule.subscribe();
        let mut tracker = Tracker::default();
        let mut last_check = tokio::time::Instant::now();
        loop {
            let current = rule.borrow_and_update().clone();
            let Some(current) = current else {
                tracker = Tracker::default();
                self.publish(Vec::new(), Vec::new());
                if rule.changed().await.is_err() {
                    return;
                }
                last_check = tokio::time::Instant::now();
                continue;
            };
            let passed = last_check.elapsed();
            last_check = tokio::time::Instant::now();
            let on = desktop.clone();
            let check = tokio::task::spawn_blocking(move || {
                let found = tracker.check(&*on, &current, Utc::now(), passed);
                (tracker, found)
            });
            match check.await {
                Ok((t, (sessions, events))) => {
                    tracker = t;
                    self.publish(sessions, events);
                }
                Err(e) => {
                    warn!(error = %e, "could not check for open games");
                    tracker = Tracker::default();
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(CHECK_EVERY) => {}
                _ = rule.changed() => {}
            }
        }
    }

    fn publish(&self, sessions: Vec<GameSession>, events: Vec<GameEvent>) {
        let has_events = !events.is_empty();
        {
            let mut waiting = self.events.lock().unwrap();
            waiting.extend(events);
            let too_many = waiting.len().saturating_sub(MAX_WAITING_EVENTS);
            waiting.drain(..too_many);
        }
        self.sessions.send_if_modified(|last| {
            let changed = has_events || *last != sessions;
            *last = sessions;
            changed
        });
    }

    /// Tell the server what is going on, now and whenever it changes, until the connection ends.
    pub async fn report(self: Arc<Self>, server: mpsc::UnboundedSender<AgentMessage>) {
        let mut sessions = self.sessions.subscribe();
        loop {
            let message = AgentMessage::Games {
                sessions: sessions.borrow_and_update().clone(),
                events: self.events.lock().unwrap().drain(..).collect(),
            };
            if server.send(message).is_err() || sessions.changed().await.is_err() {
                return;
            }
        }
    }
}

#[cfg(test)]
#[path = "games/tests.rs"]
mod tests;
