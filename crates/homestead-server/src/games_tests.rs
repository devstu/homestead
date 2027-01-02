use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::Request;
use homestead_common::games::{GameOutcome, OpenGame};
use homestead_common::os::OsType;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use tower::ServiceExt;

use super::*;
use crate::alerts::AlertManager;
use crate::test_support::{enroll, state_with};

fn state() -> AppState {
    let state = state_with(Database::open_in_memory().unwrap(), None);
    enroll(&state, "PC", OsType::Windows);
    state
}

async fn call(state: &AppState, method: &str, path: &str, body: Value) -> (StatusCode, String) {
    let req = Request::builder()
        .method(method)
        .uri(format!("/api/admin/{path}"))
        .header("Authorization", "Bearer secret")
        .header("Content-Type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let app = crate::http::build_main_router(state.clone());
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

async fn ok<T: DeserializeOwned>(state: &AppState, method: &str, path: &str, body: Value) -> T {
    let (status, text) = call(state, method, path, body).await;
    assert_eq!(status, StatusCode::OK, "{method} {path}: {text}");
    serde_json::from_str(&text).unwrap()
}

fn connect(state: &AppState, pc: &str) -> UnboundedReceiver<ServerMessage> {
    let (tx, rx) = unbounded_channel();
    state.live.register_agent(pc, tx);
    rx
}

/// The rule the PC was sent, where the inner `None` tells it to stop. Nothing else may be waiting.
fn sent(rx: &mut UnboundedReceiver<ServerMessage>) -> Option<Option<GameRule>> {
    let msg = rx.try_recv().ok()?;
    assert!(rx.try_recv().is_err(), "sent more than once");
    match msg {
        ServerMessage::GameRule { rule } => Some(rule),
        other => panic!("not a rule: {other:?}"),
    }
}

fn event(game: &str, outcome: GameOutcome) -> GameEvent {
    GameEvent {
        at: Utc::now(),
        user: "kid".into(),
        game: game.into(),
        locked_minutes: 30,
        outcome,
    }
}

#[tokio::test]
async fn a_machines_own_rule_overrules_its_groups() {
    let state = state();
    state.db.update_group("PC", Some("kids")).unwrap();
    let mut pc = connect(&state, "PC");

    let all: GamesOverview = ok(&state, "GET", "games", json!({})).await;
    assert!(all.machines[0].rule.is_none() && all.groups.is_empty());

    let watch = json!({"mode": "watch"});
    let all: GamesOverview = ok(&state, "POST", "groups/Kids/games", watch).await;
    assert_eq!(all.groups[0].group, "kids");
    assert_eq!(all.machines[0].source, Some(RuleSource::Group));
    assert_eq!(sent(&mut pc).unwrap().unwrap().minutes, 30);

    let close = json!({"mode": "close", "minutes": 45, "games": ["Fortnite.exe"]});
    let one: MachineGames = ok(&state, "POST", "machines/pc/games", close).await;
    assert_eq!(one.source, Some(RuleSource::Machine));
    assert_eq!(one.rule.as_ref().unwrap().games, ["Fortnite"]);
    assert_eq!(sent(&mut pc).unwrap(), one.rule);

    // Off on the PC wins over the group, and the PC is told to stop.
    let one: MachineGames = ok(&state, "POST", "machines/PC/games", json!({"mode": "off"})).await;
    assert_eq!(one.rule.unwrap().mode, GameMode::Off);
    assert_eq!(sent(&mut pc), Some(None));

    let one: MachineGames = ok(&state, "DELETE", "machines/PC/games", json!({})).await;
    assert_eq!(one.source, Some(RuleSource::Group));
    assert_eq!(sent(&mut pc).unwrap().unwrap().mode, GameMode::Watch);

    let all: GamesOverview = ok(&state, "DELETE", "groups/kids/games", json!({})).await;
    assert!(all.machines[0].rule.is_none() && all.groups.is_empty());
    assert_eq!(sent(&mut pc), Some(None));
}

#[tokio::test]
async fn moving_to_another_group_changes_the_rule() {
    let state = state();
    enroll(&state, "OTHER", OsType::Windows);
    state.db.update_group("OTHER", Some("kids")).unwrap();
    let (mut pc, mut other) = (connect(&state, "PC"), connect(&state, "OTHER"));

    let rule = json!({"mode": "close", "games": ["*"]});
    ok::<Value>(&state, "POST", "groups/kids/games", rule).await;
    assert!(sent(&mut other).unwrap().is_some());
    assert_eq!(sent(&mut pc), None, "it is not in that group");

    ok::<Value>(&state, "PATCH", "machines/PC/group", json!({"group": "kids"})).await;
    assert!(sent(&mut pc).unwrap().is_some());
    ok::<Value>(&state, "PATCH", "machines/PC/group", json!({"group": null})).await;
    assert_eq!(sent(&mut pc), Some(None));
    assert_eq!(sent(&mut other), None);
}

#[tokio::test]
async fn bad_requests_change_nothing() {
    let state = state();
    enroll(&state, "linux", OsType::Linux);
    state.db.update_group("PC", Some("kids")).unwrap();
    let mut pc = connect(&state, "PC");
    let good = json!({"mode": "close", "games": ["Fortnite"]});

    for (path, body, expected) in [
        ("machines/PC/games", json!({"mode": "close"}), StatusCode::BAD_REQUEST),
        ("machines/PC/games", json!({"mode": "watch", "minutes": 1}), StatusCode::BAD_REQUEST),
        ("groups/kids/games", json!({"mode": "close"}), StatusCode::BAD_REQUEST),
        ("groups/kid/games", good.clone(), StatusCode::NOT_FOUND),
        ("machines/NOPE/games", good.clone(), StatusCode::NOT_FOUND),
    ] {
        let (status, text) = call(&state, "POST", path, body).await;
        assert_eq!(status, expected, "{path}: {text}");
    }
    let (status, text) = call(&state, "POST", "machines/linux/games", good).await;
    assert!(status.is_client_error(), "{text}");

    let all: GamesOverview = ok(&state, "GET", "games", json!({})).await;
    assert!(all.groups.is_empty() && all.machines.iter().all(|m| m.rule.is_none()));
    assert!(all.machines.iter().all(|m| m.supported == (m.os == OsType::Windows)));
    assert_eq!(sent(&mut pc), None);
}

#[tokio::test]
async fn every_route_needs_the_admin_token() {
    let state = state();
    for (method, path) in [
        ("GET", "games"),
        ("GET", "machines/PC/games"),
        ("POST", "machines/PC/games"),
        ("DELETE", "machines/PC/games"),
        ("POST", "groups/kids/games"),
        ("DELETE", "groups/kids/games"),
    ] {
        let req = Request::builder()
            .method(method)
            .uri(format!("/api/admin/{path}"))
            .header("Authorization", "Bearer wrong")
            .header("Content-Type", "application/json")
            .body(Body::from(json!({"mode": "watch"}).to_string()))
            .unwrap();
        let app = crate::http::build_main_router(state.clone());
        let status = app.oneshot(req).await.unwrap().status();
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
    }
}

#[tokio::test]
async fn reports_are_kept_until_the_machine_is_deleted() {
    let state = state();
    let (tx, _rx) = unbounded_channel();
    let generation = state.live.register_agent("PC", tx);
    let rule = json!({"mode": "watch"});
    ok::<Value>(&state, "POST", "machines/PC/games", rule).await;

    let session = GameSession {
        user: "kid".into(),
        locked_since: Some(Utc::now()),
        games: vec![OpenGame { name: "Fortnite".into(), since: None, listed: true }],
    };
    let mut from_the_future = event("Roblox", GameOutcome::LeftOpen);
    from_the_future.at += Duration::days(300);
    let events = vec![event("Fortnite", GameOutcome::WouldClose), from_the_future];
    record(&state, "PC", vec![session.clone()], events);

    let one: MachineGames = ok(&state, "GET", "machines/PC/games", json!({})).await;
    assert_eq!(one.sessions, [session]);
    let games: Vec<_> = one.events.iter().map(|e| e.game.as_str()).collect();
    assert_eq!(games, ["Roblox", "Fortnite"], "newest first");
    assert!(one.events[0].at <= Utc::now());

    // What is open now is unknown once the PC is gone. What happened stays.
    state.live.unregister_agent("PC", generation);
    let one: MachineGames = ok(&state, "GET", "machines/PC/games", json!({})).await;
    assert!(one.sessions.is_empty() && !one.online);
    assert_eq!(one.events.len(), 2);

    state.db.delete_machine("PC").unwrap();
    enroll(&state, "PC", OsType::Windows);
    let one: MachineGames = ok(&state, "GET", "machines/PC/games", json!({})).await;
    assert!(one.rule.is_none() && one.events.is_empty());
}

#[test]
fn old_events_are_dropped() {
    let state = state();
    let mut old = event("Old", GameOutcome::Closed);
    old.at -= Duration::days(KEEP_DAYS + 1);
    state.db.add_game_event("PC", &old).unwrap();
    for n in 0..KEEP_EVENTS + 5 {
        state.db.add_game_event("PC", &event(&n.to_string(), GameOutcome::Closed)).unwrap();
    }
    let rows = state
        .db
        .conn
        .lock()
        .unwrap()
        .query_all("SELECT event FROM game_events ORDER BY id", &[])
        .unwrap();
    assert_eq!(rows.len(), KEEP_EVENTS as usize);
    assert!(rows[0].get_text(0).unwrap().contains("\"game\":\"5\""));
    assert_eq!(state.db.game_events("PC").unwrap().len(), SHOW_EVENTS as usize);
}

#[tokio::test]
async fn discord_hears_only_about_games_that_should_be_gone() {
    let messages: Arc<Mutex<Vec<Value>>> = Arc::default();
    let log = messages.clone();
    let hook = Router::new().route(
        "/hook",
        post(move |Json(message): Json<Value>| async move {
            log.lock().unwrap().push(message);
            StatusCode::NO_CONTENT
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hook", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, hook).await });

    let mut state = state();
    state.alerts = Arc::new(AlertManager::new(Some(url), 60));
    let report = |game: &str, outcome| record(&state, "PC", vec![], vec![event(game, outcome)]);
    report("Left", GameOutcome::LeftOpen);
    report("Would", GameOutcome::WouldClose);
    report("Gone", GameOutcome::Closed);
    report("Gone", GameOutcome::Closed);
    report("Stuck", GameOutcome::NotClosed);

    for _ in 0..200 {
        if messages.lock().unwrap().len() >= 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let messages = messages.lock().unwrap();
    assert_eq!(messages.len(), 2, "{messages:?}");
    let all = json!(*messages).to_string();
    assert!(all.contains("**Gone** open. Homestead closed it."), "{all}");
    assert!(all.contains("**Stuck** open. Homestead could not close it."), "{all}");
}
