//! Closing games that were left open on a locked PC: the rule, what it covers, and what a PC reports.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::os::OsType;

pub const DEFAULT_MINUTES: u32 = 30;
pub const MIN_MINUTES: u32 = 5;
pub const MAX_MINUTES: u32 = 24 * 60;
const MAX_GAMES: usize = 50;
const MAX_NAME_LEN: usize = 64;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GameMode {
    /// Nothing is watched or reported. On one PC, this overrules its group's rule.
    Off,
    /// Report what would be closed, but close nothing.
    #[default]
    Watch,
    Close,
}

impl std::str::FromStr for GameMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "watch" => Ok(Self::Watch),
            "close" => Ok(Self::Close),
            other => Err(format!("invalid mode '{other}' (expected: off, watch, close)")),
        }
    }
}

impl std::fmt::Display for GameMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Off => "off",
            Self::Watch => "watch",
            Self::Close => "close",
        })
    }
}

/// What to do with games on a PC that has been locked for a while.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GameRule {
    pub mode: GameMode,
    #[serde(default = "default_minutes")]
    pub minutes: u32,
    /// Names of games, or of programs without `.exe`. A `*` at the end matches any ending, and `*`
    /// alone matches every game found by [`game_in`].
    #[serde(default)]
    pub games: Vec<String>,
}

const fn default_minutes() -> u32 {
    DEFAULT_MINUTES
}

impl Default for GameRule {
    fn default() -> Self {
        Self {
            mode: GameMode::default(),
            minutes: DEFAULT_MINUTES,
            games: Vec::new(),
        }
    }
}

impl GameRule {
    /// Clean up what someone typed, or say what is wrong with it.
    pub fn checked(mut self) -> Result<Self, String> {
        if !(MIN_MINUTES..=MAX_MINUTES).contains(&self.minutes) {
            return Err(format!("minutes must be from {MIN_MINUTES} to {MAX_MINUTES}"));
        }
        let mut games: Vec<String> = Vec::new();
        for raw in &self.games {
            let name = without_exe(raw.trim());
            if name.is_empty() {
                continue;
            }
            if name.chars().count() > MAX_NAME_LEN {
                return Err(format!("a game name is longer than {MAX_NAME_LEN} characters"));
            }
            if name.chars().any(char::is_control) || name.trim_end_matches('*').contains('*') {
                return Err(format!("'{name}' is not a game name; '*' is allowed only at the end"));
            }
            if !games.iter().any(|g| g.eq_ignore_ascii_case(name)) {
                games.push(name.to_string());
            }
        }
        if games.len() > MAX_GAMES {
            return Err(format!("a rule can list at most {MAX_GAMES} games"));
        }
        if games.is_empty() && self.mode == GameMode::Close {
            return Err("list at least one game to close, or '*' for every game".into());
        }
        self.games = games;
        Ok(self)
    }

    /// The name to report for a running program, and whether this rule closes it. `None` if it is
    /// not a game and the rule does not list it.
    pub fn covers(&self, path: &str) -> Option<(String, bool)> {
        if is_part_of_windows(path) {
            return None;
        }
        let program = without_exe(path.rsplit('\\').next().unwrap_or(path));
        if let Some(game) = game_in(path) {
            let listed = self.games.iter().any(|g| matches(g, game) || matches(g, program));
            return Some((game.to_string(), listed));
        }
        // "*" means every game, not every program.
        self.games
            .iter()
            .any(|g| g.trim_end_matches('*') != "" && matches(g, program))
            .then(|| (program.to_string(), true))
    }
}

fn without_exe(name: &str) -> &str {
    match name.len().checked_sub(4).and_then(|at| name.split_at_checked(at)) {
        Some((stem, ext)) if ext.eq_ignore_ascii_case(".exe") => stem,
        _ => name,
    }
}

fn matches(pattern: &str, name: &str) -> bool {
    let (pattern, name) = (pattern.to_lowercase(), name.to_lowercase());
    match pattern.strip_suffix('*') {
        Some(start) => name.starts_with(start.trim_end_matches('*')),
        None => name == pattern,
    }
}

/// Windows itself, or a path that could not be read. Never closed, whatever the rule says.
fn is_part_of_windows(path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    match path.split_once(":\\") {
        Some((_, rest)) => rest.starts_with("windows\\"),
        None => true,
    }
}

/// The game a program belongs to, going by the folder that game stores install into.
pub fn game_in(path: &str) -> Option<&str> {
    /// Folders that hold one folder per game, and what else is in there.
    const STORES: [(&str, &[&str]); 4] = [
        ("\\steamapps\\common\\", &["Steamworks Shared", "wallpaper_engine"]),
        ("\\epic games\\", &["Launcher", "Epic Online Services", "DirectXRedist"]),
        ("\\riot games\\", &["Riot Client"]),
        ("\\xboxgames\\", &["GameSave", "Minecraft Launcher"]),
    ];
    // Same length as `path`, so positions in one fit the other.
    let lower = path.to_ascii_lowercase();
    for (store, not_games) in STORES {
        let Some(at) = lower.find(store) else { continue };
        // A program directly in the store's folder belongs to the store.
        let (game, _) = path[at + store.len()..].split_once('\\')?;
        return (!not_games.iter().any(|n| n.eq_ignore_ascii_case(game))).then_some(game);
    }
    let program = without_exe(lower.rsplit('\\').next()?);
    program.starts_with("robloxplayer").then_some("Roblox")
}

/// A person signed in to a PC. Someone who switched to another user counts as locked.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GameSession {
    pub user: String,
    pub locked_since: Option<DateTime<Utc>>,
    pub games: Vec<OpenGame>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OpenGame {
    pub name: String,
    pub since: Option<DateTime<Utc>>,
    /// The rule lists it.
    pub listed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GameOutcome {
    /// A game the rule does not list.
    LeftOpen,
    WouldClose,
    Closed,
    NotClosed,
}

impl GameOutcome {
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::LeftOpen => "left open",
            Self::WouldClose => "would close",
            Self::Closed => "closed",
            Self::NotClosed => "could not close",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GameEvent {
    pub at: DateTime<Utc>,
    pub user: String,
    pub game: String,
    /// How long the PC had been locked and awake.
    pub locked_minutes: u32,
    pub outcome: GameOutcome,
}

// --- Admin API ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleSource {
    Machine,
    Group,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineGames {
    pub machine_id: String,
    pub hostname: String,
    pub label: Option<String>,
    pub group: Option<String>,
    #[serde(default)]
    pub os: OsType,
    pub supported: bool,
    pub online: bool,
    /// The rule in force, and whether it is this machine's own.
    pub rule: Option<GameRule>,
    pub source: Option<RuleSource>,
    pub sessions: Vec<GameSession>,
    /// Newest first. Left out of lists of machines.
    #[serde(default)]
    pub events: Vec<GameEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupRule {
    pub group: String,
    pub rule: GameRule,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GamesOverview {
    pub machines: Vec<MachineGames>,
    pub groups: Vec<GroupRule>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(games: &[&str]) -> GameRule {
        GameRule {
            mode: GameMode::Close,
            minutes: 30,
            games: games.iter().map(|g| g.to_string()).collect(),
        }
    }

    const FORTNITE: &str = r"C:\Program Files\Epic Games\Fortnite\FortniteGame\Binaries\Win64\FortniteClient-Win64-Shipping.exe";

    #[test]
    fn games_are_found_by_where_stores_install_them() {
        for (path, game) in [
            (FORTNITE, Some("Fortnite")),
            (r"D:\SteamLibrary\steamapps\common\Stardew Valley\Stardew Valley.exe", Some("Stardew Valley")),
            (r"C:\Riot Games\VALORANT\live\VALORANT.exe", Some("VALORANT")),
            (r"C:\XboxGames\Minecraft for Windows\Content\Minecraft.Windows.exe", Some("Minecraft for Windows")),
            (r"C:\Users\kid\AppData\Local\Roblox\Versions\version-1\RobloxPlayerBeta.exe", Some("Roblox")),
            // Launchers stay open all day on many PCs.
            (r"C:\Program Files (x86)\Epic Games\Launcher\Portal\Binaries\Win64\EpicGamesLauncher.exe", None),
            (r"C:\Program Files (x86)\Epic Games\Epic Online Services\EpicOnlineServicesUserHelper.exe", None),
            (r"C:\Riot Games\Riot Client\RiotClientServices.exe", None),
            (r"C:\XboxGames\Minecraft Launcher\Content\Minecraft.exe", None),
            (r"C:\Program Files (x86)\Steam\steam.exe", None),
            (r"C:\Riot Games\loose.exe", None),
            (r"C:\Program Files\Mozilla Firefox\firefox.exe", None),
            ("", None),
            // Not ASCII, so that lowercasing for the search must not move any position.
            (r"C:\İİİ\steamapps\common\Pokémon\é.exe", Some("Pokémon")),
        ] {
            assert_eq!(game_in(path), game, "{path}");
        }
    }

    #[test]
    fn a_rule_covers_games_by_name_and_other_programs_only_when_listed() {
        let covers = |games: &[&str], path: &str| rule(games).covers(path);
        let found = |name: &str, listed: bool| Some((name.to_string(), listed));
        assert_eq!(covers(&["fortnite"], FORTNITE), found("Fortnite", true));
        assert_eq!(covers(&["Fort*"], FORTNITE), found("Fortnite", true));
        assert_eq!(covers(&["*"], FORTNITE), found("Fortnite", true));
        assert_eq!(covers(&["FortniteClient*"], FORTNITE), found("Fortnite", true));
        // Open, but not on the list.
        assert_eq!(covers(&["Roblox"], FORTNITE), found("Fortnite", false));
        assert_eq!(covers(&["Fort"], FORTNITE), found("Fortnite", false));

        let java = r"C:\Users\kid\AppData\Roaming\.minecraft\runtime\bin\javaw.exe";
        assert_eq!(covers(&["javaw"], java), found("javaw", true));
        assert_eq!(covers(&["Fortnite"], java), None);
        // Every game, not every program.
        assert_eq!(covers(&["*"], java), None);
    }

    #[test]
    fn windows_itself_is_never_covered() {
        for path in [r"C:\Windows\explorer.exe", r"c:\WINDOWS\System32\LogonUI.exe", "", "explorer.exe"] {
            assert_eq!(rule(&["explorer", "LogonUI", "*", "e*"]).covers(path), None, "{path}");
        }
    }

    #[test]
    fn typed_rules_are_cleaned_and_checked() {
        let clean = rule(&[" Fortnite.EXE ", "fortnite", "", "Rob*"]).checked().unwrap();
        assert_eq!(clean.games, ["Fortnite", "Rob*"]);

        let with = |mode, minutes, games: &[&str]| GameRule { mode, minutes, ..rule(games) }.checked();
        assert!(with(GameMode::Close, 30, &[]).is_err());
        assert!(with(GameMode::Close, 30, &[" "]).is_err());
        // Watching without a list shows which games are left open.
        assert!(with(GameMode::Watch, 30, &[]).is_ok());
        assert!(with(GameMode::Off, 30, &[]).is_ok());
        assert!(with(GameMode::Close, 4, &["x"]).is_err());
        assert!(with(GameMode::Close, 1441, &["x"]).is_err());
        assert!(with(GameMode::Close, 30, &["a*b"]).is_err());
        assert!(with(GameMode::Close, 30, &[&"x".repeat(65)]).is_err());
        assert!(with(GameMode::Close, 30, &["é.exe", "漢字"]).is_ok());
    }
}
