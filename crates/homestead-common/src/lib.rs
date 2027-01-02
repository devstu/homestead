pub mod auth;
pub mod config;
pub mod games;
pub mod health;
pub mod hostname;
pub mod os;
pub mod protocol;
pub mod queue;
pub mod tls;

pub const PROTOCOL_VERSION: u32 = 1;
pub const DEFAULT_TLS_PORT: u16 = 8743;
pub const DEFAULT_HTTP_BOOTSTRAP_PORT: u16 = 8744;
pub const DEFAULT_HEARTBEAT_SECS: u64 = 30;
pub const DEFAULT_PROFILE_POLL_SECS: u64 = 3600;
