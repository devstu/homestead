//! Helpers shared by unit tests.

use std::sync::{Arc, Mutex};

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use homestead_common::os::OsType;
use homestead_common::protocol::MachineProfile;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::alerts::AlertManager;
use crate::db::Database;
use crate::mail::Mailer;
use crate::state::{AppState, LiveRegistry};

/// Its admin token is `secret`.
pub(crate) fn state_with(db: Database, mailer: Option<Mailer>) -> AppState {
    AppState {
        db,
        data_dir: std::env::temp_dir().join("homestead-tests-no-such-folder"),
        admin_token: "secret".into(),
        tls_cert_sha256: String::new(),
        tls_port: 0,
        http_bootstrap_port: None,
        public_server_urls: vec![],
        public_download_base_url: None,
        windows_agent_path: None,
        bundled_agents_dir: None,
        authorized_ssh_keys: vec![],
        heartbeat_secs: 30,
        profile_poll_secs: 0,
        live: Arc::new(LiveRegistry::new()),
        alerts: Arc::new(AlertManager::new(None, 0)),
        mailer,
        releases: None,
        auto_update_agents: true,
    }
}

/// The machine's ID is `host`.
pub(crate) fn enroll(state: &AppState, host: &str, os: OsType) {
    let profile = MachineProfile {
        hostname: host.into(),
        os: Some(os),
        ..Default::default()
    };
    state
        .db
        .upsert_enrolled_machine(host, "key", None, &profile)
        .unwrap();
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ReceivedMail {
    pub to: Vec<String>,
    pub subject: String,
    pub text: String,
}

/// A local mail server that records each message.
pub(crate) async fn fake_mail() -> (Mailer, Arc<Mutex<Vec<ReceivedMail>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("smtp://{}/test", listener.local_addr().unwrap());
    let log = seen.clone();
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let (read, mut write) = socket.into_split();
            let mut lines = BufReader::new(read).lines();
            let mut mail = ReceivedMail::default();
            write.write_all(b"220 test\r\n").await.unwrap();
            while let Ok(Some(line)) = lines.next_line().await {
                let reply: &[u8] = if line == "DATA" {
                    write.write_all(b"354 go\r\n").await.unwrap();
                    let (mut in_body, mut body) = (false, String::new());
                    while let Some(line) = lines.next_line().await.unwrap() {
                        if line == "." {
                            break;
                        } else if in_body {
                            body.push_str(&line);
                        } else if line.is_empty() {
                            in_body = true;
                        } else if let Some(s) = line.strip_prefix("Subject: ") {
                            mail.subject = s.to_string();
                        }
                    }
                    mail.text = String::from_utf8(B64.decode(body).unwrap()).unwrap();
                    log.lock().unwrap().push(std::mem::take(&mut mail));
                    b"250 ok\r\n"
                } else if line.starts_with("QUIT") {
                    b"221 bye\r\n"
                } else {
                    if let Some(to) = line.strip_prefix("RCPT TO:<") {
                        mail.to.push(to.split('>').next().unwrap().to_string());
                    }
                    b"250 ok\r\n"
                };
                if write.write_all(reply).await.is_err() {
                    break;
                }
            }
        }
    });
    let mailer = Mailer::new(&url, "homestead@example.com", "me@example.com")
        .unwrap()
        .unwrap();
    (mailer, seen)
}
