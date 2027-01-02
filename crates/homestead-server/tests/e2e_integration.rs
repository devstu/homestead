use std::io::{Cursor, Read};
use std::net::UdpSocket;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::routing::post as axum_post;
use axum::{Json as AxumJson, Router};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use futures_util::{SinkExt, StreamExt};
use homestead_common::PROTOCOL_VERSION;
use homestead_common::auth::{
    approval_code, generate_ed25519_keypair, sha256_hex, sign_challenge, signing_key_from_pem,
    signing_key_to_pem, verifying_key_to_b64,
};
use homestead_common::games::{GameRule, MachineGames};
use homestead_common::os::OsType;
use homestead_common::protocol::{
    AdminPtyMessage, AgentMessage, AlertTestRequest, AlertTestResponse, AlertsStatusResponse,
    DeleteMachineResponse, DiskInfo, EnrollRequest, ExecRequest, FileTransferResponse,
    FleetJobResponse, HeartbeatPayload, IdentifyRequest, InstalledApp, JobKind, JobRunRecord,
    JobStreamEvent, LabelUpdateRequest, MachineDetail, MachineProfile, MachineSummary,
    MonitorInfo, NetworkAdapterInfo, OutputStream, PendingMachine, PowerAction, PowerRequest, ProfileHistoryEntry,
    RebootPolicy, RebootRequest, RenameRequest, RenameResponse, ServerInfoResponse, ServerMessage,
    SyncSshKeysRequest, TokenRotateResponse, WakeRequest, WakeResponse, WindowsUpdateAction,
    WindowsUpdateRequest, WingetAction, WingetRequest,
};
use homestead_common::tls::{
    build_client_tls_config, build_server_tls_config, generate_self_signed_cert,
    install_crypto_provider,
};
use homestead_server::alerts::AlertManager;
use homestead_server::db::Database;
use homestead_server::http::{build_bootstrap_router, build_main_router};
use homestead_server::state::{AppState, LiveRegistry};
use homestead_server::{serve_http, serve_tls, spawn_profile_poller};
use serde_json::json;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{Connector, connect_async_tls_with_config};

struct TestServer {
    https_base: String,
    http_base: String,
    ws_base: String,
    tls_sha256: String,
    admin_token: String,
    enroll_token: String,
    data_dir: std::path::PathBuf,
    _tempdir: tempfile::TempDir,
}

async fn spawn_test_server() -> TestServer {
    spawn_test_server_with_options(0, None, 300).await
}

async fn spawn_test_server_with_poll(profile_poll_secs: u64) -> TestServer {
    spawn_test_server_with_options(profile_poll_secs, None, 300).await
}

async fn spawn_test_server_with_options(
    profile_poll_secs: u64,
    discord_webhook: Option<String>,
    alert_cooldown_secs: u64,
) -> TestServer {
    spawn_test_server_full(profile_poll_secs, 30, discord_webhook, alert_cooldown_secs).await
}

async fn spawn_test_server_full(
    profile_poll_secs: u64,
    heartbeat_secs: u64,
    discord_webhook: Option<String>,
    alert_cooldown_secs: u64,
) -> TestServer {
    install_crypto_provider();
    let tempdir = tempfile::tempdir().unwrap();
    let data_dir = tempdir.path().to_path_buf();
    let fake_agent_path = data_dir.join("homestead-agent.exe");
    std::fs::write(&fake_agent_path, b"MZ-FAKE-AGENT-BINARY-PAYLOAD").unwrap();

    let cert = generate_self_signed_cert(&["localhost".into(), "127.0.0.1".into()]).unwrap();
    let server_tls = Arc::new(build_server_tls_config(&cert.cert_pem, &cert.key_pem).unwrap());

    let db = Database::open(&data_dir.join("homestead.db")).unwrap();
    let enroll_token = db.ensure_enrollment_token(None).unwrap().unwrap();
    let admin_token = "hsa_test_admin_secret_token".to_string();

    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_port = tls_listener.local_addr().unwrap().port();
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();

    let https_base = format!("https://127.0.0.1:{tls_port}");
    let http_base = format!("http://127.0.0.1:{http_port}");
    let ws_base = format!("wss://127.0.0.1:{tls_port}");

    let state = AppState {
        db,
        data_dir: data_dir.clone(),
        admin_token: admin_token.clone(),
        tls_cert_sha256: cert.sha256_fingerprint.clone(),
        tls_port,
        http_bootstrap_port: Some(http_port),
        public_server_urls: vec![https_base.clone()],
        public_download_base_url: Some(http_base.clone()),
        windows_agent_path: Some(fake_agent_path),
        bundled_agents_dir: Some(data_dir.join("bundled")),
        authorized_ssh_keys: vec!["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey alex@mac".into()],
        heartbeat_secs,
        profile_poll_secs,
        live: Arc::new(LiveRegistry::new()),
        alerts: Arc::new(AlertManager::new(discord_webhook, alert_cooldown_secs)),
        mailer: None,
        releases: None,
        auto_update_agents: false,
    };

    let _ = state.regenerate_ssh_config();
    let _ = spawn_profile_poller(state.clone());

    let main_router = build_main_router(state.clone());
    let boot_router = build_bootstrap_router(state);

    tokio::spawn(async move {
        let _ = serve_tls(tls_listener, server_tls, main_router).await;
    });
    tokio::spawn(async move {
        let _ = serve_http(http_listener, boot_router).await;
    });

    TestServer {
        https_base,
        http_base,
        ws_base,
        tls_sha256: cert.sha256_fingerprint,
        admin_token,
        enroll_token,
        data_dir,
        _tempdir: tempdir,
    }
}

fn pinned_client(sha: &str) -> reqwest::Client {
    let tls = build_client_tls_config(Some(sha)).unwrap();
    reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .build()
        .unwrap()
}

async fn pending(srv: &TestServer) -> Vec<PendingMachine> {
    pinned_client(&srv.tls_sha256)
        .get(format!("{}/api/admin/pending", srv.https_base))
        .bearer_auth(&srv.admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

/// Approve, or with `DELETE` reject, a waiting machine. Returns the HTTP status.
async fn decide(srv: &TestServer, method: &str, path: &str) -> u16 {
    pinned_client(&srv.tls_sha256)
        .request(method.parse().unwrap(), format!("{}/api/admin/pending{path}", srv.https_base))
        .bearer_auth(&srv.admin_token)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

async fn approve_all(srv: &TestServer) {
    for machine in pending(srv).await {
        assert_eq!(decide(srv, "POST", &format!("/{}/approve", machine.code)).await, 200);
    }
}

#[tokio::test]
async fn tls_pinning_rejects_wrong_fingerprint() {
    let srv = spawn_test_server().await;
    let bad_pin = sha256_hex(b"not-the-server-cert");
    let client = pinned_client(&bad_pin);
    let res = client.get(format!("{}/health", srv.https_base)).send().await;
    assert!(res.is_err(), "expected TLS handshake to fail on mismatched pin");

    let good_client = pinned_client(&srv.tls_sha256);
    let resp = good_client
        .get(format!("{}/health", srv.https_base))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
}

#[tokio::test]
async fn enroll_ws_auth_heartbeat_exec_and_bundle_e2e() {
    let srv = spawn_test_server().await;
    let http = pinned_client(&srv.tls_sha256);

    // 1. Check installer & Discord zip endpoints over plain HTTP bootstrap listener
    let plain = reqwest::Client::new();
    let ps1 = plain
        .get(format!("{}/install.ps1", srv.http_base))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(ps1.contains(&srv.tls_sha256));
    assert!(ps1.contains(&srv.enroll_token));
    assert!(ps1.contains("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"));

    let zip_resp = plain
        .get(format!("{}/downloads/homestead-setup.zip", srv.http_base))
        .send()
        .await
        .unwrap();
    assert!(zip_resp.status().is_success());
    let zip_hdr_sha = zip_resp
        .headers()
        .get("X-Homestead-SHA256")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let zip_bytes = zip_resp.bytes().await.unwrap();
    assert_eq!(sha256_hex(&zip_bytes), zip_hdr_sha);

    let mut archive = zip::ZipArchive::new(Cursor::new(zip_bytes)).unwrap();
    let mut names = Vec::new();
    for i in 0..archive.len() {
        let mut f = archive.by_index(i).unwrap();
        let fname = f.name().unwrap().into_owned();
        names.push(fname.clone());
        if fname == "homestead.toml" {
            let mut body = String::new();
            f.read_to_string(&mut body).unwrap();
            assert!(body.contains(&srv.tls_sha256));
            assert!(body.contains(&srv.enroll_token));
        }
    }
    assert!(names.contains(&"homestead-agent.exe".to_string()));
    assert!(names.contains(&"homestead.toml".to_string()));
    assert!(names.contains(&"install.cmd".to_string()));
    assert!(names.contains(&"install.ps1".to_string()));

    // 2. Enrollment: reject invalid token, accept valid token
    let (sk, vk) = generate_ed25519_keypair();
    let pk_b64 = verifying_key_to_b64(&vk);
    let profile = MachineProfile {
        hostname: "KIDS-PC".into(),
        os_name: "Windows 11 Home".into(),
        os_version: "24H2".into(),
        cpu_brand: "AMD Ryzen 5".into(),
        cpu_cores: 12,
        memory_total_mb: 16384,
        network_adapters: vec![NetworkAdapterInfo {
            name: "Wi-Fi".into(),
            mac_address: "11:22:33:44:55:66".into(),
            ipv4_addrs: vec!["192.168.1.201".into()],
            ipv6_addrs: vec![],
        }],
        agent_version: "0.1.0".into(),
        ..Default::default()
    };

    let bad_enroll = http
        .post(format!("{}/api/enroll", srv.https_base))
        .json(&EnrollRequest {
            protocol_version: PROTOCOL_VERSION,
            enrollment_token: "hse_wrong".into(),
            machine_id: "m-kids-1".into(),
            public_key_b64: pk_b64.clone(),
            label: Some("Kids Room".into()),
            profile: profile.clone(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(bad_enroll.status(), reqwest::StatusCode::UNAUTHORIZED);

    let ok_enroll = http
        .post(format!("{}/api/enroll", srv.https_base))
        .json(&EnrollRequest {
            protocol_version: PROTOCOL_VERSION,
            enrollment_token: srv.enroll_token.clone(),
            machine_id: "m-kids-1".into(),
            public_key_b64: pk_b64.clone(),
            label: Some("Kids Room".into()),
            profile: profile.clone(),
        })
        .send()
        .await
        .unwrap();
    assert!(ok_enroll.status().is_success());
    approve_all(&srv).await;

    // 3. Verify WS auth rejects forged signature
    let tls_cfg = Arc::new(build_client_tls_config(Some(&srv.tls_sha256)).unwrap());
    {
        let (ws_bad, _) = connect_async_tls_with_config(
            format!("{}/api/ws", srv.ws_base),
            None,
            false,
            Some(Connector::Rustls(tls_cfg.clone())),
        )
        .await
        .unwrap();
        let (mut tx, mut rx) = ws_bad.split();
        tx.send(Message::Text(
            serde_json::to_string(&AgentMessage::AgentHello {
                protocol_version: PROTOCOL_VERSION,
                machine_id: "m-kids-1".into(),
                agent_version: "0.1.0".into(),
                hostname: "KIDS-PC".into(),
                os: None,
                remote_commands: false,
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
        let challenge = match rx.next().await.unwrap().unwrap() {
            Message::Text(t) => serde_json::from_str::<ServerMessage>(&t).unwrap(),
            _ => panic!("expected challenge"),
        };
        let nonce = match challenge {
            ServerMessage::AuthChallenge { nonce } => nonce,
            other => panic!("unexpected {other:?}"),
        };
        let (wrong_sk, _) = generate_ed25519_keypair();
        let bad_sig = sign_challenge(&wrong_sk, "m-kids-1", &nonce);
        tx.send(Message::Text(
            serde_json::to_string(&AgentMessage::AuthResponse {
                machine_id: "m-kids-1".into(),
                nonce,
                signature_b64: bad_sig,
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
        let reply = match rx.next().await.unwrap().unwrap() {
            Message::Text(t) => serde_json::from_str::<ServerMessage>(&t).unwrap(),
            _ => panic!("expected AuthError"),
        };
        assert!(matches!(reply, ServerMessage::AuthError { .. }));
    }

    // 4. Connect authenticated simulated agent handling RunPowershell + Pty
    let (ws_ok, _) = connect_async_tls_with_config(
        format!("{}/api/ws", srv.ws_base),
        None,
        false,
        Some(Connector::Rustls(tls_cfg.clone())),
    )
    .await
    .unwrap();
    let (mut agent_tx, mut agent_rx) = ws_ok.split();
    agent_tx
        .send(Message::Text(
            serde_json::to_string(&AgentMessage::AgentHello {
                protocol_version: PROTOCOL_VERSION,
                machine_id: "m-kids-1".into(),
                agent_version: "0.1.0".into(),
                hostname: "KIDS-PC".into(),
                os: None,
                remote_commands: false,
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();

    let nonce = match serde_json::from_str::<ServerMessage>(
        &agent_rx.next().await.unwrap().unwrap().into_text().unwrap(),
    )
    .unwrap()
    {
        ServerMessage::AuthChallenge { nonce } => nonce,
        other => panic!("expected AuthChallenge, got {other:?}"),
    };
    let sig = sign_challenge(&sk, "m-kids-1", &nonce);
    agent_tx
        .send(Message::Text(
            serde_json::to_string(&AgentMessage::AuthResponse {
                machine_id: "m-kids-1".into(),
                nonce,
                signature_b64: sig,
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    let auth_ok = serde_json::from_str::<ServerMessage>(
        &agent_rx.next().await.unwrap().unwrap().into_text().unwrap(),
    )
    .unwrap();
    assert!(matches!(auth_ok, ServerMessage::AuthOk { .. }));

    // Spawn mock agent message loop
    let agent_task = tokio::spawn(async move {
        while let Some(Ok(Message::Text(txt))) = agent_rx.next().await {
            if let Ok(msg) = serde_json::from_str::<ServerMessage>(&txt) {
                match msg {
                    ServerMessage::JobDispatch {
                        job_id,
                        job: JobKind::RunPowershell { script, .. },
                    } => {
                        let reply = AgentMessage::JobResult {
                            job_id,
                            success: true,
                            exit_code: Some(0),
                            stdout: format!("RAN:{script}\n"),
                            stderr: String::new(),
                            error: None,
                            duration_ms: 12,
                        };
                        let _ = agent_tx
                            .send(Message::Text(serde_json::to_string(&reply).unwrap().into()))
                            .await;
                    }
                    ServerMessage::PtyOpen { session_id, .. } => {
                        let _ = agent_tx
                            .send(Message::Text(
                                serde_json::to_string(&AgentMessage::PtyData {
                                    session_id,
                                    data_b64: B64.encode(b"PS C:\\> "),
                                })
                                .unwrap()
                                .into(),
                            ))
                            .await;
                    }
                    ServerMessage::PtyData {
                        session_id,
                        data_b64,
                    } => {
                        let _ = agent_tx
                            .send(Message::Text(
                                serde_json::to_string(&AgentMessage::PtyData {
                                    session_id,
                                    data_b64,
                                })
                                .unwrap()
                                .into(),
                            ))
                            .await;
                    }
                    _ => {}
                }
            }
        }
    });

    // 5. Admin API: info, list, status, exec, shell, token rotate
    let auth_hdr = format!("Bearer {}", srv.admin_token);
    let info: ServerInfoResponse = http
        .get(format!("{}/api/admin/info", srv.https_base))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info.online_machines, 1);
    assert_eq!(info.total_machines, 1);

    let list: Vec<MachineSummary> = http
        .get(format!("{}/api/admin/machines", srv.https_base))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list.len(), 1);
    assert!(list[0].online);
    assert_eq!(list[0].hostname, "KIDS-PC");

    let exec_res: JobRunRecord = http
        .post(format!("{}/api/admin/machines/kids-pc/exec", srv.https_base))
        .header("Authorization", &auth_hdr)
        .json(&ExecRequest {
            script: "whoami".into(),
            timeout_secs: Some(15),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(exec_res.status, "completed");
    assert_eq!(exec_res.exit_code, Some(0));
    assert_eq!(exec_res.stdout, "RAN:whoami\n");

    let detail: MachineDetail = http
        .get(format!("{}/api/admin/machines/Kids%20Room", srv.https_base))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(detail.recent_jobs.len(), 1);
    assert_eq!(detail.latest_profile.unwrap().cpu_cores, 12);

    // Interactive PTY shell bridge test
    let mut shell_req = format!("{}/api/admin/machines/kids-pc/shell", srv.ws_base)
        .into_client_request()
        .unwrap();
    shell_req
        .headers_mut()
        .insert("Authorization", auth_hdr.parse().unwrap());
    let (shell_ws, _) = connect_async_tls_with_config(
        shell_req,
        None,
        false,
        Some(Connector::Rustls(tls_cfg)),
    )
    .await
    .unwrap();
    let (mut sh_tx, mut sh_rx) = shell_ws.split();
    sh_tx
        .send(Message::Text(
            serde_json::to_string(&AdminPtyMessage::Open {
                cols: 100,
                rows: 30,
                shell: None,
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    let prompt_msg = tokio::time::timeout(Duration::from_secs(5), sh_rx.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .into_text()
        .unwrap();
    match serde_json::from_str::<AdminPtyMessage>(&prompt_msg).unwrap() {
        AdminPtyMessage::Data { data_b64 } => {
            assert_eq!(B64.decode(data_b64).unwrap(), b"PS C:\\> ");
        }
        other => panic!("expected PtyData prompt, got {other:?}"),
    }

    // Token rotation revokes old enrollment token
    let rotated: TokenRotateResponse = http
        .post(format!("{}/api/admin/tokens/rotate", srv.https_base))
        .header("Authorization", &auth_hdr)
        .json(&serde_json::json!({ "label": "post-rollout" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rotated.revoked_previous_count, 1);
    assert_ne!(rotated.token, srv.enroll_token);

    agent_task.abort();
}

#[tokio::test]
async fn phase2_deep_profile_rename_fleet_ssh_config_actions_and_dashboard_e2e() {
    let srv = spawn_test_server_with_poll(1).await;
    let http = pinned_client(&srv.tls_sha256);
    let plain = reqwest::Client::new();
    let auth_hdr = format!("Bearer {}", srv.admin_token);

    // 1. Embedded Web Dashboard & HTTP bootstrap landing routes
    for path in ["/", "/dashboard"] {
        let resp = http
            .get(format!("{}{path}", srv.https_base))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let html = resp.text().await.unwrap();
        assert!(html.contains("Homestead Fleet Control"));
        assert!(html.contains("/api/admin/machines"));
    }
    let boot_landing = plain
        .get(format!("{}/", srv.http_base))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(boot_landing.contains("/dashboard"));
    assert!(boot_landing.contains("install.ps1"));
    assert!(boot_landing.contains("Windows PC Setup Guide"));

    let install_guide = http
        .get(format!("{}/install", srv.https_base))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(install_guide.contains("Windows PC Setup Guide"));
    assert!(install_guide.contains("Option 1: One-Line PowerShell Install"));
    assert!(install_guide.contains("homestead-setup.zip"));

    // 2. Enroll two machines: one online (m-1) and one offline (m-2)
    let (sk1, vk1) = generate_ed25519_keypair();
    let pk1 = verifying_key_to_b64(&vk1);
    let (_sk2, vk2) = generate_ed25519_keypair();
    let pk2 = verifying_key_to_b64(&vk2);

    let profile1 = MachineProfile {
        hostname: "DESKTOP-ABC123".into(),
        os_name: "Windows 11 Pro".into(),
        os_version: "24H2".into(),
        os_build: Some("26200".into()),
        cpu_brand: "AMD Ryzen 7 7800X3D".into(),
        cpu_cores: 16,
        memory_total_mb: 32768,
        network_adapters: vec![NetworkAdapterInfo {
            name: "Ethernet".into(),
            mac_address: "AA:BB:CC:DD:EE:01".into(),
            ipv4_addrs: vec!["192.168.1.151".into(), "100.100.10.1".into()],
            ipv6_addrs: vec![],
        }],
        local_users: vec!["alex".into(), "kid1".into()],
        logged_in_user: Some("DESKTOP-ABC123\\kid1".into()),
        agent_version: "0.1.0".into(),
        system_manufacturer: Some("ASUS".into()),
        system_model: Some("Custom Gaming".into()),
        motherboard: Some("ASUS TUF B650".into()),
        monitors: vec![MonitorInfo {
            name: "Dell U2723QE".into(),
            resolution: Some("3840x2160".into()),
        }],
        admin_users: vec!["DESKTOP-ABC123\\alex".into()],
        defender_enabled: Some(true),
        realtime_protection: Some(true),
        windows_update_pending_count: Some(0),
        windows_update_summary: Some("Up to date".into()),
        installed_apps: vec![InstalledApp {
            name: "Steam".into(),
            version: Some("2.10".into()),
            publisher: Some("Valve".into()),
        }],
        ..Default::default()
    };
    let profile2 = MachineProfile {
        hostname: "LIVING-ROOM-PC".into(),
        os_name: "Windows 11 Home".into(),
        os_version: "24H2".into(),
        network_adapters: vec![NetworkAdapterInfo {
            name: "Wi-Fi".into(),
            mac_address: "AA:BB:CC:DD:EE:02".into(),
            ipv4_addrs: vec!["192.168.1.152".into()],
            ipv6_addrs: vec![],
        }],
        agent_version: "0.1.0".into(),
        ..Default::default()
    };

    for (mid, pk, lbl, prof) in [
        ("m-p2-1", pk1, "Upstairs Desk", profile1.clone()),
        ("m-p2-2", pk2, "Living Room", profile2),
    ] {
        let r = http
            .post(format!("{}/api/enroll", srv.https_base))
            .json(&EnrollRequest {
                protocol_version: PROTOCOL_VERSION,
                enrollment_token: srv.enroll_token.clone(),
                machine_id: mid.into(),
                public_key_b64: pk,
                label: Some(lbl.into()),
                profile: prof,
            })
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success());
    }
    approve_all(&srv).await;

    // Check auto-generated ssh_config on disk and via API
    let ssh_cfg_disk = std::fs::read_to_string(srv.data_dir.join("ssh_config")).unwrap();
    assert!(ssh_cfg_disk.contains("Host desktop-abc123 upstairs-desk"));
    assert!(ssh_cfg_disk.contains("HostName 192.168.1.151"));
    assert!(ssh_cfg_disk.contains("# Tailscale fallback: 100.100.10.1"));

    // 3. Connect authenticated mock agent for m-p2-1 handling all Phase 2 JobKinds
    let tls_cfg = Arc::new(build_client_tls_config(Some(&srv.tls_sha256)).unwrap());
    let (ws_ok, _) = connect_async_tls_with_config(
        format!("{}/api/ws", srv.ws_base),
        None,
        false,
        Some(Connector::Rustls(tls_cfg)),
    )
    .await
    .unwrap();
    let (mut agent_tx, mut agent_rx) = ws_ok.split();
    agent_tx
        .send(Message::Text(
            serde_json::to_string(&AgentMessage::AgentHello {
                protocol_version: PROTOCOL_VERSION,
                machine_id: "m-p2-1".into(),
                agent_version: "0.1.0".into(),
                hostname: "DESKTOP-ABC123".into(),
                os: None,
                remote_commands: false,
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    let nonce = match serde_json::from_str::<ServerMessage>(
        &agent_rx.next().await.unwrap().unwrap().into_text().unwrap(),
    )
    .unwrap()
    {
        ServerMessage::AuthChallenge { nonce } => nonce,
        other => panic!("expected AuthChallenge, got {other:?}"),
    };
    let sig = sign_challenge(&sk1, "m-p2-1", &nonce);
    agent_tx
        .send(Message::Text(
            serde_json::to_string(&AgentMessage::AuthResponse {
                machine_id: "m-p2-1".into(),
                nonce,
                signature_b64: sig,
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    let _auth_ok = agent_rx.next().await.unwrap().unwrap();

    // Channel so the test can also inject a post-reboot Heartbeat from the mock agent
    let (hb_inject_tx, mut hb_inject_rx) = tokio::sync::mpsc::unbounded_channel::<AgentMessage>();
    let prof_for_agent = profile1.clone();
    let agent_task = tokio::spawn(async move {
        let mut current_host = "DESKTOP-ABC123".to_string();
        loop {
            tokio::select! {
                Some(extra_msg) = hb_inject_rx.recv() => {
                    if let AgentMessage::Heartbeat(ref h) = extra_msg {
                        current_host = h.hostname.clone();
                    }
                    let _ = agent_tx
                        .send(Message::Text(serde_json::to_string(&extra_msg).unwrap().into()))
                        .await;
                }
                frame = agent_rx.next() => {
                    let Some(Ok(Message::Text(txt))) = frame else { break };
                    let Ok(msg) = serde_json::from_str::<ServerMessage>(&txt) else { continue };
                    if let ServerMessage::JobDispatch { job_id, job } = msg {
                        match job {
                            JobKind::RefreshProfile => {
                                let mut p = prof_for_agent.clone();
                                p.hostname = current_host.clone();
                                let _ = agent_tx.send(Message::Text(
                                    serde_json::to_string(&AgentMessage::ProfileReport {
                                        profile: p,
                                        timestamp: chrono::Utc::now(),
                                    }).unwrap().into()
                                )).await;
                                let _ = agent_tx.send(Message::Text(
                                    serde_json::to_string(&AgentMessage::JobResult {
                                        job_id,
                                        success: true,
                                        exit_code: Some(0),
                                        stdout: "profile refreshed".into(),
                                        stderr: String::new(),
                                        error: None,
                                        duration_ms: 5,
                                    }).unwrap().into()
                                )).await;
                            }
                            JobKind::Identify { message, duration_secs } => {
                                let _ = agent_tx.send(Message::Text(
                                    serde_json::to_string(&AgentMessage::JobResult {
                                        job_id,
                                        success: true,
                                        exit_code: Some(0),
                                        stdout: format!("IDENTIFIED:{current_host}:{message:?}:{duration_secs:?}"),
                                        stderr: String::new(),
                                        error: None,
                                        duration_ms: 3,
                                    }).unwrap().into()
                                )).await;
                            }
                            JobKind::RenameHost { new_hostname, reboot_policy } => {
                                let _ = agent_tx.send(Message::Text(
                                    serde_json::to_string(&AgentMessage::JobResult {
                                        job_id,
                                        success: true,
                                        exit_code: Some(0),
                                        stdout: format!("RENAMED:{new_hostname}:{reboot_policy}"),
                                        stderr: String::new(),
                                        error: None,
                                        duration_ms: 8,
                                    }).unwrap().into()
                                )).await;
                            }
                            JobKind::SyncSshKeys { authorized_keys } => {
                                let _ = agent_tx.send(Message::Text(
                                    serde_json::to_string(&AgentMessage::JobResult {
                                        job_id,
                                        success: true,
                                        exit_code: Some(0),
                                        stdout: format!("SYNCED:{}", authorized_keys.len()),
                                        stderr: String::new(),
                                        error: None,
                                        duration_ms: 4,
                                    }).unwrap().into()
                                )).await;
                            }
                            JobKind::Reboot { delay_secs, force, reason } => {
                                let _ = agent_tx.send(Message::Text(
                                    serde_json::to_string(&AgentMessage::JobResult {
                                        job_id,
                                        success: true,
                                        exit_code: Some(0),
                                        stdout: format!("REBOOT:{delay_secs}:{force}:{reason:?}"),
                                        stderr: String::new(),
                                        error: None,
                                        duration_ms: 2,
                                    }).unwrap().into()
                                )).await;
                            }
                            JobKind::RunPowershell { script, .. } => {
                                let _ = agent_tx.send(Message::Text(
                                    serde_json::to_string(&AgentMessage::JobResult {
                                        job_id,
                                        success: true,
                                        exit_code: Some(0),
                                        stdout: format!("PS:{script}\n"),
                                        stderr: String::new(),
                                        error: None,
                                        duration_ms: 6,
                                    }).unwrap().into()
                                )).await;
                            }
                            JobKind::SelfUpdate { download_url, .. } => {
                                let _ = agent_tx.send(Message::Text(
                                    serde_json::to_string(&AgentMessage::JobResult {
                                        job_id,
                                        success: true,
                                        exit_code: Some(0),
                                        stdout: format!("UPDATED:{download_url}"),
                                        stderr: String::new(),
                                        error: None,
                                        duration_ms: 9,
                                    }).unwrap().into()
                                )).await;
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    });

    // 4. Label editing regenerates SSH config
    let labeled: MachineSummary = http
        .patch(format!("{}/api/admin/machines/m-p2-1/label", srv.https_base))
        .header("Authorization", &auth_hdr)
        .json(&LabelUpdateRequest {
            label: Some("Game Loft".into()),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(labeled.label.as_deref(), Some("Game Loft"));

    let ssh_cfg_api = http
        .get(format!("{}/api/admin/ssh-config", srv.https_base))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(ssh_cfg_api.contains("Host desktop-abc123 game-loft"));

    // 5. Identify, SyncSshKeys, Reboot single-machine actions
    let id_rec: JobRunRecord = http
        .post(format!("{}/api/admin/machines/m-p2-1/identify", srv.https_base))
        .header("Authorization", &auth_hdr)
        .json(&IdentifyRequest {
            message: Some("Hello Loft".into()),
            duration_secs: Some(10),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(id_rec.status, "completed");
    assert!(id_rec.stdout.contains("Hello Loft"));

    let ssh_rec: JobRunRecord = http
        .post(format!(
            "{}/api/admin/machines/m-p2-1/sync-ssh-keys",
            srv.https_base
        ))
        .header("Authorization", &auth_hdr)
        .json(&SyncSshKeysRequest::default())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ssh_rec.status, "completed");
    assert_eq!(ssh_rec.stdout, "SYNCED:1");

    let reboot_rec: JobRunRecord = http
        .post(format!("{}/api/admin/machines/m-p2-1/reboot", srv.https_base))
        .header("Authorization", &auth_hdr)
        .json(&RebootRequest {
            delay_secs: Some(45),
            force: false,
            reason: Some("Test maintenance".into()),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reboot_rec.status, "completed");
    assert!(reboot_rec.stdout.contains("REBOOT:45:false"));

    // 6. Rename validation, uniqueness, offline staging, online dispatch & post-reboot reconciliation
    // Invalid hostname -> 400
    let bad_name = http
        .post(format!("{}/api/admin/machines/m-p2-1/rename", srv.https_base))
        .header("Authorization", &auth_hdr)
        .json(&RenameRequest {
            new_hostname: "invalid_name_too_long_99".into(),
            reboot_policy: RebootPolicy::Manual,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(bad_name.status(), reqwest::StatusCode::BAD_REQUEST);

    // Duplicate hostname (case-insensitive collision with m-p2-2's LIVING-ROOM-PC) -> 409
    let dup_name = http
        .post(format!("{}/api/admin/machines/m-p2-1/rename", srv.https_base))
        .header("Authorization", &auth_hdr)
        .json(&RenameRequest {
            new_hostname: "living-room-pc".into(),
            reboot_policy: RebootPolicy::Manual,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(dup_name.status(), reqwest::StatusCode::CONFLICT);

    // Offline machine rename stages desired_hostname and returns 409 with clear message
    let offline_rename = http
        .post(format!("{}/api/admin/machines/m-p2-2/rename", srv.https_base))
        .header("Authorization", &auth_hdr)
        .json(&RenameRequest {
            new_hostname: "DEN-PC".into(),
            reboot_policy: RebootPolicy::Manual,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(offline_rename.status(), reqwest::StatusCode::CONFLICT);
    let m2_detail: MachineDetail = http
        .get(format!("{}/api/admin/machines/m-p2-2", srv.https_base))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(m2_detail.summary.desired_hostname.as_deref(), Some("DEN-PC"));

    // Collision with m-p2-2's staged desired_hostname ("DEN-PC") -> 409
    let dup_desired = http
        .post(format!("{}/api/admin/machines/m-p2-1/rename", srv.https_base))
        .header("Authorization", &auth_hdr)
        .json(&RenameRequest {
            new_hostname: "den-pc".into(),
            reboot_policy: RebootPolicy::Manual,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(dup_desired.status(), reqwest::StatusCode::CONFLICT);

    // Online rename succeeds
    let rename_resp: RenameResponse = http
        .post(format!("{}/api/admin/machines/m-p2-1/rename", srv.https_base))
        .header("Authorization", &auth_hdr)
        .json(&RenameRequest {
            new_hostname: "LOFT-GAMING".into(),
            reboot_policy: RebootPolicy::WhenIdle,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(rename_resp.dispatched);
    assert_eq!(rename_resp.desired_hostname, "LOFT-GAMING");
    assert_eq!(rename_resp.reboot_policy, RebootPolicy::WhenIdle);
    assert!(rename_resp
        .job
        .unwrap()
        .stdout
        .contains("RENAMED:LOFT-GAMING:when-idle"));

    // Simulate post-reboot heartbeat from m-p2-1 reporting the new hostname
    hb_inject_tx
        .send(AgentMessage::Heartbeat(HeartbeatPayload {
            hostname: "LOFT-GAMING".into(),
            lan_ip: Some("192.168.1.151".into()),
            tailscale_ip: Some("100.100.10.1".into()),
            logged_in_user: Some("LOFT-GAMING\\kid1".into()),
            uptime_secs: 25,
            pending_reboot: false,
            ssh_running: Some(true),
            agent_version: "0.1.0".into(),
            timestamp: chrono::Utc::now(),
        }))
        .unwrap();

    // Give server a moment to process heartbeat & clear desired_hostname + update ssh_config
    tokio::time::sleep(Duration::from_millis(250)).await;
    let m1_after: MachineDetail = http
        .get(format!("{}/api/admin/machines/loft-gaming", srv.https_base))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(m1_after.summary.hostname, "LOFT-GAMING");
    assert!(m1_after.summary.desired_hostname.is_none());
    let ssh_after = std::fs::read_to_string(srv.data_dir.join("ssh_config")).unwrap();
    assert!(ssh_after.contains("Host loft-gaming game-loft"));

    // 7. Fleet fan-out endpoints (1 online, 1 offline)
    let fleet_exec: FleetJobResponse = http
        .post(format!("{}/api/admin/fleet/exec", srv.https_base))
        .header("Authorization", &auth_hdr)
        .json(&ExecRequest {
            script: "Get-Date".into(),
            timeout_secs: Some(20),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fleet_exec.total_targets, 2);
    assert_eq!(fleet_exec.succeeded, 1);
    assert_eq!(fleet_exec.failed, 1);

    let fleet_prof: FleetJobResponse = http
        .post(format!("{}/api/admin/fleet/profile", srv.https_base))
        .header("Authorization", &auth_hdr)
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fleet_prof.succeeded, 1);

    let fleet_upd: FleetJobResponse = http
        .post(format!("{}/api/admin/fleet/update", srv.https_base))
        .header("Authorization", &auth_hdr)
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fleet_upd.succeeded, 1);

    let fleet_ssh: FleetJobResponse = http
        .post(format!("{}/api/admin/fleet/sync-ssh-keys", srv.https_base))
        .header("Authorization", &auth_hdr)
        .json(&SyncSshKeysRequest::default())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fleet_ssh.succeeded, 1);

    // 8. Profile history (also verifies background poller / refresh recorded >= 2 profiles)
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let history: Vec<ProfileHistoryEntry> = http
        .get(format!(
            "{}/api/admin/machines/loft-gaming/profiles?limit=20",
            srv.https_base
        ))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(history.len() >= 2, "expected at least 2 profile snapshots, got {}", history.len());
    assert_eq!(history[0].profile.motherboard.as_deref(), Some("ASUS TUF B650"));

    // 9. Global job history endpoint
    let all_jobs: Vec<JobRunRecord> = http
        .get(format!("{}/api/admin/jobs?limit=50", srv.https_base))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(all_jobs.len() >= 5);
    assert!(all_jobs.iter().any(|j| j.kind == "identify"));
    assert!(all_jobs.iter().any(|j| j.kind == "rename_host"));
    assert!(all_jobs.iter().any(|j| j.kind == "sync_ssh_keys"));
    assert!(all_jobs.iter().any(|j| j.kind == "reboot"));

    let filtered_jobs: Vec<JobRunRecord> = http
        .get(format!(
            "{}/api/admin/jobs?target=loft-gaming&limit=5",
            srv.https_base
        ))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(filtered_jobs.len(), 5);
    assert!(filtered_jobs.iter().all(|j| j.machine_id == "m-p2-1"));

    agent_task.abort();
}

#[tokio::test]
async fn phase3_async_sse_updates_winget_file_transfer_wol_power_delete_and_shell_query_auth_e2e() {
    let srv = spawn_test_server().await;
    let http = pinned_client(&srv.tls_sha256);
    let auth_hdr = format!("Bearer {}", srv.admin_token);
    let tls_cfg = Arc::new(build_client_tls_config(Some(&srv.tls_sha256)).unwrap());

    // 1. Enroll an online machine + an offline machine
    let (sk1, vk1) = generate_ed25519_keypair();
    let pk1 = verifying_key_to_b64(&vk1);
    let (_sk2, vk2) = generate_ed25519_keypair();
    let pk2 = verifying_key_to_b64(&vk2);

    let profile1 = MachineProfile {
        hostname: "PHASE3-PC".into(),
        os_name: "Windows 11 Pro".into(),
        os_version: "24H2".into(),
        network_adapters: vec![
            NetworkAdapterInfo {
                name: "Tailscale".into(),
                mac_address: "00:11:22:33:44:99".into(),
                ipv4_addrs: vec!["100.100.20.1".into()],
                ipv6_addrs: vec![],
            },
            NetworkAdapterInfo {
                name: "Ethernet".into(),
                mac_address: "aa-bb-cc-11-22-33".into(),
                ipv4_addrs: vec!["192.168.1.180".into()],
                ipv6_addrs: vec![],
            },
        ],
        agent_version: "0.1.0".into(),
        ..Default::default()
    };
    let profile2 = MachineProfile {
        hostname: "OFFLINE-PC".into(),
        agent_version: "0.1.0".into(),
        ..Default::default()
    };

    for (mid, pk, lbl, prof) in [
        ("m-p3-1", pk1, "Office", profile1),
        ("m-p3-2", pk2, "Basement", profile2),
    ] {
        let r = http
            .post(format!("{}/api/enroll", srv.https_base))
            .json(&EnrollRequest {
                protocol_version: PROTOCOL_VERSION,
                enrollment_token: srv.enroll_token.clone(),
                machine_id: mid.into(),
                public_key_b64: pk,
                label: Some(lbl.into()),
                profile: prof,
            })
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success());
    }
    approve_all(&srv).await;

    // Verify physical LAN MAC populated on MachineSummary
    let list: Vec<MachineSummary> = http
        .get(format!("{}/api/admin/machines", srv.https_base))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let p3_summary = list.iter().find(|m| m.machine_id == "m-p3-1").unwrap();
    assert_eq!(p3_summary.mac_address.as_deref(), Some("AA:BB:CC:11:22:33"));

    // 2. Connect mock agent handling async streaming jobs, updates, winget, power, file push/pull, PTY
    let (ws_ok, _) = connect_async_tls_with_config(
        format!("{}/api/ws", srv.ws_base),
        None,
        false,
        Some(Connector::Rustls(tls_cfg.clone())),
    )
    .await
    .unwrap();
    let (mut agent_tx, mut agent_rx) = ws_ok.split();
    agent_tx
        .send(Message::Text(
            serde_json::to_string(&AgentMessage::AgentHello {
                protocol_version: PROTOCOL_VERSION,
                machine_id: "m-p3-1".into(),
                agent_version: "0.1.0".into(),
                hostname: "PHASE3-PC".into(),
                os: None,
                remote_commands: false,
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    let nonce = match serde_json::from_str::<ServerMessage>(
        &agent_rx.next().await.unwrap().unwrap().into_text().unwrap(),
    )
    .unwrap()
    {
        ServerMessage::AuthChallenge { nonce } => nonce,
        other => panic!("expected AuthChallenge, got {other:?}"),
    };
    let sig = sign_challenge(&sk1, "m-p3-1", &nonce);
    agent_tx
        .send(Message::Text(
            serde_json::to_string(&AgentMessage::AuthResponse {
                machine_id: "m-p3-1".into(),
                nonce,
                signature_b64: sig,
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    let _auth_ok = agent_rx.next().await.unwrap().unwrap();

    // Gate channel so test controls when live chunk #2 & completion are emitted for SSE testing
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let release_rx = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));
    let pushed_files: Arc<Mutex<std::collections::HashMap<String, Vec<u8>>>> =
        Arc::new(Mutex::new(std::collections::HashMap::new()));
    let pushed_files_agent = Arc::clone(&pushed_files);
    let agent_http = pinned_client(&srv.tls_sha256);
    let agent_https_base = srv.https_base.clone();

    let (agent_closed_tx, agent_closed_rx) = tokio::sync::oneshot::channel::<()>();
    let agent_task = tokio::spawn(async move {
        let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel::<AgentMessage>();
        let writer = tokio::spawn(async move {
            while let Some(m) = out_rx.recv().await {
                if agent_tx
                    .send(Message::Text(serde_json::to_string(&m).unwrap().into()))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });

        while let Some(Ok(frame)) = agent_rx.next().await {
            let Message::Text(txt) = frame else {
                if matches!(frame, Message::Close(_)) {
                    break;
                }
                continue;
            };
            let Ok(msg) = serde_json::from_str::<ServerMessage>(&txt) else {
                continue;
            };
            match msg {
                ServerMessage::JobDispatch { job_id, job } => match job {
                    JobKind::RunPowershell { script, .. } if script == "STREAM_TEST" => {
                        let out = out_tx.clone();
                        let gate = Arc::clone(&release_rx);
                        tokio::spawn(async move {
                            let _ = out.send(AgentMessage::JobOutput {
                                job_id: job_id.clone(),
                                stream: OutputStream::Stdout,
                                chunk: "chunk-1-before-sse\n".into(),
                            });
                            if let Some(rx) = gate.lock().await.take() {
                                let _ = rx.await;
                            }
                            let _ = out.send(AgentMessage::JobOutput {
                                job_id: job_id.clone(),
                                stream: OutputStream::Stderr,
                                chunk: "chunk-2-live\n".into(),
                            });
                            let _ = out.send(AgentMessage::JobResult {
                                job_id,
                                success: true,
                                exit_code: Some(0),
                                stdout: "chunk-1-before-sse\n".into(),
                                stderr: "chunk-2-live\n".into(),
                                error: None,
                                duration_ms: 42,
                            });
                        });
                    }
                    JobKind::RunPowershell { script, .. } => {
                        let _ = out_tx.send(AgentMessage::JobResult {
                            job_id,
                            success: true,
                            exit_code: Some(0),
                            stdout: format!("OK:{script}\n"),
                            stderr: String::new(),
                            error: None,
                            duration_ms: 5,
                        });
                    }
                    JobKind::WindowsUpdate {
                        action,
                        reboot_policy,
                    } => {
                        let _ = out_tx.send(AgentMessage::JobResult {
                            job_id,
                            success: true,
                            exit_code: Some(0),
                            stdout: format!("WU:{action}:{reboot_policy}"),
                            stderr: String::new(),
                            error: None,
                            duration_ms: 15,
                        });
                    }
                    JobKind::Winget { action, package_id } => {
                        let _ = out_tx.send(AgentMessage::JobResult {
                            job_id,
                            success: true,
                            exit_code: Some(0),
                            stdout: format!("WINGET:{action}:{package_id:?}"),
                            stderr: String::new(),
                            error: None,
                            duration_ms: 14,
                        });
                    }
                    JobKind::Power {
                        action,
                        delay_secs,
                        force,
                        reason,
                    } => {
                        let _ = out_tx.send(AgentMessage::JobResult {
                            job_id,
                            success: true,
                            exit_code: Some(0),
                            stdout: format!("POWER:{action}:{delay_secs}:{force}:{reason:?}"),
                            stderr: String::new(),
                            error: None,
                            duration_ms: 3,
                        });
                    }
                    JobKind::FilePush {
                        transfer_path,
                        transfer_token,
                        remote_path,
                        expected_sha256,
                        ..
                    } => {
                        let out = out_tx.clone();
                        let client = agent_http.clone();
                        let base = agent_https_base.clone();
                        let store = Arc::clone(&pushed_files_agent);
                        tokio::spawn(async move {
                            let url = format!("{base}{transfer_path}");
                            let resp = client
                                .get(&url)
                                .header("X-Transfer-Token", &transfer_token)
                                .send()
                                .await
                                .unwrap();
                            assert!(resp.status().is_success());
                            let data = resp.bytes().await.unwrap().to_vec();
                            assert_eq!(sha256_hex(&data), expected_sha256);
                            store.lock().unwrap().insert(remote_path.clone(), data);
                            let _ = out.send(AgentMessage::JobResult {
                                job_id,
                                success: true,
                                exit_code: Some(0),
                                stdout: format!("SAVED:{remote_path}"),
                                stderr: String::new(),
                                error: None,
                                duration_ms: 11,
                            });
                        });
                    }
                    JobKind::FilePull {
                        transfer_path,
                        transfer_token,
                        remote_path,
                        ..
                    } => {
                        let out = out_tx.clone();
                        let client = agent_http.clone();
                        let base = agent_https_base.clone();
                        let store = Arc::clone(&pushed_files_agent);
                        tokio::spawn(async move {
                            let data = store
                                .lock()
                                .unwrap()
                                .get(&remote_path)
                                .cloned()
                                .expect("file should exist in mock agent fs");
                            let hash = sha256_hex(&data);
                            let url = format!("{base}{transfer_path}");
                            let resp = client
                                .put(&url)
                                .header("X-Transfer-Token", &transfer_token)
                                .header("X-Homestead-SHA256", &hash)
                                .body(data)
                                .send()
                                .await
                                .unwrap();
                            assert!(resp.status().is_success());
                            let _ = out.send(AgentMessage::JobResult {
                                job_id,
                                success: true,
                                exit_code: Some(0),
                                stdout: format!("UPLOADED:{remote_path}"),
                                stderr: String::new(),
                                error: None,
                                duration_ms: 10,
                            });
                        });
                    }
                    _ => {}
                },
                ServerMessage::PtyOpen { session_id, .. } => {
                    let _ = out_tx.send(AgentMessage::PtyData {
                        session_id,
                        data_b64: B64.encode(b"QUERY-AUTH-OK> "),
                    });
                }
                _ => {}
            }
        }
        writer.abort();
        let _ = agent_closed_tx.send(());
    });

    // 3. Async job dispatch (?async=true), live chunk DB polling, and SSE stream (replay + live + completed)
    let async_resp = http
        .post(format!(
            "{}/api/admin/machines/phase3-pc/exec?async=true",
            srv.https_base
        ))
        .header("Authorization", &auth_hdr)
        .json(&ExecRequest {
            script: "STREAM_TEST".into(),
            timeout_secs: Some(30),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(async_resp.status(), reqwest::StatusCode::ACCEPTED);
    let async_job: JobRunRecord = async_resp.json().await.unwrap();
    assert_eq!(async_job.status, "running");

    // Wait briefly for chunk-1-before-sse to be persisted in SQLite
    tokio::time::sleep(Duration::from_millis(120)).await;
    let polled: JobRunRecord = http
        .get(format!("{}/api/admin/jobs/{}", srv.https_base, async_job.job_id))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(polled.status, "running");
    assert_eq!(polled.stdout, "chunk-1-before-sse\n");

    // Connect to SSE stream using `?token=` query auth (as browser EventSource does)
    let sse_resp = http
        .get(format!(
            "{}/api/admin/jobs/{}/stream?token={}",
            srv.https_base, async_job.job_id, srv.admin_token
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);
    assert_eq!(
        sse_resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );
    assert_eq!(
        sse_resp
            .headers()
            .get("x-accel-buffering")
            .and_then(|v| v.to_str().ok()),
        Some("no")
    );

    // Release live chunk-2 + completion after SSE is connected
    let _ = release_tx.send(());

    let sse_body = tokio::time::timeout(Duration::from_secs(5), sse_resp.text())
        .await
        .unwrap()
        .unwrap();
    let mut events = Vec::new();
    for line in sse_body.lines() {
        if let Some(data) = line.strip_prefix("data:") {
            let trimmed = data.trim();
            if !trimmed.is_empty() {
                events.push(serde_json::from_str::<JobStreamEvent>(trimmed).unwrap());
            }
        }
    }
    assert!(events.len() >= 3, "expected replay + live + completed events, got {events:?}");
    assert!(matches!(
        &events[0],
        JobStreamEvent::Output { stream: OutputStream::Stdout, chunk, .. } if chunk == "chunk-1-before-sse\n"
    ));
    assert!(events.iter().any(|e| matches!(
        e,
        JobStreamEvent::Output { stream: OutputStream::Stderr, chunk, .. } if chunk == "chunk-2-live\n"
    )));
    assert!(matches!(
        events.last().unwrap(),
        JobStreamEvent::Completed { job } if job.status == "completed" && job.exit_code == Some(0)
    ));

    // 4. Windows Update & winget single-machine and fleet endpoints + validation
    let wu_rec: JobRunRecord = http
        .post(format!("{}/api/admin/machines/phase3-pc/updates", srv.https_base))
        .header("Authorization", &auth_hdr)
        .json(&WindowsUpdateRequest {
            action: WindowsUpdateAction::Install,
            reboot_policy: RebootPolicy::WhenIdle,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(wu_rec.stdout, "WU:install:when-idle");

    let fleet_wu_resp = http
        .post(format!("{}/api/admin/fleet/updates?async=true", srv.https_base))
        .header("Authorization", &auth_hdr)
        .json(&WindowsUpdateRequest {
            action: WindowsUpdateAction::Check,
            reboot_policy: RebootPolicy::Manual,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(fleet_wu_resp.status(), reqwest::StatusCode::ACCEPTED);
    let fleet_wu: FleetJobResponse = fleet_wu_resp.json().await.unwrap();
    assert_eq!(fleet_wu.total_targets, 2);
    assert_eq!(fleet_wu.succeeded, 1);

    // Winget validation: upgrade without package_id -> 400
    let bad_wg = http
        .post(format!("{}/api/admin/machines/phase3-pc/winget", srv.https_base))
        .header("Authorization", &auth_hdr)
        .json(&WingetRequest {
            action: WingetAction::Upgrade,
            package_id: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(bad_wg.status(), reqwest::StatusCode::BAD_REQUEST);

    let wg_rec: JobRunRecord = http
        .post(format!("{}/api/admin/machines/phase3-pc/winget", srv.https_base))
        .header("Authorization", &auth_hdr)
        .json(&WingetRequest {
            action: WingetAction::Install,
            package_id: Some("Mozilla.Firefox".into()),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(wg_rec.stdout.contains("WINGET:install:Some(\"Mozilla.Firefox\")"));

    let fleet_wg: FleetJobResponse = http
        .post(format!("{}/api/admin/fleet/winget", srv.https_base))
        .header("Authorization", &auth_hdr)
        .json(&WingetRequest {
            action: WingetAction::ListUpgrades,
            package_id: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fleet_wg.succeeded, 1);

    // 5. Native File Push & File Pull E2E with SHA-256 verification
    let payload = b"Hello Homestead Phase 3 binary payload \x00\x01\x02\xFF!".to_vec();
    let payload_sha = sha256_hex(&payload);

    // Bad SHA-256 header rejected with 400
    let bad_push = http
        .post(format!(
            "{}/api/admin/machines/phase3-pc/files/push?remote_path=C%3A%5CTemp%5Ctest.bin",
            srv.https_base
        ))
        .header("Authorization", &auth_hdr)
        .header("X-Homestead-SHA256", "0000000000000000000000000000000000000000000000000000000000000000")
        .body(payload.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(bad_push.status(), reqwest::StatusCode::BAD_REQUEST);

    // Valid push
    let push_resp: FileTransferResponse = http
        .post(format!(
            "{}/api/admin/machines/phase3-pc/files/push?remote_path=C%3A%5CTemp%5Ctest.bin",
            srv.https_base
        ))
        .header("Authorization", &auth_hdr)
        .header("X-Homestead-SHA256", &payload_sha)
        .body(payload.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(push_resp.status, "completed");
    assert_eq!(push_resp.sha256, payload_sha);
    assert_eq!(push_resp.size_bytes, payload.len() as u64);

    // Pull same file back from mock agent
    let pull_resp = http
        .get(format!(
            "{}/api/admin/machines/phase3-pc/files/pull?remote_path=C%3A%5CTemp%5Ctest.bin",
            srv.https_base
        ))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap();
    assert_eq!(pull_resp.status(), reqwest::StatusCode::OK);
    assert_eq!(
        pull_resp
            .headers()
            .get("x-homestead-sha256")
            .and_then(|v| v.to_str().ok()),
        Some(payload_sha.as_str())
    );
    assert_eq!(
        pull_resp
            .headers()
            .get("content-disposition")
            .and_then(|v| v.to_str().ok()),
        Some("attachment; filename=\"test.bin\"")
    );
    let pulled_bytes = pull_resp.bytes().await.unwrap();
    assert_eq!(pulled_bytes.as_ref(), payload.as_slice());

    // 6. Shell WebSocket authentication via `?token=` query param (browser xterm.js path)
    let bad_shell_url = format!(
        "{}/api/admin/machines/phase3-pc/shell?token=wrong_token",
        srv.ws_base
    );
    assert!(
        connect_async_tls_with_config(
            bad_shell_url,
            None,
            false,
            Some(Connector::Rustls(tls_cfg.clone())),
        )
        .await
        .is_err()
    );

    let ok_shell_url = format!(
        "{}/api/admin/machines/phase3-pc/shell?token={}",
        srv.ws_base, srv.admin_token
    );
    let (shell_ws, _) = connect_async_tls_with_config(
        ok_shell_url,
        None,
        false,
        Some(Connector::Rustls(tls_cfg)),
    )
    .await
    .unwrap();
    let (mut sh_tx, mut sh_rx) = shell_ws.split();
    sh_tx
        .send(Message::Text(
            serde_json::to_string(&AdminPtyMessage::Open {
                cols: 80,
                rows: 24,
                shell: None,
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    let prompt_txt = tokio::time::timeout(Duration::from_secs(5), sh_rx.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .into_text()
        .unwrap();
    match serde_json::from_str::<AdminPtyMessage>(&prompt_txt).unwrap() {
        AdminPtyMessage::Data { data_b64 } => {
            assert_eq!(B64.decode(data_b64).unwrap(), b"QUERY-AUTH-OK> ");
        }
        other => panic!("expected PtyData, got {other:?}"),
    }

    // 7. Wake-on-LAN & Power (shutdown / sleep)
    let wol_listener = UdpSocket::bind("127.0.0.1:0").unwrap();
    wol_listener
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let wol_addr = wol_listener.local_addr().unwrap().to_string();

    let wake_resp: WakeResponse = http
        .post(format!("{}/api/admin/machines/phase3-pc/wake", srv.https_base))
        .header("Authorization", &auth_hdr)
        .json(&WakeRequest {
            mac_address: None,
            broadcast_addr: Some(wol_addr.clone()),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(wake_resp.mac_address, "AA:BB:CC:11:22:33");
    assert!(wake_resp.targets_sent.contains(&wol_addr));
    let mut wol_buf = [0u8; 256];
    let (wol_len, _) = wol_listener.recv_from(&mut wol_buf).unwrap();
    assert_eq!(wol_len, 102);
    assert_eq!(&wol_buf[..6], &[0xFF; 6]);

    let power_resp: JobRunRecord = http
        .post(format!("{}/api/admin/machines/phase3-pc/power", srv.https_base))
        .header("Authorization", &auth_hdr)
        .json(&PowerRequest {
            action: PowerAction::Sleep,
            delay_secs: Some(5),
            force: false,
            reason: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(power_resp.stdout.contains("POWER:sleep:5:false"));

    // 8. Delete live machine: disconnects WS, deletes from DB, regenerates ssh_config
    let del_resp: DeleteMachineResponse = http
        .delete(format!("{}/api/admin/machines/phase3-pc", srv.https_base))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(del_resp.was_online);
    assert!(del_resp.deleted);

    // Mock agent WS should close promptly
    tokio::time::timeout(Duration::from_secs(3), agent_closed_rx)
        .await
        .expect("agent WS should close when machine is deleted")
        .unwrap();

    // Machine gone from DB and ssh_config
    let after_get = http
        .get(format!("{}/api/admin/machines/phase3-pc", srv.https_base))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap();
    assert_eq!(after_get.status(), reqwest::StatusCode::NOT_FOUND);
    let ssh_cfg = std::fs::read_to_string(srv.data_dir.join("ssh_config")).unwrap();
    assert!(!ssh_cfg.contains("phase3-pc"));

    agent_task.abort();
}

#[tokio::test]
async fn phase3_discord_webhook_alerts_and_cooldown_e2e() {
    // Local mock Discord webhook receiver
    let received: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let received_srv = Arc::clone(&received);
    let mock_router = Router::new().route(
        "/webhook",
        axum_post(move |AxumJson(payload): AxumJson<serde_json::Value>| {
            let store = Arc::clone(&received_srv);
            async move {
                store.lock().unwrap().push(payload);
                axum::http::StatusCode::NO_CONTENT
            }
        }),
    );
    let hook_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook_port = hook_listener.local_addr().unwrap().port();
    let hook_url = format!("http://127.0.0.1:{hook_port}/webhook");
    let hook_task = tokio::spawn(async move {
        let _ = axum::serve(hook_listener, mock_router).await;
    });

    let srv = spawn_test_server_with_options(0, Some(hook_url), 60).await;
    let http = pinned_client(&srv.tls_sha256);
    let auth_hdr = format!("Bearer {}", srv.admin_token);
    let tls_cfg = Arc::new(build_client_tls_config(Some(&srv.tls_sha256)).unwrap());

    // 1. Verify ServerInfo & alerts/status reflect enabled webhook
    let info: ServerInfoResponse = http
        .get(format!("{}/api/admin/info", srv.https_base))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(info.discord_alerts_enabled);

    let st: AlertsStatusResponse = http
        .get(format!("{}/api/admin/alerts/status", srv.https_base))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(st.enabled);
    assert!(st.webhook_configured);
    assert_eq!(st.disk_low_pct_threshold, 15);
    assert_eq!(st.sent_count, 0);

    // 2. Explicit test alert endpoint
    let test_res: AlertTestResponse = http
        .post(format!("{}/api/admin/alerts/test", srv.https_base))
        .header("Authorization", &auth_hdr)
        .json(&AlertTestRequest {
            message: Some("Hello from integration test".into()),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(test_res.sent);

    // 3. Enroll + connect agent -> triggers Online alert; send unhealthy profile twice -> cooldown deduplicates!
    let (sk, vk) = generate_ed25519_keypair();
    let pk = verifying_key_to_b64(&vk);
    let base_profile = MachineProfile {
        hostname: "ALERT-PC".into(),
        agent_version: "0.1.0".into(),
        ..Default::default()
    };
    let r = http
        .post(format!("{}/api/enroll", srv.https_base))
        .json(&EnrollRequest {
            protocol_version: PROTOCOL_VERSION,
            enrollment_token: srv.enroll_token.clone(),
            machine_id: "m-alert-1".into(),
            public_key_b64: pk,
            label: Some("Den".into()),
            profile: base_profile.clone(),
        })
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());
    approve_all(&srv).await;

    let (ws, _) = connect_async_tls_with_config(
        format!("{}/api/ws", srv.ws_base),
        None,
        false,
        Some(Connector::Rustls(tls_cfg)),
    )
    .await
    .unwrap();
    let (mut tx, mut rx) = ws.split();
    tx.send(Message::Text(
        serde_json::to_string(&AgentMessage::AgentHello {
            protocol_version: PROTOCOL_VERSION,
            machine_id: "m-alert-1".into(),
            agent_version: "0.1.0".into(),
            hostname: "ALERT-PC".into(),
            os: None,
            remote_commands: false,
        })
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();
    let nonce = match serde_json::from_str::<ServerMessage>(
        &rx.next().await.unwrap().unwrap().into_text().unwrap(),
    )
    .unwrap()
    {
        ServerMessage::AuthChallenge { nonce } => nonce,
        other => panic!("expected AuthChallenge, got {other:?}"),
    };
    let sig = sign_challenge(&sk, "m-alert-1", &nonce);
    tx.send(Message::Text(
        serde_json::to_string(&AgentMessage::AuthResponse {
            machine_id: "m-alert-1".into(),
            nonce,
            signature_b64: sig,
        })
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();
    let _auth_ok = rx.next().await.unwrap().unwrap();

    // Send unhealthy profile TWICE (low disk 10/100 GB, Defender disabled, 3 pending updates + pending reboot)
    let unhealthy_profile = MachineProfile {
        hostname: "ALERT-PC".into(),
        disks: vec![DiskInfo {
            name: "OS".into(),
            mount_point: "C:\\".into(),
            total_gb: 100,
            available_gb: 10,
            file_system: "NTFS".into(),
        }],
        defender_enabled: Some(false),
        realtime_protection: Some(false),
        windows_update_pending_count: Some(3),
        windows_update_summary: Some("3 updates available".into()),
        pending_reboot: true,
        agent_version: "0.1.0".into(),
        ..Default::default()
    };
    for _ in 0..2 {
        tx.send(Message::Text(
            serde_json::to_string(&AgentMessage::ProfileReport {
                profile: unhealthy_profile.clone(),
                timestamp: chrono::Utc::now(),
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    }

    // Disconnect agent -> triggers Offline alert
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(tx);
    drop(rx);
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Expected exactly 6 embeds: Test + Online + Low Disk + Defender + Updates/Reboot + Offline
    // (the second identical ProfileReport must be deduplicated by the 60s cooldown!)
    let payloads = received.lock().unwrap().clone();
    let titles: Vec<String> = payloads
        .iter()
        .filter_map(|p| p["embeds"][0]["title"].as_str().map(str::to_string))
        .collect();
    assert_eq!(titles.len(), 6, "expected 6 deduplicated alerts, got {titles:?}");
    assert!(titles.iter().any(|t| t.contains("Test Alert")));
    assert!(titles.iter().any(|t| t.contains("Machine Online")));
    assert!(titles.iter().any(|t| t.contains("Low Disk Space")));
    assert!(titles.iter().any(|t| t.contains("Windows Defender Alert")));
    assert!(titles.iter().any(|t| t.contains("Windows Updates / Reboot")));
    assert!(titles.iter().any(|t| t.contains("Machine Offline")));

    let st_after: AlertsStatusResponse = http
        .get(format!("{}/api/admin/alerts/status", srv.https_base))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st_after.sent_count, 6);
    assert!(st_after.last_alert_at.is_some());
    assert!(st_after.last_error.is_none());

    // Also verify disabled server returns 400 on /api/admin/alerts/test
    let srv_disabled = spawn_test_server().await;
    let http_dis = pinned_client(&srv_disabled.tls_sha256);
    let dis_resp = http_dis
        .post(format!("{}/api/admin/alerts/test", srv_disabled.https_base))
        .header("Authorization", format!("Bearer {}", srv_disabled.admin_token))
        .json(&AlertTestRequest::default())
        .send()
        .await
        .unwrap();
    assert_eq!(dis_resp.status(), reqwest::StatusCode::BAD_REQUEST);

    hook_task.abort();
}

#[tokio::test]
async fn heartbeat_timeout_marks_sleeping_agent_offline_and_unblocks_sse_job() {
    // heartbeat_secs = 1 -> idle timeout = 3s
    let srv = spawn_test_server_full(0, 1, None, 60).await;
    let http = pinned_client(&srv.tls_sha256);
    let auth_hdr = format!("Bearer {}", srv.admin_token);

    let (sk, vk) = generate_ed25519_keypair();
    let pk_b64 = verifying_key_to_b64(&vk);
    let profile = MachineProfile {
        hostname: "SLEEPY-PC".into(),
        os_name: "Windows 11 Home".into(),
        os_version: "24H2".into(),
        agent_version: "0.1.0".into(),
        ..Default::default()
    };
    let enroll = http
        .post(format!("{}/api/enroll", srv.https_base))
        .json(&EnrollRequest {
            protocol_version: PROTOCOL_VERSION,
            enrollment_token: srv.enroll_token.clone(),
            machine_id: "m-sleepy".into(),
            public_key_b64: pk_b64,
            label: Some("Kids".into()),
            profile,
        })
        .send()
        .await
        .unwrap();
    assert!(enroll.status().is_success());
    approve_all(&srv).await;

    // Authenticate agent WS, then keep socket open silently (simulating a PC going to sleep)
    let tls_cfg = Arc::new(build_client_tls_config(Some(&srv.tls_sha256)).unwrap());
    let (ws, _) = connect_async_tls_with_config(
        format!("{}/api/ws", srv.ws_base),
        None,
        false,
        Some(Connector::Rustls(tls_cfg)),
    )
    .await
    .unwrap();
    let (mut tx, mut rx) = ws.split();
    tx.send(Message::Text(
        serde_json::to_string(&AgentMessage::AgentHello {
            protocol_version: PROTOCOL_VERSION,
            machine_id: "m-sleepy".into(),
            agent_version: "0.1.0".into(),
            hostname: "SLEEPY-PC".into(),
            os: None,
            remote_commands: false,
        })
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();
    let nonce = match serde_json::from_str::<ServerMessage>(
        &rx.next().await.unwrap().unwrap().into_text().unwrap(),
    )
    .unwrap()
    {
        ServerMessage::AuthChallenge { nonce } => nonce,
        other => panic!("expected AuthChallenge, got {other:?}"),
    };
    let sig = sign_challenge(&sk, "m-sleepy", &nonce);
    tx.send(Message::Text(
        serde_json::to_string(&AgentMessage::AuthResponse {
            machine_id: "m-sleepy".into(),
            nonce,
            signature_b64: sig,
        })
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();
    let _auth_ok = rx.next().await.unwrap().unwrap();

    // Dispatch an async job and open an SSE stream while the "sleeping" socket stays open silently
    let job_rec: JobRunRecord = http
        .post(format!("{}/api/admin/machines/sleepy-pc/exec?async=true", srv.https_base))
        .header("Authorization", &auth_hdr)
        .json(&ExecRequest {
            script: "Start-Sleep 60".into(),
            timeout_secs: Some(60),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(job_rec.status, "running");

    // SSE stream must terminate cleanly with a Completed(failed) event once the 3s heartbeat timeout fires!
    let sse_resp = http
        .get(format!("{}/api/admin/jobs/{}/stream", srv.https_base, job_rec.job_id))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);
    let sse_body = tokio::time::timeout(Duration::from_secs(7), sse_resp.text())
        .await
        .expect("SSE stream should unblock on heartbeat timeout")
        .unwrap();
    assert!(sse_body.contains("\"event\":\"completed\""), "got: {sse_body}");
    assert!(sse_body.contains("\"status\":\"failed\""), "got: {sse_body}");
    assert!(sse_body.contains("heartbeat timed out"), "got: {sse_body}");

    // Machine must now show offline!
    let detail: MachineDetail = http
        .get(format!("{}/api/admin/machines/sleepy-pc", srv.https_base))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!detail.summary.online, "sleeping machine must be marked offline");

    // Keep tx/rx alive until here to prove timeout worked without client closing socket
    drop(tx);
    drop(rx);
}

/// A PC running a game can take minutes to collect a heartbeat. It is still online, and dropping it
/// fails its running jobs.
#[tokio::test]
async fn an_awake_agent_that_cannot_finish_a_heartbeat_stays_online() {
    // heartbeat_secs = 1 -> idle timeout = 3s
    let srv = spawn_test_server_full(0, 1, None, 60).await;
    // This agent keeps reading its connection but never sends a heartbeat.
    connect_recording_agent(&srv, "BUSY-PC", None, false).await;

    tokio::time::sleep(Duration::from_secs(5)).await;

    let detail: MachineDetail = pinned_client(&srv.tls_sha256)
        .get(format!("{}/api/admin/machines/busy-pc", srv.https_base))
        .header("Authorization", format!("Bearer {}", srv.admin_token))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(detail.summary.online, "a busy machine must stay online");
}

type SeenJobs = Arc<Mutex<Vec<JobKind>>>;

type AgentSocket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Enroll and approve an agent. Returns its key and the hello it signs in with.
/// `os` is the raw JSON value an agent reports; `None` leaves the field out, as older agents do.
async fn enroll_agent(
    srv: &TestServer,
    hostname: &str,
    os: Option<&str>,
    remote_commands: bool,
) -> (String, serde_json::Value) {
    let machine_id = format!("m-{hostname}");
    let (sk, vk) = generate_ed25519_keypair();
    let mut profile = serde_json::to_value(MachineProfile {
        hostname: hostname.into(),
        agent_version: "0.1.0".into(),
        network_adapters: vec![NetworkAdapterInfo {
            name: "Ethernet".into(),
            mac_address: "AA:BB:CC:DD:EE:01".into(),
            ipv4_addrs: vec!["127.0.0.1".into()],
            ipv6_addrs: vec![],
        }],
        ..Default::default()
    })
    .unwrap();
    let mut hello = serde_json::json!({
        "type": "agent_hello",
        "protocol_version": PROTOCOL_VERSION,
        "machine_id": machine_id,
        "agent_version": "0.1.0",
        "hostname": hostname,
    });
    match os {
        Some(os) => {
            profile["os"] = os.into();
            hello["os"] = os.into();
            hello["remote_commands"] = remote_commands.into();
        }
        None => {
            profile.as_object_mut().unwrap().remove("os");
        }
    }

    let enrolled = pinned_client(&srv.tls_sha256)
        .post(format!("{}/api/enroll", srv.https_base))
        .json(&serde_json::json!({
            "protocol_version": PROTOCOL_VERSION,
            "enrollment_token": srv.enroll_token,
            "machine_id": machine_id,
            "public_key_b64": verifying_key_to_b64(&vk),
            "label": null,
            "profile": profile,
        }))
        .send()
        .await
        .unwrap();
    assert!(enrolled.status().is_success());
    approve_all(srv).await;
    (signing_key_to_pem(&sk).unwrap(), hello)
}

async fn sign_in(srv: &TestServer, key_pem: &str, hello: &serde_json::Value) -> AgentSocket {
    let sk = signing_key_from_pem(key_pem).unwrap();
    let machine_id = hello["machine_id"].as_str().unwrap().to_string();
    let tls_cfg = Arc::new(build_client_tls_config(Some(&srv.tls_sha256)).unwrap());
    let (mut ws, _) = connect_async_tls_with_config(
        format!("{}/api/ws", srv.ws_base),
        None,
        false,
        Some(Connector::Rustls(tls_cfg)),
    )
    .await
    .unwrap();
    ws.send(Message::Text(hello.to_string().into())).await.unwrap();
    let challenge = ws.next().await.unwrap().unwrap().into_text().unwrap();
    let ServerMessage::AuthChallenge { nonce } = serde_json::from_str(&challenge).unwrap() else {
        panic!("expected AuthChallenge, got {challenge}");
    };
    let signature_b64 = sign_challenge(&sk, &machine_id, &nonce);
    let auth = AgentMessage::AuthResponse { machine_id, nonce, signature_b64 };
    ws.send(Message::Text(serde_json::to_string(&auth).unwrap().into()))
        .await
        .unwrap();
    let auth_ok = ws.next().await.unwrap().unwrap().into_text().unwrap();
    assert!(auth_ok.contains("auth_ok"), "got: {auth_ok}");
    ws
}

/// Enroll and connect an agent that says every job succeeded and remembers what it was sent.
async fn connect_recording_agent(
    srv: &TestServer,
    hostname: &str,
    os: Option<&str>,
    remote_commands: bool,
) -> SeenJobs {
    let (key, hello) = enroll_agent(srv, hostname, os, remote_commands).await;
    let (mut tx, mut rx) = sign_in(srv, &key, &hello).await.split();
    let seen = SeenJobs::default();
    let seen_by_agent = seen.clone();
    tokio::spawn(async move {
        while let Some(Ok(frame)) = rx.next().await {
            let Message::Text(txt) = frame else { continue };
            let Ok(ServerMessage::JobDispatch { job_id, job }) = serde_json::from_str(&txt) else {
                continue;
            };
            seen_by_agent.lock().unwrap().push(job);
            let done = AgentMessage::JobResult {
                job_id,
                success: true,
                exit_code: Some(0),
                stdout: String::new(),
                stderr: String::new(),
                error: None,
                duration_ms: 1,
            };
            let _ = tx
                .send(Message::Text(serde_json::to_string(&done).unwrap().into()))
                .await;
        }
    });
    seen
}

#[tokio::test(flavor = "multi_thread")]
async fn mixed_fleet_only_reaches_machines_that_support_the_command() {
    let srv = spawn_test_server().await;
    let http = pinned_client(&srv.tls_sha256);
    let auth = format!("Bearer {}", srv.admin_token);

    let old_windows = connect_recording_agent(&srv, "OLD-PC", None, false).await;
    let new_windows = connect_recording_agent(&srv, "NEW-PC", Some("windows"), false).await;
    let linux = connect_recording_agent(&srv, "linux-box", Some("linux"), true).await;
    let mac = connect_recording_agent(&srv, "alex-mac", Some("macos"), false).await;
    let other = connect_recording_agent(&srv, "bsd-box", Some("freebsd"), false).await;
    let windows = [&old_windows, &new_windows];
    let non_windows = [&linux, &mac, &other];

    let request = |method: reqwest::Method, path: String, body: serde_json::Value| {
        http.request(method, format!("{}/api/admin/{path}", srv.https_base))
            .header("Authorization", &auth)
            .json(&body)
            .send()
    };
    let post = |path: &str, body| request(reqwest::Method::POST, path.to_string(), body);
    let count = |s: &SeenJobs| s.lock().unwrap().len();

    // The session is registered just after auth_ok, so wait for all five.
    for _ in 0..100 {
        let info: ServerInfoResponse = request(reqwest::Method::GET, "info".into(), json!({}))
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(info.fleet_filters);
        if info.online_machines == 5 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Without an OS, these reach both PCs and skip the other three, although Linux supports some.
    let windows_only = [
        ("fleet/exec", json!({ "script": "Get-Date", "timeout_secs": 5 })),
        ("fleet/updates", json!({})),
        ("fleet/winget", json!({})),
        ("fleet/update", json!({ "download_url": "https://x/agent.exe", "expected_sha256": "ab" })),
        ("fleet/update", json!({})),
        ("fleet/sync-ssh-keys", json!({})),
    ];
    for (i, (path, body)) in windows_only.into_iter().enumerate() {
        let resp: FleetJobResponse = post(path, body).await.unwrap().json().await.unwrap();
        assert_eq!(
            (resp.total_targets, resp.succeeded, resp.failed, resp.skipped),
            (5, 2, 0, 3),
            "{path}"
        );
        for r in &resp.results {
            assert_eq!(r.skipped, !r.hostname.ends_with("-PC"), "{path} {}", r.hostname);
            assert_eq!(r.dispatched, !r.skipped, "{path} {}", r.hostname);
        }
        assert!(windows.iter().all(|s| count(s) == i + 1), "{path}");
        assert!(non_windows.iter().all(|s| count(s) == 0), "{path}");
    }
    // Linux gets the same commands only when asked for, in bash and apt/dnf form. PCs get nothing.
    let pcs_before = count(&new_windows);
    for (path, body) in [
        ("exec", json!({ "script": "uptime" })),
        ("updates", json!({ "action": "install" })),
    ] {
        let resp: FleetJobResponse = post(&format!("fleet/{path}?os=linux"), body.clone())
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!((resp.total_targets, resp.succeeded), (1, 1), "{path}");
        let single = post(&format!("machines/linux-box/{path}"), body).await.unwrap();
        assert!(single.status().is_success(), "{path}");
    }
    let sent = std::mem::take(&mut *linux.lock().unwrap());
    assert_eq!(sent.len(), 4);
    for pair in sent.chunks(2).enumerate() {
        for job in pair.1 {
            let ok = match pair.0 {
                0 => matches!(job, JobKind::RunBash { script, .. } if script == "uptime"),
                _ => matches!(
                    job,
                    JobKind::LinuxUpdate { action: WindowsUpdateAction::Install, .. }
                ),
            };
            assert!(ok, "{job:?}");
        }
    }
    assert_eq!(count(&new_windows), pcs_before);

    // Single-machine commands are refused too, before anything is sent or saved.
    let before = count(&new_windows);
    for host in ["linux-box", "alex-mac", "bsd-box"] {
        for (path, body) in [
            ("exec", json!({ "script": "Get-Date" })),
            ("updates", json!({})),
            ("winget", json!({})),
            ("update", json!({})),
            ("identify", json!({})),
            ("rename", json!({ "new_hostname": "NEW-NAME" })),
            ("sync-ssh-keys", json!({})),
            ("reboot", json!({})),
            ("power", json!({ "action": "sleep" })),
            ("power", json!({ "action": "shutdown" })),
            ("wake", json!({})),
            ("files/push?remote_path=x", json!({})),
        ] {
            if host == "linux-box" && matches!(path, "exec" | "updates") {
                continue;
            }
            let resp = post(&format!("machines/{host}/{path}"), body).await.unwrap();
            let status = resp.status();
            let text = resp.text().await.unwrap();
            assert_eq!(status, 400, "{host} {path}: {text}");
            let expected = match (host, path) {
                ("linux-box", "update") => "run the installer again",
                _ => "does not support",
            };
            assert!(text.contains(expected), "{host} {path}: {text}");
        }
        let pull = format!("machines/{host}/files/pull?remote_path=x");
        let resp = request(reqwest::Method::GET, pull, json!({})).await.unwrap();
        assert_eq!(resp.status(), 400);

        let detail: MachineDetail =
            request(reqwest::Method::GET, format!("machines/{host}"), json!({}))
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
        assert!(detail.summary.desired_hostname.is_none(), "{host}");
        assert_eq!(detail.recent_jobs.is_empty(), host != "linux-box", "{host}");
        if host == "linux-box" {
            continue;
        }

        let tls_cfg = Arc::new(build_client_tls_config(Some(&srv.tls_sha256)).unwrap());
        let shell = connect_async_tls_with_config(
            format!("{}/api/admin/machines/{host}/shell?token={}", srv.ws_base, srv.admin_token),
            None,
            false,
            Some(Connector::Rustls(tls_cfg)),
        )
        .await;
        let Err(tokio_tungstenite::tungstenite::Error::Http(resp)) = shell else {
            panic!("shell to {host} was not refused");
        };
        assert_eq!(resp.status(), 400);
    }
    assert!(non_windows.iter().all(|s| count(s) == 0));
    assert_eq!(count(&new_windows), before);

    // Groups. Names ignore case, and re-reading the machine shows the OS and group.
    for (host, group) in [("OLD-PC", "Family"), ("linux-box", "servers"), ("alex-mac", "family")] {
        let path = format!("machines/{host}/group");
        let resp = request(reqwest::Method::PATCH, path, json!({ "group": group })).await.unwrap();
        assert!(resp.status().is_success());
    }
    let bad = request(reqwest::Method::PATCH, "machines/OLD-PC/group".into(), json!({ "group": "a/b" }));
    assert_eq!(bad.await.unwrap().status(), 400);
    let machines: Vec<MachineSummary> = request(reqwest::Method::GET, "machines".into(), json!({}))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let find = |h: &str| machines.iter().find(|m| m.hostname == h).unwrap();
    assert_eq!((find("OLD-PC").os, find("OLD-PC").group.as_deref()), (OsType::Windows, Some("family")));
    assert_eq!((find("linux-box").os, find("linux-box").group.as_deref()), (OsType::Linux, Some("servers")));
    assert_eq!(
        find("linux-box").features,
        ["profile", "exec", "shell", "os_update"]
    );
    assert_eq!(find("bsd-box").os, OsType::Unknown);

    let exec = json!({ "script": "Get-Date", "timeout_secs": 5 });
    let old_before = count(&old_windows);
    let resp: FleetJobResponse = post("fleet/exec?group=FAMILY", exec.clone())
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!((resp.total_targets, resp.succeeded, resp.skipped), (2, 1, 1));
    assert_eq!(count(&old_windows), old_before + 1);
    assert_eq!(count(&new_windows), before);

    // Profile refresh reaches every known OS.
    for (query, expected) in [("", (5, 4, 1)), ("?os=linux", (1, 1, 0)), ("?group=family&os=macos", (1, 1, 0))] {
        let resp: FleetJobResponse = post(&format!("fleet/profile{query}"), json!({}))
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!((resp.total_targets, resp.succeeded, resp.skipped), expected, "{query}");
    }
    assert_eq!((count(&linux), count(&mac), count(&other)), (2, 2, 0));

    // A mistyped filter is an error, never "all machines".
    let before = count(&new_windows);
    for (query, status) in [("group=famly", 404), ("os=beos", 400), ("group=", 400), ("group=servers&os=windows", 404)] {
        let resp = post(&format!("fleet/exec?{query}"), exec.clone()).await.unwrap();
        assert_eq!(resp.status(), status, "{query}");
    }
    assert_eq!(count(&new_windows), before);
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_downloads_are_per_os_and_never_fall_back_to_the_exe() {
    let srv = spawn_test_server().await;
    let http = pinned_client(&srv.tls_sha256);
    let get = |base: &str, file: &str| http.get(format!("{base}/downloads/{file}")).send();

    for base in [&srv.https_base, &srv.http_base] {
        assert_eq!(get(base, "homestead-agent.exe").await.unwrap().status(), 200);
        assert_eq!(get(base, "homestead-setup.zip").await.unwrap().status(), 200);
        for missing in ["homestead-agent-linux", "homestead-agent-macos", "homestead-agent-linux.sha256", "admin.token", "..%2Fhomestead.db"] {
            assert_eq!(get(base, missing).await.unwrap().status(), 404, "{missing}");
        }
    }

    let install_sh = async || {
        let resp = http.get(format!("{}/install.sh", srv.http_base)).send().await.unwrap();
        resp.text().await.unwrap()
    };
    let script = install_sh().await;
    assert!(script.contains("linux_sha256=''") && script.contains("macos_sha256=''"));

    // An agent that came with the server is served until the owner publishes another.
    std::fs::create_dir_all(srv.data_dir.join("bundled")).unwrap();
    std::fs::write(srv.data_dir.join("bundled/homestead-agent-linux"), b"ELF-BUNDLED").unwrap();
    let resp = get(&srv.http_base, "homestead-agent-linux").await.unwrap();
    assert_eq!(resp.bytes().await.unwrap().as_ref(), b"ELF-BUNDLED");

    std::fs::create_dir_all(srv.data_dir.join("downloads")).unwrap();
    std::fs::write(srv.data_dir.join("downloads/homestead-agent-linux"), b"ELF-FAKE").unwrap();
    let hash = sha256_hex(b"ELF-FAKE");
    let resp = get(&srv.http_base, "homestead-agent-linux").await.unwrap();
    assert_eq!(resp.headers()["X-Homestead-SHA256"], hash.as_str());
    assert_eq!(resp.bytes().await.unwrap().as_ref(), b"ELF-FAKE");
    std::fs::write(srv.data_dir.join("bundled/homestead-agent-macos"), b"MACHO-BUNDLED").unwrap();
    let script = install_sh().await;
    assert!(script.contains(&format!("linux_sha256='{hash}'")) && script.contains(&srv.enroll_token));
    assert!(script.contains(&format!("macos_sha256='{}'", sha256_hex(b"MACHO-BUNDLED"))));
    assert!(!script.contains("__HOMESTEAD_"), "unfilled placeholder");
    let sum = get(&srv.http_base, "homestead-agent-linux.sha256").await.unwrap().text().await.unwrap();
    assert_eq!(sum, format!("{hash}  homestead-agent-linux\n"));
    let exe = get(&srv.http_base, "homestead-agent.exe").await.unwrap().bytes().await.unwrap();
    assert!(exe.starts_with(b"MZ"));
}

#[tokio::test(flavor = "multi_thread")]
async fn linux_machine_gets_only_reports_and_os_updates_unless_remote_commands_are_on() {
    let srv = spawn_test_server().await;
    let http = pinned_client(&srv.tls_sha256);
    let agent = connect_recording_agent(&srv, "linux-box", Some("linux"), false).await;
    let post = |path: &str, body: serde_json::Value| {
        http.post(format!("{}/api/admin/{path}", srv.https_base))
            .bearer_auth(&srv.admin_token)
            .json(&body)
            .send()
    };
    // The session is registered just after auth_ok.
    for _ in 0..100 {
        if post("machines/linux-box/profile", json!({})).await.unwrap().status().is_success() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let refused = post("machines/linux-box/exec", json!({ "script": "id" })).await.unwrap();
    assert_eq!(refused.status(), 400);
    let text = refused.text().await.unwrap();
    assert!(text.contains("sudo homestead-agent remote-commands on"), "{text}");
    let fleet: FleetJobResponse = post("fleet/exec?os=linux", json!({ "script": "id" }))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!((fleet.succeeded, fleet.failed, fleet.skipped), (0, 0, 1));
    let tls_cfg = Arc::new(build_client_tls_config(Some(&srv.tls_sha256)).unwrap());
    let shell = connect_async_tls_with_config(
        format!("{}/api/admin/machines/linux-box/shell?token={}", srv.ws_base, srv.admin_token),
        None,
        false,
        Some(Connector::Rustls(tls_cfg)),
    )
    .await;
    assert!(shell.is_err());

    assert!(post("machines/linux-box/updates", json!({})).await.unwrap().status().is_success());
    let jobs = agent.lock().unwrap();
    assert!(
        matches!(jobs[..], [JobKind::RefreshProfile, JobKind::LinuxUpdate { .. }]),
        "{jobs:?}"
    );
}

/// Ask to join, as any device on the network can: the installer page gives it the enrollment token.
async fn ask_to_join(srv: &TestServer, machine_id: &str, key: &str, hostname: &str) -> (u16, String) {
    let profile = MachineProfile {
        hostname: hostname.into(),
        network_adapters: vec![NetworkAdapterInfo {
            name: "Ethernet".into(),
            mac_address: "AA:BB:CC:DD:EE:02".into(),
            ipv4_addrs: vec!["192.168.1.202".into()],
            ipv6_addrs: vec![],
        }],
        ..Default::default()
    };
    let resp = pinned_client(&srv.tls_sha256)
        .post(format!("{}/api/enroll", srv.https_base))
        .json(&json!({
            "protocol_version": PROTOCOL_VERSION,
            "enrollment_token": srv.enroll_token,
            "machine_id": machine_id,
            "public_key_b64": key,
            "profile": profile,
        }))
        .send()
        .await
        .unwrap();
    (resp.status().as_u16(), resp.text().await.unwrap())
}

fn new_key() -> String {
    verifying_key_to_b64(&generate_ed25519_keypair().1)
}

async fn admin_get(srv: &TestServer, path: &str) -> (u16, String) {
    let resp = pinned_client(&srv.tls_sha256)
        .get(format!("{}{path}", srv.https_base))
        .bearer_auth(&srv.admin_token)
        .send()
        .await
        .unwrap();
    (resp.status().as_u16(), resp.text().await.unwrap())
}

/// The server's first answer to an agent that says hello.
async fn hello(srv: &TestServer, machine_id: &str) -> String {
    let tls_cfg = Arc::new(build_client_tls_config(Some(&srv.tls_sha256)).unwrap());
    let url = format!("{}/api/ws", srv.ws_base);
    let (mut ws, _) = connect_async_tls_with_config(url, None, false, Some(Connector::Rustls(tls_cfg)))
        .await
        .unwrap();
    let hello = json!({
        "type": "agent_hello",
        "protocol_version": PROTOCOL_VERSION,
        "machine_id": machine_id,
        "agent_version": "0.2.0",
        "hostname": "ANY-PC",
    });
    ws.send(Message::Text(hello.to_string().into())).await.unwrap();
    ws.next().await.unwrap().unwrap().into_text().unwrap().to_string()
}

#[tokio::test]
async fn a_new_machine_is_out_of_reach_until_the_owner_approves_it() {
    let srv = spawn_test_server().await;
    let seen = connect_recording_agent(&srv, "OLD-PC", None, false).await;
    let key = new_key();
    let (status, body) = ask_to_join(&srv, "new", &key, "NEW-PC").await;
    assert!(status == 200 && body.contains("\"pending\":true"), "{body}");

    // It cannot connect, and nothing the owner sends to all PCs or to its name goes to it.
    let refused = hello(&srv, "new").await;
    assert!(refused.contains("auth_error") && refused.contains("not approved"), "{refused}");
    for path in ["/api/admin/machines", "/api/admin/ssh-config", "/api/admin/health"] {
        let (status, body) = admin_get(&srv, path).await;
        assert!(status == 200 && !body.to_lowercase().contains("new-pc"), "{path}: {body}");
    }
    assert_eq!(admin_get(&srv, "/api/admin/machines/NEW-PC").await.0, 404);
    let all: FleetJobResponse = pinned_client(&srv.tls_sha256)
        .post(format!("{}/api/admin/fleet/exec?when_online=true", srv.https_base))
        .bearer_auth(&srv.admin_token)
        .json(&json!({ "script": "secret", "timeout_secs": 5 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!((all.total_targets, all.succeeded), (1, 1));
    assert_eq!(seen.lock().unwrap().len(), 1);

    // Only the owner can see or decide it, by the code that the PC shows too.
    let http = pinned_client(&srv.tls_sha256);
    let code = approval_code(&key).unwrap();
    for (method, path) in [("GET", ""), ("DELETE", ""), ("DELETE", "/x"), ("POST", "/x/approve")] {
        let path = path.replace('x', &code);
        let url = format!("{}/api/admin/pending{path}", srv.https_base);
        let resp = http.request(method.parse().unwrap(), url).bearer_auth(&srv.enroll_token).send().await.unwrap();
        assert_eq!(resp.status(), 401, "{method} {path}");
    }
    let waiting = pending(&srv).await;
    assert_eq!(waiting.len(), 1);
    assert_eq!((waiting[0].code.as_str(), waiting[0].hostname.as_str()), (code.as_str(), "NEW-PC"));
    assert_eq!(waiting[0].address, "127.0.0.1");
    assert_eq!(decide(&srv, "POST", "/0000-0000/approve").await, 404);

    // Typed by hand.
    let typed = code.to_lowercase().replace('-', "");
    assert_eq!(decide(&srv, "POST", &format!("/{typed}/approve")).await, 200);
    assert!(pending(&srv).await.is_empty());
    assert!(hello(&srv, "new").await.contains("auth_challenge"));
    assert!(admin_get(&srv, "/api/admin/ssh-config").await.1.contains("new-pc"));

    // Running the installer again needs no approval, but coming back after being removed does.
    let (_, body) = ask_to_join(&srv, "new", &key, "NEW-PC").await;
    assert!(body.contains("\"pending\":false"), "{body}");
    let url = format!("{}/api/admin/machines/new", srv.https_base);
    assert_eq!(http.delete(url).bearer_auth(&srv.admin_token).send().await.unwrap().status(), 200);
    assert!(ask_to_join(&srv, "new", &key, "NEW-PC").await.1.contains("\"pending\":true"));
    assert!(hello(&srv, "new").await.contains("not approved"));

    assert_eq!(decide(&srv, "DELETE", &format!("/{code}")).await, 200);
    assert!(pending(&srv).await.is_empty());
    assert_eq!(admin_get(&srv, "/api/admin/machines/new").await.0, 404);
}

#[tokio::test]
async fn a_device_with_the_enrollment_token_cannot_replace_or_pose_as_a_pc() {
    let srv = spawn_test_server().await;
    let join = async |machine_id: &str, key: &str, hostname: &str| ask_to_join(&srv, machine_id, key, hostname).await.0;
    let find = async |target: &str| admin_get(&srv, &format!("/api/admin/machines/{target}")).await;
    let approve = async |key: &str| {
        decide(&srv, "POST", &format!("/{}/approve", approval_code(key).unwrap())).await
    };

    // A fake that asks first with a PC's ID neither blocks the real PC nor stays behind.
    let (real_key, fake_key) = (new_key(), new_key());
    assert_eq!(join("real", &fake_key, "STUDY-PC").await, 200);
    assert_eq!(join("real", &real_key, "STUDY-PC").await, 200);
    assert_eq!(pending(&srv).await.len(), 2);
    assert_eq!(approve(&real_key).await, 200);
    assert!(pending(&srv).await.is_empty());
    assert_eq!(join("real", &fake_key, "STUDY-PC").await, 409);
    let (_, detail) = find("STUDY-PC").await;
    assert!(detail.contains(&real_key));

    // Even if the owner approves them: once two machines have a name, it reaches neither. An ID always works,
    // even when a fake uses it as its name.
    assert_eq!(join("fake", &new_key(), "study-pc").await, 200);
    assert_eq!(join("fake2", &new_key(), "real").await, 200);
    assert_eq!(find("STUDY-PC").await.0, 200);
    approve_all(&srv).await;
    let (status, error) = find("STUDY-PC").await;
    assert_eq!(status, 409, "{error}");
    let (status, detail) = find("real").await;
    assert!(status == 200 && detail.contains(&real_key), "{detail}");

    assert_eq!(join("bad\nid", &new_key(), "X-PC").await, 400);
    assert_eq!(join("esc", &new_key(), "E\u{1b}]0;x\u{7}SC").await, 200);
    assert_eq!(pending(&srv).await[0].hostname, "E ]0;x SC");
}

#[tokio::test]
async fn one_device_cannot_fill_the_waiting_list_without_end() {
    let srv = spawn_test_server().await;
    let first = new_key();
    assert_eq!(ask_to_join(&srv, "m-0", &first, "PC-0").await.0, 200);
    for i in 1..50 {
        assert_eq!(ask_to_join(&srv, &format!("m-{i}"), &new_key(), "FLOOD-PC").await.0, 200);
    }
    let (status, error) = ask_to_join(&srv, "m-50", &new_key(), "FLOOD-PC").await;
    assert!(status == 429 && error.contains("waiting for approval"), "{error}");
    // One that already waits may ask again, and keeps its place.
    assert_eq!(ask_to_join(&srv, "m-0", &first, "PC-ZERO").await.0, 200);
    let waiting = pending(&srv).await;
    assert_eq!((waiting.len(), waiting[0].hostname.as_str()), (50, "PC-ZERO"));

    assert_eq!(decide(&srv, "DELETE", "").await, 200);
    assert!(pending(&srv).await.is_empty());
    assert_eq!(ask_to_join(&srv, "m-50", &new_key(), "LATE-PC").await.0, 200);
}

/// Otherwise any device could fill the server's memory.
#[tokio::test]
async fn large_uploads_are_refused_before_they_are_read() {
    let srv = spawn_test_server().await;
    let http = pinned_client(&srv.tls_sha256);
    let endless = || reqwest::Body::wrap_stream(futures_util::stream::pending::<Result<Vec<u8>, std::io::Error>>());
    for request in [
        http.put(format!("{}/api/transfers/x", srv.https_base))
            .header("X-Transfer-Token", "wrong"),
        http.post(format!("{}/api/admin/machines/x/files/push?remote_path=x", srv.https_base))
            .bearer_auth("wrong"),
    ] {
        let resp = tokio::time::timeout(Duration::from_secs(5), request.body(endless()).send())
            .await
            .expect("the server waited for the whole body")
            .unwrap();
        assert_eq!(resp.status(), 401);
    }
}

/// The rule and the report as they really travel, with a PC that comes back after the rule changed.
#[tokio::test(flavor = "multi_thread")]
async fn a_pc_gets_the_rule_for_games_and_reports_back() {
    async fn rule_sent(ws: &mut AgentSocket) -> Option<GameRule> {
        loop {
            let frame = tokio::time::timeout(Duration::from_secs(5), ws.next()).await;
            let Message::Text(txt) = frame.expect("no rule arrived").unwrap().unwrap() else { continue };
            if let Ok(ServerMessage::GameRule { rule }) = serde_json::from_str(&txt) {
                return rule;
            }
        }
    }
    let srv = spawn_test_server().await;
    let http = pinned_client(&srv.tls_sha256);
    let games = |method: reqwest::Method, body: serde_json::Value| {
        let request = http
            .request(method, format!("{}/api/admin/machines/GAME-PC/games", srv.https_base))
            .header("Authorization", format!("Bearer {}", srv.admin_token))
            .json(&body);
        async move { request.send().await.unwrap().json::<MachineGames>().await.unwrap() }
    };

    let (key, hello) = enroll_agent(&srv, "GAME-PC", Some("windows"), false).await;
    let mut pc = sign_in(&srv, &key, &hello).await;
    assert_eq!(rule_sent(&mut pc).await, None, "a PC is told when it has no rule");
    let now = games(reqwest::Method::POST, json!({ "mode": "close", "games": ["Fortnite"] })).await;
    assert!(now.online && now.sessions.is_empty());
    assert_eq!(rule_sent(&mut pc).await, now.rule);

    let report = json!({
        "type": "games",
        "sessions": [{
            "user": "kid\u{7}",
            "locked_since": "2027-01-01T10:00:00Z",
            "games": [{ "name": "Fortnite", "since": null, "listed": true }],
        }],
        "events": [{
            "at": "2027-01-01T10:30:00Z",
            "user": "kid",
            "game": "Fortnite",
            "locked_minutes": 30,
            "outcome": "not_closed",
        }],
    });
    pc.send(Message::Text(report.to_string().into())).await.unwrap();
    let mut seen = now;
    for _ in 0..100 {
        seen = games(reqwest::Method::GET, json!({})).await;
        if !seen.events.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(seen.events.len(), 1);
    assert_eq!(seen.sessions[0].games[0].name, "Fortnite");
    assert_eq!(seen.sessions[0].user, "kid ", "no control characters");

    // The rule changes while the PC is away.
    drop(pc);
    let rule = json!({ "mode": "close", "minutes": 60, "games": ["Roblox"] });
    let now = games(reqwest::Method::POST, rule).await;
    let mut pc = sign_in(&srv, &key, &hello).await;
    assert!(now.rule.is_some());
    assert_eq!(rule_sent(&mut pc).await, now.rule);
}
