pub mod addresses;
pub mod alerts;
pub mod auto_update;
pub mod db;
pub mod games;
pub mod health;
mod health_accept;
pub mod http;
pub mod mail;
pub mod pending;
pub mod queue;
pub mod releases;
pub mod sqlite;
pub mod ssh_config;
pub mod state;
#[cfg(test)]
mod test_support;
pub mod wol;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use axum::Router;
use axum::extract::ConnectInfo;
use homestead_common::os::Feature;
use homestead_common::protocol::{JobKind, ServerMessage};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ConnBuilder;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::Service;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

use crate::state::AppState;

/// Serve an Axum router over TLS (supporting HTTP/1.1 + WebSocket upgrades).
pub async fn serve_tls(
    listener: TcpListener,
    tls_config: Arc<rustls::ServerConfig>,
    app: Router,
) -> Result<()> {
    let acceptor = TlsAcceptor::from(tls_config);
    let local_addr: SocketAddr = listener.local_addr()?;
    info!(%local_addr, "Homestead TLS server listening");

    loop {
        let (tcp_stream, peer_addr) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) => {
                error!(error = %e, "TCP accept error");
                continue;
            }
        };

        let acceptor = acceptor.clone();
        let tower_service = app.clone();

        tokio::spawn(async move {
            let tls_stream = match acceptor.accept(tcp_stream).await {
                Ok(s) => s,
                Err(e) => {
                    debug!(%peer_addr, error = %e, "TLS handshake failed");
                    return;
                }
            };

            let io = TokioIo::new(tls_stream);
            let hyper_service = hyper::service::service_fn(move |mut request: hyper::Request<hyper::body::Incoming>| {
                request.extensions_mut().insert(ConnectInfo(peer_addr));
                let mut svc = tower_service.clone();
                async move { svc.call(request).await }
            });

            let builder = ConnBuilder::new(TokioExecutor::new());
            if let Err(e) = builder.serve_connection_with_upgrades(io, hyper_service).await {
                debug!(%peer_addr, error = %e, "HTTPS connection ended");
            }
        });
    }
}

/// Serve an Axum router over plain HTTP (optional LAN bootstrap download endpoint).
pub async fn serve_http(listener: TcpListener, app: Router) -> Result<()> {
    let local_addr = listener.local_addr()?;
    info!(%local_addr, "Homestead LAN HTTP bootstrap listener active");
    axum::serve(listener, app).await?;
    Ok(())
}

/// Spawn background scheduled profile polling task if `state.profile_poll_secs > 0`.
pub fn spawn_profile_poller(state: AppState) -> Option<tokio::task::JoinHandle<()>> {
    if state.profile_poll_secs == 0 {
        info!("scheduled profile polling disabled (profile_poll_secs=0)");
        return None;
    }
    let period = Duration::from_secs(state.profile_poll_secs.max(1));
    info!(
        interval_secs = period.as_secs(),
        "starting background scheduled profile poller"
    );
    Some(tokio::spawn(async move {
        let mut interval = tokio::time::interval(period);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Skip immediate t=0 tick (agents send initial profile upon connect)
        interval.tick().await;
        loop {
            interval.tick().await;
            let machines = match state.db.list_machines() {
                Ok(m) => m,
                Err(e) => {
                    warn!(error = %e, "scheduled profile poll could not list machines");
                    continue;
                }
            };
            let online_ids: Vec<String> = machines
                .into_iter()
                .map(|m| m.summary)
                .filter(|m| m.os.supports(Feature::Profile) && state.live.is_online(&m.machine_id))
                .map(|m| m.machine_id)
                .collect();
            if online_ids.is_empty() {
                continue;
            }
            debug!(count = online_ids.len(), "dispatching scheduled profile poll");
            for machine_id in online_ids {
                let job_id = Uuid::new_v4().to_string();
                let _ = state.live.send_to_agent(
                    &machine_id,
                    ServerMessage::JobDispatch {
                        job_id,
                        job: JobKind::RefreshProfile,
                    },
                );
            }
        }
    }))
}
