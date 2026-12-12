//! Liveness, readiness and metrics, served on every listener.
//!
//! - `GET /healthz`: 200 while the process runs.
//! - `GET /readyz`: 200 when the database answers and the process isn't shutting
//!   down, else 503, so a load balancer stops sending new traffic.
//! - `GET /metrics`: Prometheus text format (when `api.metrics` is on).

use std::fmt::Write;
use std::sync::atomic::Ordering;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;

use crate::state::State;

static STARTED: OnceLock<Instant> = OnceLock::new();

pub fn router(state: State) -> Router {
    STARTED.get_or_init(Instant::now);
    let mut r: Router<State> = Router::new().route("/healthz", get(|| async { "ok" })).route("/readyz", get(ready));
    if state.cfg.api.metrics {
        r = r.route("/metrics", get(metrics));
    }
    r.with_state(state)
}

async fn ready(axum::extract::State(state): axum::extract::State<State>) -> impl IntoResponse {
    if state.gateway.draining.load(Ordering::SeqCst) {
        return (StatusCode::SERVICE_UNAVAILABLE, "shutting down");
    }
    let ping = sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(&state.db);
    match tokio::time::timeout(Duration::from_secs(2), ping).await {
        Ok(Ok(_)) => (StatusCode::OK, "ok"),
        _ => (StatusCode::SERVICE_UNAVAILABLE, "database unavailable"),
    }
}

async fn metrics(axum::extract::State(state): axum::extract::State<State>) -> impl IntoResponse {
    let hub = &state.gateway;
    let rt = tokio::runtime::Handle::current().metrics();
    let mut out = String::with_capacity(2048);
    let mut gauge = |name: &str, help: &str, v: f64| {
        let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} gauge\n{name} {v}");
    };
    gauge("dcb_up", "1 while the process runs, 0 while it shuts down.", if hub.draining.load(Ordering::SeqCst) { 0.0 } else { 1.0 });
    gauge("dcb_uptime_seconds", "Seconds since the process started.", STARTED.get().map(|t| t.elapsed().as_secs_f64()).unwrap_or(0.0));
    gauge("dcb_gateway_connections", "Open gateway sockets.", hub.connections.load(Ordering::Relaxed) as f64);
    gauge("dcb_gateway_sessions", "Gateway sessions, attached or waiting to be resumed.", hub.sessions.len() as f64);
    gauge("dcb_member_lists_cached", "Lazy member lists held in memory.", hub.lists.len() as f64);
    gauge("dcb_db_pool_connections", "Database connections open in the pool.", state.db.size() as f64);
    gauge("dcb_db_pool_idle", "Idle database connections in the pool.", state.db.num_idle() as f64);
    gauge("dcb_db_pool_max", "Largest size of the database pool.", state.cfg.database.max_connections as f64);
    gauge("dcb_tokio_workers", "Runtime worker threads.", rt.num_workers() as f64);
    gauge("dcb_tokio_alive_tasks", "Tasks alive in the runtime.", rt.num_alive_tasks() as f64);
    gauge("dcb_tokio_global_queue_depth", "Tasks waiting in the runtime's global queue.", rt.global_queue_depth() as f64);
    if let Some((rss, fds)) = process_stats() {
        gauge("process_resident_memory_bytes", "Resident memory of the process.", rss as f64);
        gauge("process_open_fds", "Open file descriptors.", fds as f64);
    }
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], out)
}

/// Resident memory and open file descriptors, where `/proc` exists.
fn process_stats() -> Option<(u64, u64)> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
    let fds = std::fs::read_dir("/proc/self/fd").ok()?.count() as u64;
    Some((pages * 4096, fds))
}
