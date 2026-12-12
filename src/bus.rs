//! Event bus between the API (which writes) and gateway sessions (which fan out).
//!
//! - `memory`: one process. Every role runs in the same binary.
//! - `postgres`: several processes share events through Postgres LISTEN/NOTIFY,
//!   so API and gateway nodes can run side by side behind a load balancer with
//!   nothing but the database between them. Events too big for a notification
//!   go through the `bus_events` table.
//!
//! Event names starting with `__` are internal (node-to-node) and never reach clients.

use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;
use tokio::sync::{broadcast, mpsc};

/// Who should receive an event.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "k", content = "v")]
pub enum Target {
    /// Every session of one user.
    User(i64),
    /// Every session of these users.
    Users(Vec<i64>),
    /// Every member of a guild; if `channel_id` is set, only members who can view it.
    Guild { guild_id: i64, channel_id: Option<i64> },
}

impl Target {
    /// Reaches no session; used for node-to-node messages.
    pub fn nobody() -> Self {
        Target::Users(vec![])
    }
}

#[derive(Debug, Clone)]
pub struct Event {
    pub target: Target,
    /// Dispatch name, e.g. `MESSAGE_CREATE`.
    pub name: String,
    pub data: Arc<Value>,
}

impl Event {
    pub fn new(target: Target, name: &str, data: Value) -> Self {
        Self { target, name: name.to_string(), data: Arc::new(data) }
    }
    pub fn is_internal(&self) -> bool {
        self.name.starts_with("__")
    }
}

pub trait EventBus: Send + Sync {
    fn publish(&self, event: Event);
    fn subscribe(&self) -> broadcast::Receiver<Event>;
    /// This process's id on the bus.
    fn node_id(&self) -> u64;
    /// True when other processes may be publishing too.
    fn shared(&self) -> bool {
        false
    }
}

pub struct MemoryBus {
    tx: broadcast::Sender<Event>,
    node: u64,
}

impl MemoryBus {
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(16));
        Self { tx, node: rand::random() }
    }
}

impl EventBus for MemoryBus {
    fn publish(&self, event: Event) {
        // No receivers is fine (gateway role not running).
        let _ = self.tx.send(event);
    }

    fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.tx.subscribe()
    }

    fn node_id(&self) -> u64 {
        self.node
    }
}

/// What travels between nodes.
#[derive(Serialize, Deserialize)]
struct Wire {
    node: u64,
    target: Target,
    name: String,
    data: Value,
}

/// Notifications carry at most 8000 bytes; leave room for the channel name.
const NOTIFY_MAX: usize = 7800;

pub struct PgBus {
    tx: broadcast::Sender<Event>,
    out: mpsc::UnboundedSender<String>,
    node: u64,
}

impl PgBus {
    /// Starts the writer and listener tasks. Needs a running Tokio runtime.
    pub fn start(db: PgPool, channel: String, capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(16));
        let (out, rx) = mpsc::unbounded_channel();
        let node: u64 = rand::random();
        tokio::spawn(writer(db.clone(), channel.clone(), rx));
        tokio::spawn(listener(db, channel, node, tx.clone()));
        Self { tx, out, node }
    }
}

impl EventBus for PgBus {
    fn publish(&self, event: Event) {
        // Local sessions get it at once; other nodes through Postgres.
        let wire = Wire { node: self.node, target: event.target.clone(), name: event.name.clone(), data: (*event.data).clone() };
        let _ = self.tx.send(event);
        match serde_json::to_string(&wire) {
            Ok(s) => {
                let _ = self.out.send(s);
            }
            Err(e) => tracing::warn!("bus: can't encode {}: {e}", wire.name),
        }
    }

    fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.tx.subscribe()
    }

    fn node_id(&self) -> u64 {
        self.node
    }

    fn shared(&self) -> bool {
        true
    }
}

/// Sends events in publish order, one at a time.
async fn writer(db: PgPool, channel: String, mut rx: mpsc::UnboundedReceiver<String>) {
    let mut last_sweep = tokio::time::Instant::now();
    while let Some(payload) = rx.recv().await {
        for attempt in 0..3 {
            let r = if payload.len() <= NOTIFY_MAX {
                sqlx::query("SELECT pg_notify($1, $2)").bind(&channel).bind(&payload).execute(&db).await.map(|_| ())
            } else {
                async {
                    let id: i64 = sqlx::query_scalar("INSERT INTO bus_events (payload) VALUES ($1::jsonb) RETURNING id").bind(&payload).fetch_one(&db).await?;
                    sqlx::query("SELECT pg_notify($1, $2)").bind(&channel).bind(format!("@{id}")).execute(&db).await.map(|_| ())
                }
                .await
            };
            match r {
                Ok(()) => break,
                Err(e) if attempt == 2 => tracing::error!("bus: dropping an event after 3 tries: {e}"),
                Err(e) => {
                    tracing::warn!("bus: publish failed, retrying: {e}");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
        if last_sweep.elapsed() > Duration::from_secs(60) {
            last_sweep = tokio::time::Instant::now();
            let _ = sqlx::query("DELETE FROM bus_events WHERE created_at < now() - interval '10 minutes'").execute(&db).await;
        }
    }
}

async fn listener(db: PgPool, channel: String, node: u64, tx: broadcast::Sender<Event>) {
    loop {
        let mut l = match sqlx::postgres::PgListener::connect_with(&db).await {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!("bus: can't connect the listener: {e}");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        if let Err(e) = l.listen(&channel).await {
            tracing::warn!("bus: LISTEN failed: {e}");
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        }
        loop {
            match l.try_recv().await {
                Ok(Some(n)) => {
                    let raw = n.payload();
                    let body = match raw.strip_prefix('@').and_then(|id| id.parse::<i64>().ok()) {
                        Some(id) => match sqlx::query_scalar::<_, String>("SELECT payload::text FROM bus_events WHERE id = $1").bind(id).fetch_optional(&db).await {
                            Ok(Some(p)) => p,
                            _ => continue,
                        },
                        None => raw.to_string(),
                    };
                    let Ok(w) = serde_json::from_str::<Wire>(&body) else { continue };
                    if w.node != node {
                        let _ = tx.send(Event { target: w.target, name: w.name, data: Arc::new(w.data) });
                    }
                }
                Ok(None) => tracing::warn!("bus: listener reconnected; events from other nodes may have been missed"),
                Err(e) => {
                    tracing::warn!("bus: listener failed: {e}");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    break;
                }
            }
        }
    }
}

pub fn from_config(cfg: &crate::config::BusConfig, db: &PgPool) -> anyhow::Result<Arc<dyn EventBus>> {
    match cfg.kind.as_str() {
        "memory" => Ok(Arc::new(MemoryBus::new(cfg.capacity))),
        "postgres" => Ok(Arc::new(PgBus::start(db.clone(), cfg.channel.clone(), cfg.capacity))),
        other => anyhow::bail!("bus.kind {other:?} is not supported; use \"memory\" or \"postgres\""),
    }
}
