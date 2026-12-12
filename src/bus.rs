//! Event bus between the API (which writes) and gateway sessions (which fan out).
//!
//! The in-memory bus serves a single process. A NATS-backed bus with the same
//! trait comes with the scaling stage.

use serde_json::Value;
use std::sync::Arc;
use tokio::sync::broadcast;

/// Who should receive an event.
#[derive(Debug, Clone)]
pub enum Target {
    /// Every session of one user.
    User(i64),
    /// Every session of these users.
    Users(Vec<i64>),
    /// Every member of a guild; if `channel_id` is set, only members who can view it.
    Guild { guild_id: i64, channel_id: Option<i64> },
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
}

pub trait EventBus: Send + Sync {
    fn publish(&self, event: Event);
    fn subscribe(&self) -> broadcast::Receiver<Event>;
}

pub struct MemoryBus {
    tx: broadcast::Sender<Event>,
}

impl MemoryBus {
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(16));
        Self { tx }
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
}

pub fn from_config(cfg: &crate::config::BusConfig) -> anyhow::Result<Arc<dyn EventBus>> {
    match cfg.kind.as_str() {
        "memory" => Ok(Arc::new(MemoryBus::new(cfg.capacity))),
        other => anyhow::bail!("bus.kind {other:?} is not available yet; use \"memory\""),
    }
}
