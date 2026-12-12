//! In-process presence tracking. One node keeps it in memory; a shared store
//! (Redis or similar) can replace it behind the same API for multi-node setups.

use dashmap::DashMap;
use serde_json::{json, Value};

#[derive(Debug, Clone)]
pub struct Presence {
    pub status: String,
    pub activities: Value,
    pub sessions: u32,
}

#[derive(Default)]
pub struct Presences {
    map: DashMap<i64, Presence>,
}

/// Status others see: invisible shows as offline.
pub fn visible_status(s: &str) -> &str {
    match s {
        "online" | "idle" | "dnd" => s,
        _ => "offline",
    }
}

impl Presences {
    /// Registers a session. Returns true if the user's visible presence changed.
    pub fn connect(&self, user_id: i64, status: &str, activities: Value) -> bool {
        let mut e = self.map.entry(user_id).or_insert(Presence { status: "offline".into(), activities: json!([]), sessions: 0 });
        let before = visible_status(&e.status).to_string();
        e.sessions += 1;
        e.status = status.to_string();
        e.activities = activities;
        before != visible_status(&e.status) || before != "offline"
    }

    /// Removes a session. Returns true when the user went offline.
    pub fn disconnect(&self, user_id: i64) -> bool {
        let mut gone = false;
        let mut was_visible = false;
        if let Some(mut e) = self.map.get_mut(&user_id) {
            e.sessions = e.sessions.saturating_sub(1);
            if e.sessions == 0 {
                gone = true;
                was_visible = visible_status(&e.status) != "offline";
            }
        }
        if gone {
            self.map.remove(&user_id);
        }
        was_visible
    }

    pub fn update(&self, user_id: i64, status: &str, activities: Value) {
        if let Some(mut e) = self.map.get_mut(&user_id) {
            e.status = status.to_string();
            e.activities = activities;
        }
    }

    pub fn status(&self, user_id: i64) -> String {
        self.map.get(&user_id).map(|p| visible_status(&p.status).to_string()).unwrap_or_else(|| "offline".into())
    }

    pub fn raw_status(&self, user_id: i64) -> Option<String> {
        self.map.get(&user_id).map(|p| p.status.clone())
    }

    /// Presence object as other users see it.
    pub fn json(&self, user_id: i64, guild_id: Option<i64>) -> Value {
        let (status, activities) = match self.map.get(&user_id) {
            Some(p) if visible_status(&p.status) != "offline" => (visible_status(&p.status).to_string(), p.activities.clone()),
            _ => ("offline".to_string(), json!([])),
        };
        let client_status = if status == "offline" { json!({}) } else { json!({ "desktop": status }) };
        let mut v = json!({
            "user": {"id": user_id.to_string()},
            "status": status,
            "activities": activities,
            "client_status": client_status,
            "broadcast": null,
        });
        if let Some(g) = guild_id {
            v["guild_id"] = json!(g.to_string());
        }
        v
    }

    pub fn is_online(&self, user_id: i64) -> bool {
        self.status(user_id) != "offline"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sessions_are_counted() {
        let p = Presences::default();
        assert!(p.connect(1, "online", json!([])));
        p.connect(1, "online", json!([]));
        assert!(!p.disconnect(1));
        assert!(p.is_online(1));
        assert!(p.disconnect(1));
        assert!(!p.is_online(1));
    }

    #[test]
    fn invisible_looks_offline() {
        let p = Presences::default();
        p.connect(2, "invisible", json!([]));
        assert_eq!(p.status(2), "offline");
        assert_eq!(p.json(2, None)["status"], "offline");
        assert_eq!(p.raw_status(2).as_deref(), Some("invisible"));
    }
}
