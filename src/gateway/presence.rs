//! Presence tracking. Each gateway node keeps its own sessions' presences and a
//! copy of every other node's, which nodes send each other over the event bus
//! (see `gateway::cluster`). A user's presence is the best of all nodes.

use std::collections::HashMap;
use std::time::Instant;

use dashmap::DashMap;
use serde_json::{json, Value};

#[derive(Debug, Clone)]
pub struct Presence {
    pub status: String,
    pub activities: Value,
    pub sessions: u32,
    /// Open sessions per platform, in the order of `PLATFORMS`.
    pub platforms: [u32; 4],
}

/// The keys of Discord's `client_status`.
pub const PLATFORMS: [&str; 4] = ["desktop", "mobile", "web", "embedded"];

/// The `client_status` key for a session's `client_info`.
pub fn platform_of(client_info: &Value) -> usize {
    let c = client_info.get("client").and_then(|v| v.as_str()).unwrap_or("desktop");
    PLATFORMS.iter().position(|p| *p == c).unwrap_or(0)
}

#[derive(Default)]
pub struct Presences {
    map: DashMap<i64, Presence>,
    /// Other nodes' sessions: user -> node -> (status, activities).
    remote: DashMap<i64, HashMap<u64, (String, Value)>>,
    /// When each other node was last heard from.
    nodes: DashMap<u64, Instant>,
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
        self.connect_on(user_id, status, activities, 0)
    }

    /// Registers a session on a platform (an index into `PLATFORMS`).
    pub fn connect_on(&self, user_id: i64, status: &str, activities: Value, platform: usize) -> bool {
        let before = self.effective(user_id).0;
        {
            let mut e = self.map.entry(user_id).or_insert(Presence { status: "offline".into(), activities: json!([]), sessions: 0, platforms: [0; 4] });
            e.sessions += 1;
            e.platforms[platform.min(3)] += 1;
            e.status = status.to_string();
            e.activities = activities;
        }
        before != self.effective(user_id).0 || before != "offline"
    }

    /// Removes a session. Returns true when what others see changed.
    pub fn disconnect(&self, user_id: i64) -> bool {
        self.disconnect_on(user_id, 0)
    }

    /// Removes a session that was registered with `connect_on`.
    pub fn disconnect_on(&self, user_id: i64, platform: usize) -> bool {
        let before = self.effective(user_id).0;
        let mut gone = false;
        if let Some(mut e) = self.map.get_mut(&user_id) {
            e.sessions = e.sessions.saturating_sub(1);
            let i = platform.min(3);
            e.platforms[i] = e.platforms[i].saturating_sub(1);
            gone = e.sessions == 0;
        }
        if gone {
            self.map.remove(&user_id);
        }
        // Another node's session may still show them online.
        before != self.effective(user_id).0
    }

    /// The status and activities others see, across nodes.
    fn effective(&self, user_id: i64) -> (String, Value) {
        if let Some(p) = self.map.get(&user_id) {
            if visible_status(&p.status) != "offline" {
                return (visible_status(&p.status).to_string(), p.activities.clone());
            }
        }
        if let Some(r) = self.remote.get(&user_id) {
            // Deterministic pick: the lowest node id that shows the user online.
            let mut best: Option<(&u64, &(String, Value))> = None;
            for e in r.iter().filter(|(_, (s, _))| visible_status(s) != "offline") {
                if best.is_none_or(|b| e.0 < b.0) {
                    best = Some(e);
                }
            }
            if let Some((_, (s, a))) = best {
                return (visible_status(s).to_string(), a.clone());
            }
        }
        ("offline".into(), json!([]))
    }

    /// This node's own entry for a user, to send to other nodes.
    pub fn local(&self, user_id: i64) -> Option<(String, Value)> {
        self.map.get(&user_id).map(|p| (p.status.clone(), p.activities.clone()))
    }

    /// Every user with a session on this node.
    pub fn local_all(&self) -> Vec<(i64, String, Value)> {
        self.map.iter().map(|e| (*e.key(), e.status.clone(), e.activities.clone())).collect()
    }

    /// Records another node's entry for a user (None: no sessions there any more).
    pub fn apply_remote(&self, node: u64, user_id: i64, p: Option<(String, Value)>) {
        self.nodes.insert(node, Instant::now());
        match p {
            Some(p) => {
                self.remote.entry(user_id).or_default().insert(node, p);
            }
            None => {
                let empty = match self.remote.get_mut(&user_id) {
                    Some(mut m) => {
                        m.remove(&node);
                        m.is_empty()
                    }
                    None => false,
                };
                if empty {
                    self.remote.remove_if(&user_id, |_, m| m.is_empty());
                }
            }
        }
    }

    pub fn node_seen(&self, node: u64) {
        self.nodes.insert(node, Instant::now());
    }

    pub fn live_nodes(&self) -> Vec<u64> {
        self.nodes.iter().map(|e| *e.key()).collect()
    }

    /// Forgets nodes not heard from within `timeout`. Returns the users who were
    /// online only through them and are now offline.
    pub fn expire_nodes(&self, timeout: std::time::Duration) -> Vec<i64> {
        let dead: Vec<u64> = self.nodes.iter().filter(|e| e.value().elapsed() > timeout).map(|e| *e.key()).collect();
        if dead.is_empty() {
            return vec![];
        }
        for n in &dead {
            self.nodes.remove(n);
        }
        let mut went_offline = vec![];
        let users: Vec<i64> = self.remote.iter().map(|e| *e.key()).collect();
        for u in users {
            let was = self.is_online(u);
            if let Some(mut m) = self.remote.get_mut(&u) {
                m.retain(|n, _| !dead.contains(n));
            }
            self.remote.remove_if(&u, |_, m| m.is_empty());
            if was && !self.is_online(u) {
                went_offline.push(u);
            }
        }
        went_offline
    }

    pub fn update(&self, user_id: i64, status: &str, activities: Value) {
        if let Some(mut e) = self.map.get_mut(&user_id) {
            e.status = status.to_string();
            e.activities = activities;
        }
    }

    pub fn status(&self, user_id: i64) -> String {
        self.effective(user_id).0
    }

    pub fn raw_status(&self, user_id: i64) -> Option<String> {
        self.map.get(&user_id).map(|p| p.status.clone())
    }

    /// Presence object as other users see it.
    pub fn json(&self, user_id: i64, guild_id: Option<i64>) -> Value {
        let (status, activities) = self.effective(user_id);
        let client_status = if status == "offline" {
            json!({})
        } else {
            // Each platform the user has a session on here; a user seen only
            // through another node shows as desktop.
            let mut m = serde_json::Map::new();
            if let Some(p) = self.map.get(&user_id).filter(|p| visible_status(&p.status) != "offline") {
                for (i, n) in p.platforms.iter().enumerate() {
                    if *n > 0 {
                        m.insert(PLATFORMS[i].to_string(), json!(status));
                    }
                }
            }
            if m.is_empty() {
                m.insert("desktop".to_string(), json!(status));
            }
            Value::Object(m)
        };
        let mut v = json!({
            "user": {"id": user_id.to_string()},
            "status": status,
            "activities": activities,
            "client_status": client_status,
            "broadcast": null,
            // The web client keeps the newest of a user's presences by this and stops
            // with "reading 'status'" at READY_SUPPLEMENTAL when it is missing.
            "processed_at_timestamp": chrono::Utc::now().timestamp_millis(),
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
    fn client_status_follows_platforms() {
        let p = Presences::default();
        p.connect_on(9, "online", json!([]), 1);
        assert_eq!(p.json(9, None)["client_status"], json!({"mobile": "online"}));
        p.connect_on(9, "online", json!([]), 0);
        assert_eq!(p.json(9, None)["client_status"], json!({"desktop": "online", "mobile": "online"}));
        p.disconnect_on(9, 1);
        assert_eq!(p.json(9, None)["client_status"], json!({"desktop": "online"}));
        assert_eq!(platform_of(&json!({"client": "mobile"})), 1);
        assert_eq!(platform_of(&json!({})), 0);
    }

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
    fn other_nodes_count() {
        let p = Presences::default();
        p.apply_remote(7, 3, Some(("idle".into(), json!([]))));
        assert_eq!(p.status(3), "idle");
        // A local session closing doesn't take them offline while node 7 has one.
        p.connect(3, "online", json!([]));
        assert_eq!(p.status(3), "online");
        assert!(p.disconnect(3), "online -> idle is a change");
        assert_eq!(p.status(3), "idle");
        // Node 7 goes quiet.
        assert_eq!(p.expire_nodes(std::time::Duration::ZERO), vec![3]);
        assert!(!p.is_online(3));
        p.apply_remote(8, 4, Some(("dnd".into(), json!([]))));
        p.apply_remote(8, 4, None);
        assert!(!p.is_online(4));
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
