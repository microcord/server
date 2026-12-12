//! Gateway nodes keeping each other's presences in sync over a shared event bus.
//!
//! Each node announces its own sessions' presence changes (`__PRESENCE`), says it
//! is alive every few seconds (`__ALIVE`), and answers a newcomer's `__HELLO` with
//! a snapshot of its presences (`__SNAPSHOT`). When a node goes quiet, its users
//! are dropped, and the live node with the lowest id tells their friends and
//! guilds that they went offline.

use std::sync::atomic::Ordering;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::sync::broadcast::error::RecvError;

use crate::bus::{Event, Target};
use crate::state::State;

const ALIVE_EVERY: Duration = Duration::from_secs(5);
const NODE_TIMEOUT: Duration = Duration::from_secs(20);
const SNAPSHOT_CHUNK: usize = 500;
/// How long a resume waits for another node to hand over the session.
const RESUME_WAIT: Duration = Duration::from_secs(2);

/// Asks the other nodes for a session this node doesn't hold. The node that
/// holds it closes its copy and answers with the events the client missed.
pub async fn fetch_session(state: &State, session_id: &str, user_id: i64, seq: u64) -> Option<Value> {
    let req = format!("{:032x}", rand::random::<u128>());
    let (tx, rx) = tokio::sync::oneshot::channel();
    state.gateway.resume_waits.insert(req.clone(), tx);
    internal(state, "__RESUME_ASK", json!({"req": req, "session_id": session_id, "user_id": user_id.to_string(), "seq": seq}));
    let answer = tokio::time::timeout(RESUME_WAIT, rx).await;
    state.gateway.resume_waits.remove(&req);
    match answer {
        Ok(Ok(v)) if v["ok"] == json!(true) => Some(v["state"].clone()),
        _ => None,
    }
}

fn internal(state: &State, name: &str, mut data: Value) {
    data["node"] = json!(state.bus.node_id().to_string());
    state.bus.publish(Event::new(Target::nobody(), name, data));
}

fn node_of(v: &Value) -> Option<u64> {
    v.get("node")?.as_str()?.parse().ok()
}

/// Tells other nodes what this node knows of a user's presence now.
pub fn publish_presence(state: &State, user_id: i64) {
    if !state.bus.shared() {
        return;
    }
    let p = state.gateway.presences.local(user_id).map(|(s, a)| json!({"status": s, "activities": a}));
    internal(state, "__PRESENCE", json!({"user_id": user_id.to_string(), "p": p}));
}

fn parse_presence(v: &Value) -> Option<(String, Value)> {
    let p = v.as_object()?;
    Some((p.get("status")?.as_str()?.to_string(), p.get("activities").cloned().unwrap_or(json!([]))))
}

/// Starts the sync task once per process; does nothing on a single-process bus.
pub fn start(state: State) {
    if !state.bus.shared() || state.gateway.cluster_started.swap(true, Ordering::SeqCst) {
        return;
    }
    tokio::spawn(run(state));
}

async fn run(state: State) {
    let me = state.bus.node_id();
    let mut rx = state.bus.subscribe();
    internal(&state, "__HELLO", json!({}));
    let mut tick = tokio::time::interval(ALIVE_EVERY);
    loop {
        tokio::select! {
            _ = tick.tick() => {
                internal(&state, "__ALIVE", json!({}));
                let offline = state.gateway.presences.expire_nodes(NODE_TIMEOUT);
                let lowest = state.gateway.presences.live_nodes().into_iter().all(|n| n > me);
                if !offline.is_empty() && lowest {
                    for u in offline {
                        announce_offline(&state, u).await;
                    }
                }
            }
            ev = rx.recv() => {
                let ev = match ev {
                    Ok(ev) => ev,
                    Err(RecvError::Lagged(n)) => {
                        tracing::warn!("cluster: missed {n} bus events");
                        continue;
                    }
                    Err(RecvError::Closed) => return,
                };
                if !ev.is_internal() {
                    continue;
                }
                let Some(node) = node_of(&ev.data) else { continue };
                if node == me {
                    continue;
                }
                let p = &state.gateway.presences;
                match ev.name.as_str() {
                    "__PRESENCE" => {
                        if let Some(uid) = ev.data["user_id"].as_str().and_then(|s| s.parse().ok()) {
                            p.apply_remote(node, uid, parse_presence(&ev.data["p"]));
                        }
                    }
                    "__ALIVE" => p.node_seen(node),
                    "__HELLO" => {
                        p.node_seen(node);
                        let all = p.local_all();
                        for chunk in all.chunks(SNAPSHOT_CHUNK) {
                            let users: Vec<Value> = chunk.iter().map(|(u, s, a)| json!([u.to_string(), s, a])).collect();
                            internal(&state, "__SNAPSHOT", json!({"users": users}));
                        }
                    }
                    "__SNAPSHOT" => {
                        for u in ev.data["users"].as_array().into_iter().flatten() {
                            if let (Some(uid), Some(s)) = (u[0].as_str().and_then(|s| s.parse().ok()), u[1].as_str()) {
                                p.apply_remote(node, uid, Some((s.to_string(), u[2].clone())));
                            }
                        }
                    }
                    "__RESUME_ASK" => {
                        let sid = ev.data["session_id"].as_str().unwrap_or_default();
                        let Some(sess) = state.gateway.sessions.get(sid).map(|s| s.clone()) else { continue };
                        let uid: Option<i64> = ev.data["user_id"].as_str().and_then(|s| s.parse().ok());
                        let seq = ev.data["seq"].as_u64().unwrap_or(0);
                        let st = if uid == Some(sess.user_id) { super::hand_off(&state, &sess, seq).await } else { None };
                        internal(&state, "__RESUME_STATE", json!({"req": ev.data["req"], "to": node.to_string(), "ok": st.is_some(), "state": st}));
                    }
                    "__RESUME_STATE" => {
                        if ev.data["to"].as_str() == Some(me.to_string().as_str()) {
                            if let Some((_, tx)) = ev.data["req"].as_str().and_then(|r| state.gateway.resume_waits.remove(r)) {
                                let _ = tx.send((*ev.data).clone());
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

/// Sends PRESENCE_UPDATE (offline) for a user whose node vanished.
async fn announce_offline(state: &State, user_id: i64) {
    let p = &state.gateway.presences;
    let guilds = crate::db::guild_ids_for_user(&state.db, user_id).await.unwrap_or_default();
    for g in guilds {
        state.dispatch(Target::Guild { guild_id: g, channel_id: None }, "PRESENCE_UPDATE", p.json(user_id, Some(g)));
    }
    let friends: Vec<i64> = sqlx::query_scalar("SELECT target_id FROM relationships WHERE user_id = $1 AND type = 1")
        .bind(user_id)
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();
    if !friends.is_empty() {
        state.dispatch(Target::Users(friends), "PRESENCE_UPDATE", p.json(user_id, None));
    }
}
