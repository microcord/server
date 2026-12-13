//! Builds READY and READY_SUPPLEMENTAL for a user session.

use std::collections::HashSet;

use serde_json::{json, Map, Value};

use crate::error::ApiResult;
use crate::models::UserRow;
use crate::state::State;
use crate::views::{gateway_guild, GuildView};

/// Gateway capabilities the server understands.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Caps(pub u64);

impl Caps {
    pub const LAZY_USER_NOTES: u64 = 1 << 0;
    pub const VERSIONED_READ_STATES: u64 = 1 << 2;
    pub const VERSIONED_USER_GUILD_SETTINGS: u64 = 1 << 3;
    pub const DEDUPE_USER_OBJECTS: u64 = 1 << 4;
    pub const PRIORITIZED_READY_PAYLOAD: u64 = 1 << 5;
    pub const USER_SETTINGS_PROTO: u64 = 1 << 9;
    pub const CLIENT_STATE_V2: u64 = 1 << 10;
    pub const AUTO_CALL_CONNECT: u64 = 1 << 12;
    pub const DEBOUNCE_MESSAGE_REACTIONS: u64 = 1 << 13;
    pub const AUTO_LOBBY_CONNECT: u64 = 1 << 16;

    pub fn has(&self, f: u64) -> bool {
        self.0 & f == f
    }
    pub fn dedupe(&self) -> bool {
        self.has(Self::DEDUPE_USER_OBJECTS)
    }
    /// PRIORITIZED_READY_PAYLOAD is ignored without DEDUPE_USER_OBJECTS.
    pub fn prioritized(&self) -> bool {
        self.dedupe() && self.has(Self::PRIORITIZED_READY_PAYLOAD)
    }
    pub fn guild_view(&self) -> GuildView {
        GuildView { client_state_v2: self.has(Self::CLIENT_STATE_V2), dedupe_users: self.dedupe() }
    }
}

pub struct ReadyOut {
    pub ready: Value,
    pub supplemental: Option<Value>,
    pub guild_ids: HashSet<i64>,
    pub friend_ids: Vec<i64>,
}

fn versioned(caps: Caps, flag: u64, entries: Vec<Value>) -> Value {
    if caps.has(flag) {
        json!({"version": 0, "partial": false, "entries": entries})
    } else {
        Value::Array(entries)
    }
}

/// Removes an embedded user object, leaving its id in `id_field`, and records the user.
fn dehydrate(obj: &mut Value, user_field: &str, id_field: &str, users: &mut Map<String, Value>) {
    if let Some(o) = obj.as_object_mut() {
        if let Some(u) = o.remove(user_field) {
            if let Some(id) = u.get("id").and_then(|v| v.as_str()) {
                o.insert(id_field.into(), json!(id));
                users.insert(id.to_string(), u);
            }
        }
    }
}

pub async fn build(state: &State, me: &UserRow, session_id: &str, caps: Caps, client_info: Value, status: &str) -> ApiResult<ReadyOut> {
    let cfg = &state.cfg;
    let db = &state.db;
    let view = caps.guild_view();
    let mut users: Map<String, Value> = Map::new();

    let guild_rows = crate::db::guilds_for_user(db, me.id).await?;
    let mut guilds = Vec::with_capacity(guild_rows.len());
    let mut merged_members = Vec::with_capacity(guild_rows.len());
    let mut guild_presences = Vec::with_capacity(guild_rows.len());
    let mut guild_ids = HashSet::new();
    for g in &guild_rows {
        let (mut gv, members, _) = gateway_guild(state, g, me.id, view).await?;
        guild_ids.insert(g.id);
        // Online members' presences (small guilds only, like Discord's initial presences).
        let mut pres = vec![];
        if crate::db::member_count(db, g.id).await? <= 250 {
            for uid in crate::db::member_ids(db, g.id).await? {
                if uid != me.id && state.gateway.presences.is_online(uid) {
                    pres.push(state.gateway.presences.json(uid, None));
                }
            }
        }
        if caps.dedupe() {
            merged_members.push(Value::Array(members));
            guild_presences.push(Value::Array(pres));
            if let Some(o) = gv.as_object_mut() {
                o.remove("presences");
            }
        } else {
            gv["presences"] = Value::Array(pres);
        }
        guilds.push(gv);
    }

    // Private channels.
    let mut private_channels = crate::api::users::private_channels_json(state, me.id).await?;
    if caps.dedupe() {
        for ch in private_channels.iter_mut() {
            if let Some(o) = ch.as_object_mut() {
                if let Some(Value::Array(rs)) = o.remove("recipients") {
                    let ids: Vec<Value> = rs
                        .into_iter()
                        .filter_map(|u| {
                            let id = u.get("id")?.as_str()?.to_string();
                            users.insert(id.clone(), u);
                            Some(json!(id))
                        })
                        .collect();
                    o.insert("recipient_ids".into(), Value::Array(ids));
                }
            }
        }
    }

    // Relationships.
    let mut relationships = crate::api::misc::relationships_json(state, me.id).await?;
    let friend_ids: Vec<i64> = relationships
        .iter()
        .filter(|r| r["type"] == 1)
        .filter_map(|r| r["id"].as_str()?.parse().ok())
        .collect();
    if caps.dedupe() {
        for r in relationships.iter_mut() {
            dehydrate(r, "user", "user_id", &mut users);
        }
    }
    let friend_presences: Vec<Value> = friend_ids
        .iter()
        .filter(|f| state.gateway.presences.is_online(**f))
        .map(|f| state.gateway.presences.json(*f, None))
        .collect();

    let ugs = crate::api::notification_settings::ready_entries(state, me.id).await?;

    // Read states.
    let rs = crate::db::read_states(db, me.id).await?;
    let read_entries: Vec<Value> = rs
        .iter()
        .map(|(cid, last, mentions, pin)| {
            json!({
                "id": cid.to_string(),
                "last_message_id": last.to_string(),
                "mention_count": mentions,
                "last_pin_timestamp": crate::models::opt_ts(pin),
                "flags": 0,
                "last_viewed": null,
            })
        })
        .collect();
    let mut read_entries = read_entries;
    read_entries.extend(crate::api::read_states::ready_entries(state, me.id).await?);

    let premium = cfg.features.premium_type;
    let mut ready = json!({
        "_trace": [format!("[\"{}\",{{\"micros\":0}}]", cfg.instance.name)],
        "v": 9,
        "user": me.private_json(premium),
        "user_guild_settings": versioned(caps, Caps::VERSIONED_USER_GUILD_SETTINGS, ugs),
        "read_state": versioned(caps, Caps::VERSIONED_READ_STATES, read_entries),
        "guilds": guilds,
        "guild_join_requests": crate::api::join_requests::for_ready(state, me.id).await.unwrap_or_default(),
        "application": if me.bot { crate::api::applications::ready_application(state, me.id).await.unwrap_or(Value::Null) } else { Value::Null },
        "relationships": relationships,
        "game_relationships": [],
        "friend_suggestion_count": 0,
        "private_channels": private_channels,
        "connected_accounts": [],
        "session_id": session_id,
        "session_type": "normal",
        "sessions": [{
            "session_id": session_id,
            "client_info": client_info,
            "status": status,
            "activities": [],
            "hidden_activities": [],
            "active": true,
        }],
        "static_client_session_id": session_id,
        "auth_session_id_hash": "",
        "analytics_token": "",
        // The web client reads auth.authenticator_types to tell whether TOTP is on.
        "auth": {"authenticator_types": me.authenticator_types},
        "country_code": cfg.instance.country_code,
        "geo_ordered_rtc_regions": ["local"],
        "consents": {"personalization": {"consented": false}},
        "tutorial": null,
        "resume_gateway_url": cfg.gateway.public_url,
        "api_code_version": 0,
        "experiments": [],
        "guild_experiments": [],
        "explicit_content_scan_version": 0,
        "notification_settings": crate::api::account::notification_settings(state, me.id).await?,
        "linked_users": [],
        "pending_payments": [],
        "broadcaster_user_ids": [],
        "ad_personalization_toggles_disabled": false,
        "regional_feature_config": {},
    });
    if caps.has(Caps::AUTO_LOBBY_CONNECT) {
        ready["lobbies"] = json!(crate::api::lobbies::for_user(state, me.id).await?);
    }
    if !caps.has(Caps::LAZY_USER_NOTES) {
        ready["notes"] = crate::api::misc::notes_map(state, me.id).await?;
    }
    if caps.has(Caps::USER_SETTINGS_PROTO) {
        ready["user_settings_proto"] = json!(crate::api::users::settings_proto(state, me.id, 1).await?);
    } else {
        ready["user_settings"] = crate::api::users::settings_json(state, me).await?;
    }

    let supplemental;
    if caps.dedupe() {
        // Clients resolve every user_id in merged_members (the session's own member
        // in each guild included) against this list alone, and reset the socket when
        // one is missing, so the session's own user is always in it.
        users.insert(me.id.to_string(), me.private_json(premium));
        ready["users"] = Value::Array(users.into_values().collect());
        let merged_presences = json!({"guilds": guild_presences, "friends": friend_presences});
        if caps.prioritized() {
            let mut supp_guilds: Vec<Value> = Vec::with_capacity(guild_rows.len());
            for g in &guild_rows {
                let vs = crate::api::voice::guild_states_json(state, g.id).await?;
                supp_guilds.push(json!({"id": g.id.to_string(), "voice_states": vs, "embedded_activities": [], "activity_instances": []}));
            }
            ready["merged_members"] = Value::Array(merged_members.clone());
            supplemental = Some(json!({
                "guilds": supp_guilds,
                "merged_members": merged_members,
                "merged_presences": merged_presences,
                "lazy_private_channels": [],
                "disclose": [],
                "game_invites": [],
            }));
        } else {
            ready["merged_members"] = Value::Array(merged_members);
            ready["merged_presences"] = merged_presences;
            supplemental = None;
        }
    } else {
        ready["presences"] = Value::Array(friend_presences);
        supplemental = None;
    }

    Ok(ReadyOut { ready, supplemental, guild_ids, friend_ids })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps() {
        let c = Caps(1734653);
        assert!(c.dedupe());
        assert!(c.prioritized());
        assert!(c.has(Caps::CLIENT_STATE_V2));
        assert!(c.has(Caps::USER_SETTINGS_PROTO));
        assert!(!Caps(Caps::PRIORITIZED_READY_PAYLOAD).prioritized());
    }

    #[test]
    fn dehydrates_users() {
        let mut users = Map::new();
        let mut r = json!({"id": "5", "type": 1, "user": {"id": "5", "username": "a"}});
        dehydrate(&mut r, "user", "user_id", &mut users);
        assert_eq!(r, json!({"id": "5", "type": 1, "user_id": "5"}));
        assert_eq!(users["5"]["username"], "a");
    }
}
