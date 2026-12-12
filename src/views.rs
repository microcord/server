//! Builds composite objects shared by the REST API and the gateway.

use std::collections::{HashMap, HashSet};

use serde_json::{json, Value};

use crate::error::ApiResult;
use crate::models::{GuildRow, MessageRow, UserRow};
use crate::state::State;

#[derive(Debug, Clone, Copy, Default)]
pub struct GuildView {
    /// Client state v2: guild fields go in `properties`.
    pub client_state_v2: bool,
    /// Members carry `user_id`; user objects are collected separately.
    pub dedupe_users: bool,
}

/// The guild object sent in READY and GUILD_CREATE for one viewer.
/// Returns the guild, the viewer's members list (for `merged_members`) and the users referenced.
pub async fn gateway_guild(
    state: &State,
    g: &GuildRow,
    viewer: i64,
    view: GuildView,
) -> ApiResult<(Value, Vec<Value>, HashSet<i64>)> {
    let db = &state.db;
    let roles = crate::db::roles(db, g.id).await?;
    let channels = crate::db::channels(db, g.id).await?;
    let member_count = crate::db::member_count(db, g.id).await?;
    let me = crate::db::member(db, g.id, viewer).await?;

    let mut users = HashSet::new();
    let mut members = Vec::new();
    let joined_at = me.as_ref().map(|m| crate::models::ts(&m.joined_at));
    if let Some(m) = &me {
        users.insert(m.user_id);
        if view.dedupe_users {
            members.push(m.json(None));
        } else {
            let u = crate::db::user(db, viewer).await?;
            members.push(m.json(u.as_ref()));
        }
    }

    let channels_json: Vec<Value> = channels.iter().map(|c| c.json(false)).collect();
    let active = crate::db::active_threads(db, g.id).await?;
    let (mut threads_json, _) = crate::api::threads::visible_threads(state, g.id, viewer, active).await?;
    for t in &mut threads_json {
        if let Some(o) = t.as_object_mut() {
            o.remove("guild_id");
        }
    }
    let roles_json: Vec<Value> = roles.iter().map(|r| r.json()).collect();
    let props = g.properties_json(&state.cfg.features.guild_features);

    let mut v = json!({
        "id": g.id.to_string(),
        "joined_at": joined_at,
        "large": member_count > 250,
        "lazy": true,
        "member_count": member_count,
        "premium_subscription_count": 0,
        "channels": channels_json,
        "threads": threads_json,
        "roles": roles_json,
        "emojis": crate::api::emojis::guild_emojis_json(db, g.id).await?,
        "stickers": crate::api::stickers::guild_stickers_json(db, g.id).await?,
        "stage_instances": crate::api::stage::guild_instances_json(db, g.id).await?,
        "guild_scheduled_events": crate::api::events::guild_events_json(state, g.id).await?,
        "activity_instances": [],
        "voice_states": crate::api::voice::guild_states_json(state, g.id).await?,
        "presences": [],
        "application_command_counts": {},
        "data_mode": "full",
        "version": g.version,
    });
    if view.client_state_v2 {
        v["properties"] = props;
    } else {
        for (k, val) in props.as_object().unwrap() {
            if k != "id" {
                v[k] = val.clone();
            }
        }
        v["soundboard_sounds"] = json!([]);
    }
    if !view.dedupe_users {
        v["members"] = Value::Array(members.clone());
    }
    Ok((v, members, users))
}

/// Users needed to render a batch of messages.
pub async fn message_users(state: &State, msgs: &[MessageRow]) -> ApiResult<HashMap<i64, UserRow>> {
    let mut ids: Vec<i64> = msgs.iter().map(|m| m.author_id).collect();
    for m in msgs {
        ids.extend_from_slice(&m.mentions);
    }
    ids.sort_unstable();
    ids.dedup();
    Ok(crate::db::users(&state.db, &ids).await?)
}

/// Renders messages, adding `referenced_message` for replies.
pub async fn messages_json(state: &State, msgs: &[MessageRow]) -> ApiResult<Vec<Value>> {
    let users = message_users(state, msgs).await?;
    let mut out = Vec::with_capacity(msgs.len());
    for m in msgs {
        let mut v = m.json(&users);
        if m.kind == 19 || m.kind == 21 {
            v["referenced_message"] = referenced(state, m).await?;
        }
        if m.kind == 3 {
            v["call"] = crate::api::calls::message_call(state, m.id).await?;
        }
        if m.flags & crate::api::threads::HAS_THREAD != 0 {
            if let Some(t) = crate::db::channel(&state.db, m.id).await?.filter(|t| crate::models::channel_type::is_thread(t.kind)) {
                v["thread"] = t.json(true);
            }
        }
        out.push(v);
    }
    crate::api::polls::attach(state, None, &mut out).await?;
    Ok(out)
}

async fn referenced(state: &State, m: &MessageRow) -> ApiResult<Value> {
    let Some(r) = &m.message_reference else { return Ok(Value::Null) };
    let Some(mid) = r.0.get("message_id").and_then(|v| v.as_str()).and_then(|s| s.parse::<i64>().ok()) else {
        return Ok(Value::Null);
    };
    let cid = r.0.get("channel_id").and_then(|v| v.as_str()).and_then(|s| s.parse::<i64>().ok()).unwrap_or(m.channel_id);
    let Some(refd) = state.messages.get(cid, mid).await? else { return Ok(Value::Null) };
    let users = message_users(state, std::slice::from_ref(&refd)).await?;
    Ok(refd.json(&users))
}

/// Adds `reactions` to rendered messages, with `me` set for `viewer`.
pub async fn with_reactions(state: &State, viewer: i64, msgs: &mut [Value]) -> ApiResult<()> {
    crate::api::polls::attach(state, Some(viewer), msgs).await?;
    let ids: Vec<i64> = msgs.iter().filter_map(|m| m["id"].as_str()?.parse().ok()).collect();
    if ids.is_empty() {
        return Ok(());
    }
    let rows: Vec<(i64, String, Option<i64>, String, i64, bool)> = sqlx::query_as(
        "SELECT message_id, emoji_key, max(emoji_id), max(emoji_name), count(*), bool_or(user_id = $2)
         FROM reactions WHERE message_id = ANY($1) GROUP BY message_id, emoji_key ORDER BY message_id, min(created_at)",
    )
    .bind(&ids)
    .bind(viewer)
    .fetch_all(&state.db)
    .await?;
    for m in msgs.iter_mut() {
        let Some(id) = m["id"].as_str().and_then(|s| s.parse::<i64>().ok()) else { continue };
        let list: Vec<Value> = rows
            .iter()
            .filter(|r| r.0 == id)
            .map(|(_, _, eid, name, count, me)| {
                serde_json::json!({
                    "emoji": {"id": eid.map(|e| e.to_string()), "name": name},
                    "count": count,
                    "count_details": {"burst": 0, "normal": count},
                    "burst_colors": [],
                    "me": me,
                    "me_burst": false,
                    "burst_me": false,
                    "burst_count": 0,
                })
            })
            .collect();
        if !list.is_empty() {
            m["reactions"] = Value::Array(list);
        }
    }
    Ok(())
}
