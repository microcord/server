//! Per-guild notification settings (`user_guild_settings`): the PATCH routes the
//! client's notification menus call, and the entries READY sends.

use axum::extract::{Path, State as AxState};
use axum::routing::patch;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};

use super::guilds::guild_access;
use super::Auth;
use crate::error::{ApiError, ApiResult};
use crate::state::State;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/users/@me/guilds/settings", patch(bulk_guild_settings))
        .route("/users/@me/guilds/{guild_id}/settings", patch(guild_settings))
}

/// The settings Discord reports for a guild nobody changed (guild 0 = DMs).
fn default_settings(guild_id: i64) -> Value {
    json!({
        "guild_id": if guild_id == 0 { Value::Null } else { json!(guild_id.to_string()) },
        "channel_overrides": [],
        "flags": 0,
        "hide_muted_channels": false,
        "message_notifications": if guild_id == 0 { 0 } else { 1 },
        "mobile_push": true,
        "mute_scheduled_events": false,
        "muted": false,
        "mute_config": null,
        "notify_highlights": 0,
        "suppress_everyone": false,
        "suppress_roles": false,
        "version": 0,
    })
}

/// Stored settings are kept with channel_overrides as a map by channel id;
/// clients see a list.
pub(crate) fn render(guild_id: i64, data: &Value, version: i64) -> Value {
    let mut v = default_settings(guild_id);
    if let Some(o) = data.as_object() {
        for (k, val) in o {
            if k != "channel_overrides" {
                v[k] = val.clone();
            }
        }
        if let Some(co) = o.get("channel_overrides").and_then(|c| c.as_object()) {
            v["channel_overrides"] = Value::Array(co.values().cloned().collect());
        }
    }
    v["version"] = json!(version);
    v
}

/// Every guild the user changed settings for, for READY.
pub async fn ready_entries(state: &State, user_id: i64) -> ApiResult<Vec<Value>> {
    let rows: Vec<(i64, Value, i64)> = sqlx::query_as("SELECT guild_id, data, version FROM user_guild_settings WHERE user_id = $1").bind(user_id).fetch_all(&state.db).await?;
    Ok(rows.iter().map(|(g, d, v)| render(*g, d, *v)).collect())
}

const FIELDS: [&str; 10] = [
    "flags",
    "hide_muted_channels",
    "message_notifications",
    "mobile_push",
    "mute_scheduled_events",
    "muted",
    "mute_config",
    "notify_highlights",
    "suppress_everyone",
    "suppress_roles",
];

async fn apply(state: &State, user_id: i64, guild_id: i64, patch: &Value) -> ApiResult<Value> {
    let Some(p) = patch.as_object() else { return Err(ApiError::field("_", "DICT_TYPE_CONVERT", "Only dictionaries may be used in a DictType")) };
    let row: Option<(Value,)> = sqlx::query_as("SELECT data FROM user_guild_settings WHERE user_id = $1 AND guild_id = $2").bind(user_id).bind(guild_id).fetch_optional(&state.db).await?;
    let mut data = row.map(|r| r.0).filter(|d| d.is_object()).unwrap_or_else(|| json!({}));
    for f in FIELDS {
        if let Some(v) = p.get(f) {
            data[f] = v.clone();
        }
    }
    if let Some(co) = p.get("channel_overrides").and_then(|c| c.as_object()) {
        let mut cur: Map<String, Value> = data.get("channel_overrides").and_then(|c| c.as_object()).cloned().unwrap_or_default();
        for (cid, o) in co {
            let mut entry = cur.get(cid).cloned().unwrap_or_else(|| {
                json!({"channel_id": cid, "collapsed": false, "flags": 0, "message_notifications": 3, "muted": false, "mute_config": null})
            });
            if let Some(o) = o.as_object() {
                for (k, v) in o {
                    if k != "channel_id" {
                        entry[k] = v.clone();
                    }
                }
            }
            cur.insert(cid.clone(), entry);
        }
        data["channel_overrides"] = Value::Object(cur);
    }
    let (data, version): (Value, i64) = sqlx::query_as(
        "INSERT INTO user_guild_settings (user_id, guild_id, data, version) VALUES ($1, $2, $3, 1)
         ON CONFLICT (user_id, guild_id) DO UPDATE SET data = $3, version = user_guild_settings.version + 1
         RETURNING data, version",
    )
    .bind(user_id)
    .bind(guild_id)
    .bind(&data)
    .fetch_one(&state.db)
    .await?;
    let v = render(guild_id, &data, version);
    state.dispatch_user(user_id, "USER_GUILD_SETTINGS_UPDATE", v.clone());
    Ok(v)
}

async fn settings_guild(state: &State, guild_id: &str, me: i64) -> ApiResult<i64> {
    if guild_id == "@me" || guild_id == "null" {
        return Ok(0);
    }
    let (g, _) = guild_access(state, guild_id, me).await?;
    Ok(g.id)
}

async fn guild_settings(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let gid = settings_guild(&state, &guild_id, me.id).await?;
    Ok(Json(apply(&state, me.id, gid, &b).await?))
}

#[derive(Deserialize)]
struct Bulk {
    guilds: Map<String, Value>,
}

async fn bulk_guild_settings(AxState(state): AxState<State>, Auth(me): Auth, Json(b): Json<Bulk>) -> ApiResult<Json<Value>> {
    let mut out = vec![];
    for (gid, p) in &b.guilds {
        let g = settings_guild(&state, gid, me.id).await?;
        out.push(apply(&state, me.id, g, p).await?);
    }
    Ok(Json(Value::Array(out)))
}
