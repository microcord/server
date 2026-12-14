//! Smaller endpoints the official client calls from its menus: role member lists,
//! forum tags, voice channel status, saved messages, account pages that only need
//! an answer, and a few gateway requests. Notification settings are in
//! `notification_settings.rs`, guild settings pages in `guild_pages.rs`.

use axum::extract::{Path, Query, State as AxState};
use axum::response::Response;
use axum::routing::{get, patch, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};

use super::channels::channel_access;
use super::guilds::guild_access;
use super::{no_content, parse_id, Auth};
use crate::bus::Target;
use crate::error::{ApiError, ApiResult};
use crate::permissions as perm;
use crate::state::State;

pub fn routes() -> Router<State> {
    Router::new()
        // Roles.
        .route("/guilds/{guild_id}/roles/member-counts", get(role_member_counts))
        .route("/guilds/{guild_id}/roles/{role_id}/member-ids", get(role_member_ids))
        .route("/guilds/{guild_id}/roles/{role_id}/members", patch(add_role_members))
        // Channels.
        .route("/channels/{channel_id}/tags", post(create_tag))
        .route("/channels/{channel_id}/tags/{tag_id}", put(modify_tag).delete(delete_tag))
        .route("/channels/{channel_id}/voice-status", put(voice_status))
        .route("/users/@me/dms/{user_id}", get(dm_with))
        // Saved messages.
        .route("/users/@me/saved-messages", get(list_saved))
        .route("/users/@me/saved-messages/bookmarks", get(list_bookmarks))
        .route("/users/@me/saved-messages/{channel_id}/{message_id}", put(save).delete(unsave))
        // Account pages that only need an answer.
        .route("/users/@me/consent", get(consent).post(accepted))
        .route("/users/@me/email-settings", get(email_settings).patch(email_settings_patch))
        .route("/tutorial", get(tutorial))
        .route("/tutorial/indicators/suppress", post(accepted))
        .route("/tutorial/indicators/{indicator}", put(accepted))
        .route("/users/@me/meaningfully-online", post(accepted))
        .route("/users/@me/survey/{survey_id}/seen", post(accepted))
}

async fn accepted() -> Response {
    no_content()
}

// ---- roles ------------------------------------------------------------------------

async fn role_member_counts(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    let rows: Vec<(i64, i64)> = sqlx::query_as("SELECT r, count(*) FROM members, unnest(roles) AS r WHERE guild_id = $1 GROUP BY r").bind(g.id).fetch_all(&state.db).await?;
    let mut out = Map::new();
    for r in crate::db::roles(&state.db, g.id).await? {
        if r.id != g.id {
            out.insert(r.id.to_string(), json!(rows.iter().find(|(id, _)| *id == r.id).map(|x| x.1).unwrap_or(0)));
        }
    }
    Ok(Json(Value::Object(out)))
}

async fn role_member_ids(AxState(state): AxState<State>, Auth(me): Auth, Path((guild_id, role_id)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    let rid = parse_id("role_id", &role_id)?;
    let ids: Vec<i64> = sqlx::query_scalar("SELECT user_id FROM members WHERE guild_id = $1 AND $2 = ANY(roles) LIMIT 100").bind(g.id).bind(rid).fetch_all(&state.db).await?;
    Ok(Json(json!(ids.iter().map(|i| i.to_string()).collect::<Vec<_>>())))
}

#[derive(Deserialize)]
struct AddRoleMembers {
    member_ids: Vec<String>,
}

async fn add_role_members(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((guild_id, role_id)): Path<(String, String)>,
    Json(b): Json<AddRoleMembers>,
) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    let rid = parse_id("role_id", &role_id)?;
    let roles = crate::db::roles(&state.db, g.id).await?;
    let role = roles.iter().find(|r| r.id == rid && r.id != g.id).ok_or_else(|| ApiError::coded(axum::http::StatusCode::NOT_FOUND, 10011, "Unknown Role"))?;
    if !ctx.has(perm::MANAGE_ROLES) || role.position >= ctx.top_position(&roles) {
        return Err(ApiError::missing_permissions());
    }
    if b.member_ids.len() > 30 {
        return Err(ApiError::field("member_ids", "BASE_TYPE_MAX_LENGTH", "Must be 30 or fewer in length."));
    }
    let mut out = Map::new();
    for s in &b.member_ids {
        let uid = parse_id("member_ids", s)?;
        let changed = sqlx::query("UPDATE members SET roles = array_append(roles, $3) WHERE guild_id = $1 AND user_id = $2 AND NOT ($3 = ANY(roles))")
            .bind(g.id)
            .bind(uid)
            .bind(rid)
            .execute(&state.db)
            .await?;
        if changed.rows_affected() > 0 || crate::db::member(&state.db, g.id, uid).await?.is_some() {
            out.insert(uid.to_string(), super::members::member_update_dispatch(&state, g.id, uid).await?);
        }
    }
    Ok(Json(Value::Object(out)))
}

// ---- channels ---------------------------------------------------------------------

fn tag_json(id: i64, b: &Value) -> Value {
    json!({
        "id": id.to_string(),
        "name": b.get("name").cloned().unwrap_or(json!("")),
        "moderated": b.get("moderated").and_then(|v| v.as_bool()).unwrap_or(false),
        "emoji_id": b.get("emoji_id").cloned().unwrap_or(Value::Null),
        "emoji_name": b.get("emoji_name").cloned().unwrap_or(Value::Null),
    })
}

async fn tags_channel(state: &State, channel_id: &str, me: i64) -> ApiResult<super::channels::Access> {
    let a = channel_access(state, channel_id, me).await?;
    if !matches!(a.ch.kind, 15 | 16) {
        return Err(ApiError::coded(axum::http::StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"));
    }
    a.require(perm::MANAGE_CHANNELS)?;
    Ok(a)
}

async fn save_tags(state: &State, a: &super::channels::Access, tags: Vec<Value>) -> ApiResult<Json<Value>> {
    if tags.len() > 20 {
        return Err(ApiError::field("available_tags", "BASE_TYPE_MAX_LENGTH", "Must be 20 or fewer in length."));
    }
    sqlx::query("UPDATE channels SET available_tags = $2 WHERE id = $1").bind(a.ch.id).bind(Value::Array(tags)).execute(&state.db).await?;
    let ch = crate::db::channel(&state.db, a.ch.id).await?.ok_or_else(ApiError::unknown_channel)?;
    let v = ch.json(true);
    if let Some(gid) = ch.guild_id {
        state.dispatch(Target::Guild { guild_id: gid, channel_id: Some(ch.id) }, "CHANNEL_UPDATE", v.clone());
    }
    Ok(Json(v))
}

fn check_tag_name(b: &Value) -> ApiResult<()> {
    let n = b.get("name").and_then(|v| v.as_str()).unwrap_or("");
    if n.is_empty() || n.chars().count() > 20 {
        return Err(ApiError::field("name", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 20 in length."));
    }
    Ok(())
}

async fn create_tag(AxState(state): AxState<State>, Auth(me): Auth, Path(cid): Path<String>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let a = tags_channel(&state, &cid, me.id).await?;
    check_tag_name(&b)?;
    let mut tags: Vec<Value> = a.ch.available_tags.0.as_array().cloned().unwrap_or_default();
    tags.push(tag_json(state.next_id(), &b));
    save_tags(&state, &a, tags).await
}

async fn modify_tag(AxState(state): AxState<State>, Auth(me): Auth, Path((cid, tag)): Path<(String, String)>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let a = tags_channel(&state, &cid, me.id).await?;
    check_tag_name(&b)?;
    let tid = parse_id("tag_id", &tag)?;
    let mut tags: Vec<Value> = a.ch.available_tags.0.as_array().cloned().unwrap_or_default();
    let slot = tags.iter_mut().find(|t| t["id"].as_str().and_then(|s| s.parse::<i64>().ok()) == Some(tid)).ok_or_else(|| ApiError::coded(axum::http::StatusCode::NOT_FOUND, 10087, "Unknown Tag"))?;
    *slot = tag_json(tid, &b);
    save_tags(&state, &a, tags).await
}

async fn delete_tag(AxState(state): AxState<State>, Auth(me): Auth, Path((cid, tag)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let a = tags_channel(&state, &cid, me.id).await?;
    let tid = parse_id("tag_id", &tag)?.to_string();
    let tags: Vec<Value> = a.ch.available_tags.0.as_array().cloned().unwrap_or_default().into_iter().filter(|t| t["id"] != tid.as_str()).collect();
    save_tags(&state, &a, tags).await
}

#[derive(Deserialize)]
struct VoiceStatus {
    status: Option<String>,
}

async fn voice_status(AxState(state): AxState<State>, Auth(me): Auth, Path(cid): Path<String>, Json(b): Json<VoiceStatus>) -> ApiResult<Response> {
    let a = channel_access(&state, &cid, me.id).await?;
    let Some(gid) = a.ch.guild_id.filter(|_| a.ch.kind == 2) else {
        return Err(ApiError::coded(axum::http::StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"));
    };
    // Whoever is in the channel may set it; others need Manage Channels.
    let inside: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM voice_states WHERE channel_id = $1 AND user_id = $2)").bind(a.ch.id).bind(me.id).fetch_one(&state.db).await?;
    if !inside {
        a.require(perm::MANAGE_CHANNELS)?;
    }
    let status = b.status.filter(|s| !s.is_empty()).map(|s| s.chars().take(500).collect::<String>());
    sqlx::query("UPDATE channels SET voice_status = $2 WHERE id = $1").bind(a.ch.id).bind(&status).execute(&state.db).await?;
    state.dispatch(Target::Guild { guild_id: gid, channel_id: Some(a.ch.id) }, "VOICE_CHANNEL_STATUS_UPDATE", json!({"id": a.ch.id.to_string(), "guild_id": gid.to_string(), "status": status}));
    Ok(no_content())
}

async fn dm_with(AxState(state): AxState<State>, Auth(me): Auth, Path(uid): Path<String>) -> ApiResult<Json<Value>> {
    let other = parse_id("user_id", &uid)?;
    let cid: Option<i64> = sqlx::query_scalar(
        "SELECT c.id FROM channels c JOIN channel_recipients a ON a.channel_id = c.id AND a.user_id = $1
         JOIN channel_recipients b ON b.channel_id = c.id AND b.user_id = $2 WHERE c.type = 1 LIMIT 1",
    )
    .bind(me.id)
    .bind(other)
    .fetch_optional(&state.db)
    .await?;
    let cid = cid.ok_or_else(ApiError::unknown_channel)?;
    let a = channel_access(&state, &cid.to_string(), me.id).await?;
    let users = crate::db::users(&state.db, &a.recipients).await?;
    Ok(Json(super::users::private_channel_json(&a.ch, &a.recipients, &users, me.id)))
}

// ---- saved messages -----------------------------------------------------------------

/// One saved message the way Discord sends it: `save_data` plus the message,
/// which is null when the caller can no longer see it.
type SavedRow = (i64, i64, chrono::DateTime<chrono::Utc>, Option<chrono::DateTime<chrono::Utc>>);

async fn saved_json(
    state: &State,
    me: i64,
    cid: i64,
    mid: i64,
    at: chrono::DateTime<chrono::Utc>,
    due_at: Option<chrono::DateTime<chrono::Utc>>,
) -> ApiResult<Value> {
    let (ch, msg) = match channel_access(state, &cid.to_string(), me).await {
        Ok(a) => {
            let msg = match state.messages.get(cid, mid).await? {
                Some(m) => crate::views::messages_json(state, &[m]).await?.pop(),
                None => None,
            };
            (Some(a.ch), msg)
        }
        Err(_) => (None, None),
    };
    let author = msg.as_ref().map(|m| m["author"].clone()).unwrap_or(Value::Null);
    let author_id = author["id"].as_str().unwrap_or("0").to_string();
    let author_summary = author["global_name"].as_str().or_else(|| author["username"].as_str()).unwrap_or("").to_string();
    let message_summary: String = msg.as_ref().and_then(|m| m["content"].as_str()).unwrap_or("").chars().take(200).collect();
    let channel_summary = ch.as_ref().and_then(|c| c.name.clone()).unwrap_or_default();
    let guild_id = ch.as_ref().and_then(|c| c.guild_id).map(|g| g.to_string());
    Ok(json!({
        "save_data": {
            "channel_id": cid.to_string(),
            "message_id": mid.to_string(),
            "guild_id": guild_id,
            "author_id": author_id,
            "saved_at": at.to_rfc3339(),
            "author_summary": author_summary,
            "channel_summary": channel_summary,
            "message_summary": message_summary,
            "notes": "",
            "due_at": due_at.map(|d| d.to_rfc3339()),
        },
        "message": msg,
    }))
}

async fn saved_rows_json(state: &State, me: i64, rows: Vec<SavedRow>) -> ApiResult<Vec<Value>> {
    let mut out = Vec::with_capacity(rows.len());
    for (cid, mid, at, due) in rows {
        out.push(saved_json(state, me, cid, mid, at, due).await?);
    }
    Ok(out)
}

#[derive(Deserialize, Default)]
struct SavedQuery {
    #[serde(default, deserialize_with = "crate::qbool::opt")]
    bookmark_ids: Option<bool>,
}

/// Every saved message. The web client asks with `bookmark_ids=true` and reads
/// `reminders` (saved messages with a due time) and `bookmark_ids` (message IDs of the
/// rest, whose messages it pages in from `/saved-messages/bookmarks`). `results` and
/// `saved_messages` keep the older shape for clients that read every saved message.
async fn list_saved(AxState(state): AxState<State>, Auth(me): Auth, Query(q): Query<SavedQuery>) -> ApiResult<Json<Value>> {
    let rows: Vec<SavedRow> = sqlx::query_as(
        "SELECT channel_id, message_id, saved_at, due_at FROM saved_messages WHERE user_id = $1 ORDER BY saved_at DESC LIMIT 200",
    )
    .bind(me.id)
    .fetch_all(&state.db)
    .await?;
    if q.bookmark_ids == Some(true) {
        let bookmark_ids: Vec<String> = rows.iter().filter(|r| r.3.is_none()).map(|r| r.1.to_string()).collect();
        let reminders = saved_rows_json(&state, me.id, rows.into_iter().filter(|r| r.3.is_some()).collect()).await?;
        return Ok(Json(json!({"reminders": reminders, "bookmark_ids": bookmark_ids})));
    }
    let out = saved_rows_json(&state, me.id, rows).await?;
    let reminders: Vec<Value> = out.iter().filter(|v| !v["save_data"]["due_at"].is_null()).cloned().collect();
    let bookmark_ids: Vec<Value> = out.iter().filter(|v| v["save_data"]["due_at"].is_null()).map(|v| v["save_data"]["message_id"].clone()).collect();
    Ok(Json(json!({"saved_messages": out, "results": out, "reminders": reminders, "bookmark_ids": bookmark_ids})))
}

#[derive(Deserialize, Default)]
struct BookmarksQuery {
    before: Option<String>,
    limit: Option<i64>,
}

/// Bookmarks (saved messages without a due time), newest first, paged by `saved_at`.
async fn list_bookmarks(AxState(state): AxState<State>, Auth(me): Auth, Query(q): Query<BookmarksQuery>) -> ApiResult<Json<Value>> {
    let limit = q.limit.unwrap_or(25).clamp(1, 100);
    let before = match q.before.as_deref().filter(|b| !b.is_empty()) {
        Some(b) => Some(
            chrono::DateTime::parse_from_rfc3339(b)
                .map_err(|_| ApiError::field("before", "DATE_TIME_TYPE_INVALID", "Could not interpret \"before\" as a date."))?
                .with_timezone(&chrono::Utc),
        ),
        None => None,
    };
    let mut rows: Vec<SavedRow> = sqlx::query_as(
        "SELECT channel_id, message_id, saved_at, due_at FROM saved_messages \
         WHERE user_id = $1 AND due_at IS NULL AND ($2::timestamptz IS NULL OR saved_at < $2) \
         ORDER BY saved_at DESC LIMIT $3",
    )
    .bind(me.id)
    .bind(before)
    .bind(limit + 1)
    .fetch_all(&state.db)
    .await?;
    let has_more = rows.len() as i64 > limit;
    rows.truncate(limit as usize);
    let results = saved_rows_json(&state, me.id, rows).await?;
    Ok(Json(json!({"results": results, "has_more": has_more})))
}

#[derive(Deserialize, Default)]
struct SaveBody {
    due_at: Option<String>,
}

/// Saves a message (a reminder when `due_at` is given, a bookmark otherwise) and answers
/// the saved message, which SAVED_MESSAGE_CREATE also carries.
async fn save(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((cid, mid)): Path<(String, String)>,
    body: Option<Json<SaveBody>>,
) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &cid, me.id).await?;
    let mid = parse_id("message_id", &mid)?;
    state.messages.get(a.ch.id, mid).await?.ok_or_else(ApiError::unknown_message)?;
    let due_at = match body.and_then(|b| b.0.due_at).filter(|d| !d.is_empty()) {
        Some(d) => Some(
            chrono::DateTime::parse_from_rfc3339(&d)
                .map_err(|_| ApiError::field("due_at", "DATE_TIME_TYPE_INVALID", "Could not interpret \"due_at\" as a date."))?
                .with_timezone(&chrono::Utc),
        ),
        None => None,
    };
    let at: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
        "INSERT INTO saved_messages (user_id, channel_id, message_id, due_at) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (user_id, message_id) DO UPDATE SET channel_id = EXCLUDED.channel_id, due_at = EXCLUDED.due_at RETURNING saved_at",
    )
    .bind(me.id)
    .bind(a.ch.id)
    .bind(mid)
    .bind(due_at)
    .fetch_one(&state.db)
    .await?;
    let v = saved_json(&state, me.id, a.ch.id, mid, at, due_at).await?;
    state.dispatch_user(me.id, "SAVED_MESSAGE_CREATE", v.clone());
    Ok(Json(v))
}

async fn unsave(AxState(state): AxState<State>, Auth(me): Auth, Path((cid, mid)): Path<(String, String)>) -> ApiResult<Response> {
    let mid = parse_id("message_id", &mid)?;
    let cid = parse_id("channel_id", &cid)?;
    sqlx::query("DELETE FROM saved_messages WHERE user_id = $1 AND message_id = $2").bind(me.id).bind(mid).execute(&state.db).await?;
    state.dispatch_user(me.id, "SAVED_MESSAGE_DELETE", json!({"channel_id": cid.to_string(), "message_id": mid.to_string()}));
    Ok(no_content())
}

// ---- account pages ------------------------------------------------------------------

async fn consent(Auth(_me): Auth) -> Json<Value> {
    Json(json!({"usage_statistics": {"consented": false}, "personalization": {"consented": false}}))
}

async fn email_settings(Auth(_me): Auth) -> Json<Value> {
    Json(json!({"initialized": true, "categories": {"social": false, "communication": false, "tips": false, "updates_and_announcements": false, "recommendations_and_events": false, "family_center_digest": false}}))
}

async fn email_settings_patch(Auth(_me): Auth, Json(b): Json<Value>) -> Json<Value> {
    let mut v = json!({"initialized": true, "categories": {"social": false, "communication": false, "tips": false, "updates_and_announcements": false, "recommendations_and_events": false, "family_center_digest": false}});
    if let Some(c) = b.pointer("/settings/categories").or_else(|| b.get("categories")).and_then(|c| c.as_object()) {
        for (k, val) in c {
            v["categories"][k] = val.clone();
        }
    }
    Json(v)
}

async fn tutorial(Auth(_me): Auth) -> Json<Value> {
    Json(json!({"indicators_suppressed": true, "indicators_confirmed": []}))
}

// ---- gateway requests ---------------------------------------------------------------

/// Gateway opcodes that ask for data: 31 soundboard sounds, 34 last messages,
/// 36 voice channel statuses, 39 channel member count, 43 channel info.
/// Returns the events to send back to the asking session.
pub async fn gateway_request(state: &State, user_id: i64, op: u64, d: &Value) -> ApiResult<Vec<(&'static str, Value)>> {
    let id = |v: Option<&Value>| v.and_then(|x| x.as_str().map(|s| s.to_string()).or_else(|| x.as_i64().map(|n| n.to_string()))).and_then(|s| s.parse::<i64>().ok());
    let member_of = |gid: i64| async move { crate::db::member(&state.db, gid, user_id).await.ok().flatten().is_some() };
    let mut out = vec![];
    match op {
        31 => {
            for g in d.get("guild_ids").and_then(|v| v.as_array()).into_iter().flatten().take(200) {
                let Some(gid) = id(Some(g)) else { continue };
                if member_of(gid).await {
                    out.push(("SOUNDBOARD_SOUNDS", json!({"guild_id": gid.to_string(), "soundboard_sounds": super::soundboard::guild_sounds_json(state, gid).await?})));
                }
            }
        }
        34 => {
            let Some(gid) = id(d.get("guild_id")) else { return Ok(out) };
            if !member_of(gid).await {
                return Ok(out);
            }
            let mut msgs = vec![];
            for c in d.get("channel_ids").and_then(|v| v.as_array()).into_iter().flatten().take(100) {
                let Some(cid) = id(Some(c)) else { continue };
                let Ok(a) = channel_access(state, &cid.to_string(), user_id).await else { continue };
                if a.ch.guild_id != Some(gid) || !a.has(perm::READ_MESSAGE_HISTORY) {
                    continue;
                }
                if let Some(last) = a.ch.last_message_id {
                    if let Some(m) = state.messages.get(a.ch.id, last).await? {
                        msgs.push(m);
                    }
                }
            }
            let mut v = crate::views::messages_json(state, &msgs).await?;
            for m in &mut v {
                m["guild_id"] = json!(gid.to_string());
            }
            out.push(("LAST_MESSAGES", json!({"guild_id": gid.to_string(), "messages": v})));
        }
        36 | 43 => {
            let Some(gid) = id(d.get("guild_id")) else { return Ok(out) };
            if !member_of(gid).await {
                return Ok(out);
            }
            let rows: Vec<(i64, Option<String>, Option<chrono::DateTime<chrono::Utc>>)> = sqlx::query_as(
                "SELECT c.id, c.voice_status, c.voice_started_at
                 FROM channels c WHERE c.guild_id = $1 AND c.type IN (2, 13)",
            )
            .bind(gid)
            .fetch_all(&state.db)
            .await?;
            if op == 36 {
                let list: Vec<Value> = rows.iter().filter(|r| r.1.is_some()).map(|r| json!({"id": r.0.to_string(), "status": r.1})).collect();
                out.push(("CHANNEL_STATUSES", json!({"guild_id": gid.to_string(), "channels": list})));
            } else {
                let fields: Vec<&str> = d.get("fields").and_then(|f| f.as_array()).map(|f| f.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
                let list: Vec<Value> = rows
                    .iter()
                    .map(|r| {
                        let mut c = json!({"id": r.0.to_string()});
                        if fields.contains(&"status") {
                            c["status"] = json!(r.1);
                        }
                        if fields.contains(&"voice_start_time") {
                            c["voice_start_time"] = json!(r.2.map(|t| t.timestamp()));
                        }
                        c
                    })
                    .collect();
                out.push(("CHANNEL_INFO", json!({"guild_id": gid.to_string(), "channels": list})));
            }
        }
        39 => {
            let (Some(gid), Some(cid)) = (id(d.get("guild_id")), id(d.get("channel_id"))) else { return Ok(out) };
            let Ok(a) = channel_access(state, &cid.to_string(), user_id).await else { return Ok(out) };
            if a.ch.guild_id != Some(gid) {
                return Ok(out);
            }
            // The channel's member list already counts who can see it; it's built once
            // per change and shared, so this costs nothing per request when it's warm.
            let Some(list) = crate::gateway::memberlist::get(state, gid, cid).await? else { return Ok(out) };
            let (total, online) = list.counts();
            out.push(("CHANNEL_MEMBER_COUNT_UPDATE", json!({"guild_id": gid.to_string(), "channel_id": cid.to_string(), "member_count": total, "presence_count": online})));
        }
        // Get Deleted Entity IDs Not Matching Hash: the IDs of each kind whose hash differs.
        30 => {
            let Some(gid) = id(d.get("guild_id")) else { return Ok(out) };
            if !member_of(gid).await {
                return Ok(out);
            }
            let mut v = json!({"guild_id": gid.to_string()});
            for (field, hash_key, sql) in [
                ("channel_ids", "channel_ids_hash", "SELECT id FROM channels WHERE guild_id = $1 ORDER BY id"),
                ("role_ids", "role_ids_hash", "SELECT id FROM roles WHERE guild_id = $1 ORDER BY id"),
                ("emoji_ids", "emoji_ids_hash", "SELECT id FROM emojis WHERE guild_id = $1 ORDER BY id"),
                ("sticker_ids", "sticker_ids_hash", "SELECT id FROM stickers WHERE guild_id = $1 ORDER BY id"),
            ] {
                let ids: Vec<i64> = sqlx::query_scalar(sql).bind(gid).fetch_all(&state.db).await?;
                let joined = ids.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(",");
                let ours = murmur3_32(joined.as_bytes(), 0);
                let theirs = d.get(hash_key).and_then(|h| h.as_str().and_then(|s| s.parse::<u64>().ok()).or_else(|| h.as_u64()));
                if theirs != Some(ours as u64) {
                    v[field] = json!(ids.iter().map(|i| i.to_string()).collect::<Vec<_>>());
                }
            }
            out.push(("DELETED_ENTITY_IDS", v));
        }
        // Search Recent Members: the newest members first, up to 10,000 back.
        35 => {
            let Some(gid) = id(d.get("guild_id")) else { return Ok(out) };
            if !member_of(gid).await {
                return Ok(out);
            }
            let query = d.get("query").and_then(|v| v.as_str()).unwrap_or("");
            let after = id(d.get("continuation_token"));
            let limit: i64 = if query.is_empty() { 1000 } else { 1 };
            let pattern = format!("{}%", query.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
            let cols = crate::models::MEMBER_COLUMNS.split(", ").map(|c| format!("m.{c}")).collect::<Vec<_>>().join(", ");
            let members: Vec<crate::models::MemberRow> = sqlx::query_as(&format!(
                "WITH recent AS (SELECT user_id, joined_at FROM members WHERE guild_id = $1 ORDER BY joined_at DESC, user_id DESC LIMIT 10000)
                 SELECT {cols} FROM members m JOIN recent r ON r.user_id = m.user_id JOIN users u ON u.id = m.user_id
                 WHERE m.guild_id = $1 AND ($2 = '%' OR u.username ILIKE $2 OR m.nick ILIKE $2 OR u.global_name ILIKE $2)
                   AND ($3::bigint IS NULL OR (m.joined_at, m.user_id) < (SELECT joined_at, user_id FROM recent WHERE user_id = $3))
                 ORDER BY m.joined_at DESC, m.user_id DESC LIMIT $4"
            ))
            .bind(gid)
            .bind(&pattern)
            .bind(after)
            .bind(limit)
            .fetch_all(&state.db)
            .await?;
            let ids: Vec<i64> = members.iter().map(|m| m.user_id).collect();
            let users = crate::db::users(&state.db, &ids).await?;
            let mut v = json!({
                "guild_id": gid.to_string(),
                "members": members.iter().map(|m| m.json(users.get(&m.user_id))).collect::<Vec<_>>(),
                "chunk_index": 0,
                "chunk_count": 1,
                "not_found": [],
            });
            if let Some(n) = d.get("nonce").and_then(|n| n.as_str()).filter(|n| n.len() <= 32) {
                v["nonce"] = json!(n);
            }
            out.push(("GUILD_MEMBERS_CHUNK", v));
        }
        // Resync Guild Channels: the asked-for channels the user can see.
        38 => {
            let Some(gid) = id(d.get("guild_id")) else { return Ok(out) };
            if !member_of(gid).await {
                return Ok(out);
            }
            let mut list = vec![];
            for c in d.get("obfuscated_channel_ids").and_then(|v| v.as_array()).into_iter().flatten().take(500) {
                let Some(cid) = id(Some(c)) else { continue };
                if let Ok(a) = channel_access(state, &cid.to_string(), user_id).await {
                    if a.ch.guild_id == Some(gid) {
                        list.push(a.ch.json(true));
                    }
                }
            }
            out.push(("CHANNEL_SYNC", json!({"guild_id": gid.to_string(), "channels": list, "integrity_check": false})));
        }
        _ => {}
    }
    Ok(out)
}

/// MurmurHash3, x86 32-bit: how clients hash their cached ID lists (opcode 30).
pub fn murmur3_32(data: &[u8], seed: u32) -> u32 {
    let (c1, c2) = (0xcc9e2d51u32, 0x1b873593u32);
    let mut h = seed;
    let (chunks, tail) = data.as_chunks::<4>();
    for c in chunks {
        let mut k = u32::from_le_bytes(*c);
        k = k.wrapping_mul(c1).rotate_left(15).wrapping_mul(c2);
        h ^= k;
        h = h.rotate_left(13).wrapping_mul(5).wrapping_add(0xe6546b64);
    }
    let mut k = 0u32;
    for (i, b) in tail.iter().enumerate() {
        k |= (*b as u32) << (8 * i);
    }
    if !tail.is_empty() {
        h ^= k.wrapping_mul(c1).rotate_left(15).wrapping_mul(c2);
    }
    h ^= data.len() as u32;
    h ^= h >> 16;
    h = h.wrapping_mul(0x85ebca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2ae35);
    h ^= h >> 16;
    h
}

#[cfg(test)]
mod murmur_tests {
    #[test]
    fn known_values() {
        assert_eq!(super::murmur3_32(b"", 0), 0);
        assert_eq!(super::murmur3_32(b"hello", 0), 0x248bfa47);
        assert_eq!(super::murmur3_32(b"The quick brown fox jumps over the lazy dog", 0), 0x2e4ff723);
    }
}
