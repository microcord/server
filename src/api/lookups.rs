//! Smaller lookups the official client calls: a single role, member search for the
//! Members page in server settings, preloading DM previews, emoji and sticker popouts,
//! mutual friends, username checks, thread mute settings, and empty answers for features
//! this server doesn't have (GIF search, app command indexes, top emojis).

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::channels::channel_access;
use super::guilds::guild_access;
use super::{no_content, parse_id, Auth};
use crate::error::{ApiError, ApiResult, FormErrors};
use crate::models::*;
use crate::permissions as perm;
use crate::state::State;

pub fn routes() -> Router<State> {
    let empty_index = || get(|| async { Json(json!({"applications": [], "application_commands": [], "version": "0"})) });
    Router::new()
        .route("/guilds/{guild_id}/roles/{role_id}", get(get_role))
        .route("/guilds/{guild_id}/members-search", post(members_search))
        .route("/guilds/{guild_id}/members/supplemental", post(members_supplemental))
        .route("/channels/preload-messages", post(preload_messages))
        .route("/guilds/{guild_id}/top-emojis", get(|| async { Json(json!({"items": []})) }))
        .route("/emojis/{emoji_id}/guild", get(emoji_guild))
        .route("/stickers/{sticker_id}/guild", get(sticker_guild))
        .route("/users/{user_id}/relationships", get(mutual_friends))
        .route("/users/@me/pomelo-attempt", post(pomelo_attempt))
        .route("/users/@me/mentions/{message_id}", delete(delete_mention))
        .route("/channels/{channel_id}/thread-members/@me/settings", patch(thread_settings))
        .route("/users/@me/application-command-index", empty_index())
        .route("/guilds/{guild_id}/application-command-index", empty_index())
        .route("/channels/{channel_id}/application-command-index", empty_index())
        .route("/applications/{application_id}/application-command-index", empty_index())
        .route("/users/@me/affinities/v2/users", get(|| async { Json(json!({"user_affinities": []})) }))
        .route("/users/@me/affinities/channels", get(|| async { Json(json!({"channel_affinities": []})) }))
        .route("/users/@me/avatars", get(|| async { Json(json!([])) }))
        // No GIF provider is wired up; the picker shows its empty state.
        .route("/gifs/search", get(|| async { Json(json!([])) }))
        .route("/gifs/trending", get(|| async { Json(json!({"categories": [], "gifs": []})) }))
        .route("/gifs/trending-gifs", get(|| async { Json(json!([])) }))
        .route("/gifs/suggest", get(|| async { Json(json!([])) }))
        .route("/gifs/select", post(|| async { no_content() }))
}

async fn get_role(AxState(state): AxState<State>, Auth(me): Auth, Path((guild_id, role_id)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    let rid = parse_id("role_id", &role_id)?;
    let r = crate::db::role(&state.db, g.id, rid).await?.ok_or_else(ApiError::unknown_role)?;
    Ok(Json(r.json()))
}

#[derive(Deserialize)]
struct Paging {
    user_id: Option<String>,
    guild_joined_at: Option<i64>,
}

#[derive(Deserialize)]
struct MemberSearch {
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    sort: Option<i32>,
    #[serde(default)]
    or_query: Option<Value>,
    #[serde(default)]
    and_query: Option<Value>,
    #[serde(default)]
    before: Option<Paging>,
    #[serde(default)]
    after: Option<Paging>,
}

fn values(q: &Value, key: &str, mode: &str) -> Vec<String> {
    q[key][mode]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| match v {
                    Value::String(s) => Some(s.clone()),
                    Value::Number(n) => Some(n.to_string()),
                    _ => None,
                })
                .take(10)
                .collect()
        })
        .unwrap_or_default()
}

fn ids(v: Vec<String>) -> Vec<i64> {
    v.into_iter().filter_map(|s| s.parse().ok()).collect()
}

fn range(q: &Value, key: &str) -> (Option<i64>, Option<i64>) {
    let get = |k: &str| match &q[key]["range"][k] {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    };
    (get("gte"), get("lte"))
}

/// Adds the member-search filters. Each filter narrows the result; values within a
/// filter's or_query match any of them.
fn push_filters(qb: &mut sqlx::QueryBuilder<'_, sqlx::Postgres>, or: &Value, and: &Value) {
    let names: Vec<String> = values(or, "usernames", "or_query").into_iter().chain(values(and, "usernames", "or_query")).collect();
    if !names.is_empty() {
        qb.push(" AND (FALSE");
        for n in names {
            let pat = format!("{}%", n.to_lowercase().replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
            qb.push(" OR lower(u.username) LIKE ").push_bind(pat.clone());
            qb.push(" OR lower(coalesce(u.global_name, '')) LIKE ").push_bind(pat.clone());
            qb.push(" OR lower(coalesce(m.nick, '')) LIKE ").push_bind(pat);
        }
        qb.push(")");
    }
    let user_ids: Vec<i64> = ids(values(or, "user_id", "or_query")).into_iter().chain(ids(values(and, "user_id", "or_query"))).collect();
    if !user_ids.is_empty() {
        qb.push(" AND m.user_id = ANY(").push_bind(user_ids).push(")");
    }
    for q in [or, and] {
        let (gte, lte) = range(q, "user_id");
        if let Some(v) = gte {
            qb.push(" AND m.user_id >= ").push_bind(v);
        }
        if let Some(v) = lte {
            qb.push(" AND m.user_id <= ").push_bind(v);
        }
        for (col, key, q) in [("m.joined_at", "guild_joined_at", q), ("m.communication_disabled_until", "communication_disabled_until", &q["safety_signals"])] {
            let (gte, lte) = range(q, key);
            if let Some(v) = gte {
                qb.push(format!(" AND {col} >= to_timestamp(")).push_bind(v as f64 / 1000.0).push(")");
            }
            if let Some(v) = lte {
                qb.push(format!(" AND {col} <= to_timestamp(")).push_bind(v as f64 / 1000.0).push(")");
            }
        }
        if let Some(p) = q["is_pending"].as_bool() {
            qb.push(" AND m.pending = ").push_bind(p);
        }
    }
    let any_roles: Vec<i64> = ids(values(or, "role_ids", "or_query")).into_iter().chain(ids(values(and, "role_ids", "or_query"))).collect();
    if !any_roles.is_empty() {
        qb.push(" AND m.roles && ").push_bind(any_roles);
    }
    let all_roles: Vec<i64> = ids(values(and, "role_ids", "and_query")).into_iter().chain(ids(values(or, "role_ids", "and_query"))).collect();
    if !all_roles.is_empty() {
        qb.push(" AND m.roles @> ").push_bind(all_roles);
    }
}

/// POST /guilds/{id}/members-search, which the Members page in server settings uses.
async fn members_search(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, Json(body): Json<MemberSearch>) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    if ![perm::MANAGE_GUILD, perm::KICK_MEMBERS, perm::BAN_MEMBERS, perm::MODERATE_MEMBERS].iter().any(|p| ctx.has(*p)) {
        return Err(ApiError::missing_permissions());
    }
    let limit = body.limit.unwrap_or(25).clamp(1, 1000);
    let or = body.or_query.unwrap_or(Value::Null);
    let and = body.and_query.unwrap_or(Value::Null);
    let from = " FROM members m JOIN users u ON u.id = m.user_id WHERE m.guild_id = ";

    let mut count = sqlx::QueryBuilder::<sqlx::Postgres>::new(format!("SELECT count(*){from}"));
    count.push_bind(g.id);
    push_filters(&mut count, &or, &and);
    let total: i64 = count.build_query_scalar().fetch_one(&state.db).await?;

    let cols = MEMBER_COLUMNS.split(", ").map(|c| format!("m.{c}")).collect::<Vec<_>>().join(", ");
    let mut qb = sqlx::QueryBuilder::<sqlx::Postgres>::new(format!("SELECT {cols}{from}"));
    qb.push_bind(g.id);
    push_filters(&mut qb, &or, &and);
    let (by_join, desc) = match body.sort.unwrap_or(1) {
        2 => (true, false),
        3 => (false, true),
        4 => (false, false),
        _ => (true, true),
    };
    for (paging, before) in [(body.after.as_ref(), false), (body.before.as_ref(), true)] {
        let Some(p) = paging else { continue };
        let uid = p.user_id.as_deref().and_then(|s| s.parse::<i64>().ok());
        // "after" continues in the sort direction; "before" goes back against it.
        let op = if desc != before { "<" } else { ">" };
        if by_join {
            if let Some(ts) = p.guild_joined_at {
                qb.push(format!(" AND (m.joined_at, m.user_id) {op} (to_timestamp("))
                    .push_bind(ts as f64 / 1000.0)
                    .push("), ")
                    .push_bind(uid.unwrap_or(if op == "<" { i64::MAX } else { 0 }))
                    .push(")");
            }
        } else if let Some(u) = uid {
            qb.push(format!(" AND m.user_id {op} ")).push_bind(u);
        }
    }
    let d = if desc { "DESC" } else { "ASC" };
    qb.push(if by_join { format!(" ORDER BY m.joined_at {d}, m.user_id {d}") } else { format!(" ORDER BY m.user_id {d}") });
    qb.push(" LIMIT ").push_bind(limit);
    let rows: Vec<MemberRow> = qb.build_query_as().fetch_all(&state.db).await?;

    let users = crate::db::users(&state.db, &rows.iter().map(|m| m.user_id).collect::<Vec<_>>()).await?;
    let members: Vec<Value> = rows
        .iter()
        .map(|m| json!({"member": m.json(users.get(&m.user_id)), "join_source_type": 0, "source_invite_code": null, "inviter_id": null}))
        .collect();
    Ok(Json(json!({
        "guild_id": g.id.to_string(),
        "members": members,
        "page_result_count": rows.len(),
        "total_result_count": total,
    })))
}

#[derive(Deserialize)]
struct Supplemental {
    #[serde(default)]
    user_ids: Vec<String>,
}

async fn members_supplemental(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, Json(body): Json<Supplemental>) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    if !ctx.has(perm::MANAGE_GUILD) {
        return Err(ApiError::missing_permissions());
    }
    if body.user_ids.len() > 200 {
        return Err(ApiError::field("user_ids", "BASE_TYPE_MAX_LENGTH", "Must be 200 or fewer in length."));
    }
    let ids: Vec<i64> = body.user_ids.iter().map(|s| parse_id("user_ids", s)).collect::<ApiResult<_>>()?;
    let rows = crate::db::members_by_ids(&state.db, g.id, &ids).await?;
    Ok(Json(Value::Array(
        rows.iter()
            .map(|m| json!({"user_id": m.user_id.to_string(), "join_source_type": 0, "source_invite_code": null, "inviter_id": null, "integration_type": null}))
            .collect(),
    )))
}

#[derive(Deserialize)]
struct Preload {
    #[serde(default)]
    channel_ids: Vec<String>,
}

/// The last message of each DM the user can see, for the DM list previews.
async fn preload_messages(AxState(state): AxState<State>, Auth(me): Auth, Json(body): Json<Preload>) -> ApiResult<Json<Value>> {
    if body.channel_ids.len() > 100 {
        return Err(ApiError::field("channel_ids", "BASE_TYPE_MAX_LENGTH", "Must be 100 or fewer in length."));
    }
    let mut rows = vec![];
    for id in &body.channel_ids {
        let Ok(a) = channel_access(&state, id, me.id).await else { continue };
        if !a.has(perm::VIEW_CHANNEL | perm::READ_MESSAGE_HISTORY) {
            continue;
        }
        let Some(last) = a.ch.last_message_id else { continue };
        if let Some(m) = state.messages.get(a.ch.id, last).await? {
            rows.push(m);
        }
    }
    Ok(Json(Value::Array(crate::views::messages_json(&state, &rows).await?)))
}

async fn emoji_guild(AxState(state): AxState<State>, Auth(me): Auth, Path(emoji_id): Path<String>) -> ApiResult<Json<Value>> {
    let id = parse_id("emoji_id", &emoji_id)?;
    let gid: Option<i64> = sqlx::query_scalar("SELECT guild_id FROM emojis WHERE id = $1").bind(id).fetch_optional(&state.db).await?;
    let unknown = || ApiError::coded(StatusCode::NOT_FOUND, 10014, "Unknown Emoji");
    guild_if_member(&state, gid.ok_or_else(unknown)?, me.id).await?.map(Json).ok_or_else(unknown)
}

async fn sticker_guild(AxState(state): AxState<State>, Auth(me): Auth, Path(sticker_id): Path<String>) -> ApiResult<Json<Value>> {
    let id = parse_id("sticker_id", &sticker_id)?;
    let gid: Option<i64> = sqlx::query_scalar("SELECT guild_id FROM stickers WHERE id = $1").bind(id).fetch_optional(&state.db).await?;
    let unknown = || ApiError::coded(StatusCode::NOT_FOUND, 10060, "Unknown Sticker");
    guild_if_member(&state, gid.ok_or_else(unknown)?, me.id).await?.map(Json).ok_or_else(unknown)
}

/// A guild is only revealed to its members, since this server has no public discovery.
async fn guild_if_member(state: &State, gid: i64, user_id: i64) -> ApiResult<Option<Value>> {
    if crate::db::member(&state.db, gid, user_id).await?.is_none() {
        return Ok(None);
    }
    let Some(g) = crate::db::guild(&state.db, gid).await? else { return Ok(None) };
    Ok(Some(json!({
        "id": g.id.to_string(), "name": g.name, "icon": g.icon, "description": g.description,
        "features": g.rest_json(&[], &state.cfg.features.guild_features)["features"].clone(),
    })))
}

async fn mutual_friends(AxState(state): AxState<State>, Auth(me): Auth, Path(user_id): Path<String>) -> ApiResult<Json<Value>> {
    let uid = parse_id("user_id", &user_id)?;
    if me.bot || uid == me.id {
        return Ok(Json(json!([])));
    }
    let ids: Vec<i64> = sqlx::query_scalar(
        "SELECT a.target_id FROM relationships a JOIN relationships b ON b.target_id = a.target_id \
         WHERE a.user_id = $1 AND a.type = 1 AND b.user_id = $2 AND b.type = 1 ORDER BY a.target_id",
    )
    .bind(me.id)
    .bind(uid)
    .fetch_all(&state.db)
    .await?;
    let users = crate::db::users(&state.db, &ids).await?;
    Ok(Json(Value::Array(ids.iter().filter_map(|i| users.get(i)).map(|u| u.public_json()).collect())))
}

#[derive(Deserialize)]
struct Pomelo {
    username: String,
}

async fn pomelo_attempt(AxState(state): AxState<State>, Auth(me): Auth, Json(body): Json<Pomelo>) -> ApiResult<Json<Value>> {
    let name = body.username.trim().to_string();
    let mut errs = FormErrors::default();
    super::auth::validate_username(&name, 2, 32, &mut errs, "username");
    errs.into_result()?;
    if name == me.username {
        return Ok(Json(json!({"taken": false})));
    }
    Ok(Json(json!({"taken": crate::db::username_taken(&state.db, &name).await?})))
}

#[derive(Deserialize)]
struct ThreadSettings {
    flags: Option<i32>,
    muted: Option<bool>,
    #[serde(default, with = "super::users::double_option")]
    mute_config: Option<Option<Value>>,
}

async fn thread_settings(AxState(state): AxState<State>, Auth(me): Auth, Path(channel_id): Path<String>, Json(body): Json<ThreadSettings>) -> ApiResult<Response> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    if !channel_type::is_thread(a.ch.kind) {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"));
    }
    let row: Option<(chrono::DateTime<chrono::Utc>, i32, bool, Option<sqlx::types::Json<Value>>)> =
        sqlx::query_as("SELECT join_timestamp, flags, muted, mute_config FROM thread_members WHERE thread_id = $1 AND user_id = $2")
            .bind(a.ch.id)
            .bind(me.id)
            .fetch_optional(&state.db)
            .await?;
    let Some((joined, flags, muted, mute_config)) = row else {
        return Err(ApiError::coded(StatusCode::NOT_FOUND, 10007, "Unknown Member"));
    };
    // The first flag (HAS_INTERACTED) is the server's to set.
    let new_flags = body.flags.map(|f| (f & !1) | (flags & 1)).unwrap_or(flags);
    let new_muted = body.muted.unwrap_or(muted);
    let config_given = body.mute_config.is_some();
    let new_config = match body.mute_config {
        Some(c) => c,
        None => mute_config.map(|c| c.0),
    };
    if new_flags == flags && new_muted == muted && !config_given {
        return Ok(no_content());
    }
    sqlx::query("UPDATE thread_members SET flags = $3, muted = $4, mute_config = $5 WHERE thread_id = $1 AND user_id = $2")
        .bind(a.ch.id)
        .bind(me.id)
        .bind(new_flags)
        .bind(new_muted)
        .bind(new_config.clone().map(sqlx::types::Json))
        .execute(&state.db)
        .await?;
    let v = json!({
        "id": a.ch.id.to_string(), "user_id": me.id.to_string(),
        "join_timestamp": joined.to_rfc3339_opts(chrono::SecondsFormat::Micros, false),
        "flags": new_flags, "muted": new_muted, "mute_config": new_config,
        "guild_id": a.guild_id_json(),
    });
    state.dispatch_user(me.id, "THREAD_MEMBER_UPDATE", v.clone());
    Ok(axum::response::IntoResponse::into_response(Json(v)))
}

/// Recent mentions are worked out on read, so dismissing one only tells the user's other sessions.
async fn delete_mention(AxState(state): AxState<State>, Auth(me): Auth, Path(message_id): Path<String>) -> ApiResult<Response> {
    let id = parse_id("message_id", &message_id)?;
    state.dispatch_user(me.id, "RECENT_MENTION_DELETE", json!({"message_id": id.to_string()}));
    Ok(no_content())
}
