//! Gateway discovery, relationships, bulk acks, and the small endpoints the
//! official client calls on startup that only need a harmless answer.

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::{no_content, parse_id, Auth};
use crate::error::{ApiError, ApiResult};
use crate::state::State;

pub fn routes() -> Router<State> {
    let empty_list = || get(|| async { Json(json!([])) });
    Router::new()
        .route("/gateway", get(gateway))
        .route("/gateway/bot", get(gateway_bot))
        .route("/instance", get(instance))
        .route("/oauth2/applications/@me", get(own_application))
        .route("/applications/@me", get(own_application))
        .route("/users/@me/relationships", get(list_relationships).post(send_request))
        .route("/users/@me/relationships/{user_id}", put(put_relationship).delete(delete_relationship).patch(patch_relationship))
        .route("/read-states/ack-bulk", post(ack_bulk))
        .route("/voice/regions", get(voice_regions))
        .route("/guilds/{guild_id}/regions", get(voice_regions))
        .route("/science", post(|| async { no_content() }))
        .route("/track", post(|| async { no_content() }))
        .route("/metrics", post(|| async { no_content() }))
        .route("/metrics/v2", post(|| async { no_content() }))
        .route("/users/@me/affinities/users", get(|| async { Json(json!({"user_affinities": [], "inverse_user_affinities": []})) }))
        .route("/users/@me/affinities/guilds", get(|| async { Json(json!({"guild_affinities": []})) }))
        .route("/users/@me/survey", get(|| async { Json(json!({"survey": null})) }))
        .route("/users/@me/connections", empty_list())
        .route("/users/@me/library", empty_list())
        .route("/users/@me/mentions", empty_list())
        .route("/users/@me/entitlements/gifts", empty_list())
        .route("/users/@me/guilds/premium/subscription-slots", empty_list())
        .route("/users/@me/billing/payment-sources", empty_list())
        .route("/users/@me/billing/subscriptions", empty_list())
        .route("/users/@me/billing/country-code", get(country_code))
        .route("/users/@me/billing/localized-pricing-promo", get(|| async { Json(json!({"localized_pricing_promo": null})) }))
        .route("/users/@me/collectibles-purchases", empty_list())
        .route("/users/@me/notes", get(list_notes))
        .route("/users/@me/notes/{user_id}", get(get_note).put(put_note))
        .route("/applications/detectable", empty_list())
        .route("/outbound-promotions", empty_list())
        .route("/promotions", empty_list())
        .route("/sticker-packs", get(|| async { Json(json!({"sticker_packs": []})) }))
        .route("/guilds/{guild_id}/premium/subscriptions", empty_list())
        .route("/guilds/{guild_id}/integrations", empty_list())
}

async fn gateway(AxState(state): AxState<State>) -> Json<Value> {
    Json(json!({ "url": state.cfg.gateway.public_url }))
}

async fn gateway_bot(AxState(state): AxState<State>, Auth(_me): Auth) -> Json<Value> {
    Json(json!({
        "url": state.cfg.gateway.public_url,
        "shards": 1,
        "session_start_limit": {"total": 1000, "remaining": 1000, "reset_after": 0, "max_concurrency": 1},
    }))
}

/// Bot libraries ask for "their" application at login. Every account here doubles as its own
/// application, so a library can log in with a normal account token.
async fn own_application(Auth(me): Auth) -> Json<Value> {
    let user = me.public_json();
    Json(json!({
        "id": me.id.to_string(),
        "name": me.username,
        "icon": null,
        "description": "",
        "summary": "",
        "type": null,
        "bot_public": false,
        "bot_require_code_grant": false,
        "verify_key": "",
        "flags": 0,
        "owner": user,
        "bot": user,
        "team": null,
        "rpc_origins": [],
        "install_params": null,
        "approximate_guild_count": 0,
    }))
}

/// Not part of Discord: lets tools and mods discover how this instance is set up.
async fn instance(AxState(state): AxState<State>) -> Json<Value> {
    let c = &state.cfg;
    Json(json!({
        "name": c.instance.name,
        "description": c.instance.description,
        "api_endpoint": format!("{}/api", c.api.public_url.trim_end_matches('/')),
        "gateway": c.gateway.public_url,
        "cdn": c.cdn.public_url,
        "api_versions": c.api.versions,
        "default_api_version": c.api.default_version,
        "registration": c.registration.mode,
    }))
}

async fn country_code(AxState(state): AxState<State>) -> Json<Value> {
    Json(json!({ "country_code": state.cfg.instance.country_code }))
}

async fn voice_regions() -> Json<Value> {
    Json(json!([{ "id": "local", "name": "Local", "optimal": true, "deprecated": false, "custom": false }]))
}

/// All of the user's notes as {user_id: note}, which READY also carries.
pub async fn notes_map(state: &State, user_id: i64) -> ApiResult<Value> {
    let rows: Vec<(i64, String)> = sqlx::query_as("SELECT target_id, note FROM user_notes WHERE user_id = $1").bind(user_id).fetch_all(&state.db).await?;
    Ok(Value::Object(rows.into_iter().map(|(t, n)| (t.to_string(), json!(n))).collect()))
}

async fn list_notes(AxState(state): AxState<State>, Auth(me): Auth) -> ApiResult<Json<Value>> {
    Ok(Json(notes_map(&state, me.id).await?))
}

async fn get_note(AxState(state): AxState<State>, Auth(me): Auth, Path(user_id): Path<String>) -> ApiResult<Json<Value>> {
    let target = parse_id("user_id", &user_id)?;
    let note: Option<String> = sqlx::query_scalar("SELECT note FROM user_notes WHERE user_id = $1 AND target_id = $2").bind(me.id).bind(target).fetch_optional(&state.db).await?;
    let note = note.ok_or_else(|| ApiError::coded(StatusCode::NOT_FOUND, 10013, "Unknown User"))?;
    Ok(Json(json!({"user_id": me.id.to_string(), "note_user_id": target.to_string(), "note": note})))
}

#[derive(Deserialize)]
struct PutNote {
    #[serde(default)]
    note: Option<String>,
}

async fn put_note(AxState(state): AxState<State>, Auth(me): Auth, Path(user_id): Path<String>, Json(b): Json<PutNote>) -> ApiResult<Response> {
    let target = parse_id("user_id", &user_id)?;
    if crate::db::user(&state.db, target).await?.is_none() {
        return Err(ApiError::unknown_user());
    }
    let note = b.note.unwrap_or_default();
    if note.chars().count() > 256 {
        return Err(ApiError::field("note", "BASE_TYPE_MAX_LENGTH", "Must be 256 or fewer in length."));
    }
    if note.is_empty() {
        sqlx::query("DELETE FROM user_notes WHERE user_id = $1 AND target_id = $2").bind(me.id).bind(target).execute(&state.db).await?;
    } else {
        sqlx::query("INSERT INTO user_notes (user_id, target_id, note) VALUES ($1,$2,$3) ON CONFLICT (user_id, target_id) DO UPDATE SET note = $3")
            .bind(me.id)
            .bind(target)
            .bind(&note)
            .execute(&state.db)
            .await?;
    }
    state.dispatch_user(me.id, "USER_NOTE_UPDATE", json!({"id": target.to_string(), "note": note}));
    Ok(no_content())
}

// ----- read states -----

#[derive(Deserialize)]
struct AckBulkItem {
    channel_id: String,
    message_id: String,
    #[serde(default)]
    read_state_type: Option<i32>,
}

#[derive(Deserialize)]
struct AckBulk {
    read_states: Vec<AckBulkItem>,
}

async fn ack_bulk(AxState(state): AxState<State>, Auth(me): Auth, Json(b): Json<AckBulk>) -> ApiResult<Response> {
    for it in b.read_states.iter().take(100) {
        if it.read_state_type.unwrap_or(0) != 0 {
            continue;
        }
        let Ok(cid) = parse_id("channel_id", &it.channel_id) else { continue };
        let Ok(mid) = parse_id("message_id", &it.message_id) else { continue };
        // Skip channels the user cannot see instead of failing the whole batch.
        if super::channels::channel_access(&state, &it.channel_id, me.id).await.is_err() {
            continue;
        }
        super::channels::ack(&state, me.id, cid, mid, 0, false).await?;
    }
    Ok(no_content())
}

// ----- relationships -----

pub mod rel {
    pub const FRIEND: i16 = 1;
    pub const BLOCKED: i16 = 2;
    pub const INCOMING: i16 = 3;
    pub const OUTGOING: i16 = 4;
}

pub async fn relationships_json(state: &State, user_id: i64) -> ApiResult<Vec<Value>> {
    let rows: Vec<(i64, i16, Option<String>, chrono::DateTime<chrono::Utc>)> =
        sqlx::query_as("SELECT target_id, type, nickname, since FROM relationships WHERE user_id = $1")
            .bind(user_id)
            .fetch_all(&state.db)
            .await?;
    let ids: Vec<i64> = rows.iter().map(|r| r.0).collect();
    let users = crate::db::users(&state.db, &ids).await?;
    Ok(rows
        .iter()
        .filter_map(|(id, kind, nick, since)| {
            let u = users.get(id)?;
            Some(json!({
                "id": id.to_string(),
                "type": kind,
                "nickname": nick,
                "user": u.public_json(),
                "since": crate::models::ts(since),
            }))
        })
        .collect())
}

async fn list_relationships(AxState(state): AxState<State>, Auth(me): Auth) -> ApiResult<Json<Value>> {
    Ok(Json(Value::Array(relationships_json(&state, me.id).await?)))
}

async fn set_rel(state: &State, user_id: i64, target: i64, kind: i16) -> ApiResult<()> {
    sqlx::query(
        "INSERT INTO relationships (user_id, target_id, type) VALUES ($1,$2,$3)
         ON CONFLICT (user_id, target_id) DO UPDATE SET type = EXCLUDED.type, since = now()",
    )
    .bind(user_id)
    .bind(target)
    .bind(kind)
    .execute(&state.db)
    .await?;
    let u = crate::db::user(&state.db, target).await?.ok_or_else(ApiError::unknown_user)?;
    state.dispatch_user(
        user_id,
        "RELATIONSHIP_ADD",
        json!({"id": target.to_string(), "type": kind, "nickname": null, "user": u.public_json(), "since": crate::models::ts(&chrono::Utc::now())}),
    );
    Ok(())
}

async fn clear_rel(state: &State, user_id: i64, target: i64) -> ApiResult<Option<i16>> {
    let old: Option<i16> = sqlx::query_scalar("DELETE FROM relationships WHERE user_id = $1 AND target_id = $2 RETURNING type")
        .bind(user_id)
        .bind(target)
        .fetch_optional(&state.db)
        .await?;
    if let Some(k) = old {
        state.dispatch_user(user_id, "RELATIONSHIP_REMOVE", json!({"id": target.to_string(), "type": k}));
    }
    Ok(old)
}

async fn rel_type(state: &State, user_id: i64, target: i64) -> ApiResult<Option<i16>> {
    Ok(sqlx::query_scalar("SELECT type FROM relationships WHERE user_id = $1 AND target_id = $2")
        .bind(user_id)
        .bind(target)
        .fetch_optional(&state.db)
        .await?)
}

/// Sends a friend request, or accepts one that is already incoming.
async fn befriend(state: &State, me: i64, target: i64) -> ApiResult<()> {
    if me == target {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 80003, "Cannot send friend request to self"));
    }
    if rel_type(state, target, me).await? == Some(rel::BLOCKED) {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 80001, "Friend request blocked"));
    }
    match rel_type(state, me, target).await? {
        Some(rel::FRIEND) => Ok(()),
        Some(rel::INCOMING) => {
            set_rel(state, me, target, rel::FRIEND).await?;
            set_rel(state, target, me, rel::FRIEND).await
        }
        _ => {
            set_rel(state, me, target, rel::OUTGOING).await?;
            set_rel(state, target, me, rel::INCOMING).await
        }
    }
}

#[derive(Deserialize)]
struct SendRequest {
    username: String,
    #[serde(default)]
    discriminator: Option<Value>,
}

async fn send_request(AxState(state): AxState<State>, Auth(me): Auth, Json(b): Json<SendRequest>) -> ApiResult<Response> {
    let disc = match &b.discriminator {
        Some(Value::String(s)) => s.parse::<i16>().unwrap_or(0),
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0) as i16,
        _ => 0,
    };
    let target: Option<i64> = sqlx::query_scalar("SELECT id FROM users WHERE lower(username) = lower($1) AND discriminator = $2 AND NOT deleted")
        .bind(b.username.trim())
        .bind(disc)
        .fetch_optional(&state.db)
        .await?;
    let Some(target) = target else {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 80004, "No users with DiscordTag exist"));
    };
    befriend(&state, me.id, target).await?;
    Ok(no_content())
}

#[derive(Deserialize, Default)]
struct PutRelationship {
    #[serde(rename = "type")]
    kind: Option<i16>,
}

async fn put_relationship(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path(user_id): Path<String>,
    body: Option<Json<PutRelationship>>,
) -> ApiResult<Response> {
    let target = parse_id("user_id", &user_id)?;
    crate::db::user(&state.db, target).await?.ok_or_else(ApiError::unknown_user)?;
    let kind = body.and_then(|b| b.0.kind).unwrap_or(rel::FRIEND);
    if kind == rel::BLOCKED {
        // Blocking drops any friendship or request on both sides.
        if rel_type(&state, target, me.id).await?.is_some_and(|k| k != rel::BLOCKED) {
            clear_rel(&state, target, me.id).await?;
        }
        set_rel(&state, me.id, target, rel::BLOCKED).await?;
    } else {
        befriend(&state, me.id, target).await?;
    }
    Ok(no_content())
}

#[derive(Deserialize)]
struct PatchRelationship {
    nickname: Option<String>,
}

/// Sets the private nickname shown for a friend.
async fn patch_relationship(AxState(state): AxState<State>, Auth(me): Auth, Path(user_id): Path<String>, Json(b): Json<PatchRelationship>) -> ApiResult<Response> {
    let target = parse_id("user_id", &user_id)?;
    let nick = b.nickname.filter(|n| !n.is_empty());
    if nick.as_ref().is_some_and(|n| n.chars().count() > 32) {
        return Err(ApiError::field("nickname", "BASE_TYPE_MAX_LENGTH", "Must be 32 or fewer in length."));
    }
    let kind: Option<i16> = sqlx::query_scalar("UPDATE relationships SET nickname = $3 WHERE user_id = $1 AND target_id = $2 RETURNING type")
        .bind(me.id)
        .bind(target)
        .bind(&nick)
        .fetch_optional(&state.db)
        .await?;
    let kind = kind.ok_or_else(|| ApiError::coded(axum::http::StatusCode::NOT_FOUND, 10070, "Unknown Relationship"))?;
    state.dispatch_user(me.id, "RELATIONSHIP_UPDATE", json!({"id": target.to_string(), "type": kind, "nickname": nick}));
    Ok(no_content())
}

async fn delete_relationship(AxState(state): AxState<State>, Auth(me): Auth, Path(user_id): Path<String>) -> ApiResult<Response> {
    let target = parse_id("user_id", &user_id)?;
    let old = clear_rel(&state, me.id, target).await?;
    if old != Some(rel::BLOCKED) {
        if rel_type(&state, target, me.id).await? != Some(rel::BLOCKED) {
            clear_rel(&state, target, me.id).await?;
        }
    }
    Ok(no_content())
}
