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
        .route("/policies/instance/domains", get(instance_domains))
        .route("/users/@me/relationships", get(list_relationships).post(send_request).delete(bulk_remove))
        .route("/users/@me/relationships/bulk", post(bulk_add))
        .route("/users/@me/relationships/{user_id}", put(put_relationship).delete(delete_relationship).patch(patch_relationship))
        .route("/users/@me/relationships/{user_id}/ignore", put(ignore).delete(unignore))
        // Game relationships come from the social layer SDK, which this server
        // doesn't run, and friend suggestions from contact sync.
        .route("/users/@me/game-relationships", get(|| async { Json(json!([])) }))
        .route("/users/@me/game-relationships/{user_id}/{application_id}", put(unknown_game_relationship).delete(unknown_game_relationship))
        .route("/friend-suggestions", get(|| async { Json(json!([])) }))
        .route("/friend-suggestions/{user_id}", axum::routing::delete(|| async { no_content() }))
        .route("/read-states/ack-bulk", post(ack_bulk))
        .route("/voice/regions", get(voice_regions))
        .route("/guilds/{guild_id}/regions", get(guild_voice_regions))
        .route("/science", post(|| async { no_content() }))
        .route("/track", post(|| async { no_content() }))
        .route("/metrics", post(|| async { no_content() }))
        .route("/metrics/v2", post(|| async { no_content() }))
        .route("/users/@me/affinities/users", get(|| async { Json(json!({"user_affinities": [], "inverse_user_affinities": []})) }))
        .route("/users/@me/affinities/guilds", get(|| async { Json(json!({"guild_affinities": []})) }))
        .route("/users/@me/survey", get(|| async { Json(json!({"survey": null})) }))
        .route("/users/@me/connections", empty_list())
        .route("/users/@me/library", empty_list())
        .route("/users/@me/entitlements/gifts", empty_list())
        .route("/users/@me/guilds/premium/subscription-slots", empty_list())
        .route("/users/@me/billing/payment-sources", empty_list().post(super::commerce::unavailable))
        .route("/users/@me/billing/subscriptions", empty_list().post(super::commerce::unavailable))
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


/// Not part of Discord: lets tools and mods discover how this instance is set up.
async fn instance(AxState(state): AxState<State>) -> Json<Value> {
    let c = &state.cfg;
    Json(json!({
        "name": c.instance.name,
        "description": c.instance.description,
        "api_endpoint": api_root(&state),
        "gateway": c.gateway.public_url,
        "remote_auth": format!("{}/remote-auth", c.gateway.public_url.trim_end_matches('/')),
        "cdn": c.cdn.public_url,
        "api_versions": c.api.versions,
        "default_api_version": c.api.default_version,
        "registration": super::admin::registration_mode(&state).await,
    }))
}

/// Where the API, CDN and gateway live, in Spacebar's shape, so clients that discover an
/// instance from its address alone (Spacebar clients, microcord) can find them.
async fn instance_domains(AxState(state): AxState<State>) -> Json<Value> {
    let c = &state.cfg;
    Json(json!({
        "cdn": c.cdn.public_url.trim_end_matches('/'),
        "gateway": c.gateway.public_url.trim_end_matches('/'),
        "apiEndpoint": api_root(&state),
        "defaultApiVersion": c.api.default_version.to_string(),
    }))
}

/// `GET /.well-known/spacebar` at the instance's origin: names the API root, without a version.
pub async fn well_known_spacebar(AxState(state): AxState<State>) -> Json<Value> {
    Json(json!({ "api": api_root(&state) }))
}

fn api_root(state: &State) -> String {
    format!("{}/api", state.cfg.api.public_url.trim_end_matches('/'))
}

async fn country_code(AxState(state): AxState<State>) -> Json<Value> {
    Json(json!({ "country_code": state.cfg.instance.country_code }))
}

async fn voice_regions() -> Json<Value> {
    Json(json!([{ "id": "local", "name": "Local", "optimal": true, "deprecated": false, "custom": false }]))
}

/// The guild's voice regions; like Discord, an unknown guild or one the caller
/// isn't in is 404 Unknown Guild rather than the region list.
async fn guild_voice_regions(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    super::guilds::guild_access(&state, &guild_id, me.id).await?;
    Ok(voice_regions().await)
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
        let Ok(cid) = parse_id("channel_id", &it.channel_id) else { continue };
        let Ok(mid) = parse_id("message_id", &it.message_id) else { continue };
        let kind = it.read_state_type.unwrap_or(0);
        if kind != 0 {
            // Guild features need membership; user features are the user's own.
            let ok = match kind as i16 {
                super::read_states::NOTIFICATION_CENTER | super::read_states::MESSAGE_REQUESTS => cid == me.id,
                1..=4 => crate::db::member(&state.db, cid, me.id).await?.is_some(),
                _ => false,
            };
            if ok {
                super::read_states::store(&state, me.id, kind as i16, cid, mid).await?;
            }
            continue;
        }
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
    pub const NONE: i16 = 0;
    pub const FRIEND: i16 = 1;
    pub const BLOCKED: i16 = 2;
    pub const INCOMING: i16 = 3;
    pub const OUTGOING: i16 = 4;
}

pub async fn relationships_json(state: &State, user_id: i64) -> ApiResult<Vec<Value>> {
    let rows: Vec<(i64, i16, Option<String>, chrono::DateTime<chrono::Utc>, bool, Option<String>)> =
        sqlx::query_as("SELECT target_id, type, nickname, since, ignored, note FROM relationships WHERE user_id = $1")
            .bind(user_id)
            .fetch_all(&state.db)
            .await?;
    let ids: Vec<i64> = rows.iter().map(|r| r.0).collect();
    let users = crate::db::users(&state.db, &ids).await?;
    Ok(rows
        .iter()
        .filter_map(|(id, kind, nick, since, ignored, note)| Some(rel_json(*id, *kind, nick.as_deref(), users.get(id)?.public_json(), since, *ignored, note.as_deref())))
        .collect())
}

fn rel_json(id: i64, kind: i16, nick: Option<&str>, user: Value, since: &chrono::DateTime<chrono::Utc>, ignored: bool, note: Option<&str>) -> Value {
    let mut v = json!({
        "id": id.to_string(),
        "type": kind,
        "nickname": nick,
        "user": user,
        "since": crate::models::ts(since),
        "user_ignored": ignored,
        "is_spam_request": false,
        "stranger_request": false,
    });
    if let Some(n) = note {
        v["note"] = json!(n);
    }
    v
}

/// One relationship as clients see it, for RELATIONSHIP_ADD.
async fn rel_row(state: &State, user_id: i64, target: i64) -> ApiResult<Option<Value>> {
    let row: Option<(i16, Option<String>, chrono::DateTime<chrono::Utc>, bool, Option<String>)> =
        sqlx::query_as("SELECT type, nickname, since, ignored, note FROM relationships WHERE user_id = $1 AND target_id = $2")
            .bind(user_id)
            .bind(target)
            .fetch_optional(&state.db)
            .await?;
    let Some((kind, nick, since, ignored, note)) = row else { return Ok(None) };
    let u = crate::db::user(&state.db, target).await?.ok_or_else(ApiError::unknown_user)?;
    Ok(Some(rel_json(target, kind, nick.as_deref(), u.public_json(), &since, ignored, note.as_deref())))
}

async fn list_relationships(AxState(state): AxState<State>, Auth(me): Auth) -> ApiResult<Json<Value>> {
    Ok(Json(Value::Array(relationships_json(&state, me.id).await?)))
}

async fn set_rel(state: &State, user_id: i64, target: i64, kind: i16) -> ApiResult<()> {
    set_rel_note(state, user_id, target, kind, None).await
}

/// Sets the relationship type, keeping an ignore. The note only stays on
/// pending requests.
async fn set_rel_note(state: &State, user_id: i64, target: i64, kind: i16, note: Option<&str>) -> ApiResult<()> {
    sqlx::query(
        "INSERT INTO relationships (user_id, target_id, type, note) VALUES ($1,$2,$3,$4)
         ON CONFLICT (user_id, target_id) DO UPDATE SET type = EXCLUDED.type, since = now(), note = EXCLUDED.note",
    )
    .bind(user_id)
    .bind(target)
    .bind(kind)
    .bind(note)
    .execute(&state.db)
    .await?;
    if let Some(v) = rel_row(state, user_id, target).await? {
        state.dispatch_user(user_id, "RELATIONSHIP_ADD", v);
    }
    Ok(())
}

/// Ends a relationship. An ignore outlives it as a relationship of type NONE.
async fn clear_rel(state: &State, user_id: i64, target: i64) -> ApiResult<Option<i16>> {
    let old: Option<(i16, bool)> = sqlx::query_as("SELECT type, ignored FROM relationships WHERE user_id = $1 AND target_id = $2")
        .bind(user_id)
        .bind(target)
        .fetch_optional(&state.db)
        .await?;
    let Some((k, ignored)) = old else { return Ok(None) };
    if k == rel::NONE {
        return Ok(None);
    }
    if ignored {
        sqlx::query("UPDATE relationships SET type = 0, nickname = NULL, note = NULL WHERE user_id = $1 AND target_id = $2")
            .bind(user_id)
            .bind(target)
            .execute(&state.db)
            .await?;
    } else {
        sqlx::query("DELETE FROM relationships WHERE user_id = $1 AND target_id = $2").bind(user_id).bind(target).execute(&state.db).await?;
    }
    state.dispatch_user(user_id, "RELATIONSHIP_REMOVE", json!({"id": target.to_string(), "type": k}));
    if ignored {
        if let Some(v) = rel_row(state, user_id, target).await? {
            state.dispatch_user(user_id, "RELATIONSHIP_ADD", v);
        }
    }
    Ok(Some(k))
}

async fn rel_type(state: &State, user_id: i64, target: i64) -> ApiResult<Option<i16>> {
    Ok(sqlx::query_scalar("SELECT type FROM relationships WHERE user_id = $1 AND target_id = $2 AND type <> 0")
        .bind(user_id)
        .bind(target)
        .fetch_optional(&state.db)
        .await?)
}

/// Sends a friend request, or accepts one that is already incoming.
async fn befriend(state: &State, me: i64, target: i64, note: Option<&str>) -> ApiResult<()> {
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
            set_rel(state, target, me, rel::FRIEND).await?;
            super::notification_center::complete(state, me, "friend_request_pending", target).await;
            super::notification_center::create(state, target, "friend_request_accepted", Some(me), "", &format!("https://discord.com/users/{me}")).await;
            Ok(())
        }
        prev => {
            set_rel_note(state, me, target, rel::OUTGOING, note).await?;
            set_rel_note(state, target, me, rel::INCOMING, note).await?;
            if prev != Some(rel::OUTGOING) {
                super::notification_center::create(state, target, "friend_request_pending", Some(me), "", "https://discord.com/users/@me/relationships").await;
            }
            Ok(())
        }
    }
}

/// Makes two users friends straight away (friend invites). Fails if either has blocked the other.
pub async fn make_friends(state: &State, a: i64, b: i64) -> ApiResult<()> {
    if a == b {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 80003, "Cannot send friend request to self"));
    }
    if rel_type(state, a, b).await? == Some(rel::BLOCKED) || rel_type(state, b, a).await? == Some(rel::BLOCKED) {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 80001, "Friend request blocked"));
    }
    if rel_type(state, a, b).await? != Some(rel::FRIEND) {
        set_rel(state, a, b, rel::FRIEND).await?;
        set_rel(state, b, a, rel::FRIEND).await?;
    }
    Ok(())
}

#[derive(Deserialize)]
struct SendRequest {
    username: String,
    #[serde(default)]
    discriminator: Option<Value>,
    #[serde(default)]
    note: Option<String>,
}

fn check_note(note: Option<String>) -> ApiResult<Option<String>> {
    let note = note.map(|n| n.trim().to_string()).filter(|n| !n.is_empty());
    if note.as_ref().is_some_and(|n| n.chars().count() > 120) {
        return Err(ApiError::field("note", "BASE_TYPE_MAX_LENGTH", "Must be 120 or fewer in length."));
    }
    Ok(note)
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
    let note = check_note(b.note)?;
    befriend(&state, me.id, target, note.as_deref()).await?;
    Ok(no_content())
}

#[derive(Deserialize, Default)]
struct PutRelationship {
    #[serde(rename = "type")]
    kind: Option<i16>,
    #[serde(default)]
    note: Option<String>,
}

async fn put_relationship(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path(user_id): Path<String>,
    body: Option<Json<PutRelationship>>,
) -> ApiResult<Response> {
    let target = parse_id("user_id", &user_id)?;
    crate::db::user(&state.db, target).await?.ok_or_else(ApiError::unknown_user)?;
    let b = body.map(|b| b.0).unwrap_or_default();
    let kind = b.kind.unwrap_or(rel::FRIEND);
    let note = check_note(b.note)?;
    if kind == rel::BLOCKED {
        // Blocking drops any friendship or request on both sides.
        if rel_type(&state, target, me.id).await?.is_some_and(|k| k != rel::BLOCKED) {
            clear_rel(&state, target, me.id).await?;
        }
        set_rel(&state, me.id, target, rel::BLOCKED).await?;
    } else {
        befriend(&state, me.id, target, note.as_deref()).await?;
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
    if old != Some(rel::BLOCKED) && rel_type(&state, target, me.id).await? != Some(rel::BLOCKED) {
        clear_rel(&state, target, me.id).await?;
    }
    Ok(no_content())
}

/// Ignoring hides a user without blocking them.
async fn ignore(AxState(state): AxState<State>, Auth(me): Auth, Path(user_id): Path<String>) -> ApiResult<Response> {
    let target = parse_id("user_id", &user_id)?;
    if target == me.id {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50035, "You cannot ignore yourself"));
    }
    crate::db::user(&state.db, target).await?.ok_or_else(ApiError::unknown_user)?;
    let existed: Option<bool> = sqlx::query_scalar("SELECT ignored FROM relationships WHERE user_id = $1 AND target_id = $2")
        .bind(me.id)
        .bind(target)
        .fetch_optional(&state.db)
        .await?;
    if existed == Some(true) {
        return Ok(no_content());
    }
    sqlx::query(
        "INSERT INTO relationships (user_id, target_id, type, ignored) VALUES ($1, $2, 0, true)
         ON CONFLICT (user_id, target_id) DO UPDATE SET ignored = true",
    )
    .bind(me.id)
    .bind(target)
    .execute(&state.db)
    .await?;
    if let Some(v) = rel_row(&state, me.id, target).await? {
        if existed.is_some() {
            state.dispatch_user(me.id, "RELATIONSHIP_UPDATE", json!({"id": v["id"], "type": v["type"], "nickname": v["nickname"], "user_ignored": true}));
        } else {
            state.dispatch_user(me.id, "RELATIONSHIP_ADD", v);
        }
    }
    Ok(no_content())
}

async fn unignore(AxState(state): AxState<State>, Auth(me): Auth, Path(user_id): Path<String>) -> ApiResult<Response> {
    let target = parse_id("user_id", &user_id)?;
    let row: Option<(i16, bool, Option<String>)> = sqlx::query_as("SELECT type, ignored, nickname FROM relationships WHERE user_id = $1 AND target_id = $2")
        .bind(me.id)
        .bind(target)
        .fetch_optional(&state.db)
        .await?;
    match row {
        Some((rel::NONE, true, _)) => {
            sqlx::query("DELETE FROM relationships WHERE user_id = $1 AND target_id = $2").bind(me.id).bind(target).execute(&state.db).await?;
            state.dispatch_user(me.id, "RELATIONSHIP_REMOVE", json!({"id": target.to_string(), "type": rel::NONE}));
        }
        Some((kind, true, nick)) => {
            sqlx::query("UPDATE relationships SET ignored = false WHERE user_id = $1 AND target_id = $2").bind(me.id).bind(target).execute(&state.db).await?;
            state.dispatch_user(me.id, "RELATIONSHIP_UPDATE", json!({"id": target.to_string(), "type": kind, "nickname": nick, "user_ignored": false}));
        }
        _ => {}
    }
    Ok(no_content())
}

#[derive(Deserialize, Default)]
struct BulkRemoveQuery {
    relationship_type: Option<i16>,
    #[serde(default, deserialize_with = "crate::qbool::opt")]
    only_spam: Option<bool>,
}

#[derive(Deserialize, Default)]
struct BulkRemoveBody {
    #[serde(default)]
    filters: Vec<i64>,
}

/// Declines incoming friend requests in bulk. Nothing here is flagged as spam,
/// so the spam filter matches no request.
async fn bulk_remove(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    axum::extract::Query(q): axum::extract::Query<BulkRemoveQuery>,
    body: Option<Json<BulkRemoveBody>>,
) -> ApiResult<Response> {
    if q.relationship_type.is_some_and(|t| t != rel::INCOMING) {
        return Err(ApiError::field("relationship_type", "BASE_TYPE_CHOICES", "Value must be one of (3,)."));
    }
    let filters = body.map(|b| b.0.filters).unwrap_or_default();
    if filters.iter().any(|f| !matches!(f, 1 | 2)) {
        return Err(ApiError::field("filters", "BASE_TYPE_CHOICES", "Value must be one of (1, 2)."));
    }
    if filters.contains(&1) || q.only_spam == Some(true) {
        return Ok(no_content());
    }
    let only_ignored = filters.contains(&2);
    let targets: Vec<i64> = sqlx::query_scalar("SELECT target_id FROM relationships WHERE user_id = $1 AND type = 3 AND (ignored OR NOT $2)")
        .bind(me.id)
        .bind(only_ignored)
        .fetch_all(&state.db)
        .await?;
    for t in targets {
        clear_rel(&state, me.id, t).await?;
        if rel_type(&state, t, me.id).await? == Some(rel::OUTGOING) {
            clear_rel(&state, t, me.id).await?;
        }
    }
    Ok(no_content())
}

#[derive(Deserialize)]
struct BulkAdd {
    user_ids: Vec<String>,
    #[allow(dead_code)]
    #[serde(default)]
    token: Option<String>,
}

/// Sends friend requests to several users at once (Discord uses it after
/// contact sync).
async fn bulk_add(AxState(state): AxState<State>, Auth(me): Auth, Json(b): Json<BulkAdd>) -> ApiResult<Json<Value>> {
    if b.user_ids.len() > 100 {
        return Err(ApiError::field("user_ids", "BASE_TYPE_MAX_LENGTH", "Must be 100 or fewer in length."));
    }
    let (mut ok, mut failed) = (vec![], vec![]);
    for id in b.user_ids {
        let target = id.parse::<i64>().ok();
        let exists = match target {
            Some(t) => crate::db::user(&state.db, t).await?.is_some_and(|u| !u.bot),
            None => false,
        };
        match target {
            Some(t) if exists && befriend(&state, me.id, t, None).await.is_ok() => ok.push(json!(id)),
            _ => failed.push(json!(id)),
        }
    }
    Ok(Json(json!({ "successful_requests": ok, "failed_requests": failed })))
}

async fn unknown_game_relationship() -> ApiError {
    ApiError::coded(StatusCode::NOT_FOUND, 10070, "Unknown Relationship")
}
