//! Incoming webhooks: management (authenticated) and execution (by token).

use std::sync::OnceLock;
use std::time::{Duration, Instant};

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use dashmap::DashMap;
use rand::Rng;
use serde::Deserialize;
use serde_json::{json, Value};

use super::channels::{parse_mentions, AllowedMentions};
use super::users::double_option;
use super::{no_content, parse_id, Auth};
use crate::error::{ApiError, ApiResult};
use crate::models::{ChannelRow, UserRow};
use crate::permissions as perm;
use crate::state::State;
use crate::store::NewMessage;

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct WebhookRow {
    pub id: i64,
    #[sqlx(rename = "type")]
    pub kind: i16,
    pub guild_id: i64,
    pub channel_id: i64,
    pub user_id: Option<i64>,
    pub name: String,
    pub avatar: Option<String>,
    pub token: String,
    pub source_guild_id: Option<i64>,
    pub source_channel_id: Option<i64>,
}

pub const COLUMNS: &str = "id, type, guild_id, channel_id, user_id, name, avatar, token, source_guild_id, source_channel_id";

impl WebhookRow {
    pub fn json(&self, state: &State, creator: Option<&UserRow>) -> Value {
        if self.kind == 2 {
            // Follower webhooks have no token and point at what they follow.
            return json!({
                "id": self.id.to_string(), "type": 2, "guild_id": self.guild_id.to_string(),
                "channel_id": self.channel_id.to_string(), "name": self.name, "avatar": self.avatar,
                "application_id": null, "user": creator.map(|u| u.public_json()),
                "source_guild": {"id": self.source_guild_id.map(|i| i.to_string())},
                "source_channel": {"id": self.source_channel_id.map(|i| i.to_string())},
            });
        }
        let mut v = json!({
            "id": self.id.to_string(),
            "type": self.kind,
            "guild_id": self.guild_id.to_string(),
            "channel_id": self.channel_id.to_string(),
            "name": self.name,
            "avatar": self.avatar,
            "application_id": null,
            "token": self.token,
            "url": format!("{}/api/webhooks/{}/{}", state.cfg.api.public_url.trim_end_matches('/'), self.id, self.token),
        });
        if let Some(u) = creator {
            v["user"] = u.public_json();
        }
        v
    }

    fn author(&self, name: Option<&str>, avatar: Option<String>) -> Value {
        json!({
            "id": self.id.to_string(),
            "username": name.unwrap_or(&self.name),
            "discriminator": "0000",
            "global_name": null,
            "avatar": avatar.or_else(|| self.avatar.clone()),
            "bot": true,
            "public_flags": 0,
            "flags": 0,
        })
    }
}

pub fn routes() -> Router<State> {
    Router::new()
        .route("/channels/{channel_id}/webhooks", get(channel_webhooks).post(create))
        .route("/guilds/{guild_id}/webhooks", get(guild_webhooks))
        .route("/webhooks/{webhook_id}", get(get_hook).patch(patch_hook).delete(delete_hook))
        .route("/webhooks/{webhook_id}/{token}", get(get_by_token).patch(patch_by_token).delete(delete_by_token).post(execute_any))
        .route("/webhooks/{webhook_id}/{token}/{service}", get(service_check).post(service_execute))
        .route(
            "/webhooks/{webhook_id}/{token}/messages/{message_id}",
            get(get_message_any).patch(edit_message_any).delete(delete_message_any),
        )
}

// Interaction tokens share the webhook routes: followups and the original reply.

async fn execute_any(AxState(state): AxState<State>, Path((id, token)): Path<(String, String)>, req: axum::extract::Request) -> ApiResult<Response> {
    use axum::extract::{FromRequest, FromRequestParts};
    if super::interactions::is_token(&token) {
        let body = super::uploads::MessageBody::<Value>::from_request(req, &state).await?;
        return super::interactions::followup(&state, &id, &token, body).await;
    }
    let (mut parts, body) = req.into_parts();
    let q = match Query::<ExecuteQuery>::from_request_parts(&mut parts, &state).await {
        Ok(q) => q.0,
        Err(rej) => return Ok(rej.into_response()),
    };
    let body = super::uploads::MessageBody::<Execute>::from_request(axum::extract::Request::from_parts(parts, body), &state).await?;
    execute(AxState(state), Path((id, token)), Query(q), body).await
}

fn unknown_service() -> ApiError {
    ApiError::coded(axum::http::StatusCode::NOT_FOUND, 0, "404: Not Found")
}

/// GET /webhooks/{id}/{token}/{service}: checks the webhook and that the service is supported.
async fn service_check(AxState(state): AxState<State>, Path((id, token, service)): Path<(String, String, String)>) -> ApiResult<Json<Value>> {
    if service != "slack" && service != "github" {
        return Err(unknown_service());
    }
    hook_by_token(&state, &id, &token).await?;
    Ok(Json(json!({"message": "OK"})))
}

/// POST /webhooks/{id}/{token}/{slack|github}: posts a Slack- or GitHub-style payload.
async fn service_execute(
    AxState(state): AxState<State>,
    Path((id, token, service)): Path<(String, String, String)>,
    Query(q): Query<ExecuteQuery>,
    headers: axum::http::HeaderMap,
    Json(b): Json<Value>,
) -> ApiResult<Response> {
    let body = match service.as_str() {
        "slack" => super::service_webhooks::from_slack(&b),
        "github" => {
            hook_by_token(&state, &id, &token).await?;
            let event = headers.get("x-github-event").and_then(|v| v.to_str().ok()).unwrap_or("");
            match super::service_webhooks::from_github(event, &b) {
                Some(v) => v,
                None => return Ok(super::no_content()),
            }
        }
        _ => return Err(unknown_service()),
    };
    let payload: Execute = serde_json::from_value(body).map_err(|e| ApiError::coded(axum::http::StatusCode::BAD_REQUEST, 50109, format!("The request body contains invalid JSON. ({e})")))?;
    execute(AxState(state), Path((id, token)), Query(q), super::uploads::MessageBody { payload, files: vec![] }).await
}

async fn get_message_any(st: AxState<State>, Path((id, token, mid)): Path<(String, String, String)>, q: Query<ThreadQuery>) -> ApiResult<Json<Value>> {
    if super::interactions::is_token(&token) {
        return super::interactions::get_message(&st.0, &id, &token, &mid).await;
    }
    get_message(st, Path((id, token, mid)), q).await
}

async fn edit_message_any(AxState(state): AxState<State>, Path((id, token, mid)): Path<(String, String, String)>, req: axum::extract::Request) -> ApiResult<Json<Value>> {
    use axum::extract::{FromRequest, FromRequestParts};
    if super::interactions::is_token(&token) {
        let body = super::uploads::MessageBody::<Value>::from_request(req, &state).await?;
        return super::interactions::edit_message(&state, &id, &token, &mid, body).await;
    }
    let (mut parts, body) = req.into_parts();
    let q = Query::<ThreadQuery>::from_request_parts(&mut parts, &state).await.map(|q| q.0).map_err(|e| ApiError::field("thread_id", "BASE_TYPE_INVALID", e.body_text()))?;
    let body = super::uploads::MessageBody::<EditWebhookMessage>::from_request(axum::extract::Request::from_parts(parts, body), &state).await?;
    edit_message(AxState(state), Path((id, token, mid)), Query(q), body).await
}

async fn delete_message_any(st: AxState<State>, Path((id, token, mid)): Path<(String, String, String)>, q: Query<ThreadQuery>) -> ApiResult<Response> {
    if super::interactions::is_token(&token) {
        return super::interactions::delete_message(&st.0, &id, &token, &mid).await;
    }
    delete_message(st, Path((id, token, mid)), q).await
}

fn unknown() -> ApiError {
    ApiError::coded(StatusCode::NOT_FOUND, 10015, "Unknown Webhook")
}

fn bad_token() -> ApiError {
    ApiError::coded(StatusCode::UNAUTHORIZED, 50027, "Invalid Webhook Token")
}

async fn hook(state: &State, id: &str) -> ApiResult<WebhookRow> {
    let id = parse_id("webhook_id", id)?;
    sqlx::query_as(&format!("SELECT {COLUMNS} FROM webhooks WHERE id = $1")).bind(id).fetch_optional(&state.db).await?.ok_or_else(unknown)
}

async fn hook_by_token(state: &State, id: &str, token: &str) -> ApiResult<WebhookRow> {
    let h = hook(state, id).await?;
    if h.kind != 1 {
        return Err(unknown());
    }
    // Constant-time compare.
    let ok = h.token.len() == token.len() && h.token.bytes().zip(token.bytes()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0;
    if !ok {
        return Err(bad_token());
    }
    Ok(h)
}

/// The caller must hold MANAGE_WEBHOOKS in the webhook's guild (and channel).
async fn require_manage(state: &State, user_id: i64, guild_id: i64, channel: Option<&ChannelRow>) -> ApiResult<()> {
    let ctx = crate::db::perm_context(&state.db, guild_id, user_id).await?.ok_or_else(ApiError::unknown_guild)?;
    let p = match channel {
        Some(ch) => ctx.channel(ch),
        None => ctx.base(),
    };
    if p & perm::MANAGE_WEBHOOKS == 0 && p & perm::ADMINISTRATOR == 0 {
        return Err(ApiError::missing_permissions());
    }
    Ok(())
}

async fn list_json(state: &State, rows: Vec<WebhookRow>) -> ApiResult<Json<Value>> {
    let ids: Vec<i64> = rows.iter().filter_map(|r| r.user_id).collect();
    let users = crate::db::users(&state.db, &ids).await?;
    Ok(Json(Value::Array(rows.iter().map(|r| r.json(state, r.user_id.and_then(|u| users.get(&u)))).collect())))
}

fn updated(state: &State, guild_id: i64, channel_id: i64) {
    state.dispatch_guild(guild_id, "WEBHOOKS_UPDATE", json!({"guild_id": guild_id.to_string(), "channel_id": channel_id.to_string()}));
}

fn validate_name(name: &str) -> ApiResult<()> {
    let n = name.chars().count();
    if !(1..=80).contains(&n) {
        return Err(ApiError::field("name", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 80 in length."));
    }
    let lower = name.to_lowercase();
    if lower.contains("clyde") || lower.contains("discord") {
        return Err(ApiError::field("name", "WEBHOOK_INVALID_NAME", "Username cannot contain \"clyde\" or \"discord\""));
    }
    Ok(())
}

/// Channel types that can hold webhooks: text, voice, announcement, stage, forum, media.
fn webhook_channel(ch: &ChannelRow) -> bool {
    matches!(ch.kind, 0 | 2 | 5 | 13 | 15 | 16)
}

async fn channel_webhooks(AxState(state): AxState<State>, Auth(me): Auth, Path(channel_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = super::channels::channel_access(&state, &channel_id, me.id).await?;
    let gid = a.ch.guild_id.ok_or_else(ApiError::unknown_channel)?;
    require_manage(&state, me.id, gid, Some(&a.ch)).await?;
    let rows = sqlx::query_as(&format!("SELECT {COLUMNS} FROM webhooks WHERE channel_id = $1 ORDER BY id")).bind(a.ch.id).fetch_all(&state.db).await?;
    list_json(&state, rows).await
}

async fn guild_webhooks(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let (g, _) = super::guilds::guild_access(&state, &guild_id, me.id).await?;
    require_manage(&state, me.id, g.id, None).await?;
    let rows = sqlx::query_as(&format!("SELECT {COLUMNS} FROM webhooks WHERE guild_id = $1 ORDER BY id")).bind(g.id).fetch_all(&state.db).await?;
    list_json(&state, rows).await
}

#[derive(Deserialize)]
struct CreateWebhook {
    name: String,
    #[serde(default)]
    avatar: Option<String>,
}

async fn create(AxState(state): AxState<State>, Auth(me): Auth, Path(channel_id): Path<String>, Json(b): Json<CreateWebhook>) -> ApiResult<Json<Value>> {
    let a = super::channels::channel_access(&state, &channel_id, me.id).await?;
    let gid = a.ch.guild_id.filter(|_| webhook_channel(&a.ch)).ok_or_else(|| ApiError::coded(StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"))?;
    require_manage(&state, me.id, gid, Some(&a.ch)).await?;
    validate_name(&b.name)?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM webhooks WHERE channel_id = $1").bind(a.ch.id).fetch_one(&state.db).await?;
    if count >= state.cfg.limits.webhooks_per_channel {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 30007, format!("Maximum number of webhooks reached ({})", state.cfg.limits.webhooks_per_channel)));
    }
    let id = state.next_id();
    let avatar = crate::storage::store_image(&state, "avatar", &format!("avatars/{id}"), b.avatar.as_deref()).await?;
    let token: String = rand::thread_rng().sample_iter(&rand::distributions::Alphanumeric).take(68).map(char::from).collect();
    let row: WebhookRow = sqlx::query_as(&format!(
        "INSERT INTO webhooks (id, guild_id, channel_id, user_id, name, avatar, token) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING {COLUMNS}"
    ))
    .bind(id)
    .bind(gid)
    .bind(a.ch.id)
    .bind(me.id)
    .bind(&b.name)
    .bind(&avatar)
    .bind(&token)
    .fetch_one(&state.db)
    .await?;
    updated(&state, gid, a.ch.id);
    super::audit::log(&state, gid, me.id, 50, Some(id), None, json!([{"key": "name", "new_value": b.name}])).await;
    Ok(Json(row.json(&state, Some(&me))))
}

async fn get_hook(AxState(state): AxState<State>, Auth(me): Auth, Path(webhook_id): Path<String>) -> ApiResult<Json<Value>> {
    let h = hook(&state, &webhook_id).await?;
    let ch = crate::db::channel(&state.db, h.channel_id).await?;
    require_manage(&state, me.id, h.guild_id, ch.as_ref()).await?;
    let creator = match h.user_id {
        Some(u) => crate::db::user(&state.db, u).await?,
        None => None,
    };
    Ok(Json(h.json(&state, creator.as_ref())))
}

#[derive(Deserialize)]
struct PatchWebhook {
    name: Option<String>,
    #[serde(default, with = "double_option")]
    avatar: Option<Option<String>>,
    channel_id: Option<String>,
}

async fn apply_patch(state: &State, h: &WebhookRow, b: PatchWebhook, me: Option<i64>) -> ApiResult<WebhookRow> {
    if let Some(n) = &b.name {
        validate_name(n)?;
    }
    let mut channel_id = h.channel_id;
    if let Some(c) = &b.channel_id {
        // Moving needs a user with access to the target channel in the same guild.
        let me = me.ok_or_else(|| ApiError::field("channel_id", "BASE_TYPE_INVALID", "Not allowed with a webhook token"))?;
        let target = crate::db::channel(&state.db, parse_id("channel_id", c)?).await?.filter(|ch| ch.guild_id == Some(h.guild_id) && webhook_channel(ch)).ok_or_else(ApiError::unknown_channel)?;
        require_manage(state, me, h.guild_id, Some(&target)).await?;
        channel_id = target.id;
    }
    let avatar = match &b.avatar {
        None => h.avatar.clone(),
        Some(None) => None,
        Some(Some(uri)) => crate::storage::store_image(state, "avatar", &format!("avatars/{}", h.id), Some(uri)).await?,
    };
    let row: WebhookRow = sqlx::query_as(&format!("UPDATE webhooks SET name = $2, avatar = $3, channel_id = $4 WHERE id = $1 RETURNING {COLUMNS}"))
        .bind(h.id)
        .bind(b.name.as_deref().unwrap_or(&h.name))
        .bind(&avatar)
        .bind(channel_id)
        .fetch_one(&state.db)
        .await?;
    updated(state, h.guild_id, h.channel_id);
    if channel_id != h.channel_id {
        updated(state, h.guild_id, channel_id);
    }
    Ok(row)
}

async fn patch_hook(AxState(state): AxState<State>, Auth(me): Auth, Path(webhook_id): Path<String>, Json(b): Json<PatchWebhook>) -> ApiResult<Json<Value>> {
    let h = hook(&state, &webhook_id).await?;
    let ch = crate::db::channel(&state.db, h.channel_id).await?;
    require_manage(&state, me.id, h.guild_id, ch.as_ref()).await?;
    let row = apply_patch(&state, &h, b, Some(me.id)).await?;
    super::audit::log(&state, h.guild_id, me.id, 51, Some(h.id), None, json!([])).await;
    Ok(Json(row.json(&state, None)))
}

async fn delete_hook(AxState(state): AxState<State>, Auth(me): Auth, Path(webhook_id): Path<String>) -> ApiResult<Response> {
    let h = hook(&state, &webhook_id).await?;
    let ch = crate::db::channel(&state.db, h.channel_id).await?;
    require_manage(&state, me.id, h.guild_id, ch.as_ref()).await?;
    sqlx::query("DELETE FROM webhooks WHERE id = $1").bind(h.id).execute(&state.db).await?;
    updated(&state, h.guild_id, h.channel_id);
    super::audit::log(&state, h.guild_id, me.id, 52, Some(h.id), None, json!([{"key": "name", "old_value": h.name}])).await;
    Ok(no_content())
}

fn token_json(state: &State, h: &WebhookRow) -> Value {
    let mut v = h.json(state, None);
    v.as_object_mut().map(|o| o.remove("user"));
    v
}

async fn get_by_token(AxState(state): AxState<State>, Path((id, token)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let h = hook_by_token(&state, &id, &token).await?;
    Ok(Json(token_json(&state, &h)))
}

async fn patch_by_token(AxState(state): AxState<State>, Path((id, token)): Path<(String, String)>, Json(b): Json<PatchWebhook>) -> ApiResult<Json<Value>> {
    let h = hook_by_token(&state, &id, &token).await?;
    let row = apply_patch(&state, &h, b, None).await?;
    Ok(Json(token_json(&state, &row)))
}

async fn delete_by_token(AxState(state): AxState<State>, Path((id, token)): Path<(String, String)>) -> ApiResult<Response> {
    let h = hook_by_token(&state, &id, &token).await?;
    sqlx::query("DELETE FROM webhooks WHERE id = $1").bind(h.id).execute(&state.db).await?;
    updated(&state, h.guild_id, h.channel_id);
    Ok(no_content())
}

#[derive(Deserialize, Default)]
struct ExecuteQuery {
    #[serde(default, deserialize_with = "crate::qbool::opt")]
    wait: Option<bool>,
    thread_id: Option<String>,
}

#[derive(Deserialize)]
struct Execute {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    avatar_url: Option<String>,
    #[serde(default)]
    tts: Option<bool>,
    #[serde(default)]
    embeds: Option<Vec<Value>>,
    #[serde(default)]
    allowed_mentions: Option<AllowedMentions>,
    #[serde(default)]
    attachments: Option<Vec<super::uploads::AttachmentRef>>,
    #[serde(default)]
    flags: Option<i32>,
    /// Starts a forum post with this title (forum and media channels only).
    #[serde(default)]
    thread_name: Option<String>,
    #[serde(default)]
    applied_tags: Option<Vec<String>>,
}

/// Mentions a webhook may make: any member, any role, and @everyone, subject
/// to allowed_mentions.
async fn webhook_mentions(state: &State, guild_id: i64, content: &str, am: Option<AllowedMentions>) -> ApiResult<(Vec<i64>, Vec<i64>, bool)> {
    let parsed = parse_mentions(content);
    let am = am.unwrap_or_default();
    let all = am.parse.is_none() && am.users.is_none() && am.roles.is_none();
    let has = |k: &str| all || am.parse.as_ref().is_some_and(|p| p.iter().any(|x| x == k));
    let pick = |parsed: &[i64], kind: &str, list: &Option<Vec<String>>| -> Vec<i64> {
        if has(kind) {
            parsed.to_vec()
        } else if let Some(l) = list {
            let allow: Vec<i64> = l.iter().filter_map(|s| s.parse().ok()).collect();
            parsed.iter().copied().filter(|x| allow.contains(x)).collect()
        } else {
            vec![]
        }
    };
    let mut users = pick(&parsed.users, "users", &am.users);
    let known = crate::db::members_by_ids(&state.db, guild_id, &users).await?;
    users.retain(|u| known.iter().any(|m| m.user_id == *u));
    let all_roles = crate::db::roles(&state.db, guild_id).await?;
    let roles: Vec<i64> = pick(&parsed.roles, "roles", &am.roles).into_iter().filter(|r| *r != guild_id && all_roles.iter().any(|x| x.id == *r)).collect();
    Ok((users, roles, parsed.everyone && has("everyone")))
}

/// Webhook `avatar_url`: fetched once through the guarded client, stored like any
/// avatar under the webhook's id, and remembered for an hour.
async fn avatar_override(state: &State, h: &WebhookRow, url: &str) -> Option<String> {
    static CACHE: OnceLock<DashMap<(i64, String), (Instant, String)>> = OnceLock::new();
    let cache = CACHE.get_or_init(DashMap::new);
    let key = (h.id, url.to_string());
    if let Some(hit) = cache.get(&key) {
        if hit.0.elapsed() < Duration::from_secs(3600) {
            return Some(hit.1.clone());
        }
    }
    // Each new picture is fetched and stored, so a webhook token can't be used
    // to fill storage or to make the server fetch URLs without end.
    if state.ratelimit.check("webhook_avatar_url", &h.id.to_string(), 30, Duration::from_secs(3600)).await.is_err() {
        return None;
    }
    let unfurler = state.unfurler.clone()?;
    let (ctype, data) = unfurler.fetch_media(url, state.cfg.limits.image_max_bytes.min(2 * 1024 * 1024)).await?;
    if !ctype.starts_with("image/") {
        return None;
    }
    use base64::Engine;
    let uri = format!("data:{ctype};base64,{}", base64::engine::general_purpose::STANDARD.encode(&data));
    let hash = crate::storage::store_image(state, "avatar_url", &format!("avatars/{}", h.id), Some(&uri)).await.ok()??;
    if cache.len() > 10_000 {
        cache.clear();
    }
    cache.insert(key, (Instant::now(), hash.clone()));
    Some(hash)
}

async fn execute(
    AxState(state): AxState<State>,
    Path((id, token)): Path<(String, String)>,
    Query(q): Query<ExecuteQuery>,
    body: super::uploads::MessageBody<Execute>,
) -> ApiResult<Response> {
    let h = hook_by_token(&state, &id, &token).await?;
    let b = body.payload;
    let new_post = q.thread_id.is_none() && b.thread_name.as_deref().is_some_and(|n| !n.trim().is_empty());
    let ch = if new_post {
        crate::db::channel(&state.db, h.channel_id).await?.ok_or_else(ApiError::unknown_channel)?
    } else {
        target_channel(&state, &h, q.thread_id.as_deref()).await?
    };
    let new_post = new_post && matches!(ch.kind, 15 | 16);
    if !new_post && matches!(ch.kind, 15 | 16) {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 220001, "Webhooks posted to forum channels must have a thread_name or thread_id"));
    }
    let content = b.content.clone().unwrap_or_default();
    if content.chars().count() > state.cfg.limits.message_length {
        return Err(ApiError::field("content", "BASE_TYPE_MAX_LENGTH", format!("Must be {} or fewer in length.", state.cfg.limits.message_length)));
    }
    if let Some(n) = &b.username {
        validate_name(n).map_err(|_| ApiError::field("username", "WEBHOOK_INVALID_NAME", "Invalid webhook username"))?;
    }
    let mut embeds = b.embeds.clone().unwrap_or_default();
    embeds.truncate(10);
    let files = body.files;
    let refs_count = b.attachments.as_ref().map(|a| a.len()).unwrap_or(0);
    if content.trim().is_empty() && embeds.is_empty() && files.is_empty() && refs_count == 0 {
        return Err(ApiError::cannot_send_empty());
    }
    let (users, roles, everyone) = webhook_mentions(&state, h.guild_id, &content, b.allowed_mentions.clone()).await?;
    let avatar = match &b.avatar_url {
        Some(u) if !u.is_empty() => avatar_override(&state, &h, u).await,
        _ => None,
    };
    // Only inline files: upload slots belong to user accounts.
    let refs = b.attachments.clone().map(|v| v.into_iter().filter(|r| r.uploaded_filename.is_none()).collect());
    // A forum post: the thread is made now, and the message shares its id.
    let ch = if new_post { super::threads::webhook_post(&state, &ch, h.id, b.thread_name.as_deref().unwrap_or_default(), b.applied_tags.as_deref()).await? } else { ch };
    let attachments = super::uploads::build_attachments(&state, h.id, ch.id, refs, files).await?;
    let row = state
        .messages
        .insert(NewMessage {
            id: if new_post { ch.id } else { state.next_id() },
            channel_id: ch.id,
            guild_id: Some(h.guild_id),
            author_id: h.id,
            content,
            tts: b.tts.unwrap_or(false),
            mention_everyone: everyone,
            mentions: users,
            mention_roles: roles,
            kind: 0,
            // SUPPRESS_EMBEDS and SUPPRESS_NOTIFICATIONS are the flags a webhook may set.
            flags: b.flags.unwrap_or(0) & ((1 << 2) | (1 << 12)),
            nonce: None,
            embeds: Value::Array(embeds),
            attachments: Value::Array(attachments),
            sticker_items: json!([]),
            message_reference: None,
            webhook_id: Some(h.id),
            author_override: Some(h.author(b.username.as_deref(), avatar)),
        })
        .await?;
    if !row.mentions.is_empty() {
        sqlx::query(
            "INSERT INTO read_states (user_id, channel_id, last_message_id, mention_count)
             SELECT u, $2, 0, 1 FROM unnest($1::bigint[]) AS u
             ON CONFLICT (user_id, channel_id) DO UPDATE SET mention_count = read_states.mention_count + 1",
        )
        .bind(&row.mentions)
        .bind(ch.id)
        .execute(&state.db)
        .await?;
    }
    let v = crate::views::messages_json(&state, std::slice::from_ref(&row)).await?.remove(0);
    let mut event = v.clone();
    event["guild_id"] = json!(h.guild_id.to_string());
    let target = crate::bus::Target::Guild { guild_id: h.guild_id, channel_id: Some(ch.id) };
    state.dispatch(target.clone(), "MESSAGE_CREATE", event);
    if ch.parent_id == Some(h.channel_id) {
        super::threads::count_message(&state, &ch).await?;
    }
    crate::unfurl::spawn(&state, target, Some(h.guild_id), ch.id, row.id, row.content.clone(), row.flags as i64);
    if q.wait.unwrap_or(false) {
        Ok(Json(v).into_response())
    } else {
        Ok(no_content())
    }
}

/// The webhook's own channel, or one of its public threads when `thread_id` is given.
async fn target_channel(state: &State, h: &WebhookRow, thread_id: Option<&str>) -> ApiResult<crate::models::ChannelRow> {
    let Some(tid) = thread_id else {
        let ch = crate::db::channel(&state.db, h.channel_id).await?.ok_or_else(ApiError::unknown_channel)?;
        if ch.kind == 15 || ch.kind == 16 {
            return Err(ApiError::coded(StatusCode::BAD_REQUEST, 220001, "Webhooks posted to forum channels must have a thread_name or thread_id"));
        }
        return Ok(ch);
    };
    let t = crate::db::channel(&state.db, parse_id("thread_id", tid)?)
        .await?
        .filter(|t| t.parent_id == Some(h.channel_id) && matches!(t.kind, 10 | 11))
        .ok_or_else(ApiError::unknown_channel)?;
    if t.locked {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50083, "Thread is archived"));
    }
    Ok(t)
}

#[derive(Deserialize, Default)]
struct ThreadQuery {
    thread_id: Option<String>,
}

async fn own_message(state: &State, h: &WebhookRow, message_id: &str, thread_id: Option<&str>) -> ApiResult<crate::models::MessageRow> {
    if message_id == "@original" {
        return Err(ApiError::unknown_message());
    }
    let mid = parse_id("message_id", message_id)?;
    let channel_id = match thread_id {
        Some(t) => target_channel(state, h, Some(t)).await?.id,
        None => h.channel_id,
    };
    state.messages.get(channel_id, mid).await?.filter(|m| m.webhook_id == Some(h.id)).ok_or_else(ApiError::unknown_message)
}

async fn get_message(AxState(state): AxState<State>, Path((id, token, mid)): Path<(String, String, String)>, Query(q): Query<ThreadQuery>) -> ApiResult<Json<Value>> {
    let h = hook_by_token(&state, &id, &token).await?;
    let m = own_message(&state, &h, &mid, q.thread_id.as_deref()).await?;
    Ok(Json(crate::views::messages_json(&state, std::slice::from_ref(&m)).await?.remove(0)))
}

#[derive(Deserialize)]
struct EditWebhookMessage {
    #[serde(default, with = "double_option")]
    content: Option<Option<String>>,
    #[serde(default, with = "double_option")]
    embeds: Option<Option<Vec<Value>>>,
    #[serde(default)]
    allowed_mentions: Option<AllowedMentions>,
    #[serde(default)]
    attachments: Option<Vec<super::uploads::AttachmentRef>>,
}

async fn edit_message(
    AxState(state): AxState<State>,
    Path((id, token, mid)): Path<(String, String, String)>,
    Query(q): Query<ThreadQuery>,
    body: super::uploads::MessageBody<EditWebhookMessage>,
) -> ApiResult<Json<Value>> {
    let h = hook_by_token(&state, &id, &token).await?;
    let m = own_message(&state, &h, &mid, q.thread_id.as_deref()).await?;
    let b = body.payload;
    let content = b.content.map(|c| c.unwrap_or_default());
    if content.as_ref().is_some_and(|c| c.chars().count() > state.cfg.limits.message_length) {
        return Err(ApiError::field("content", "BASE_TYPE_MAX_LENGTH", format!("Must be {} or fewer in length.", state.cfg.limits.message_length)));
    }
    let mentions = match &content {
        Some(c) => Some(webhook_mentions(&state, h.guild_id, c, b.allowed_mentions.clone()).await?),
        None => None,
    };
    state.messages.update_content(m.channel_id, m.id, content.clone(), mentions, None).await?.ok_or_else(ApiError::unknown_message)?;
    if let Some(e) = b.embeds {
        let mut e = e.unwrap_or_default();
        e.truncate(10);
        sqlx::query("UPDATE messages SET embeds = $2 WHERE id = $1").bind(m.id).bind(sqlx::types::Json(Value::Array(e))).execute(&state.db).await?;
    }
    if b.attachments.is_some() || !body.files.is_empty() {
        let keep: Vec<String> = b.attachments.iter().flatten().filter_map(|r| r.id.as_ref()).map(|v| v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string())).collect();
        let (kept, removed): (Vec<Value>, Vec<Value>) =
            m.attachments.0.as_array().cloned().unwrap_or_default().into_iter().partition(|a| a["id"].as_str().is_some_and(|id| keep.iter().any(|k| k == id)));
        let existing: Vec<String> = m.attachments.0.as_array().into_iter().flatten().filter_map(|a| a["id"].as_str().map(str::to_string)).collect();
        let new_refs: Vec<super::uploads::AttachmentRef> = b
            .attachments
            .into_iter()
            .flatten()
            .filter(|r| r.uploaded_filename.is_none() && !r.id.as_ref().is_some_and(|v| existing.iter().any(|e| v.as_str() == Some(e) || e.parse::<Value>().is_ok_and(|n| n == *v))))
            .collect();
        let added = super::uploads::build_attachments(&state, h.id, m.channel_id, Some(new_refs), body.files).await?;
        let mut all = kept;
        all.extend(added);
        sqlx::query("UPDATE messages SET attachments = $2 WHERE id = $1").bind(m.id).bind(sqlx::types::Json(Value::Array(all))).execute(&state.db).await?;
        super::uploads::delete_files(&state, m.channel_id, &removed).await;
    }
    let row = state.messages.get(m.channel_id, m.id).await?.ok_or_else(ApiError::unknown_message)?;
    let v = crate::views::messages_json(&state, std::slice::from_ref(&row)).await?.remove(0);
    let mut event = v.clone();
    event["guild_id"] = json!(h.guild_id.to_string());
    let target = crate::bus::Target::Guild { guild_id: h.guild_id, channel_id: Some(m.channel_id) };
    state.dispatch(target.clone(), "MESSAGE_UPDATE", event);
    if content.is_some() {
        crate::unfurl::spawn(&state, target, Some(h.guild_id), m.channel_id, m.id, row.content.clone(), row.flags as i64);
    }
    Ok(Json(v))
}

async fn delete_message(AxState(state): AxState<State>, Path((id, token, mid)): Path<(String, String, String)>, Query(q): Query<ThreadQuery>) -> ApiResult<Response> {
    let h = hook_by_token(&state, &id, &token).await?;
    let m = own_message(&state, &h, &mid, q.thread_id.as_deref()).await?;
    state.messages.delete(m.channel_id, m.id).await?;
    sqlx::query("DELETE FROM reactions WHERE message_id = $1").bind(m.id).execute(&state.db).await?;
    if m.channel_id != h.channel_id {
        super::threads::on_message_deleted(&state, m.channel_id, 1).await?;
    }
    super::uploads::delete_files(&state, m.channel_id, m.attachments.0.as_array().map(|v| v.as_slice()).unwrap_or(&[])).await;
    state.dispatch(
        crate::bus::Target::Guild { guild_id: h.guild_id, channel_id: Some(m.channel_id) },
        "MESSAGE_DELETE",
        json!({"id": m.id.to_string(), "channel_id": m.channel_id.to_string(), "guild_id": h.guild_id.to_string()}),
    );
    Ok(no_content())
}
