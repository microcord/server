//! Small client routes: attachment URL refresh, link unfurling, permission migrations,
//! the DM settings upsell ack, push device registration and safety acknowledgements.

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, patch, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::guilds::guild_access;
use super::{no_content, Auth};
use crate::error::{ApiError, ApiResult};
use crate::permissions as perm;
use crate::state::State;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/attachments/refresh-urls", post(refresh_urls))
        .route("/unfurler/embed-urls", post(embed_urls))
        .route("/unfurler/unfurl", post(unfurl_one))
        .route("/guilds/{guild_id}/migrate-pin-permission", post(migrate_pin))
        .route("/guilds/{guild_id}/migrate-bypass-slowmode-permission", post(migrate_slowmode))
        .route("/users/@me/guilds/{guild_id}/member/ack-dm-upsell-settings", post(ack_dm_upsell))
        .route("/users/@me/devices", post(register_device).delete(unregister_device))
        .route("/users/@me/devices/sync", put(|| async { no_content() }))
        .route("/users/@me/devices/sync-token", axum::routing::get(|| async { Json(json!({"sync_token": null})) }))
        .route("/channels/{channel_id}/safety-warnings/ack", post(channel_ack))
        .route("/channels/{channel_id}/safety-warnings", delete(channel_ack))
        .route("/channels/{channel_id}/blocked-user-warning-dismissal", post(channel_ack))
        .route("/channels/{channel_id}/messages/{message_id}/hide-guild-feed", post(feed_toggle).delete(feed_toggle))
        .route("/channels/{channel_id}/explicit-media", patch(|| async { no_content() }))
        .route("/messages/explicit-media", patch(|| async { no_content() }))
        .route("/attachments/report-false-positive", post(|| async { no_content() }))
        .route("/attachments/sender-report-false-positive", post(|| async { no_content() }))
        .route("/sticker-packs/{pack_id}", axum::routing::get(|| async { ApiError::coded(StatusCode::NOT_FOUND, 10022, "Unknown Sticker Pack").into_response() }))
}

#[derive(Deserialize)]
struct RefreshBody {
    attachment_urls: Vec<String>,
}

/// This server's CDN links don't expire, so a refreshed URL is the URL itself.
async fn refresh_urls(Auth(_me): Auth, Json(b): Json<RefreshBody>) -> ApiResult<Json<Value>> {
    if b.attachment_urls.is_empty() || b.attachment_urls.len() > 50 {
        return Err(ApiError::field("attachment_urls", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 50 in length."));
    }
    let out: Vec<Value> = b.attachment_urls.iter().map(|u| json!({"original": u, "refreshed": u})).collect();
    Ok(Json(json!({"refreshed_urls": out})))
}

#[derive(Deserialize)]
struct EmbedUrls {
    urls: Vec<String>,
}

fn http_url(u: &str) -> bool {
    url::Url::parse(u).is_ok_and(|u| u.scheme() == "http" || u.scheme() == "https")
}

async fn embed_urls(AxState(state): AxState<State>, Auth(_me): Auth, Json(b): Json<EmbedUrls>) -> ApiResult<Json<Value>> {
    if b.urls.len() > 4 {
        return Err(ApiError::field("urls", "BASE_TYPE_MAX_LENGTH", "Must be 4 or fewer in length."));
    }
    let mut embeds = vec![];
    if let Some(u) = &state.unfurler {
        for url in b.urls.iter().filter(|u| http_url(u)) {
            if let Some(e) = u.embed_for(url).await {
                embeds.push(e);
            }
        }
    }
    Ok(Json(json!({"embeds": embeds})))
}

#[derive(Deserialize)]
struct UnfurlOne {
    url: String,
}

async fn unfurl_one(AxState(state): AxState<State>, Auth(_me): Auth, Json(b): Json<UnfurlOne>) -> ApiResult<Json<Value>> {
    if !http_url(&b.url) {
        return Ok(Json(json!({"error": "invalid url", "context_errors": []})));
    }
    let Some(u) = &state.unfurler else {
        return Ok(Json(json!({"error": "link embeds are turned off on this server", "context_errors": []})));
    };
    Ok(Json(match u.embed_for(&b.url).await {
        Some(e) => json!({"context_errors": [], "embeds": [e]}),
        None => json!({"error": "no embed could be made for this page", "context_errors": [], "embeds": []}),
    }))
}

/// Gives `add` to every role (and channel overwrite allow) that has any of `from`.
async fn migrate(state: &State, guild_id: &str, me: i64, from: u64, add: u64) -> ApiResult<Response> {
    let (g, ctx) = guild_access(state, guild_id, me).await?;
    if !ctx.has(perm::ADMINISTRATOR) {
        return Err(ApiError::missing_permissions());
    }
    let changed: Vec<i64> = sqlx::query_scalar(
        "UPDATE roles SET permissions = permissions | $3 WHERE guild_id = $1 AND permissions & $2 <> 0 AND permissions & $3 <> $3 RETURNING id",
    )
    .bind(g.id)
    .bind(from as i64)
    .bind(add as i64)
    .fetch_all(&state.db)
    .await?;
    if !changed.is_empty() {
        sqlx::query("UPDATE guilds SET version = version + 1 WHERE id = $1").bind(g.id).execute(&state.db).await?;
        for r in crate::db::roles(&state.db, g.id).await?.iter().filter(|r| changed.contains(&r.id)) {
            state.dispatch_guild(g.id, "GUILD_ROLE_UPDATE", json!({"guild_id": g.id.to_string(), "role": r.json()}));
        }
    }
    Ok(no_content())
}

async fn migrate_pin(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Response> {
    migrate(&state, &guild_id, me.id, perm::MANAGE_MESSAGES, perm::PIN_MESSAGES).await
}

async fn migrate_slowmode(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Response> {
    migrate(&state, &guild_id, me.id, perm::MANAGE_MESSAGES | perm::MANAGE_CHANNELS | perm::MANAGE_THREADS, perm::BYPASS_SLOWMODE).await
}

const DM_SETTINGS_UPSELL_ACKNOWLEDGED: i32 = 1 << 9;

async fn ack_dm_upsell(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Response> {
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    let n = sqlx::query("UPDATE members SET flags = flags | $3 WHERE guild_id = $1 AND user_id = $2 AND flags & $3 = 0")
        .bind(g.id)
        .bind(me.id)
        .bind(DM_SETTINGS_UPSELL_ACKNOWLEDGED)
        .execute(&state.db)
        .await?
        .rows_affected();
    if n > 0 {
        super::guilds::member_update_dispatch(&state, g.id, me.id).await?;
    }
    Ok(no_content())
}

/// Push notifications need a provider account (FCM/APNs) this server doesn't have,
/// so devices are accepted and forgotten.
async fn register_device(Auth(_me): Auth, Json(b): Json<Value>) -> ApiResult<Response> {
    if !b["provider"].is_string() || !b["token"].is_string() {
        return Err(ApiError::field("token", "BASE_TYPE_REQUIRED", "This field is required"));
    }
    Ok(no_content())
}

async fn unregister_device(Auth(_me): Auth) -> Response {
    no_content()
}

/// Safety warnings are never added here, so acknowledging them only checks access.
async fn channel_ack(AxState(state): AxState<State>, Auth(me): Auth, Path(channel_id): Path<String>) -> ApiResult<Response> {
    super::channels::channel_access(&state, &channel_id, me.id).await?;
    Ok(StatusCode::OK.into_response())
}

async fn feed_toggle(AxState(state): AxState<State>, Auth(me): Auth, Path((channel_id, message_id)): Path<(String, String)>) -> ApiResult<Response> {
    let a = super::channels::channel_access(&state, &channel_id, me.id).await?;
    let mid = super::parse_id("message_id", &message_id)?;
    state.messages.get(a.ch.id, mid).await.map_err(|e| ApiError::from(e))?.ok_or_else(ApiError::unknown_message)?;
    if a.ch.guild_id.is_none() || a.perms & perm::MANAGE_MESSAGES == 0 {
        return Err(ApiError::missing_permissions());
    }
    Ok(no_content())
}
