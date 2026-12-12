//! Routes the Android client calls that the rest of the API doesn't cover: older
//! paths it still uses, and features this server doesn't run. Lists answer empty
//! only where an empty list is the true answer; actions this server can't do are
//! refused with a Discord-shaped error that says why.

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::channels::channel_access;
use super::{no_content, Auth};
use crate::error::{ApiError, ApiResult};
use crate::models::channel_type;
use crate::state::State;

fn refuse(msg: &'static str) -> Response {
    ApiError::coded(StatusCode::BAD_REQUEST, 0, msg).into_response()
}

fn no_purchases() -> Response {
    refuse("Purchases are not available on this server")
}

pub fn routes() -> Router<State> {
    Router::new()
        // Older account calls.
        .route("/users/@me/phone/verify", post(|Auth(_me): Auth| async move {
            // Adding a phone needs the password here, through POST /users/@me/phone.
            ApiError::field("password", "BASE_TYPE_REQUIRED", "This field is required").into_response()
        }))
        .route("/users/@me/captcha/verify", post(|Auth(_me): Auth| async move { no_content() }))
        .route("/users/@me/custom-themes", get(|Auth(_me): Auth| async move { Json(json!({"custom_themes": []})) }))
        // Channels and media.
        .route("/channels/{channel_id}/follower-stats", get(follower_stats))
        .route("/gifs/trending-search", get(|| async { Json(json!([])) }))
        .route("/outbound-promotions/preview", get(|Auth(_me): Auth| async move { Json(json!([])) }))
        .route("/tracks/{track_id}", get(|Auth(_me): Auth| async move {
            ApiError::coded(StatusCode::NOT_FOUND, 0, "Track lookups are not available on this server").into_response()
        }))
        // Client logs and bug reports are not collected.
        .route("/debug-logs/4/{filename}", post(|Auth(_me): Auth| async move { no_content() }))
        .route("/debug-logs/multi/4", post(|Auth(_me): Auth| async move { no_content() }))
        .route("/private/bug-reports", get(|Auth(_me): Auth| async move { Json(json!({"features": []})) })
            .post(|Auth(_me): Auth| async move { refuse("Bug reports are not collected by this server") }))
        // Billing.
        .route("/users/@me/billing/invoices/preview", post(|Auth(_me): Auth| async move { no_purchases() }))
        .route("/google-play/verify-purchase-token", post(|Auth(_me): Auth| async move { no_purchases() }))
        .route("/google-play/downgrade-subscription", post(|Auth(_me): Auth| async move { no_purchases() }))
        .route("/google-play/billing/one-time-purchases", post(|Auth(_me): Auth| async move { no_purchases() }))
        .route("/applications/{application_id}/payment-payout-groups", get(|Auth(_me): Auth| async move { Json(json!([])) }))
        .route("/guilds/{guild_id}/creator-monetization/{request_id}/accept-terms", post(|Auth(_me): Auth| async move { no_purchases() }))
        // Embedded activities and application tickets.
        .route("/applications/{application_id}/ticket", post(|Auth(_me): Auth| async move { refuse("Application tickets are not available on this server") }))
        .route("/applications/{application_id}/proxy-tickets", post(|Auth(_me): Auth| async move { refuse("Activity proxy tickets are not available on this server") }))
        .route("/applications/{application_id}/trusted-links/check", get(|Auth(_me): Auth| async move { Json(json!({"trusted": false})) }))
        .route("/activities/discord-config/{application_id}", get(discord_config))
        .route("/activities/applications/{application_id}/activity-instances/{instance_id}/join", post(|Auth(_me): Auth| async move {
            ApiError::coded(StatusCode::NOT_FOUND, 10087, "Unknown Activity Instance").into_response()
        }))
        // Sign-in and connection flows this server doesn't run.
        .route("/oauth2/samsung/authorize", get(|Auth(_me): Auth| async move { refuse("Samsung account linking is not available on this server") }))
        .route("/connections/{connection}/callback-continuation/{pin}", get(|Auth(_me): Auth| async move {
            ApiError::coded(StatusCode::NOT_FOUND, 0, "Connections are not available on this server").into_response()
        }))
}

/// Follower numbers for an announcement channel, counted from the webhooks
/// that follow it. Discord's day-by-day figures are not tracked.
async fn follower_stats(AxState(state): AxState<State>, Auth(me): Auth, Path(channel_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    if a.ch.kind != channel_type::GUILD_NEWS {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"));
    }
    let (guilds, channels): (i64, i64) =
        sqlx::query_as("SELECT count(DISTINCT guild_id), count(DISTINCT channel_id) FROM webhooks WHERE source_channel_id = $1")
            .bind(a.ch.id)
            .fetch_one(&state.db)
            .await?;
    let members: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM members WHERE guild_id IN (SELECT DISTINCT guild_id FROM webhooks WHERE source_channel_id = $1)",
    )
    .bind(a.ch.id)
    .fetch_one(&state.db)
    .await?;
    Ok(Json(json!({
        "guilds_following": guilds,
        "channels_following": channels,
        "guild_members": members,
        "users_seen_ever": null,
        "subscribers_gained_since_last_post": null,
        "subscribers_lost_since_last_post": null,
    })))
}

#[derive(Deserialize)]
struct ConfigQuery {
    #[allow(dead_code)]
    platform: Option<String>,
}

/// Where an embedded activity reaches this server.
async fn discord_config(AxState(state): AxState<State>, Auth(_me): Auth, Path(_app): Path<String>, Query(_q): Query<ConfigQuery>) -> Json<Value> {
    let host = |u: &str| u.split("://").nth(1).unwrap_or(u).trim_end_matches('/').to_string();
    Json(json!({
        "api_endpoint": format!("{}/api", state.cfg.api.public_url.trim_end_matches('/')),
        "environment": "production",
        "cdn_host": host(&state.cfg.cdn.public_url),
    }))
}
