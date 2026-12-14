//! Routes the official web client calls at start-up or in the background that the rest
//! of the API doesn't cover. Each answers with what the client reads, empty where this
//! server has nothing to show, so the client renders nothing instead of retrying.

use axum::extract::Path;
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde_json::{json, Value};

use super::{no_content, Auth};
use crate::error::ApiError;
use crate::state::State;

/// How long the client waits before asking for its activity feed again (15 minutes,
/// Discord's own back-off when a feed is empty).
const FEED_WAIT_MS: u64 = 15 * 60 * 1000;

pub fn routes() -> Router<State> {
    Router::new()
        // The activity feed ("content inventory"): what friends played or listened to.
        // This server records none, so the feed is always empty.
        .route("/content-inventory/users/@me", get(my_feed))
        .route("/content-inventory/users/{user_id}/outbox", get(|Auth(_me): Auth, Path(_u): Path<String>| async { Json(json!({"entries": []})) }))
        .route("/content-inventory/users/@me/outbox/entries/id/{entry_id}/history", delete(|Auth(_me): Auth, Path(_e): Path<String>| async { no_content() }))
        // The badge directory on profiles. Badges here are the user's `flags`, shown from
        // the user object; this server has no collectible badge catalog.
        .route("/users/{user_id}/badges", get(|Auth(_me): Auth, Path(_u): Path<String>| async { Json(json!({"badges": []})) }))
        .route("/users/{user_id}/badges/{badge_id}", get(|Auth(_me): Auth, Path((_u, b)): Path<(String, String)>| async move { badge(&b) }))
        .route("/users/@me/badges/{badge_id}/acknowledge", post(|Auth(_me): Auth, Path(_b): Path<String>| async { no_content() }))
        // Client telemetry ("beaker"), like /science: accepted and dropped.
        .route("/beaker", post(|| async { no_content() }))
        // Gift suggestions the user dismissed, rewards from partner programs and spent
        // Orbs: this server has none of them.
        .route("/users/@me/gift-intent-dismissals", get(|Auth(_me): Auth| async { Json(json!({"dismissals": []})) }))
        .route("/users/@me/gift-intents/dismiss", post(|Auth(_me): Auth| async { no_content() }))
        .route("/users/@me/program-rewards", get(|Auth(_me): Auth| async { Json(json!({"rewards": []})) }))
        .route("/users/@me/virtual-currency/total-redeemed", get(|Auth(_me): Auth| async { Json(json!({"total_redeemed": 0})) }))
        .route("/emoji-packs", get(|Auth(_me): Auth| async { Json(json!([])) }))
        // Scheduled messages aren't kept here: the list is empty and scheduling is refused.
        .route("/users/@me/scheduled-messages", get(|Auth(_me): Auth| async { Json(json!([])) }).post(|Auth(_me): Auth| async { scheduling_unavailable() }))
}

/// One collectible badge as the profile badge directory reads it. This server has no
/// badge catalog, so every badge is one the user doesn't own and has no progress on.
fn badge(id: &str) -> axum::response::Response {
    use axum::response::IntoResponse;
    let Ok(id) = id.parse::<u64>() else {
        return ApiError::coded(StatusCode::NOT_FOUND, 0, "404: Not Found").into_response();
    };
    Json(json!({
        "badge_id": id,
        "owned": false,
        "is_earnable": false,
        "tiers": [],
        "current_tier": null,
        "next_tier": null,
        "progress": [],
        "has_updates": false,
        "previous_acked_tier": null,
        "obtained_at": null,
    }))
    .into_response()
}

fn scheduling_unavailable() -> axum::response::Response {
    use axum::response::IntoResponse;
    ApiError::coded(StatusCode::BAD_REQUEST, 0, "Scheduled messages are not available on this server").into_response()
}

async fn my_feed(Auth(_me): Auth) -> Json<Value> {
    let expires = chrono::Utc::now() + chrono::Duration::milliseconds(FEED_WAIT_MS as i64);
    Json(json!({
        "request_id": format!("{:032x}", rand::random::<u128>()),
        "entries": [],
        "expired_at": expires.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        "refresh_stale_inbox_after_ms": FEED_WAIT_MS,
        "refresh_token": null,
        "wait_ms_until_next_fetch": FEED_WAIT_MS,
    }))
}
