//! Routes the official web client calls at start-up or in the background that the rest
//! of the API doesn't cover. Each answers with what the client reads, empty where this
//! server has nothing to show, so the client renders nothing instead of retrying.

use axum::extract::Path;
use axum::routing::{delete, get};
use axum::{Json, Router};
use serde_json::{json, Value};

use super::{no_content, Auth};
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
