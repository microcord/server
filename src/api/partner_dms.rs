//! Partner SDK routes for direct messages: a user's DM summaries, and moderation
//! metadata that a game's bot attaches to a DM message between two of its users.

use axum::extract::{Path, State as AxState};
use axum::response::Response;
use axum::routing::{get, put};
use axum::{Json, Router};
use serde_json::{json, Value};

use super::applications::app_by_bot;
use super::{no_content, parse_id, Auth};
use crate::error::{ApiError, ApiResult};
use crate::models::id_str;
use crate::state::State;

const MAX_KEYS: usize = 5;
const MAX_LEN: usize = 2000;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/partner-sdk/users/@me/channels", get(summaries))
        .route("/partner-sdk/dms/{user_1}/{user_2}/messages/{message_id}/moderation-metadata", put(moderation_metadata))
}

/// GET /partner-sdk/users/@me/channels: the other person and the last message of each DM.
async fn summaries(AxState(state): AxState<State>, Auth(me): Auth) -> ApiResult<Json<Value>> {
    let rows: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT r.user_id, c.last_message_id FROM channels c
         JOIN channel_recipients m ON m.channel_id = c.id AND m.user_id = $1
         JOIN channel_recipients r ON r.channel_id = c.id AND r.user_id <> $1
         WHERE c.type = 1 AND c.last_message_id IS NOT NULL
         ORDER BY c.last_message_id DESC",
    )
    .bind(me.id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(Value::Array(rows.into_iter().map(|(u, m)| json!({"user_id": id_str(u), "last_message_id": id_str(m)})).collect())))
}

fn check_metadata(v: &Value) -> ApiResult<Value> {
    let m = v.as_object().ok_or_else(|| ApiError::field("metadata", "MODEL_TYPE_CONVERT", "Only dictionaries may be used in a DictType"))?;
    if m.len() > MAX_KEYS {
        return Err(ApiError::field("metadata", "BASE_TYPE_MAX_LENGTH", format!("Must be {MAX_KEYS} or fewer in length.")));
    }
    for (k, val) in m {
        let path = format!("metadata.{k}");
        let s = val.as_str().ok_or_else(|| ApiError::field(&path, "BASE_TYPE_STRING", "This field must be a string."))?;
        if k.chars().count() > MAX_LEN || s.chars().count() > MAX_LEN {
            return Err(ApiError::field(&path, "BASE_TYPE_MAX_LENGTH", format!("Must be {MAX_LEN} or fewer in length.")));
        }
    }
    Ok(v.clone())
}

/// PUT /partner-sdk/dms/{user_1}/{user_2}/messages/{message_id}/moderation-metadata.
/// Only an app's bot can call it, and only for a DM between two people who have
/// both authorized that app.
async fn moderation_metadata(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((u1, u2, mid)): Path<(String, String, String)>,
    Json(body): Json<Value>,
) -> ApiResult<Response> {
    if !me.bot {
        return Err(ApiError::coded(axum::http::StatusCode::FORBIDDEN, 20002, "Only bots can use this endpoint"));
    }
    let app = app_by_bot(&state, me.id).await?.ok_or_else(ApiError::missing_access)?;
    let (u1, u2, mid) = (parse_id("user_1", &u1)?, parse_id("user_2", &u2)?, parse_id("message_id", &mid)?);
    let md = check_metadata(body.get("metadata").unwrap_or(&body))?;
    // Authorized means an OAuth2 grant or a user install of the app.
    let authorized: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM (SELECT user_id FROM oauth2_grants WHERE application_id = $1 AND user_id IN ($2, $3)
         UNION SELECT target_id FROM application_installs WHERE application_id = $1 AND kind = 1 AND target_id IN ($2, $3)) x",
    )
        .bind(app.id)
        .bind(u1)
        .bind(u2)
        .fetch_one(&state.db)
        .await?;
    if u1 == u2 || authorized < 2 {
        return Err(ApiError::missing_access());
    }
    let cid: i64 = sqlx::query_scalar(
        "SELECT c.id FROM channels c
         JOIN channel_recipients a ON a.channel_id = c.id AND a.user_id = $1
         JOIN channel_recipients b ON b.channel_id = c.id AND b.user_id = $2
         WHERE c.type = 1 LIMIT 1",
    )
    .bind(u1)
    .bind(u2)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(ApiError::unknown_channel)?;
    let msg = state.messages.get(cid, mid).await?.ok_or_else(ApiError::unknown_message)?;
    sqlx::query(
        "INSERT INTO dm_moderation_metadata (message_id, channel_id, application_id, metadata) VALUES ($1, $2, $3, $4)
         ON CONFLICT (message_id) DO UPDATE SET metadata = $4, application_id = $3, updated_at = now()",
    )
    .bind(mid)
    .bind(cid)
    .bind(app.id)
    .bind(&md)
    .execute(&state.db)
    .await?;
    let mut v = crate::views::messages_json(&state, std::slice::from_ref(&msg)).await?.pop().unwrap_or(Value::Null);
    v["moderation_metadata"] = md;
    for uid in [u1, u2] {
        state.dispatch_user(uid, "MESSAGE_UPDATE", v.clone());
    }
    Ok(no_content())
}
