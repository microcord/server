//! Read states that aren't about a channel: guild features (scheduled events,
//! guild home, onboarding questions) and user features (notification center,
//! message requests). Channel read states live in `channels.rs`.

use axum::extract::{Path, State as AxState};
use axum::routing::{delete, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::guilds::guild_access;
use super::{parse_id, Auth};
use crate::error::{ApiError, ApiResult};
use crate::state::State;

pub const GUILD_EVENT: i16 = 1;
pub const NOTIFICATION_CENTER: i16 = 2;
pub const GUILD_HOME: i16 = 3;
pub const GUILD_ONBOARDING_QUESTION: i16 = 4;
pub const MESSAGE_REQUESTS: i16 = 5;

fn is_guild_type(t: i16) -> bool {
    matches!(t, GUILD_EVENT | GUILD_HOME | GUILD_ONBOARDING_QUESTION)
}

fn is_user_type(t: i16) -> bool {
    matches!(t, NOTIFICATION_CENTER | MESSAGE_REQUESTS)
}

pub fn routes() -> Router<State> {
    Router::new()
        .route("/users/@me/{read_state_type}/{entity_id}/ack", post(ack_user_feature))
        .route("/guilds/{guild_id}/ack/{read_state_type}/{entity_id}", post(ack_guild_feature))
        .route("/channels/{resource_id}/messages/ack", delete(delete_read_state))
}

fn parse_type(raw: &str) -> ApiResult<i16> {
    raw.parse::<i16>().ok().filter(|t| (0..=5).contains(t)).ok_or_else(|| ApiError::field("read_state_type", "BASE_TYPE_CHOICES", "Value is not a valid read state type."))
}

#[derive(Deserialize, Default)]
struct AckBody {}

/// Stores an ack and returns the version clients compare to order updates.
pub async fn store(state: &State, user_id: i64, kind: i16, resource_id: i64, entity_id: i64) -> ApiResult<i64> {
    sqlx::query(
        "INSERT INTO feature_read_states (user_id, read_state_type, resource_id, last_acked_id, badge_count) VALUES ($1,$2,$3,$4,0)
         ON CONFLICT (user_id, read_state_type, resource_id) DO UPDATE SET last_acked_id = GREATEST(feature_read_states.last_acked_id, $4), badge_count = 0",
    )
    .bind(user_id)
    .bind(kind)
    .bind(resource_id)
    .bind(entity_id)
    .execute(&state.db)
    .await?;
    Ok(chrono::Utc::now().timestamp_millis())
}

async fn ack_user_feature(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((kind, entity)): Path<(String, String)>,
    body: Option<Json<AckBody>>,
) -> ApiResult<Json<Value>> {
    let _ = body;
    let kind = parse_type(&kind)?;
    if !is_user_type(kind) {
        return Err(ApiError::field("read_state_type", "BASE_TYPE_CHOICES", "Value is not a user read state type."));
    }
    let entity_id = parse_id("entity_id", &entity)?;
    let version = store(&state, me.id, kind, me.id, entity_id).await?;
    state.dispatch_user(
        me.id,
        "USER_NON_CHANNEL_ACK",
        json!({"ack_type": kind, "resource_id": me.id.to_string(), "entity_id": entity_id.to_string(), "version": version}),
    );
    Ok(Json(json!({"token": null})))
}

async fn ack_guild_feature(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((guild_id, kind, entity)): Path<(String, String, String)>,
    body: Option<Json<AckBody>>,
) -> ApiResult<Json<Value>> {
    let _ = body;
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    let kind = parse_type(&kind)?;
    if !is_guild_type(kind) {
        return Err(ApiError::field("read_state_type", "BASE_TYPE_CHOICES", "Value is not a guild read state type."));
    }
    let entity_id = parse_id("entity_id", &entity)?;
    let version = store(&state, me.id, kind, g.id, entity_id).await?;
    state.dispatch_user(
        me.id,
        "GUILD_FEATURE_ACK",
        json!({"ack_type": kind, "resource_id": g.id.to_string(), "entity_id": entity_id.to_string(), "version": version}),
    );
    Ok(Json(json!({"token": null})))
}

#[derive(Deserialize, Default)]
struct DeleteBody {
    #[serde(default)]
    read_state_type: Option<i16>,
}

/// Forgets a read state, for example for a channel the user can no longer see.
async fn delete_read_state(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path(resource): Path<String>,
    body: Option<Json<DeleteBody>>,
) -> ApiResult<axum::response::Response> {
    let rid = parse_id("resource_id", &resource)?;
    let kind = body.and_then(|b| b.0.read_state_type).unwrap_or(0);
    if kind == 0 {
        sqlx::query("DELETE FROM read_states WHERE user_id = $1 AND channel_id = $2").bind(me.id).bind(rid).execute(&state.db).await?;
    } else {
        sqlx::query("DELETE FROM feature_read_states WHERE user_id = $1 AND read_state_type = $2 AND resource_id = $3")
            .bind(me.id)
            .bind(kind)
            .bind(rid)
            .execute(&state.db)
            .await?;
    }
    Ok(super::no_content())
}

/// Non-channel read states as READY's read_state entries.
pub async fn ready_entries(state: &State, user_id: i64) -> ApiResult<Vec<Value>> {
    let rows: Vec<(i16, i64, i64, i32)> =
        sqlx::query_as("SELECT read_state_type, resource_id, last_acked_id, badge_count FROM feature_read_states WHERE user_id = $1")
            .bind(user_id)
            .fetch_all(&state.db)
            .await?;
    Ok(rows
        .into_iter()
        .map(|(t, r, last, badge)| json!({"id": r.to_string(), "read_state_type": t, "last_acked_id": last.to_string(), "badge_count": badge}))
        .collect())
}
