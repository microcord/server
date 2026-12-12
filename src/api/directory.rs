//! Directory channels (type 14) only exist inside student hubs, which this server
//! doesn't run, so no channel here is a directory. The directory routes still check
//! access the way Discord does and then answer that the channel is the wrong type.
//! Also the developer portal's satisfaction survey, which is accepted and dropped.

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::channels::channel_access;
use super::guilds::guild_access;
use super::{no_content, Auth};
use crate::error::{ApiError, ApiResult};
use crate::state::State;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/channels/{channel_id}/directory-entries", get(not_directory))
        .route("/channels/{channel_id}/directory-entries/counts", get(not_directory))
        .route("/channels/{channel_id}/directory-entries/list", get(not_directory))
        .route("/channels/{channel_id}/directory-entries/search", get(not_directory))
        .route("/channels/{channel_id}/directory-entry/{entity_id}", get(entry).post(entry).patch(entry).delete(entry))
        .route("/guilds/{guild_id}/directory-entries/broadcast", get(broadcast))
        .route("/dev-portal-csat-survey-response", post(csat))
}

fn wrong_type() -> ApiError {
    ApiError::coded(StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type")
}

async fn not_directory(AxState(state): AxState<State>, Auth(me): Auth, Path(cid): Path<String>) -> ApiResult<Json<Value>> {
    channel_access(&state, &cid, me.id).await?;
    Err(wrong_type())
}

async fn entry(AxState(state): AxState<State>, Auth(me): Auth, Path((cid, _entity)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    channel_access(&state, &cid, me.id).await?;
    Err(wrong_type())
}

#[derive(Deserialize)]
struct BroadcastQuery {
    #[serde(rename = "type")]
    kind: Option<String>,
    entity_id: Option<String>,
}

/// GET /guilds/{guild_id}/directory-entries/broadcast: no hub links this guild, so
/// there is nowhere to broadcast to.
async fn broadcast(AxState(state): AxState<State>, Auth(me): Auth, Path(gid): Path<String>, Query(q): Query<BroadcastQuery>) -> ApiResult<Json<Value>> {
    guild_access(&state, &gid, me.id).await?;
    if !matches!(q.kind.as_deref(), Some("0") | Some("1")) {
        return Err(ApiError::field("type", "BASE_TYPE_CHOICES", "Value must be one of (0, 1)."));
    }
    let mut v = json!({"can_broadcast": false});
    if q.entity_id.is_some() {
        v["has_broadcast"] = json!(false);
    }
    Ok(Json(v))
}

#[derive(Deserialize)]
struct Csat {
    csat_response: Option<i64>,
}

async fn csat(Auth(_me): Auth, Json(b): Json<Csat>) -> ApiResult<Response> {
    if !matches!(b.csat_response, Some(1..=5)) {
        return Err(ApiError::field("csat_response", "NUMBER_TYPE_MIN", "Value must be between 1 and 5."));
    }
    Ok(no_content())
}
