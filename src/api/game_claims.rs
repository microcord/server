//! Game claims link an app to a game in Discord's game catalog. This server has
//! no game catalog (GET /games/detectable is empty), so an app has no claims and
//! no game can be claimed. The routes still check that the caller manages the app.

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::routing::{get, put};
use axum::{Json, Router};
use serde_json::{json, Value};

use super::applications::{managed_app, viewable_app};
use super::Auth;
use crate::error::{ApiError, ApiResult};
use crate::state::State;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/applications/{application_id}/game-claims", get(list))
        .route("/applications/{application_id}/game-claims/{id}", put(create).get(read).patch(write).delete(write))
        .route("/applications/non-games/detectable", get(|| async { Json(json!([])) }))
}

/// Games are applications, so an unknown game or claim answers like an unknown application.
fn unknown_game() -> ApiError {
    ApiError::coded(StatusCode::NOT_FOUND, 10002, "Unknown Application")
}

async fn list(AxState(state): AxState<State>, Auth(me): Auth, Path(app): Path<String>) -> ApiResult<Json<Value>> {
    viewable_app(&state, &me, &app).await?;
    Ok(Json(json!([])))
}

async fn read(AxState(state): AxState<State>, Auth(me): Auth, Path((app, _id)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    viewable_app(&state, &me, &app).await?;
    Err(unknown_game())
}

async fn create(AxState(state): AxState<State>, Auth(me): Auth, Path((app, _game)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    managed_app(&state, &me, &app).await?;
    Err(unknown_game())
}

async fn write(AxState(state): AxState<State>, Auth(me): Auth, Path((app, _id)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    managed_app(&state, &me, &app).await?;
    Err(unknown_game())
}
