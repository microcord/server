//! The application identity routes from Discord's API docs: a game's bot looks up
//! and deletes the identities it keeps for its players. Identities here are the
//! profile-only kind a bot makes by setting a profile, which Discord's docs give
//! the provider type `NONE` (the client-facing profile calls it `DISCORD_BOT`, so
//! both names match). Account-linked identities don't exist on this server.

use axum::extract::{Path, Query, State as AxState};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::app_widgets::as_app_bot;
use super::{no_content, parse_id, Auth};
use crate::error::{ApiError, ApiResult};
use crate::state::State;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/users/{user_id}/application-identities/{application_id}", get(by_user))
        .route("/applications/{application_id}/application-identities/{provider_type}/{provider_issued_user_id}", get(by_external_id))
        .route("/users/{user_id}/application-identities/{application_id}/{provider_type}/{provider_issued_user_id}/delete", post(delete))
}

fn profile_only(provider_type: &str) -> bool {
    matches!(provider_type, "NONE" | "DISCORD_BOT")
}

fn identity(user_id: i64, external: &str) -> Value {
    json!({"user_id": user_id.to_string(), "provider_type": "NONE", "provider_issued_user_id": external})
}

/// Whether the user uses the app, as the docs require before a bot may see their identities.
async fn uses_app(state: &State, app_id: i64, uid: i64) -> ApiResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM oauth2_grants WHERE application_id = $1 AND user_id = $2)
             OR EXISTS (SELECT 1 FROM application_installs WHERE application_id = $1 AND kind = 1 AND target_id = $2)
             OR EXISTS (SELECT 1 FROM provisional_accounts WHERE application_id = $1 AND user_id = $2)",
    )
    .bind(app_id)
    .bind(uid)
    .fetch_one(&state.db)
    .await?)
}

async fn player(state: &State, app_id: i64, user_id: &str) -> ApiResult<i64> {
    let uid = parse_id("user_id", user_id)?;
    if !uses_app(state, app_id, uid).await? {
        return Err(ApiError::unknown_user());
    }
    Ok(uid)
}

async fn by_user(AxState(state): AxState<State>, Auth(me): Auth, Path((user_id, application_id)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let app_id = as_app_bot(&state, &me, &application_id).await?;
    let uid = player(&state, app_id, &user_id).await?;
    let rows: Vec<String> = sqlx::query_scalar("SELECT external_user_id FROM app_identities WHERE application_id = $1 AND user_id = $2 ORDER BY external_user_id")
        .bind(app_id)
        .bind(uid)
        .fetch_all(&state.db)
        .await?;
    Ok(Json(json!({"identities": rows.iter().map(|e| identity(uid, e)).collect::<Vec<_>>()})))
}

#[derive(Deserialize, Default)]
struct ProviderId {
    provider_id: Option<String>,
}

async fn by_external_id(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((application_id, provider_type, external)): Path<(String, String, String)>,
    Query(q): Query<ProviderId>,
) -> ApiResult<Json<Value>> {
    let app_id = as_app_bot(&state, &me, &application_id).await?;
    // Profile-only identities carry no provider id.
    if !profile_only(&provider_type) || q.provider_id.is_some_and(|p| !p.is_empty()) {
        return Ok(Json(json!({"identities": []})));
    }
    let users: Vec<i64> = sqlx::query_scalar("SELECT user_id FROM app_identities WHERE application_id = $1 AND external_user_id = $2 ORDER BY user_id")
        .bind(app_id)
        .bind(&external)
        .fetch_all(&state.db)
        .await?;
    let mut out = vec![];
    for uid in users {
        if uses_app(&state, app_id, uid).await? {
            out.push(identity(uid, &external));
        }
    }
    Ok(Json(json!({"identities": out})))
}

async fn delete(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((user_id, application_id, provider_type, external)): Path<(String, String, String, String)>,
    body: Option<Json<ProviderId>>,
) -> ApiResult<Response> {
    let app_id = as_app_bot(&state, &me, &application_id).await?;
    let uid = player(&state, app_id, &user_id).await?;
    let pid = body.and_then(|b| b.0.provider_id).unwrap_or_default();
    let unknown = || ApiError::coded(axum::http::StatusCode::NOT_FOUND, 10013, "Unknown application identity");
    if !profile_only(&provider_type) || !pid.is_empty() {
        return Err(unknown());
    }
    let gone = sqlx::query("DELETE FROM app_identities WHERE application_id = $1 AND user_id = $2 AND external_user_id = $3")
        .bind(app_id)
        .bind(uid)
        .bind(&external)
        .execute(&state.db)
        .await?
        .rows_affected();
    if gone == 0 {
        return Err(unknown());
    }
    Ok(no_content())
}
