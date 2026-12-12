//! Integration routes beyond listing and removing installed apps (those live in
//! applications.rs): modify, sync, command scope migration, the per-guild app id map,
//! and the channel and connection integration routes. This server has no Twitch or
//! YouTube links, so only Discord application integrations exist.

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde_json::{json, Map, Value};

use super::applications::{is_installed, INSTALL_GUILD};
use super::audit::AuditReason;
use super::channels::channel_access;
use super::guilds::guild_access;
use super::{no_content, parse_id, Auth};
use crate::error::{ApiError, ApiResult};
use crate::models::channel_type as ct;
use crate::permissions as perm;
use crate::state::State;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/guilds/{guild_id}/integrations", post(create))
        .route("/guilds/{guild_id}/integrations/{integration_id}", axum::routing::patch(modify))
        .route("/guilds/{guild_id}/integrations/{integration_id}/sync", post(sync))
        .route("/guilds/{guild_id}/migrate-command-scope", post(migrate_command_scope))
        .route("/users/@me/guilds/integration-application-ids", get(application_ids))
        .route("/channels/{channel_id}/integrations", get(channel_list))
        .route("/channels/{channel_id}/integrations/{integration_id}", delete(channel_delete))
        .route("/integrations/{integration_id}/join", post(join))
}

fn unknown_integration() -> ApiError {
    ApiError::coded(StatusCode::NOT_FOUND, 10005, "Unknown Integration")
}

async fn manage(state: &State, guild_id: &str, me: i64) -> ApiResult<i64> {
    let (g, ctx) = guild_access(state, guild_id, me).await?;
    if !ctx.has(perm::MANAGE_GUILD) {
        return Err(ApiError::missing_permissions());
    }
    Ok(g.id)
}

/// POST /guilds/{id}/integrations: only Twitch and YouTube can be added this way.
async fn create(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, Json(b): Json<Value>) -> ApiResult<Response> {
    manage(&state, &guild_id, me.id).await?;
    match b["type"].as_str() {
        Some("twitch") | Some("youtube") => Err(ApiError::coded(StatusCode::BAD_REQUEST, 0, "Twitch and YouTube integrations are not available on this server")),
        _ => Err(ApiError::field("type", "BASE_TYPE_CHOICES", "Value must be one of {'twitch', 'youtube'}.")),
    }
}

async fn installed(state: &State, gid: i64, integration_id: &str) -> ApiResult<i64> {
    let aid = parse_id("integration_id", integration_id)?;
    if !is_installed(state, aid, INSTALL_GUILD, gid).await? {
        return Err(unknown_integration());
    }
    Ok(aid)
}

fn changed(state: &State, gid: i64, aid: i64) {
    state.dispatch_guild(gid, "GUILD_INTEGRATIONS_UPDATE", json!({"guild_id": gid.to_string()}));
    state.dispatch_guild(gid, "INTEGRATION_UPDATE", json!({"id": aid.to_string(), "guild_id": gid.to_string(), "application_id": aid.to_string(), "type": "discord", "enabled": true}));
}

/// PATCH /guilds/{id}/integrations/{id}: the settings only apply to Twitch and YouTube,
/// so for an app this checks the fields and changes nothing.
async fn modify(AxState(state): AxState<State>, Auth(me): Auth, Path((guild_id, integration_id)): Path<(String, String)>, Json(b): Json<Value>) -> ApiResult<Response> {
    let gid = manage(&state, &guild_id, me.id).await?;
    let aid = installed(&state, gid, &integration_id).await?;
    if let Some(e) = b.get("expire_behavior").filter(|v| !v.is_null()) {
        if !matches!(e.as_i64(), Some(0 | 1)) {
            return Err(ApiError::field("expire_behavior", "BASE_TYPE_CHOICES", "Value must be one of {0, 1}."));
        }
    }
    if let Some(p) = b.get("expire_grace_period").filter(|v| !v.is_null()) {
        if !matches!(p.as_i64(), Some(1 | 3 | 7 | 14 | 30)) {
            return Err(ApiError::field("expire_grace_period", "BASE_TYPE_CHOICES", "Value must be one of {1, 3, 7, 14, 30}."));
        }
    }
    changed(&state, gid, aid);
    Ok(no_content())
}

/// POST /guilds/{id}/integrations/{id}/sync: apps have nothing to sync.
async fn sync(AxState(state): AxState<State>, Auth(me): Auth, Path((guild_id, integration_id)): Path<(String, String)>) -> ApiResult<Response> {
    let gid = manage(&state, &guild_id, me.id).await?;
    let aid = installed(&state, gid, &integration_id).await?;
    changed(&state, gid, aid);
    Ok(no_content())
}

/// POST /guilds/{id}/migrate-command-scope: gives every installed app the
/// applications.commands scope and lists the ones that have commands.
async fn migrate_command_scope(AxState(state): AxState<State>, Auth(me): Auth, AuditReason(_reason): AuditReason, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let gid = manage(&state, &guild_id, me.id).await?;
    let ids: Vec<i64> = sqlx::query_scalar(
        "UPDATE application_installs SET scopes = array_append(scopes, 'applications.commands')
          WHERE kind = 0 AND target_id = $1 AND NOT ('applications.commands' = ANY(scopes)) RETURNING application_id",
    )
    .bind(gid)
    .fetch_all(&state.db)
    .await?;
    let with_commands: Vec<i64> = sqlx::query_scalar(
        "SELECT DISTINCT application_id FROM application_commands
          WHERE application_id = ANY($1) AND (guild_id IS NULL OR guild_id = $2) ORDER BY application_id",
    )
    .bind(&ids)
    .bind(gid)
    .fetch_all(&state.db)
    .await?;
    if !ids.is_empty() {
        state.dispatch_guild(gid, "GUILD_INTEGRATIONS_UPDATE", json!({"guild_id": gid.to_string()}));
    }
    Ok(Json(json!({"integration_ids_with_app_commands": with_commands.iter().map(|i| i.to_string()).collect::<Vec<_>>()})))
}

/// GET /users/@me/guilds/integration-application-ids
async fn application_ids(AxState(state): AxState<State>, Auth(me): Auth) -> ApiResult<Json<Value>> {
    let guilds = crate::db::guild_ids_for_user(&state.db, me.id).await?;
    let rows: Vec<(i64, i64)> = sqlx::query_as("SELECT target_id, application_id FROM application_installs WHERE kind = 0 AND target_id = ANY($1) ORDER BY created_at")
        .bind(&guilds)
        .fetch_all(&state.db)
        .await?;
    let mut out = Map::new();
    for g in &guilds {
        out.insert(g.to_string(), json!([]));
    }
    for (g, a) in rows {
        if let Some(Value::Array(v)) = out.get_mut(&g.to_string()) {
            v.push(json!(a.to_string()));
        }
    }
    Ok(Json(Value::Object(out)))
}

/// GET /channels/{id}/integrations: apps added to a group DM. Apps can't be added to
/// group DMs on this server yet, so the list is empty.
async fn channel_list(AxState(state): AxState<State>, Auth(me): Auth, Path(channel_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    if !matches!(a.ch.kind, ct::DM | ct::GROUP_DM) {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"));
    }
    Ok(Json(json!([])))
}

async fn channel_delete(AxState(state): AxState<State>, Auth(me): Auth, Path((channel_id, _integration_id)): Path<(String, String)>) -> ApiResult<Response> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    if !matches!(a.ch.kind, ct::DM | ct::GROUP_DM) {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"));
    }
    Err(unknown_integration())
}

/// POST /integrations/{id}/join: needs a Twitch or YouTube connection, which this server has none of.
async fn join(Auth(_me): Auth, Path(_integration_id): Path<String>) -> ApiResult<Response> {
    Err(unknown_integration())
}
