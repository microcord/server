//! Guild roles: list, create, edit, reorder and delete.

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, patch};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::audit::AuditReason;
use super::users::double_option;
use super::{no_content, parse_id, Auth};
use crate::error::{ApiError, ApiResult};
use crate::models::*;
use crate::permissions as perm;
use crate::state::State;
use super::guilds::{guild_access, require};

pub fn routes() -> Router<State> {
    Router::new()
        .route("/guilds/{guild_id}/roles", get(list_roles).post(create_role).patch(role_positions))
        .route("/guilds/{guild_id}/roles/{role_id}", patch(patch_role).delete(delete_role))
}


async fn list_roles(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    let roles = crate::db::roles(&state.db, g.id).await?;
    Ok(Json(Value::Array(roles.iter().map(|r| r.json()).collect())))
}

#[derive(Deserialize)]
struct RoleBody {
    name: Option<String>,
    #[serde(default, with = "crate::models::perm_string")]
    permissions: u64,
    #[serde(skip)]
    _has_permissions: (),
    color: Option<i32>,
    hoist: Option<bool>,
    mentionable: Option<bool>,
    #[serde(default, with = "double_option")]
    unicode_emoji: Option<Option<String>>,
}

async fn create_role(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    AuditReason(reason): AuditReason,
    Path(guild_id): Path<String>,
    Json(raw): Json<Value>,
) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    require(&ctx, perm::MANAGE_ROLES)?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM roles WHERE guild_id = $1").bind(g.id).fetch_one(&state.db).await?;
    if count >= state.cfg.limits.roles_per_guild {
        return Err(ApiError::max_roles(state.cfg.limits.roles_per_guild));
    }
    let has_perms = raw.get("permissions").is_some();
    let b: RoleBody = serde_json::from_value(raw).map_err(|e| ApiError::field("", "BASE_TYPE_INVALID", e.to_string()))?;
    let base = ctx.base();
    let permissions = if has_perms { b.permissions } else { 0 };
    // You cannot grant permissions you do not have.
    if permissions & !base != 0 {
        return Err(ApiError::missing_permissions());
    }
    let id = state.next_id();
    let mut tx = state.db.begin().await?;
    sqlx::query("UPDATE roles SET position = position + 1 WHERE guild_id = $1 AND id <> $1").bind(g.id).execute(&mut *tx).await?;
    let role = sqlx::query_as::<_, RoleRow>(
        "INSERT INTO roles (id, guild_id, name, permissions, color, hoist, mentionable, unicode_emoji, position) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,1) RETURNING *",
    )
    .bind(id)
    .bind(g.id)
    .bind(b.name.unwrap_or_else(|| "new role".into()))
    .bind(permissions as i64)
    .bind(b.color.unwrap_or(0))
    .bind(b.hoist.unwrap_or(false))
    .bind(b.mentionable.unwrap_or(false))
    .bind(b.unicode_emoji.flatten())
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query("UPDATE guilds SET version = version + 1 WHERE id = $1").bind(g.id).execute(&mut *tx).await?;
    tx.commit().await?;
    let rj = role.json();
    state.dispatch_guild(g.id, "GUILD_ROLE_CREATE", json!({"guild_id": g.id.to_string(), "role": rj}));
    super::audit::log(&state, g.id, me.id, 30, Some(role.id), reason.as_deref(), json!([{"key": "name", "new_value": role.name}])).await;
    Ok(Json(rj))
}

async fn patch_role(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    AuditReason(reason): AuditReason,
    Path((guild_id, role_id)): Path<(String, String)>,
    Json(raw): Json<Value>,
) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    require(&ctx, perm::MANAGE_ROLES)?;
    let rid = parse_id("role_id", &role_id)?;
    let roles = crate::db::roles(&state.db, g.id).await?;
    let role = roles.iter().find(|r| r.id == rid).ok_or_else(ApiError::unknown_role)?;
    if rid != g.id && role.position >= ctx.top_position(&roles) {
        return Err(ApiError::missing_permissions());
    }
    let has_perms = raw.get("permissions").is_some();
    let b: RoleBody = serde_json::from_value(raw).map_err(|e| ApiError::field("", "BASE_TYPE_INVALID", e.to_string()))?;
    if has_perms && (b.permissions & !ctx.base()) & !(role.permissions as u64) != 0 {
        return Err(ApiError::missing_permissions());
    }
    let mut tx = state.db.begin().await?;
    if let Some(n) = &b.name {
        if rid != g.id {
            sqlx::query("UPDATE roles SET name = $2 WHERE id = $1").bind(rid).bind(n).execute(&mut *tx).await?;
        }
    }
    if has_perms {
        sqlx::query("UPDATE roles SET permissions = $2 WHERE id = $1").bind(rid).bind(b.permissions as i64).execute(&mut *tx).await?;
    }
    if let Some(c) = b.color {
        sqlx::query("UPDATE roles SET color = $2 WHERE id = $1").bind(rid).bind(c).execute(&mut *tx).await?;
    }
    if let Some(h) = b.hoist {
        sqlx::query("UPDATE roles SET hoist = $2 WHERE id = $1").bind(rid).bind(h).execute(&mut *tx).await?;
    }
    if let Some(m) = b.mentionable {
        sqlx::query("UPDATE roles SET mentionable = $2 WHERE id = $1").bind(rid).bind(m).execute(&mut *tx).await?;
    }
    if let Some(e) = &b.unicode_emoji {
        sqlx::query("UPDATE roles SET unicode_emoji = $2 WHERE id = $1").bind(rid).bind(e).execute(&mut *tx).await?;
    }
    sqlx::query("UPDATE guilds SET version = version + 1 WHERE id = $1").bind(g.id).execute(&mut *tx).await?;
    tx.commit().await?;
    let role = crate::db::role(&state.db, g.id, rid).await?.ok_or_else(ApiError::unknown_role)?;
    let rj = role.json();
    state.dispatch_guild(g.id, "GUILD_ROLE_UPDATE", json!({"guild_id": g.id.to_string(), "role": rj}));
    super::audit::log(&state, g.id, me.id, 31, Some(rid), reason.as_deref(), json!([])).await;
    Ok(Json(rj))
}

#[derive(Deserialize)]
struct RolePosition {
    id: String,
    position: Option<i32>,
}

async fn role_positions(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path(guild_id): Path<String>,
    Json(items): Json<Vec<RolePosition>>,
) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    require(&ctx, perm::MANAGE_ROLES)?;
    let roles = crate::db::roles(&state.db, g.id).await?;
    let top = ctx.top_position(&roles);
    let mut tx = state.db.begin().await?;
    for it in &items {
        let rid = parse_id("id", &it.id)?;
        let Some(r) = roles.iter().find(|r| r.id == rid) else { continue };
        if rid == g.id {
            continue;
        }
        if let Some(p) = it.position {
            if r.position >= top || p >= top {
                return Err(ApiError::missing_permissions());
            }
            sqlx::query("UPDATE roles SET position = $2 WHERE id = $1").bind(rid).bind(p.max(1)).execute(&mut *tx).await?;
        }
    }
    sqlx::query("UPDATE guilds SET version = version + 1 WHERE id = $1").bind(g.id).execute(&mut *tx).await?;
    tx.commit().await?;
    let roles = crate::db::roles(&state.db, g.id).await?;
    for r in &roles {
        state.dispatch_guild(g.id, "GUILD_ROLE_UPDATE", json!({"guild_id": g.id.to_string(), "role": r.json()}));
    }
    Ok(Json(Value::Array(roles.iter().map(|r| r.json()).collect())))
}

async fn delete_role(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    AuditReason(reason): AuditReason,
    Path((guild_id, role_id)): Path<(String, String)>,
) -> ApiResult<Response> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    require(&ctx, perm::MANAGE_ROLES)?;
    let rid = parse_id("role_id", &role_id)?;
    if rid == g.id {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50028, "Invalid Role"));
    }
    let roles = crate::db::roles(&state.db, g.id).await?;
    let role = roles.iter().find(|r| r.id == rid).ok_or_else(ApiError::unknown_role)?;
    if role.position >= ctx.top_position(&roles) {
        return Err(ApiError::missing_permissions());
    }
    let mut tx = state.db.begin().await?;
    sqlx::query("DELETE FROM roles WHERE id = $1").bind(rid).execute(&mut *tx).await?;
    sqlx::query("UPDATE members SET roles = array_remove(roles, $2) WHERE guild_id = $1").bind(g.id).bind(rid).execute(&mut *tx).await?;
    sqlx::query("UPDATE guilds SET version = version + 1 WHERE id = $1").bind(g.id).execute(&mut *tx).await?;
    tx.commit().await?;
    state.dispatch_guild(g.id, "GUILD_ROLE_DELETE", json!({"guild_id": g.id.to_string(), "role_id": rid.to_string()}));
    super::audit::log(&state, g.id, me.id, 32, Some(rid), reason.as_deref(), json!([])).await;
    Ok(no_content())
}
