//! Custom guild emojis.

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::guilds::guild_access;
use super::users::double_option;
use super::audit::AuditReason;
use super::{no_content, parse_id, Auth};
use crate::error::{ApiError, ApiResult, FormErrors};
use crate::permissions as perm;
use crate::state::State;

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct EmojiRow {
    pub id: i64,
    pub guild_id: i64,
    pub name: String,
    pub user_id: Option<i64>,
    pub animated: bool,
    pub roles: Vec<i64>,
    pub available: bool,
}

impl EmojiRow {
    pub fn json(&self) -> Value {
        json!({
            "id": self.id.to_string(),
            "name": self.name,
            "roles": self.roles.iter().map(|r| r.to_string()).collect::<Vec<_>>(),
            "require_colons": true,
            "managed": false,
            "animated": self.animated,
            "available": self.available,
        })
    }
}

const COLUMNS: &str = "id, guild_id, name, user_id, animated, roles, available";

pub async fn guild_emojis(db: &sqlx::PgPool, guild_id: i64) -> sqlx::Result<Vec<EmojiRow>> {
    sqlx::query_as(&format!("SELECT {COLUMNS} FROM emojis WHERE guild_id = $1 ORDER BY id")).bind(guild_id).fetch_all(db).await
}

pub async fn guild_emojis_json(db: &sqlx::PgPool, guild_id: i64) -> sqlx::Result<Value> {
    Ok(Value::Array(guild_emojis(db, guild_id).await?.iter().map(|e| e.json()).collect()))
}

pub async fn emoji(db: &sqlx::PgPool, id: i64) -> sqlx::Result<Option<EmojiRow>> {
    sqlx::query_as(&format!("SELECT {COLUMNS} FROM emojis WHERE id = $1")).bind(id).fetch_optional(db).await
}

pub fn routes() -> Router<State> {
    Router::new()
        .route("/guilds/{guild_id}/emojis", get(list).post(create))
        .route("/guilds/{guild_id}/emojis/{emoji_id}", get(get_one).patch(patch).delete(remove))
}

fn valid_name(n: &str) -> bool {
    (2..=32).contains(&n.chars().count()) && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn with_user(e: &EmojiRow, users: &std::collections::HashMap<i64, crate::models::UserRow>) -> Value {
    let mut v = e.json();
    if let Some(u) = e.user_id.and_then(|id| users.get(&id)) {
        v["user"] = u.public_json();
    }
    v
}

async fn dispatch_update(state: &State, gid: i64) -> ApiResult<()> {
    let emojis = guild_emojis_json(&state.db, gid).await?;
    state.dispatch_guild(gid, "GUILD_EMOJIS_UPDATE", json!({"guild_id": gid.to_string(), "emojis": emojis}));
    crate::db::bump_guild_version(&state.db, gid).await?;
    Ok(())
}

async fn list(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    let rows = guild_emojis(&state.db, g.id).await?;
    // Uploader names are shown to people who manage emojis.
    let users = if ctx.has(perm::MANAGE_GUILD_EXPRESSIONS) || ctx.has(perm::CREATE_GUILD_EXPRESSIONS) {
        let ids: Vec<i64> = rows.iter().filter_map(|e| e.user_id).collect();
        crate::db::users(&state.db, &ids).await?
    } else {
        Default::default()
    };
    Ok(Json(Value::Array(rows.iter().map(|e| with_user(e, &users)).collect())))
}

async fn get_one(AxState(state): AxState<State>, Auth(me): Auth, Path((guild_id, emoji_id)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    let id = parse_id("emoji_id", &emoji_id)?;
    let e = emoji(&state.db, id).await?.filter(|e| e.guild_id == g.id).ok_or_else(unknown)?;
    let users = crate::db::users(&state.db, &e.user_id.into_iter().collect::<Vec<_>>()).await?;
    Ok(Json(with_user(&e, &users)))
}

fn unknown() -> ApiError {
    ApiError::coded(StatusCode::NOT_FOUND, 10014, "Unknown Emoji")
}

#[derive(Deserialize)]
struct CreateEmoji {
    name: String,
    image: String,
    #[serde(default)]
    roles: Vec<String>,
}

fn parse_roles(roles: &[String]) -> ApiResult<Vec<i64>> {
    roles.iter().map(|r| parse_id("roles", r)).collect()
}

async fn create(AxState(state): AxState<State>, Auth(me): Auth, AuditReason(reason): AuditReason, Path(guild_id): Path<String>, Json(b): Json<CreateEmoji>) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    if !ctx.has(perm::CREATE_GUILD_EXPRESSIONS) && !ctx.has(perm::MANAGE_GUILD_EXPRESSIONS) {
        return Err(ApiError::missing_permissions());
    }
    let mut errs = FormErrors::default();
    if !valid_name(&b.name) {
        errs.add("name", "BASE_TYPE_BAD_LENGTH", "Must be between 2 and 32 in length and only letters, numbers and underscores.");
    }
    errs.into_result()?;
    let img = crate::storage::decode_image("image", &b.image, state.cfg.limits.emoji_max_bytes)?;
    let animated = img.content_type == "image/gif";
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM emojis WHERE guild_id = $1 AND animated = $2")
        .bind(g.id)
        .bind(animated)
        .fetch_one(&state.db)
        .await?;
    if count >= state.cfg.limits.emojis_per_guild {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 30008, format!("Maximum number of emojis reached ({})", state.cfg.limits.emojis_per_guild)));
    }
    let id = state.next_id();
    state.storage.put(&format!("emojis/{id}"), &img.data).await.map_err(|e| ApiError::Internal(e.to_string()))?;
    let e: EmojiRow = sqlx::query_as(&format!("INSERT INTO emojis (id, guild_id, name, user_id, animated, roles) VALUES ($1,$2,$3,$4,$5,$6) RETURNING {COLUMNS}"))
        .bind(id)
        .bind(g.id)
        .bind(&b.name)
        .bind(me.id)
        .bind(animated)
        .bind(parse_roles(&b.roles)?)
        .fetch_one(&state.db)
        .await?;
    dispatch_update(&state, g.id).await?;
    super::audit::log(&state, g.id, me.id, 60, Some(id), reason.as_deref(), json!([])).await;
    let mut v = e.json();
    v["user"] = me.public_json();
    Ok(Json(v))
}

#[derive(Deserialize)]
struct PatchEmoji {
    name: Option<String>,
    #[serde(default, with = "double_option")]
    roles: Option<Option<Vec<String>>>,
}

/// Editing or deleting needs MANAGE_GUILD_EXPRESSIONS, or CREATE_GUILD_EXPRESSIONS for
/// emojis the user uploaded.
fn can_manage(ctx: &crate::db::PermContext, e: &EmojiRow, me: i64) -> bool {
    ctx.has(perm::MANAGE_GUILD_EXPRESSIONS) || (ctx.has(perm::CREATE_GUILD_EXPRESSIONS) && e.user_id == Some(me))
}

async fn patch(
    AxState(state): AxState<State>,
    Auth(me): Auth, AuditReason(reason): AuditReason,
    Path((guild_id, emoji_id)): Path<(String, String)>,
    Json(b): Json<PatchEmoji>,
) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    let id = parse_id("emoji_id", &emoji_id)?;
    let e = emoji(&state.db, id).await?.filter(|e| e.guild_id == g.id).ok_or_else(unknown)?;
    if !can_manage(&ctx, &e, me.id) {
        return Err(ApiError::missing_permissions());
    }
    if let Some(n) = &b.name {
        if !valid_name(n) {
            return Err(ApiError::field("name", "BASE_TYPE_BAD_LENGTH", "Must be between 2 and 32 in length."));
        }
        sqlx::query("UPDATE emojis SET name = $2 WHERE id = $1").bind(id).bind(n).execute(&state.db).await?;
    }
    if let Some(r) = &b.roles {
        let roles = parse_roles(r.as_deref().unwrap_or(&[]))?;
        sqlx::query("UPDATE emojis SET roles = $2 WHERE id = $1").bind(id).bind(roles).execute(&state.db).await?;
    }
    dispatch_update(&state, g.id).await?;
    super::audit::log(&state, g.id, me.id, 61, Some(id), reason.as_deref(), json!([])).await;
    let e = emoji(&state.db, id).await?.ok_or_else(unknown)?;
    Ok(Json(e.json()))
}

async fn remove(AxState(state): AxState<State>, Auth(me): Auth, AuditReason(reason): AuditReason, Path((guild_id, emoji_id)): Path<(String, String)>) -> ApiResult<Response> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    let id = parse_id("emoji_id", &emoji_id)?;
    let e = emoji(&state.db, id).await?.filter(|e| e.guild_id == g.id).ok_or_else(unknown)?;
    if !can_manage(&ctx, &e, me.id) {
        return Err(ApiError::missing_permissions());
    }
    sqlx::query("DELETE FROM emojis WHERE id = $1").bind(id).execute(&state.db).await?;
    let _ = state.storage.delete(&format!("emojis/{id}")).await;
    dispatch_update(&state, g.id).await?;
    super::audit::log(&state, g.id, me.id, 62, Some(id), reason.as_deref(), json!([])).await;
    Ok(no_content())
}
