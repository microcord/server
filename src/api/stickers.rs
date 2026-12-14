//! Guild stickers.

use axum::extract::{Multipart, Path, State as AxState};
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
use crate::error::{ApiError, ApiResult};
use crate::permissions as perm;
use crate::state::State;

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct StickerRow {
    pub id: i64,
    pub guild_id: i64,
    pub name: String,
    pub description: Option<String>,
    pub tags: String,
    pub format_type: i16,
    pub user_id: Option<i64>,
    pub available: bool,
}

impl StickerRow {
    pub fn json(&self) -> Value {
        json!({
            "id": self.id.to_string(),
            "name": self.name,
            "description": self.description,
            "tags": self.tags,
            "type": 2,
            "format_type": self.format_type,
            "available": self.available,
            "guild_id": self.guild_id.to_string(),
        })
    }
    pub fn item(&self) -> Value {
        json!({"id": self.id.to_string(), "name": self.name, "format_type": self.format_type})
    }
}

const COLUMNS: &str = "id, guild_id, name, description, tags, format_type, user_id, available";

/// The one built-in sticker pack. The web client's "Wave to …" button in a new DM sends this
/// sticker by an id it has built in, and fetches the pack by Discord's id to draw it, so both
/// keep Discord's ids. Anyone can send it, as on Discord.
pub const STANDARD_PACK_ID: i64 = 847199849233514549;
pub const WAVE_STICKER_ID: i64 = 749054660769218631;
/// A small Lottie animation of a waving hand, served by the CDN as `/stickers/{WAVE_STICKER_ID}.json`.
pub const WAVE_LOTTIE: &[u8] = include_bytes!("../../assets/wave-sticker.json");

pub fn standard_sticker(id: i64) -> Option<Value> {
    (id == WAVE_STICKER_ID).then(|| {
        json!({
            "id": WAVE_STICKER_ID.to_string(),
            "pack_id": STANDARD_PACK_ID.to_string(),
            "name": "Wave",
            "description": "Say hi!",
            "tags": "wave, hello, hi, hey",
            "type": 1,
            "format_type": 3,
            "sort_value": 0,
            "available": true,
        })
    })
}

pub fn standard_pack() -> Value {
    json!({
        "id": STANDARD_PACK_ID.to_string(),
        "name": "Greetings",
        "description": "Built-in stickers for saying hi.",
        "sku_id": STANDARD_PACK_ID.to_string(),
        "cover_sticker_id": WAVE_STICKER_ID.to_string(),
        "banner_asset_id": null,
        "stickers": [standard_sticker(WAVE_STICKER_ID)],
    })
}

pub async fn guild_stickers(db: &sqlx::PgPool, guild_id: i64) -> sqlx::Result<Vec<StickerRow>> {
    sqlx::query_as(&format!("SELECT {COLUMNS} FROM stickers WHERE guild_id = $1 ORDER BY id")).bind(guild_id).fetch_all(db).await
}

pub async fn guild_stickers_json(db: &sqlx::PgPool, guild_id: i64) -> sqlx::Result<Value> {
    Ok(Value::Array(guild_stickers(db, guild_id).await?.iter().map(|s| s.json()).collect()))
}

pub async fn sticker(db: &sqlx::PgPool, id: i64) -> sqlx::Result<Option<StickerRow>> {
    sqlx::query_as(&format!("SELECT {COLUMNS} FROM stickers WHERE id = $1")).bind(id).fetch_optional(db).await
}

pub fn routes() -> Router<State> {
    Router::new()
        .route("/guilds/{guild_id}/stickers", get(list).post(create))
        .route("/guilds/{guild_id}/stickers/{sticker_id}", get(get_one).patch(patch).delete(remove))
        .route("/stickers/{sticker_id}", get(get_any))
        .route("/sticker-packs/{pack_id}", get(get_pack))
}

fn unknown() -> ApiError {
    ApiError::coded(StatusCode::NOT_FOUND, 10060, "Unknown Sticker")
}

/// 1 PNG, 2 APNG, 3 Lottie, 4 GIF.
pub(crate) fn format_of(data: &[u8]) -> Option<i16> {
    match crate::storage::sniff(data) {
        "image/png" => Some(if data.windows(4).take(4096).any(|w| w == b"acTL") { 2 } else { 1 }),
        "image/gif" => Some(4),
        _ if serde_json::from_slice::<Value>(data).is_ok_and(|v| v.get("layers").is_some()) => Some(3),
        _ => None,
    }
}

async fn dispatch_update(state: &State, gid: i64) -> ApiResult<()> {
    let stickers = guild_stickers_json(&state.db, gid).await?;
    state.dispatch_guild(gid, "GUILD_STICKERS_UPDATE", json!({"guild_id": gid.to_string(), "stickers": stickers}));
    crate::db::bump_guild_version(&state.db, gid).await?;
    Ok(())
}

async fn list(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    Ok(Json(guild_stickers_json(&state.db, g.id).await?))
}

async fn get_one(AxState(state): AxState<State>, Auth(me): Auth, Path((guild_id, sid)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    let s = sticker(&state.db, parse_id("sticker_id", &sid)?).await?.filter(|s| s.guild_id == g.id).ok_or_else(unknown)?;
    Ok(Json(s.json()))
}

async fn get_any(AxState(state): AxState<State>, Auth(_me): Auth, Path(sid): Path<String>) -> ApiResult<Json<Value>> {
    let id = parse_id("sticker_id", &sid)?;
    if let Some(s) = standard_sticker(id) {
        return Ok(Json(s));
    }
    let s = sticker(&state.db, id).await?.ok_or_else(unknown)?;
    Ok(Json(s.json()))
}

async fn get_pack(Auth(_me): Auth, Path(pack_id): Path<String>) -> ApiResult<Json<Value>> {
    if pack_id.parse::<i64>().ok() != Some(STANDARD_PACK_ID) {
        return Err(ApiError::coded(StatusCode::NOT_FOUND, 10061, "Unknown Sticker Pack"));
    }
    Ok(Json(standard_pack()))
}

async fn create(AxState(state): AxState<State>, Auth(me): Auth, AuditReason(reason): AuditReason, Path(guild_id): Path<String>, mut mp: Multipart) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    if !ctx.has(perm::CREATE_GUILD_EXPRESSIONS) && !ctx.has(perm::MANAGE_GUILD_EXPRESSIONS) {
        return Err(ApiError::missing_permissions());
    }
    let bad = |e: axum::extract::multipart::MultipartError| ApiError::multipart(e);
    let (mut name, mut description, mut tags, mut file) = (String::new(), None, String::new(), None);
    let max = state.cfg.limits.sticker_max_bytes;
    while let Some(mut f) = mp.next_field().await.map_err(bad)? {
        let field = f.name().unwrap_or("").to_string();
        let mut data = Vec::new();
        while let Some(c) = f.chunk().await.map_err(bad)? {
            data.extend_from_slice(&c);
            if data.len() > max {
                return Err(ApiError::field("file", "BINARY_TYPE_MAX_SIZE", format!("File cannot be larger than {} kb.", max / 1024)));
            }
        }
        let text = || String::from_utf8_lossy(&data).to_string();
        match field.as_str() {
            "name" => name = text(),
            "description" => description = Some(text()).filter(|d| !d.is_empty()),
            "tags" => tags = text(),
            "file" => file = Some(data),
            _ => {}
        }
    }
    let n = name.chars().count();
    if !(2..=30).contains(&n) {
        return Err(ApiError::field("name", "BASE_TYPE_BAD_LENGTH", "Must be between 2 and 30 in length."));
    }
    if tags.is_empty() || tags.chars().count() > 200 {
        return Err(ApiError::field("tags", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 200 in length."));
    }
    let data = file.ok_or_else(|| ApiError::field("file", "BASE_TYPE_REQUIRED", "This field is required"))?;
    let format = format_of(&data).ok_or_else(|| ApiError::field("file", "STICKER_INVALID", "Invalid sticker file"))?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM stickers WHERE guild_id = $1").bind(g.id).fetch_one(&state.db).await?;
    if count >= state.cfg.limits.stickers_per_guild {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 30039, format!("Maximum number of stickers reached ({})", state.cfg.limits.stickers_per_guild)));
    }
    let id = state.next_id();
    state.storage.put(&format!("stickers/{id}"), &data).await.map_err(|e| ApiError::Internal(e.to_string()))?;
    let s: StickerRow = sqlx::query_as(&format!(
        "INSERT INTO stickers (id, guild_id, name, description, tags, format_type, user_id) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING {COLUMNS}"
    ))
    .bind(id)
    .bind(g.id)
    .bind(&name)
    .bind(&description)
    .bind(&tags)
    .bind(format)
    .bind(me.id)
    .fetch_one(&state.db)
    .await?;
    dispatch_update(&state, g.id).await?;
    super::audit::log(&state, g.id, me.id, 90, Some(id), reason.as_deref(), json!([])).await;
    let mut v = s.json();
    v["user"] = me.public_json();
    Ok(Json(v))
}

#[derive(Deserialize)]
struct PatchSticker {
    name: Option<String>,
    #[serde(default, with = "double_option")]
    description: Option<Option<String>>,
    tags: Option<String>,
}

fn can_manage(ctx: &crate::db::PermContext, s: &StickerRow, me: i64) -> bool {
    ctx.has(perm::MANAGE_GUILD_EXPRESSIONS) || (ctx.has(perm::CREATE_GUILD_EXPRESSIONS) && s.user_id == Some(me))
}

async fn patch(
    AxState(state): AxState<State>,
    Auth(me): Auth, AuditReason(reason): AuditReason,
    Path((guild_id, sid)): Path<(String, String)>,
    Json(b): Json<PatchSticker>,
) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    let s = sticker(&state.db, parse_id("sticker_id", &sid)?).await?.filter(|s| s.guild_id == g.id).ok_or_else(unknown)?;
    if !can_manage(&ctx, &s, me.id) {
        return Err(ApiError::missing_permissions());
    }
    if let Some(n) = &b.name {
        if !(2..=30).contains(&n.chars().count()) {
            return Err(ApiError::field("name", "BASE_TYPE_BAD_LENGTH", "Must be between 2 and 30 in length."));
        }
        sqlx::query("UPDATE stickers SET name = $2 WHERE id = $1").bind(s.id).bind(n).execute(&state.db).await?;
    }
    if let Some(d) = &b.description {
        sqlx::query("UPDATE stickers SET description = $2 WHERE id = $1").bind(s.id).bind(d.as_deref().filter(|d| !d.is_empty())).execute(&state.db).await?;
    }
    if let Some(t) = &b.tags {
        sqlx::query("UPDATE stickers SET tags = $2 WHERE id = $1").bind(s.id).bind(t).execute(&state.db).await?;
    }
    dispatch_update(&state, g.id).await?;
    super::audit::log(&state, g.id, me.id, 91, Some(s.id), reason.as_deref(), json!([])).await;
    Ok(Json(sticker(&state.db, s.id).await?.ok_or_else(unknown)?.json()))
}

async fn remove(AxState(state): AxState<State>, Auth(me): Auth, AuditReason(reason): AuditReason, Path((guild_id, sid)): Path<(String, String)>) -> ApiResult<Response> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    let s = sticker(&state.db, parse_id("sticker_id", &sid)?).await?.filter(|s| s.guild_id == g.id).ok_or_else(unknown)?;
    if !can_manage(&ctx, &s, me.id) {
        return Err(ApiError::missing_permissions());
    }
    sqlx::query("DELETE FROM stickers WHERE id = $1").bind(s.id).execute(&state.db).await?;
    let _ = state.storage.delete(&format!("stickers/{}", s.id)).await;
    dispatch_update(&state, g.id).await?;
    super::audit::log(&state, g.id, me.id, 92, Some(s.id), reason.as_deref(), json!([])).await;
    Ok(no_content())
}

/// Resolves `sticker_ids` of a new message into `sticker_items`.
pub async fn message_items(state: &State, user_id: i64, channel_guild: Option<i64>, ids: &[String], can_external: bool) -> ApiResult<Vec<Value>> {
    if ids.len() > 3 {
        return Err(ApiError::field("sticker_ids", "BASE_TYPE_MAX_LENGTH", "Must be 3 or fewer in length."));
    }
    let mut out = vec![];
    for raw in ids {
        let id = parse_id("sticker_ids", raw)?;
        if id == WAVE_STICKER_ID {
            out.push(json!({"id": raw, "name": "Wave", "format_type": 3}));
            continue;
        }
        let s = sticker(&state.db, id).await?.ok_or_else(|| ApiError::coded(StatusCode::BAD_REQUEST, 50081, "Invalid sticker sent"))?;
        if channel_guild != Some(s.guild_id) {
            let member = crate::db::member(&state.db, s.guild_id, user_id).await?.is_some();
            if !can_external || !member {
                return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50081, "Invalid sticker sent"));
            }
        }
        out.push(s.item());
    }
    Ok(out)
}
