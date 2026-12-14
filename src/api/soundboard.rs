//! Soundboard: guild sounds people can play into a voice channel, and the
//! voice channel effects (emoji bursts and sounds) everyone in it sees.

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};

use super::channels::channel_access;
use super::guilds::guild_access;
use super::{no_content, parse_id, Auth};
use crate::bus::Target;
use crate::error::{ApiError, ApiResult};
use crate::permissions as perm;
use crate::state::State;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/soundboard-default-sounds", get(default_sounds))
        // The web client's sound picker reads Discord's built-in sounds from here.
        .route("/soundboard-sounds/catalog", get(|Auth(_me): Auth| async { Json(json!({"default_sounds": [], "premium_sounds": []})) }))
        .route("/guilds/{guild_id}/top-soundboard-sounds", get(top_sounds))
        .route("/guilds/{guild_id}/soundboard-sounds", get(list).post(create))
        .route("/guilds/{guild_id}/soundboard-sounds/{sound_id}", get(get_one).patch(modify).delete(remove))
        .route("/channels/{channel_id}/send-soundboard-sound", post(send))
        .route("/channels/{channel_id}/voice-channel-effects", post(effect))
}

type Row = (i64, i64, String, f64, Option<i64>, Option<String>, i64);
const COLS: &str = "sound_id, guild_id, name, volume, emoji_id, emoji_name, user_id";

fn sound_json(r: &Row, user: Option<Value>) -> Value {
    let mut v = json!({
        "sound_id": r.0.to_string(),
        "guild_id": r.1.to_string(),
        "name": r.2,
        "volume": r.3,
        "emoji_id": r.4.map(|e| e.to_string()),
        "emoji_name": r.5,
        "available": true,
        "user_id": r.6.to_string(),
    });
    if let Some(u) = user {
        v["user"] = u;
    }
    v
}

/// Every sound a guild has, for the gateway's soundboard request.
pub async fn guild_sounds_json(state: &State, guild_id: i64) -> ApiResult<Vec<Value>> {
    let rows: Vec<Row> = sqlx::query_as(&format!("SELECT {COLS} FROM soundboard_sounds WHERE guild_id = $1 ORDER BY sound_id")).bind(guild_id).fetch_all(&state.db).await?;
    Ok(rows.iter().map(|r| sound_json(r, None)).collect())
}

/// This server ships no built-in sounds; clients show only the guilds' own.
async fn default_sounds() -> Json<Value> {
    Json(json!([]))
}

/// The guild's most played sounds. This server keeps no play counts, so the list is empty.
async fn top_sounds(AxState(state): AxState<State>, Auth(me): Auth, Path(gid): Path<String>) -> ApiResult<Json<Value>> {
    guild_access(&state, &gid, me.id).await?;
    Ok(Json(json!({"items": []})))
}

async fn with_users(state: &State, rows: &[Row], show: bool) -> ApiResult<Vec<Value>> {
    let users = if show { crate::db::users(&state.db, &rows.iter().map(|r| r.6).collect::<Vec<_>>()).await? } else { Default::default() };
    Ok(rows.iter().map(|r| sound_json(r, users.get(&r.6).map(|u| u.public_json()))).collect())
}

async fn list(AxState(state): AxState<State>, Auth(me): Auth, Path(gid): Path<String>) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &gid, me.id).await?;
    let rows: Vec<Row> = sqlx::query_as(&format!("SELECT {COLS} FROM soundboard_sounds WHERE guild_id = $1 ORDER BY sound_id")).bind(g.id).fetch_all(&state.db).await?;
    let show = ctx.has(perm::CREATE_GUILD_EXPRESSIONS) || ctx.has(perm::MANAGE_GUILD_EXPRESSIONS);
    Ok(Json(json!({"items": with_users(&state, &rows, show).await?})))
}

async fn find(state: &State, gid: i64, sid: &str) -> ApiResult<Row> {
    let sid = parse_id("sound_id", sid)?;
    let r: Option<Row> = sqlx::query_as(&format!("SELECT {COLS} FROM soundboard_sounds WHERE guild_id = $1 AND sound_id = $2")).bind(gid).bind(sid).fetch_optional(&state.db).await?;
    r.ok_or_else(|| ApiError::coded(StatusCode::NOT_FOUND, 10097, "Unknown Soundboard Sound"))
}

async fn get_one(AxState(state): AxState<State>, Auth(me): Auth, Path((gid, sid)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &gid, me.id).await?;
    let r = find(&state, g.id, &sid).await?;
    let show = ctx.has(perm::CREATE_GUILD_EXPRESSIONS) || ctx.has(perm::MANAGE_GUILD_EXPRESSIONS);
    Ok(Json(with_users(&state, &[r], show).await?.remove(0)))
}

fn check_name(n: &str) -> ApiResult<()> {
    if !(2..=32).contains(&n.chars().count()) {
        return Err(ApiError::field("name", "BASE_TYPE_BAD_LENGTH", "Must be between 2 and 32 in length."));
    }
    Ok(())
}

fn check_volume(v: Option<f64>) -> ApiResult<f64> {
    let v = v.unwrap_or(1.0);
    if !(0.0..=1.0).contains(&v) {
        return Err(ApiError::field("volume", "NUMBER_TYPE_MAX", "float value should be between 0 and 1"));
    }
    Ok(v)
}

/// Decodes a `data:audio/...;base64,` sound and checks it is MP3 or Ogg.
fn decode_sound(uri: &str, max: usize) -> ApiResult<Vec<u8>> {
    let bad = || ApiError::field("sound", "SOUND_INVALID", "Invalid sound file");
    let rest = uri.strip_prefix("data:").ok_or_else(bad)?;
    let (_, b64) = rest.split_once(";base64,").ok_or_else(bad)?;
    let data = base64::engine::general_purpose::STANDARD.decode(b64.trim()).map_err(|_| bad())?;
    if data.len() > max {
        return Err(ApiError::field("sound", "BINARY_TYPE_MAX_SIZE", format!("File cannot be larger than {} kb.", max / 1024)));
    }
    let mp3_frame = data.len() > 1 && data[0] == 0xff && data[1] & 0xe0 == 0xe0;
    if !(crate::storage::sniff(&data).starts_with("audio/") || mp3_frame) {
        return Err(bad());
    }
    Ok(data)
}

#[derive(Deserialize)]
struct Create {
    name: String,
    sound: String,
    volume: Option<f64>,
    emoji_id: Option<String>,
    emoji_name: Option<String>,
}

async fn create(AxState(state): AxState<State>, Auth(me): Auth, Path(gid): Path<String>, Json(b): Json<Create>) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &gid, me.id).await?;
    if !ctx.has(perm::CREATE_GUILD_EXPRESSIONS) && !ctx.has(perm::MANAGE_GUILD_EXPRESSIONS) {
        return Err(ApiError::missing_permissions());
    }
    check_name(&b.name)?;
    let volume = check_volume(b.volume)?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM soundboard_sounds WHERE guild_id = $1").bind(g.id).fetch_one(&state.db).await?;
    if count as usize >= state.cfg.limits.soundboard_sounds {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 30045, "Maximum number of soundboard sounds reached"));
    }
    let data = decode_sound(&b.sound, 512 * 1024)?;
    let id = state.next_id();
    state.storage.put(&format!("soundboard-sounds/{id}"), &data).await.map_err(|e| ApiError::Internal(e.to_string()))?;
    let emoji_id = b.emoji_id.as_deref().filter(|s| !s.is_empty()).map(|s| parse_id("emoji_id", s)).transpose()?;
    let r: Row = sqlx::query_as(&format!(
        "INSERT INTO soundboard_sounds (sound_id, guild_id, name, volume, emoji_id, emoji_name, user_id) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING {COLS}"
    ))
    .bind(id)
    .bind(g.id)
    .bind(&b.name)
    .bind(volume)
    .bind(emoji_id)
    .bind(b.emoji_name.filter(|s| !s.is_empty()))
    .bind(me.id)
    .fetch_one(&state.db)
    .await?;
    let v = sound_json(&r, Some(me.public_json()));
    state.dispatch_guild(g.id, "GUILD_SOUNDBOARD_SOUND_CREATE", v.clone());
    Ok(Json(v))
}

async fn editable(state: &State, gid: &str, sid: &str, me: i64) -> ApiResult<Row> {
    let (g, ctx) = guild_access(state, gid, me).await?;
    let r = find(state, g.id, sid).await?;
    let ok = ctx.has(perm::MANAGE_GUILD_EXPRESSIONS) || (r.6 == me && ctx.has(perm::CREATE_GUILD_EXPRESSIONS));
    if !ok {
        return Err(ApiError::missing_permissions());
    }
    Ok(r)
}

async fn modify(AxState(state): AxState<State>, Auth(me): Auth, Path((gid, sid)): Path<(String, String)>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let r = editable(&state, &gid, &sid, me.id).await?;
    let name = match b.get("name").and_then(|v| v.as_str()) {
        Some(n) => {
            check_name(n)?;
            n.to_string()
        }
        None => r.2.clone(),
    };
    let volume = match b.get("volume") {
        Some(v) if !v.is_null() => check_volume(v.as_f64())?,
        Some(_) => 1.0,
        None => r.3,
    };
    let emoji_id = match b.get("emoji_id") {
        Some(Value::String(s)) if !s.is_empty() => Some(parse_id("emoji_id", s)?),
        Some(_) => None,
        None => r.4,
    };
    let emoji_name = match b.get("emoji_name") {
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        Some(_) => None,
        None => r.5.clone(),
    };
    let r: Row = sqlx::query_as(&format!("UPDATE soundboard_sounds SET name = $2, volume = $3, emoji_id = $4, emoji_name = $5 WHERE sound_id = $1 RETURNING {COLS}"))
        .bind(r.0)
        .bind(name)
        .bind(volume)
        .bind(emoji_id)
        .bind(emoji_name)
        .fetch_one(&state.db)
        .await?;
    let users = crate::db::users(&state.db, &[r.6]).await?;
    let v = sound_json(&r, users.get(&r.6).map(|u| u.public_json()));
    state.dispatch_guild(r.1, "GUILD_SOUNDBOARD_SOUND_UPDATE", v.clone());
    Ok(Json(v))
}

async fn remove(AxState(state): AxState<State>, Auth(me): Auth, Path((gid, sid)): Path<(String, String)>) -> ApiResult<Response> {
    let r = editable(&state, &gid, &sid, me.id).await?;
    sqlx::query("DELETE FROM soundboard_sounds WHERE sound_id = $1").bind(r.0).execute(&state.db).await?;
    let _ = state.storage.delete(&format!("soundboard-sounds/{}", r.0)).await;
    state.dispatch_guild(r.1, "GUILD_SOUNDBOARD_SOUND_DELETE", json!({"sound_id": r.0.to_string(), "guild_id": r.1.to_string()}));
    Ok(no_content())
}

/// The voice channel `me` is in, if it is `channel` and they may make noise there.
pub(crate) async fn in_voice(state: &State, channel_id: &str, me: i64) -> ApiResult<super::channels::Access> {
    let a = channel_access(state, channel_id, me).await?;
    let row: Option<(bool,)> = sqlx::query_as(
        "SELECT v.suppress OR m.mute OR m.deaf FROM voice_states v JOIN members m ON m.guild_id = v.guild_id AND m.user_id = v.user_id WHERE v.channel_id = $1 AND v.user_id = $2",
    )
    .bind(a.ch.id)
    .bind(me)
    .fetch_optional(&state.db)
    .await?;
    match row {
        Some((false,)) => Ok(a),
        Some((true,)) => Err(ApiError::missing_permissions()),
        None => Err(ApiError::coded(StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type")),
    }
}

#[derive(Deserialize)]
struct Send {
    sound_id: String,
    source_guild_id: Option<String>,
}

async fn send(AxState(state): AxState<State>, Auth(me): Auth, Path(cid): Path<String>, Json(b): Json<Send>) -> ApiResult<Response> {
    let a = in_voice(&state, &cid, me.id).await?;
    a.require(perm::SPEAK)?;
    a.require(perm::USE_SOUNDBOARD)?;
    let gid = a.ch.guild_id.ok_or_else(ApiError::unknown_channel)?;
    let sid = parse_id("sound_id", &b.sound_id)?;
    let r: Option<Row> = sqlx::query_as(&format!("SELECT {COLS} FROM soundboard_sounds WHERE sound_id = $1")).bind(sid).fetch_optional(&state.db).await?;
    let r = r.ok_or_else(|| ApiError::coded(StatusCode::NOT_FOUND, 10097, "Unknown Soundboard Sound"))?;
    if r.1 != gid {
        // A sound from another guild needs that permission and membership there.
        a.require(perm::USE_EXTERNAL_SOUNDS)?;
        crate::db::member(&state.db, r.1, me.id).await?.ok_or_else(ApiError::missing_access)?;
    }
    let _ = b.source_guild_id;
    state.dispatch(
        Target::Guild { guild_id: gid, channel_id: Some(a.ch.id) },
        "VOICE_CHANNEL_EFFECT_SEND",
        json!({
            "channel_id": a.ch.id.to_string(),
            "guild_id": gid.to_string(),
            "user_id": me.id.to_string(),
            "emoji": r.4.map(|e| json!({"id": e.to_string(), "name": r.5})).or_else(|| r.5.as_ref().map(|n| json!({"id": null, "name": n}))),
            "animation_type": null,
            "animation_id": null,
            "sound_id": r.0.to_string(),
            "sound_volume": r.3,
            "sound_override_path": null,
        }),
    );
    Ok(no_content())
}

#[derive(Deserialize)]
struct Effect {
    emoji_id: Option<String>,
    emoji_name: Option<String>,
    animation_type: Option<i64>,
    animation_id: Option<i64>,
}

/// Emoji bursts over a voice channel.
async fn effect(AxState(state): AxState<State>, Auth(me): Auth, Path(cid): Path<String>, Json(b): Json<Effect>) -> ApiResult<Response> {
    let a = in_voice(&state, &cid, me.id).await?;
    let gid = a.ch.guild_id.ok_or_else(ApiError::unknown_channel)?;
    state.dispatch(
        Target::Guild { guild_id: gid, channel_id: Some(a.ch.id) },
        "VOICE_CHANNEL_EFFECT_SEND",
        json!({
            "channel_id": a.ch.id.to_string(),
            "guild_id": gid.to_string(),
            "user_id": me.id.to_string(),
            "emoji": {"id": b.emoji_id, "name": b.emoji_name},
            "animation_type": b.animation_type,
            "animation_id": b.animation_id.unwrap_or(0),
        }),
    );
    Ok(no_content())
}
