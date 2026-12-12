//! Account settings pages: user-wide notification settings and their
//! snapshots, per-user and per-stream audio settings, and custom video call
//! backgrounds.

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};

use super::{no_content, Auth};
use crate::error::{ApiError, ApiResult};
use crate::state::State;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/users/@me/notification-settings", patch(patch_notification_settings))
        .route("/users/@me/notification-settings/snapshots", get(list_snapshots).post(create_snapshot))
        .route("/users/@me/notification-settings/snapshots/{id}", axum::routing::delete(delete_snapshot))
        .route("/users/@me/notification-settings/snapshots/{id}/restore-guilds", post(restore_snapshot))
        .route("/users/@me/audio-settings/{kind}/{user_id}", patch(patch_audio))
        .route("/users/@me/video-filters/assets", get(list_backgrounds).post(create_background))
        .route("/users/@me/video-filters/assets/{id}", axum::routing::delete(delete_background))
        .route("/users/@me/video-filters/assets/{id}/last-used", post(background_used))
        .route("/users/@me/avatars", get(recent_avatars))
        .route("/users/@me/avatars/{id}", axum::routing::delete(delete_recent_avatar))
        .route("/hypesquad/online", post(join_house).delete(leave_house))
        .route("/users/@me/agreements", patch(agreements))
        .route("/users/@me/account", patch(patch_account))
        .route("/users/@me/premium-usage", get(premium_usage))
        .route("/users/@me/harvest", get(get_harvest).post(create_harvest))
}

// ---- notification settings ------------------------------------------------------

/// The user-wide notification settings object, for READY and the PATCH route.
pub async fn notification_settings(state: &State, user_id: i64) -> ApiResult<Value> {
    let flags: Option<i64> = sqlx::query_scalar("SELECT (settings->>'notification_flags')::bigint FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&state.db)
        .await?;
    Ok(json!({ "flags": flags.unwrap_or(0) }))
}

async fn patch_notification_settings(AxState(state): AxState<State>, Auth(me): Auth, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    // Omitted or null resets to the default.
    let flags = match b.get("flags") {
        None | Some(Value::Null) => 0,
        Some(v) => v.as_i64().filter(|f| *f >= 0).ok_or_else(|| ApiError::field("flags", "NUMBER_TYPE_COERCE", "Value is not int."))?,
    };
    sqlx::query("UPDATE users SET settings = jsonb_set(settings, '{notification_flags}', to_jsonb($2::bigint)) WHERE id = $1")
        .bind(me.id)
        .bind(flags)
        .execute(&state.db)
        .await?;
    let v = json!({ "flags": flags });
    state.dispatch_user(me.id, "NOTIFICATION_SETTINGS_UPDATE", v.clone());
    Ok(Json(v))
}

/// Snapshots are capped at this many bytes each, as Discord does.
const SNAPSHOT_MAX_BYTES: usize = 1 << 20;

async fn snapshots(state: &State, user_id: i64) -> ApiResult<Value> {
    let rows: Vec<(i64, Option<String>, chrono::DateTime<chrono::Utc>, i32)> = sqlx::query_as(
        "SELECT id, label, recorded_at, length(data::text) FROM notification_snapshots WHERE user_id = $1 ORDER BY id DESC",
    )
    .bind(user_id)
    .fetch_all(&state.db)
    .await?;
    Ok(Value::Array(
        rows.into_iter()
            .map(|(id, label, at, len)| json!({"id": id.to_string(), "label": label, "recorded_at": at.to_rfc3339(), "length": len}))
            .collect(),
    ))
}

async fn list_snapshots(AxState(state): AxState<State>, Auth(me): Auth) -> ApiResult<Json<Value>> {
    Ok(Json(snapshots(&state, me.id).await?))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SnapshotBody {
    label: Option<String>,
}

async fn create_snapshot(AxState(state): AxState<State>, Auth(me): Auth, body: Option<Json<SnapshotBody>>) -> ApiResult<Json<Value>> {
    let label = body.and_then(|b| b.0.label).map(|l| l.trim().to_string()).filter(|l| !l.is_empty());
    if label.as_ref().is_some_and(|l| l.chars().count() > 100) {
        return Err(ApiError::field("label", "BASE_TYPE_MAX_LENGTH", "Must be 100 or fewer in length."));
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM notification_snapshots WHERE user_id = $1").bind(me.id).fetch_one(&state.db).await?;
    if count >= state.cfg.limits.notification_snapshots_per_user {
        return Err(ApiError::coded(
            StatusCode::BAD_REQUEST,
            30_000 + 66,
            format!("Maximum number of notification settings snapshots reached ({})", state.cfg.limits.notification_snapshots_per_user),
        ));
    }
    let rows: Vec<(i64, Value)> = sqlx::query_as("SELECT guild_id, data FROM user_guild_settings WHERE user_id = $1 ORDER BY guild_id")
        .bind(me.id)
        .fetch_all(&state.db)
        .await?;
    let data: Map<String, Value> = rows.into_iter().map(|(g, d)| (g.to_string(), d)).collect();
    let data = Value::Object(data);
    if data.to_string().len() > SNAPSHOT_MAX_BYTES {
        return Err(ApiError::field("_", "BASE_TYPE_MAX_LENGTH", "Your notification settings are too large to save."));
    }
    sqlx::query("INSERT INTO notification_snapshots (id, user_id, label, data) VALUES ($1, $2, $3, $4)")
        .bind(state.next_id())
        .bind(me.id)
        .bind(&label)
        .bind(&data)
        .execute(&state.db)
        .await?;
    Ok(Json(snapshots(&state, me.id).await?))
}

async fn delete_snapshot(AxState(state): AxState<State>, Auth(me): Auth, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    let id = id.parse::<i64>().ok().filter(|n| *n > 0).ok_or_else(unknown_snapshot)?;
    let gone = sqlx::query("DELETE FROM notification_snapshots WHERE id = $1 AND user_id = $2").bind(id).bind(me.id).execute(&state.db).await?;
    if gone.rows_affected() == 0 {
        return Err(unknown_snapshot());
    }
    Ok(Json(snapshots(&state, me.id).await?))
}

fn unknown_snapshot() -> ApiError {
    ApiError::coded(StatusCode::NOT_FOUND, 10_000, "Unknown Notification Settings Snapshot")
}

/// Puts every guild's settings back as they were in the snapshot. Guilds the
/// user has left since are skipped.
async fn restore_snapshot(AxState(state): AxState<State>, Auth(me): Auth, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    let id = id.parse::<i64>().ok().filter(|n| *n > 0).ok_or_else(unknown_snapshot)?;
    let data: Option<Value> = sqlx::query_scalar("SELECT data FROM notification_snapshots WHERE id = $1 AND user_id = $2")
        .bind(id)
        .bind(me.id)
        .fetch_optional(&state.db)
        .await?;
    let Some(Value::Object(data)) = data else { return Err(unknown_snapshot()) };
    let member_of: Vec<i64> = sqlx::query_scalar("SELECT guild_id FROM members WHERE user_id = $1").bind(me.id).fetch_all(&state.db).await?;
    let mut out = Map::new();
    for (gid, settings) in data {
        let Ok(g) = gid.parse::<i64>() else { continue };
        if g != 0 && !member_of.contains(&g) {
            continue;
        }
        let (d, version): (Value, i64) = sqlx::query_as(
            "INSERT INTO user_guild_settings (user_id, guild_id, data, version) VALUES ($1, $2, $3, 1)
             ON CONFLICT (user_id, guild_id) DO UPDATE SET data = $3, version = user_guild_settings.version + 1
             RETURNING data, version",
        )
        .bind(me.id)
        .bind(g)
        .bind(&settings)
        .fetch_one(&state.db)
        .await?;
        let v = super::notification_settings::render(g, &d, version);
        state.dispatch_user(me.id, "USER_GUILD_SETTINGS_UPDATE", v.clone());
        out.insert(if g == 0 { "null".into() } else { gid }, v);
    }
    Ok(Json(Value::Object(out)))
}

// ---- audio settings ---------------------------------------------------------------

/// Audio settings live in the preloaded settings protobuf (field 16), so the
/// next GET of /users/@me/settings-proto/1 and READY carry them.
async fn patch_audio(AxState(state): AxState<State>, Auth(me): Auth, Path((kind, user_id)): Path<(String, String)>, Json(b): Json<Value>) -> ApiResult<Response> {
    use base64::Engine;
    let field = match kind.as_str() {
        "user" => 1,
        "stream" => 2,
        _ => return Err(ApiError::field("audio_context_type", "BASE_TYPE_CHOICES", "Value must be one of ('user', 'stream').")),
    };
    let target = user_id.parse::<i64>().ok().filter(|n| *n > 0).ok_or_else(ApiError::unknown_user)?;
    let mut change = AudioChange::default();
    if let Some(v) = b.get("muted").filter(|v| !v.is_null()) {
        change.muted = Some(v.as_bool().ok_or_else(|| ApiError::field("muted", "BASE_TYPE_BOOLEAN", "Must be either true or false."))?);
    }
    if let Some(v) = b.get("volume").filter(|v| !v.is_null()) {
        let vol = v.as_f64().filter(|x| (0.0..=200.0).contains(x)).ok_or_else(|| ApiError::field("volume", "NUMBER_TYPE_MAX", "Volume must be between 0 and 200."))?;
        change.volume = Some(vol as f32);
    }
    if let Some(v) = b.get("soundboard_muted").filter(|v| !v.is_null()) {
        change.soundboard_muted = Some(v.as_bool().ok_or_else(|| ApiError::field("soundboard_muted", "BASE_TYPE_BOOLEAN", "Must be either true or false."))?);
    }
    let b64 = base64::engine::general_purpose::STANDARD;
    let stored = super::users::settings_proto(&state, me.id, 1).await?;
    let bytes = b64.decode(stored.as_bytes()).unwrap_or_default();
    let now = chrono::Utc::now().timestamp_millis() as u64;
    let (bytes, setting) = set_audio(&bytes, field, target as u64, &change, now).ok_or_else(|| ApiError::Internal("stored settings are not valid protobuf".into()))?;
    sqlx::query("UPDATE users SET settings = jsonb_set(settings, '{proto_1}', to_jsonb($2::text)), settings_version = settings_version + 1 WHERE id = $1")
        .bind(me.id)
        .bind(b64.encode(&bytes))
        .execute(&state.db)
        .await?;
    let mut ev = json!({ "user": {}, "stream": {} });
    ev[kind.as_str()][target.to_string()] = setting;
    state.dispatch_user(me.id, "AUDIO_SETTINGS_UPDATE", ev);
    Ok(no_content())
}

#[derive(Default)]
struct AudioChange {
    muted: Option<bool>,
    volume: Option<f32>,
    soundboard_muted: Option<bool>,
}

/// One protobuf field: number, wire type and the bytes after the tag
/// (the varint, the fixed bytes, or the length-delimited contents).
pub(crate) struct Field {
    num: u64,
    wt: u8,
    data: Vec<u8>,
}

fn varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for shift in (0..64).step_by(7) {
        let b = *buf.get(*pos)?;
        *pos += 1;
        v |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

pub(crate) fn parse(buf: &[u8]) -> Option<Vec<Field>> {
    let mut pos = 0;
    let mut out = vec![];
    while pos < buf.len() {
        let tag = varint(buf, &mut pos)?;
        let (num, wt) = (tag >> 3, (tag & 7) as u8);
        let start = pos;
        let data = match wt {
            0 => {
                varint(buf, &mut pos)?;
                buf[start..pos].to_vec()
            }
            1 | 5 => {
                let n = if wt == 1 { 8 } else { 4 };
                pos += n;
                buf.get(start..pos)?.to_vec()
            }
            2 => {
                let len = usize::try_from(varint(buf, &mut pos)?).ok()?;
                let s = pos;
                pos = pos.checked_add(len)?;
                buf.get(s..pos)?.to_vec()
            }
            _ => return None,
        };
        out.push(Field { num, wt, data });
    }
    Some(out)
}

fn encode(fields: &[Field]) -> Vec<u8> {
    let mut out = vec![];
    for f in fields {
        put_varint(&mut out, f.num << 3 | u64::from(f.wt));
        if f.wt == 2 {
            put_varint(&mut out, f.data.len() as u64);
        }
        out.extend_from_slice(&f.data);
    }
    out
}

fn bytes_field(num: u64, data: Vec<u8>) -> Field {
    Field { num, wt: 2, data }
}

/// Sets one entry of AudioSettings.user (field 1) or .stream (field 2) in the
/// preloaded settings, keeping every other field as it was. Returns the new
/// message and the entry as JSON.
fn set_audio(preloaded: &[u8], map_field: u64, key: u64, change: &AudioChange, now_ms: u64) -> Option<(Vec<u8>, Value)> {
    const AUDIO: u64 = 16;
    let mut top = parse(preloaded)?;
    // Repeated occurrences of a message field merge, which concatenation does.
    let audio_bytes: Vec<u8> = top.iter().filter(|f| f.num == AUDIO && f.wt == 2).flat_map(|f| f.data.clone()).collect();
    top.retain(|f| f.num != AUDIO);
    let mut audio = parse(&audio_bytes)?;

    // Current values for this key (the last entry wins, as in a protobuf map).
    let (mut muted, mut volume, mut soundboard_muted) = (false, 100.0f32, false);
    for f in audio.iter().filter(|f| f.num == map_field && f.wt == 2) {
        let entry = parse(&f.data)?;
        let k = entry.iter().find(|e| e.num == 1 && e.wt == 1).map(|e| u64::from_le_bytes(e.data[..8].try_into().unwrap()));
        if k != Some(key) {
            continue;
        }
        let value: Vec<u8> = entry.iter().filter(|e| e.num == 2 && e.wt == 2).flat_map(|e| e.data.clone()).collect();
        for s in parse(&value)? {
            let mut p = 0;
            match (s.num, s.wt) {
                (1, 0) => muted = varint(&s.data, &mut p)? != 0,
                (2, 5) => volume = f32::from_le_bytes(s.data[..4].try_into().unwrap()),
                (4, 0) => soundboard_muted = varint(&s.data, &mut p)? != 0,
                _ => {}
            }
        }
    }
    audio.retain(|f| {
        if f.num != map_field || f.wt != 2 {
            return true;
        }
        let k = parse(&f.data).and_then(|e| e.iter().find(|e| e.num == 1 && e.wt == 1).map(|e| u64::from_le_bytes(e.data[..8].try_into().unwrap())));
        k != Some(key)
    });

    muted = change.muted.unwrap_or(muted);
    volume = change.volume.unwrap_or(volume);
    soundboard_muted = change.soundboard_muted.unwrap_or(soundboard_muted);
    let mut setting = vec![];
    let bool_field = |num: u64, v: bool| Field { num, wt: 0, data: vec![u8::from(v)] };
    setting.push(bool_field(1, muted));
    setting.push(Field { num: 2, wt: 5, data: volume.to_le_bytes().to_vec() });
    setting.push(Field { num: 3, wt: 1, data: now_ms.to_le_bytes().to_vec() });
    if map_field == 1 {
        setting.push(bool_field(4, soundboard_muted));
    }
    let entry = vec![Field { num: 1, wt: 1, data: key.to_le_bytes().to_vec() }, bytes_field(2, encode(&setting))];
    audio.push(bytes_field(map_field, encode(&entry)));
    top.push(bytes_field(AUDIO, encode(&audio)));
    top.sort_by_key(|f| f.num);

    let mut json = json!({ "muted": muted, "volume": volume, "modified_at": now_ms.to_string() });
    if map_field == 1 {
        json["soundboard_muted"] = json!(soundboard_muted);
    }
    Some((encode(&top), json))
}

// ---- video backgrounds -------------------------------------------------------------

type Background = (i64, i32, String, Option<chrono::DateTime<chrono::Utc>>);

fn background_json(user_id: i64, (id, kind, asset, last_used): &Background) -> Value {
    let mut v = json!({ "id": id.to_string(), "type": kind, "user_id": user_id.to_string(), "asset": asset });
    if let Some(t) = last_used {
        v["last_used"] = json!(t.timestamp_millis());
    }
    v
}

async fn list_backgrounds(AxState(state): AxState<State>, Auth(me): Auth) -> ApiResult<Json<Value>> {
    let rows: Vec<Background> = sqlx::query_as("SELECT id, type, asset, last_used FROM video_filter_assets WHERE user_id = $1 ORDER BY id")
        .bind(me.id)
        .fetch_all(&state.db)
        .await?;
    Ok(Json(Value::Array(rows.iter().map(|r| background_json(me.id, r)).collect())))
}

#[derive(Deserialize)]
struct BackgroundBody {
    #[serde(rename = "type", default)]
    kind: i32,
    asset: String,
}

async fn create_background(AxState(state): AxState<State>, Auth(me): Auth, Json(b): Json<BackgroundBody>) -> ApiResult<Json<Value>> {
    if b.kind != 0 {
        return Err(ApiError::field("type", "BASE_TYPE_CHOICES", "Value must be one of (0,)."));
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM video_filter_assets WHERE user_id = $1").bind(me.id).fetch_one(&state.db).await?;
    if count >= state.cfg.limits.video_backgrounds_per_user {
        return Err(ApiError::field("asset", "MAX_VIDEO_FILTER_ASSETS", format!("You can keep {} backgrounds at most.", state.cfg.limits.video_backgrounds_per_user)));
    }
    let id = state.next_id();
    let hash = crate::storage::store_image(&state, "asset", &format!("video-filter-assets/{}/{id}", me.id), Some(&b.asset))
        .await?
        .ok_or_else(|| ApiError::field("asset", "BASE_TYPE_REQUIRED", "This field is required"))?;
    sqlx::query("INSERT INTO video_filter_assets (id, user_id, type, asset) VALUES ($1, $2, $3, $4)")
        .bind(id)
        .bind(me.id)
        .bind(b.kind)
        .bind(&hash)
        .execute(&state.db)
        .await?;
    Ok(Json(background_json(me.id, &(id, b.kind, hash, None))))
}

fn unknown_background() -> ApiError {
    ApiError::coded(StatusCode::NOT_FOUND, 10_000, "Unknown Video Filter Asset")
}

async fn delete_background(AxState(state): AxState<State>, Auth(me): Auth, Path(id): Path<String>) -> ApiResult<Response> {
    let id = id.parse::<i64>().ok().filter(|n| *n > 0).ok_or_else(unknown_background)?;
    let asset: Option<String> = sqlx::query_scalar("DELETE FROM video_filter_assets WHERE id = $1 AND user_id = $2 RETURNING asset")
        .bind(id)
        .bind(me.id)
        .fetch_optional(&state.db)
        .await?;
    let Some(asset) = asset else { return Err(unknown_background()) };
    let _ = state.storage.delete(&format!("video-filter-assets/{}/{id}/{asset}", me.id)).await;
    Ok(no_content())
}

async fn background_used(AxState(state): AxState<State>, Auth(me): Auth, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    let id = id.parse::<i64>().ok().filter(|n| *n > 0).ok_or_else(unknown_background)?;
    let row: Option<Background> = sqlx::query_as("UPDATE video_filter_assets SET last_used = now() WHERE id = $1 AND user_id = $2 RETURNING id, type, asset, last_used")
        .bind(id)
        .bind(me.id)
        .fetch_optional(&state.db)
        .await?;
    let row = row.ok_or_else(unknown_background)?;
    Ok(Json(background_json(me.id, &row)))
}

// ---- recent avatars ------------------------------------------------------------------

async fn recent_avatars(AxState(state): AxState<State>, Auth(me): Auth) -> ApiResult<Json<Value>> {
    let rows: Vec<(i64, String, Option<String>)> = sqlx::query_as("SELECT id, hash, description FROM recent_avatars WHERE user_id = $1 ORDER BY id DESC LIMIT 6")
        .bind(me.id)
        .fetch_all(&state.db)
        .await?;
    let avatars: Vec<Value> = rows.into_iter().map(|(id, hash, d)| json!({"id": id.to_string(), "storage_hash": hash, "description": d})).collect();
    Ok(Json(json!({ "avatars": avatars })))
}

async fn delete_recent_avatar(AxState(state): AxState<State>, Auth(me): Auth, Path(id): Path<String>) -> ApiResult<Response> {
    let id = id.parse::<i64>().map_err(|_| ApiError::field("avatar_id", "INVALID_RECENT_AVATAR", "Unknown recent avatar."))?;
    let hash: Option<String> = sqlx::query_scalar("DELETE FROM recent_avatars WHERE id = $1 AND user_id = $2 RETURNING hash").bind(id).bind(me.id).fetch_optional(&state.db).await?;
    let Some(hash) = hash else { return Err(ApiError::field("avatar_id", "INVALID_RECENT_AVATAR", "Unknown recent avatar.")) };
    // The file stays while it is still the current avatar.
    if me.avatar.as_deref() != Some(hash.as_str()) {
        let _ = state.storage.delete(&format!("avatars/{}/{hash}", me.id)).await;
    }
    Ok(no_content())
}

// ---- small account pages ---------------------------------------------------------------

/// HypeSquad house flags: Bravery, Brilliance, Balance.
const HOUSES: [i64; 3] = [1 << 6, 1 << 7, 1 << 8];

async fn set_flags(state: &State, user_id: i64, clear: i64, set: i64) -> ApiResult<()> {
    sqlx::query("UPDATE users SET flags = (flags & ~$2::bigint) | $3 WHERE id = $1").bind(user_id).bind(clear).bind(set).execute(&state.db).await?;
    let user = crate::db::user(&state.db, user_id).await?.ok_or(ApiError::Unauthorized)?;
    state.dispatch_user(user_id, "USER_UPDATE", user.private_json(state.cfg.features.premium_type));
    Ok(())
}

#[derive(Deserialize)]
struct House {
    house_id: i64,
}

async fn join_house(AxState(state): AxState<State>, Auth(me): Auth, Json(b): Json<House>) -> ApiResult<Response> {
    let Some(flag) = usize::try_from(b.house_id - 1).ok().and_then(|i| HOUSES.get(i)) else {
        return Err(ApiError::field("house_id", "BASE_TYPE_CHOICES", "Value must be one of (1, 2, 3)."));
    };
    set_flags(&state, me.id, HOUSES.iter().sum(), *flag).await?;
    Ok(no_content())
}

async fn leave_house(AxState(state): AxState<State>, Auth(me): Auth) -> ApiResult<Response> {
    set_flags(&state, me.id, HOUSES.iter().sum(), 0).await?;
    Ok(no_content())
}

/// This server never asks for agreements again, so reaffirming them only
/// clears the required action.
async fn agreements(AxState(state): AxState<State>, Auth(me): Auth) -> Response {
    state.dispatch_user(me.id, "USER_REQUIRED_ACTION_UPDATE", json!({ "required_action": null }));
    no_content()
}

#[derive(Deserialize)]
struct Account {
    #[serde(default, with = "super::users::double_option")]
    global_name: Option<Option<String>>,
}

/// The OAuth2 form of changing the display name.
async fn patch_account(AxState(state): AxState<State>, Auth(me): Auth, Json(b): Json<Account>) -> ApiResult<Json<Value>> {
    if let Some(g) = b.global_name {
        let g = g.map(|g| g.trim().to_string()).filter(|g| !g.is_empty());
        if g.as_ref().is_some_and(|g| g.chars().count() > 32) {
            return Err(ApiError::field("global_name", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 32 in length."));
        }
        sqlx::query("UPDATE users SET global_name = $2 WHERE id = $1").bind(me.id).bind(&g).execute(&state.db).await?;
    }
    let user = crate::db::user(&state.db, me.id).await?.ok_or(ApiError::Unauthorized)?;
    state.dispatch_user(me.id, "USER_UPDATE", user.private_json(state.cfg.features.premium_type));
    Ok(Json(user.public_json()))
}

/// Every perk is free here, so nothing is counted.
async fn premium_usage(Auth(_me): Auth) -> Json<Value> {
    let zero = json!({ "value": 0 });
    Json(json!({
        "nitro_sticker_sends": zero,
        "total_animated_emojis": zero,
        "total_global_emojis": zero,
        "total_large_uploads": zero,
        "total_hd_streams": zero,
        "hd_hours_streamed": zero,
    }))
}

// ---- data export -------------------------------------------------------------------------

type HarvestRow = (i64, Option<String>, String, chrono::DateTime<chrono::Utc>, Option<chrono::DateTime<chrono::Utc>>);

const BACKENDS: [&str; 4] = ["users", "guilds", "messages", "activities_e"];

fn harvest_json(state: &State, user_id: i64, (id, email, token, created, done): &HarvestRow) -> Value {
    let done_state = if done.is_some() { "EXTRACTED" } else { "RUNNING" };
    let backends: Map<String, Value> = BACKENDS.iter().map(|b| (b.to_string(), json!(done_state))).collect();
    let mut v = json!({
        "harvest_id": id.to_string(),
        "user_id": user_id.to_string(),
        "email": email,
        "state": if done.is_some() { "DELIVERED" } else { "INCOMPLETE" },
        "status": if done.is_some() { 3 } else { 1 },
        "created_at": created.to_rfc3339(),
        "completed_at": done.map(|d| d.to_rfc3339()),
        "polled_at": done.map(|d| d.to_rfc3339()),
        "backends": backends,
        "updated_at": done.unwrap_or(*created).to_rfc3339(),
        "shadow_run": false,
        "harvest_metadata": {"user_is_staff": false, "sla_email_sent": false, "bypass_cooldown": false, "is_provisional": false},
    });
    // Discord only mails the link; it is mailed here too, and also given in the answer.
    if done.is_some() {
        v["download_url"] = json!(format!("{}/harvests/{user_id}/{token}/package.json", state.cfg.cdn.public_url.trim_end_matches('/')));
    }
    v
}

async fn get_harvest(AxState(state): AxState<State>, Auth(me): Auth) -> ApiResult<Response> {
    use axum::response::IntoResponse;
    let row: Option<HarvestRow> = sqlx::query_as("SELECT id, email, token, created_at, completed_at FROM harvests WHERE user_id = $1 ORDER BY id DESC LIMIT 1")
        .bind(me.id)
        .fetch_optional(&state.db)
        .await?;
    Ok(match row {
        Some(r) => Json(harvest_json(&state, me.id, &r)).into_response(),
        None => no_content(),
    })
}

async fn create_harvest(AxState(state): AxState<State>, Auth(me): Auth) -> ApiResult<Json<Value>> {
    let recent: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM harvests WHERE user_id = $1 AND created_at > now() - make_interval(hours => $2::int))")
        .bind(me.id)
        .bind(state.cfg.limits.harvest_cooldown_hours as i32)
        .fetch_one(&state.db)
        .await?;
    if recent {
        return Err(ApiError::coded(StatusCode::TOO_MANY_REQUESTS, 30_000 + 52, "You have already requested your data recently."));
    }
    let id = state.next_id();
    let token: String = (0..32).map(|_| format!("{:x}", rand::random::<u8>() & 15)).collect();
    let package = build_package(&state, me.id).await?;
    let bytes = serde_json::to_vec_pretty(&package).map_err(|e| ApiError::Internal(e.to_string()))?;
    state.storage.put(&format!("harvests/{}/{token}", me.id), &bytes).await.map_err(|e| ApiError::Internal(e.to_string()))?;
    let row: HarvestRow = sqlx::query_as(
        "INSERT INTO harvests (id, user_id, email, token, completed_at) VALUES ($1, $2, $3, $4, now())
         RETURNING id, email, token, created_at, completed_at",
    )
    .bind(id)
    .bind(me.id)
    .bind(&me.email)
    .bind(&token)
    .fetch_one(&state.db)
    .await?;
    let out = harvest_json(&state, me.id, &row);
    if let (Some(email), Some(url)) = (&me.email, out["download_url"].as_str()) {
        state.mail.send(
            email,
            &format!("Your {} data package is ready", state.cfg.instance.name),
            format!("The copy of your data you asked for is ready to download:\n\n{url}\n"),
        );
    }
    Ok(Json(out))
}

/// Everything this server keeps about the user, as one JSON document.
async fn build_package(state: &State, user_id: i64) -> ApiResult<Value> {
    let user = crate::db::user(&state.db, user_id).await?.ok_or(ApiError::Unauthorized)?;
    let settings: Value = sqlx::query_scalar("SELECT settings FROM users WHERE id = $1").bind(user_id).fetch_one(&state.db).await?;
    let relationships = super::misc::relationships_json(state, user_id).await?;
    let guilds: Vec<(i64, String, Option<String>, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
        "SELECT g.id, g.name, m.nick, m.joined_at FROM members m JOIN guilds g ON g.id = m.guild_id WHERE m.user_id = $1 ORDER BY g.id",
    )
    .bind(user_id)
    .fetch_all(&state.db)
    .await?;
    let messages: Vec<(i64, i64, Option<i64>, String, Option<chrono::DateTime<chrono::Utc>>)> = sqlx::query_as(
        "SELECT id, channel_id, guild_id, content, edited_timestamp FROM messages WHERE author_id = $1 ORDER BY id DESC LIMIT $2",
    )
    .bind(user_id)
    .bind(state.cfg.limits.harvest_max_messages)
    .fetch_all(&state.db)
    .await?;
    Ok(json!({
        "exported_at": chrono::Utc::now().to_rfc3339(),
        "account": user.private_json(state.cfg.features.premium_type),
        "settings": settings,
        "relationships": relationships,
        "guilds": guilds.iter().map(|(id, name, nick, joined)| json!({"id": id.to_string(), "name": name, "nick": nick, "joined_at": joined.to_rfc3339()})).collect::<Vec<_>>(),
        "messages": messages.iter().map(|(id, ch, g, content, edited)| json!({
            "id": id.to_string(),
            "channel_id": ch.to_string(),
            "guild_id": g.map(|g| g.to_string()),
            "content": content,
            "edited_timestamp": edited.map(|e| e.to_rfc3339()),
        })).collect::<Vec<_>>(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audio_settings_keep_other_fields() {
        // versions { client_version: 3 } and an unknown field 40.
        let mut start = vec![];
        put_varint(&mut start, 1 << 3 | 2);
        start.extend([2, 0x08, 0x03]);
        put_varint(&mut start, 40 << 3);
        start.push(7);
        let ch = AudioChange { volume: Some(50.0), ..Default::default() };
        let (once, j) = set_audio(&start, 1, 42, &ch, 1000).unwrap();
        assert_eq!(j["volume"], json!(50.0));
        assert_eq!(j["muted"], json!(false));
        let ch = AudioChange { muted: Some(true), ..Default::default() };
        let (twice, j) = set_audio(&once, 1, 42, &ch, 2000).unwrap();
        assert_eq!(j["volume"], json!(50.0), "earlier change kept");
        assert_eq!(j["muted"], json!(true));
        let (_, j) = set_audio(&twice, 2, 42, &AudioChange::default(), 3000).unwrap();
        assert_eq!(j["volume"], json!(100.0), "stream entry is separate");
        let top = parse(&twice).unwrap();
        assert_eq!(top.iter().map(|f| f.num).collect::<Vec<_>>(), vec![1, 16, 40]);
        let audio = parse(&top[1].data).unwrap();
        assert_eq!(audio.len(), 1, "one entry for user 42");
    }
}
