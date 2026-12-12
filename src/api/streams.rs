//! Go Live: screen sharing into a guild voice channel or a DM call.
//!
//! The owner creates a stream with gateway opcode 18 and gets its own voice
//! room (STREAM_CREATE, then STREAM_SERVER_UPDATE with a token for it). People
//! in the same voice channel watch with opcode 20 and get the same room. The
//! stream ends when its owner deletes it (opcode 19) or leaves the channel.

use axum::extract::{Path, State as AxState};
use axum::response::Response;
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::{no_content, Auth};
use crate::bus::Target;
use crate::error::{ApiError, ApiResult};
use crate::permissions as perm;
use crate::state::State;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/streams/{stream_key}/stream", patch(modify))
        .route("/streams/{stream_key}/preview", get(get_preview).post(upload_preview))
        .route("/streams/{stream_key}/preview/video", post(upload_video_preview))
        .route("/streams/{stream_key}/notify", post(notify))
}

/// Where a stream is: `guild:G:C:U` or `call:C:U`.
#[derive(Debug, Clone, PartialEq)]
pub struct Key {
    pub guild_id: Option<i64>,
    pub channel_id: i64,
    pub owner_id: i64,
}

impl Key {
    pub fn parse(s: &str) -> Option<Key> {
        let parts: Vec<&str> = s.split(':').collect();
        let n = |i: usize| parts.get(i).and_then(|p| p.parse::<i64>().ok());
        match (parts.first().copied(), parts.len()) {
            (Some("guild"), 4) => Some(Key { guild_id: Some(n(1)?), channel_id: n(2)?, owner_id: n(3)? }),
            (Some("call"), 3) => Some(Key { guild_id: None, channel_id: n(1)?, owner_id: n(2)? }),
            _ => None,
        }
    }
    pub fn render(&self) -> String {
        match self.guild_id {
            Some(g) => format!("guild:{g}:{}:{}", self.channel_id, self.owner_id),
            None => format!("call:{}:{}", self.channel_id, self.owner_id),
        }
    }
}

#[derive(sqlx::FromRow, Clone)]
struct StreamRow {
    stream_key: String,
    owner_id: i64,
    guild_id: Option<i64>,
    rtc_server_id: i64,
    rtc_channel_id: i64,
    region: String,
    paused: bool,
    viewer_ids: Vec<i64>,
    preview: Option<String>,
}

const COLS: &str = "stream_key, owner_id, guild_id, rtc_server_id, rtc_channel_id, region, paused, viewer_ids, preview";

impl StreamRow {
    fn json(&self, with_rtc: bool) -> Value {
        let mut v = json!({
            "stream_key": self.stream_key,
            "region": self.region,
            "viewer_ids": self.viewer_ids.iter().map(|i| i.to_string()).collect::<Vec<_>>(),
            "paused": self.paused,
        });
        if with_rtc {
            v["rtc_server_id"] = json!(self.rtc_server_id.to_string());
            v["rtc_channel_id"] = json!(self.rtc_channel_id.to_string());
        }
        v
    }
    fn everyone(&self) -> Vec<i64> {
        let mut v = self.viewer_ids.clone();
        v.push(self.owner_id);
        v
    }
}

async fn load(state: &State, key: &str) -> sqlx::Result<Option<StreamRow>> {
    sqlx::query_as(&format!("SELECT {COLS} FROM streams WHERE stream_key = $1")).bind(key).fetch_optional(&state.db).await
}

/// The voice channel the user is connected to in this place, if any.
async fn voice_channel(state: &State, user_id: i64, guild_id: Option<i64>) -> sqlx::Result<Option<i64>> {
    match guild_id {
        Some(g) => sqlx::query_scalar("SELECT channel_id FROM voice_states WHERE guild_id = $1 AND user_id = $2").bind(g).bind(user_id).fetch_optional(&state.db).await,
        None => sqlx::query_scalar("SELECT channel_id FROM private_voice_states WHERE user_id = $1").bind(user_id).fetch_optional(&state.db).await,
    }
}

fn server_update(state: &State, s: &StreamRow, user_id: i64, session_id: &str) {
    let v = &state.cfg.voice;
    let token = super::voice::sign_token(&state.cfg.security.token_secret, s.rtc_server_id, s.rtc_channel_id, user_id, session_id, v.token_ttl_secs);
    state.dispatch_user(
        user_id,
        "STREAM_SERVER_UPDATE",
        json!({
            "token": token,
            "stream_key": s.stream_key,
            "guild_id": s.guild_id.map(|g| g.to_string()),
            "endpoint": super::voice::endpoint_for(state, s.rtc_channel_id),
        }),
    );
}

/// Internal event: these users left a stream, so their connections to its
/// voice room close (the voice server may be another process).
pub const LEFT_STREAM: &str = "__LEFT_STREAM";

fn left(state: &State, s: &StreamRow, users: &[i64]) {
    if !users.is_empty() {
        state.bus.publish(crate::bus::Event::new(
            crate::bus::Target::nobody(),
            LEFT_STREAM,
            json!({"rtc_channel_id": s.rtc_channel_id.to_string(), "user_ids": users.iter().map(|u| u.to_string()).collect::<Vec<_>>()}),
        ));
    }
}

fn deleted(state: &State, users: Vec<i64>, key: &str, reason: &str) {
    state.dispatch(Target::Users(users), "STREAM_DELETE", json!({"stream_key": key, "reason": reason}));
}

fn key_of(d: &Value) -> String {
    d.get("stream_key").and_then(|v| v.as_str()).unwrap_or_default().to_string()
}

fn id_of(v: &Value) -> Option<i64> {
    match v {
        Value::String(s) => s.parse().ok(),
        Value::Number(n) => n.as_i64(),
        _ => None,
    }
}

// ---- gateway opcodes 18 to 22 -------------------------------------------------

/// Opcode 18: start streaming into the voice channel the user is in.
pub async fn create(state: &State, user_id: i64, session_id: &str, d: &Value) -> ApiResult<()> {
    let Some(channel_id) = d.get("channel_id").and_then(id_of) else { return Ok(()) };
    let guild_id = d.get("guild_id").and_then(id_of);
    let kind = d.get("type").and_then(|v| v.as_str()).unwrap_or(if guild_id.is_some() { "guild" } else { "call" });
    let key = Key { guild_id, channel_id, owner_id: user_id };
    let skey = key.render();
    let refuse = |reason: &str| {
        deleted(state, vec![user_id], &skey, reason);
        Ok(())
    };
    if (kind == "guild") != guild_id.is_some() || !matches!(kind, "guild" | "call") {
        return refuse("invalid_channel");
    }
    if voice_channel(state, user_id, guild_id).await? != Some(channel_id) {
        return refuse("invalid_channel");
    }
    if guild_id.is_some() {
        let a = super::channels::channel_access(state, &channel_id.to_string(), user_id).await?;
        if a.ch.guild_id != guild_id || !a.has(perm::STREAM) {
            return refuse("unauthorized");
        }
    }
    let region = d.get("preferred_region").and_then(|v| v.as_str()).unwrap_or("local").to_string();
    let (srv, chan) = (state.next_id(), state.next_id());
    // Starting again replaces the old stream, viewers and all.
    if let Some(old) = load(state, &skey).await? {
        deleted(state, old.viewer_ids.clone(), &skey, "stream_ended");
    }
    let s: StreamRow = sqlx::query_as(&format!(
        "INSERT INTO streams (stream_key, owner_id, guild_id, channel_id, rtc_server_id, rtc_channel_id, region)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (stream_key) DO UPDATE SET rtc_server_id = $5, rtc_channel_id = $6, region = $7, paused = false, viewer_ids = '{{}}', preview = NULL
         RETURNING {COLS}"
    ))
    .bind(&skey)
    .bind(user_id)
    .bind(guild_id)
    .bind(channel_id)
    .bind(srv)
    .bind(chan)
    .bind(&region)
    .fetch_one(&state.db)
    .await?;
    state.dispatch_user(user_id, "STREAM_CREATE", s.json(true));
    server_update(state, &s, user_id, session_id);
    Ok(())
}

/// Opcode 20: watch someone's stream.
pub async fn watch(state: &State, user_id: i64, session_id: &str, d: &Value) -> ApiResult<()> {
    let skey = key_of(d);
    let Some(key) = Key::parse(&skey) else {
        deleted(state, vec![user_id], &skey, "parse_failed");
        return Ok(());
    };
    let Some(mut s) = load(state, &skey).await? else {
        deleted(state, vec![user_id], &skey, "stream_ended");
        return Ok(());
    };
    if key.owner_id == user_id {
        state.dispatch_user(user_id, "STREAM_CREATE", s.json(true));
        server_update(state, &s, user_id, session_id);
        return Ok(());
    }
    if voice_channel(state, user_id, key.guild_id).await? != Some(key.channel_id) {
        deleted(state, vec![user_id], &skey, "unauthorized");
        return Ok(());
    }
    if let Some(g) = key.guild_id {
        let a = super::channels::channel_access(state, &key.channel_id.to_string(), user_id).await?;
        if a.ch.guild_id != Some(g) || !a.has(perm::VIEW_CHANNEL) || !a.has(perm::CONNECT) {
            deleted(state, vec![user_id], &skey, "unauthorized");
            return Ok(());
        }
    }
    let max = state.cfg.voice.max_stream_viewers;
    if !s.viewer_ids.contains(&user_id) {
        if max > 0 && s.viewer_ids.len() >= max {
            deleted(state, vec![user_id], &skey, "stream_full");
            return Ok(());
        }
        s.viewer_ids = sqlx::query_scalar("UPDATE streams SET viewer_ids = array_append(viewer_ids, $2) WHERE stream_key = $1 AND NOT ($2 = ANY(viewer_ids)) RETURNING viewer_ids")
            .bind(&skey)
            .bind(user_id)
            .fetch_optional(&state.db)
            .await?
            .unwrap_or(s.viewer_ids);
    }
    state.dispatch_user(user_id, "STREAM_CREATE", s.json(true));
    server_update(state, &s, user_id, session_id);
    state.dispatch(Target::Users(s.everyone()), "STREAM_UPDATE", s.json(false));
    Ok(())
}

/// Opcode 19: the owner ends the stream; a viewer stops watching.
pub async fn delete(state: &State, user_id: i64, d: &Value) -> ApiResult<()> {
    let skey = key_of(d);
    let Some(s) = load(state, &skey).await? else { return Ok(()) };
    if s.owner_id == user_id {
        end(state, &s, "user_requested").await?;
    } else if s.viewer_ids.contains(&user_id) {
        stop_watching(state, &s, user_id).await?;
        deleted(state, vec![user_id], &skey, "user_requested");
    }
    Ok(())
}

/// Opcode 22: the owner pauses or resumes.
pub async fn set_paused(state: &State, user_id: i64, d: &Value) -> ApiResult<()> {
    let skey = key_of(d);
    let Some(mut s) = load(state, &skey).await? else { return Ok(()) };
    if s.owner_id != user_id {
        return Ok(());
    }
    s.paused = d.get("paused").and_then(|v| v.as_bool()).unwrap_or(false);
    sqlx::query("UPDATE streams SET paused = $2 WHERE stream_key = $1").bind(&skey).bind(s.paused).execute(&state.db).await?;
    state.dispatch(Target::Users(s.everyone()), "STREAM_UPDATE", s.json(false));
    Ok(())
}

/// Opcode 21: the client thinks the stream server is gone; hand the server out again.
pub async fn ping(state: &State, user_id: i64, session_id: &str, d: &Value) -> ApiResult<()> {
    if let Some(s) = load(state, &key_of(d)).await? {
        if s.owner_id == user_id || s.viewer_ids.contains(&user_id) {
            server_update(state, &s, user_id, session_id);
        }
    }
    Ok(())
}

async fn end(state: &State, s: &StreamRow, reason: &str) -> ApiResult<()> {
    let gone = sqlx::query("DELETE FROM streams WHERE stream_key = $1 AND rtc_server_id = $2").bind(&s.stream_key).bind(s.rtc_server_id).execute(&state.db).await?;
    if gone.rows_affected() > 0 {
        deleted(state, vec![s.owner_id], &s.stream_key, reason);
        deleted(state, s.viewer_ids.clone(), &s.stream_key, "stream_ended");
        let mut everyone = s.viewer_ids.clone();
        everyone.push(s.owner_id);
        left(state, s, &everyone);
    }
    Ok(())
}

async fn stop_watching(state: &State, s: &StreamRow, user_id: i64) -> ApiResult<()> {
    let mut s = s.clone();
    s.viewer_ids = sqlx::query_scalar("UPDATE streams SET viewer_ids = array_remove(viewer_ids, $2) WHERE stream_key = $1 RETURNING viewer_ids")
        .bind(&s.stream_key)
        .bind(user_id)
        .fetch_optional(&state.db)
        .await?
        .unwrap_or_default();
    left(state, &s, &[user_id]);
    state.dispatch(Target::Users(s.everyone()), "STREAM_UPDATE", s.json(false));
    Ok(())
}

/// A user's voice state changed: streams they own or watch outside `now_in`
/// end or lose them.
pub async fn voice_changed(state: &State, user_id: i64, now_in: Option<i64>) -> ApiResult<()> {
    let rows: Vec<StreamRow> = sqlx::query_as(&format!("SELECT {COLS} FROM streams WHERE (owner_id = $1 OR $1 = ANY(viewer_ids)) AND channel_id IS DISTINCT FROM $2"))
        .bind(user_id)
        .bind(now_in)
        .fetch_all(&state.db)
        .await?;
    for s in rows {
        if s.owner_id == user_id {
            end(state, &s, "stream_ended").await?;
        } else {
            stop_watching(state, &s, user_id).await?;
            deleted(state, vec![user_id], &s.stream_key, "stream_ended");
        }
    }
    Ok(())
}

// ---- REST ---------------------------------------------------------------------

async fn owned(state: &State, key: &str, me: i64) -> ApiResult<StreamRow> {
    let s = load(state, key).await?.ok_or_else(|| ApiError::coded(axum::http::StatusCode::NOT_FOUND, 10049, "Unknown stream"))?;
    if s.owner_id != me {
        return Err(ApiError::missing_permissions());
    }
    Ok(s)
}

#[derive(Deserialize, Default)]
struct ModifyBody {
    region: Option<String>,
}

async fn modify(AxState(state): AxState<State>, Auth(me): Auth, Path(key): Path<String>, Json(b): Json<ModifyBody>) -> ApiResult<Response> {
    let mut s = owned(&state, &key, me.id).await?;
    if let Some(r) = b.region {
        sqlx::query("UPDATE streams SET region = $2 WHERE stream_key = $1").bind(&key).bind(&r).execute(&state.db).await?;
        s.region = r;
        state.dispatch(Target::Users(s.everyone()), "STREAM_UPDATE", s.json(false));
    }
    Ok(no_content())
}

async fn get_preview(AxState(state): AxState<State>, Auth(me): Auth, Path(key): Path<String>) -> ApiResult<Json<Value>> {
    let k = Key::parse(&key).ok_or_else(|| ApiError::coded(axum::http::StatusCode::NOT_FOUND, 10049, "Unknown stream"))?;
    let a = super::channels::channel_access(&state, &k.channel_id.to_string(), me.id).await?;
    if a.ch.guild_id.is_some() && !a.has(perm::CONNECT) {
        return Err(ApiError::missing_permissions());
    }
    let s = load(&state, &key).await?.ok_or_else(|| ApiError::coded(axum::http::StatusCode::NOT_FOUND, 10049, "Unknown stream"))?;
    let Some(hash) = s.preview else { return Err(ApiError::coded(axum::http::StatusCode::NOT_FOUND, 10049, "Unknown stream")) };
    Ok(Json(json!({"url": format!("{}/stream-previews/{}/{hash}.jpg", state.cfg.cdn.public_url, s.rtc_server_id)})))
}

#[derive(Deserialize)]
struct PreviewBody {
    thumbnail: String,
}

async fn upload_preview(AxState(state): AxState<State>, Auth(me): Auth, Path(key): Path<String>, Json(b): Json<PreviewBody>) -> ApiResult<Response> {
    let s = owned(&state, &key, me.id).await?;
    let hash = crate::storage::store_image(&state, "thumbnail", &format!("stream-previews/{}", s.rtc_server_id), Some(&b.thumbnail)).await?;
    sqlx::query("UPDATE streams SET preview = $2 WHERE stream_key = $1").bind(&key).bind(hash).execute(&state.db).await?;
    Ok(no_content())
}

async fn upload_video_preview(AxState(state): AxState<State>, Auth(me): Auth, Path(key): Path<String>) -> ApiResult<Response> {
    // Accepted and dropped: no client shows video previews from this server.
    owned(&state, &key, me.id).await?;
    Ok(no_content())
}

async fn notify(AxState(state): AxState<State>, Auth(me): Auth, Path(key): Path<String>) -> ApiResult<Response> {
    // Stream notifications to friends aren't sent; the call succeeds as on Discord.
    owned(&state, &key, me.id).await?;
    Ok(no_content())
}

#[cfg(test)]
mod tests {
    use super::Key;

    #[test]
    fn stream_keys() {
        let k = Key::parse("guild:839502008108580904:850360749460553769:852892297661906993").unwrap();
        assert_eq!(k, Key { guild_id: Some(839502008108580904), channel_id: 850360749460553769, owner_id: 852892297661906993 });
        assert_eq!(k.render(), "guild:839502008108580904:850360749460553769:852892297661906993");
        let c = Key::parse("call:1110739331624210483:852892297661906993").unwrap();
        assert_eq!(c.guild_id, None);
        assert_eq!(c.render(), "call:1110739331624210483:852892297661906993");
        assert!(Key::parse("test:852892297661906993").is_none());
        assert!(Key::parse("guild:1:2").is_none());
    }
}
