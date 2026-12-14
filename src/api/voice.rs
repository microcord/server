//! Voice states: who sits in which voice channel, muted or not, and the hand-off
//! to a voice server (VOICE_SERVER_UPDATE with an endpoint and a signed token).
//!
//! The gateway's opcode 4 joins, moves and leaves; REST covers stage speakers
//! and moderators moving, muting and disconnecting members.

use axum::extract::{Path, State as AxState};
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::Sha256;

use super::guilds::guild_access;
use super::{parse_id, Auth};
use crate::error::{ApiError, ApiResult};
use crate::permissions as perm;
use crate::state::State;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/guilds/{guild_id}/voice-states/@me", get(get_me).patch(patch_me))
        .route("/guilds/{guild_id}/voice-states/{user_id}", get(get_user).patch(patch_user))
}

#[derive(sqlx::FromRow, Clone, Debug)]
pub struct VoiceRow {
    pub guild_id: i64,
    pub user_id: i64,
    pub channel_id: i64,
    pub session_id: String,
    pub self_mute: bool,
    pub self_deaf: bool,
    pub self_video: bool,
    pub self_stream: bool,
    pub suppress: bool,
    pub request_to_speak_timestamp: Option<chrono::DateTime<chrono::Utc>>,
    /// Server mute and deafen live on the member.
    pub mute: bool,
    pub deaf: bool,
}

const SELECT: &str = "SELECT v.guild_id, v.user_id, v.channel_id, v.session_id, v.self_mute, v.self_deaf, v.self_video, v.self_stream, v.suppress,
    v.request_to_speak_timestamp, m.mute, m.deaf FROM voice_states v JOIN members m ON m.guild_id = v.guild_id AND m.user_id = v.user_id";

impl VoiceRow {
    pub fn json(&self) -> Value {
        json!({
            "guild_id": self.guild_id.to_string(),
            "channel_id": self.channel_id.to_string(),
            "user_id": self.user_id.to_string(),
            "session_id": self.session_id,
            "deaf": self.deaf,
            "mute": self.mute,
            "self_deaf": self.self_deaf,
            "self_mute": self.self_mute,
            "self_video": self.self_video,
            "self_stream": self.self_stream,
            "suppress": self.suppress,
            "request_to_speak_timestamp": self.request_to_speak_timestamp,
        })
    }
}

async fn row(state: &State, guild_id: i64, user_id: i64) -> ApiResult<Option<VoiceRow>> {
    Ok(sqlx::query_as(&format!("{SELECT} WHERE v.guild_id = $1 AND v.user_id = $2")).bind(guild_id).bind(user_id).fetch_optional(&state.db).await?)
}

/// Voice states of a guild for READY and GUILD_CREATE (no guild_id, no member).
pub async fn guild_states_json(state: &State, guild_id: i64) -> ApiResult<Vec<Value>> {
    let rows: Vec<VoiceRow> = sqlx::query_as(&format!("{SELECT} WHERE v.guild_id = $1")).bind(guild_id).fetch_all(&state.db).await?;
    Ok(rows
        .iter()
        .map(|r| {
            let mut v = r.json();
            v.as_object_mut().unwrap().remove("guild_id");
            v
        })
        .collect())
}

/// Sends VOICE_STATE_UPDATE for a row, with the member attached as Discord does.
async fn announce(state: &State, mut v: Value, guild_id: i64, user_id: i64) -> ApiResult<()> {
    super::streams::voice_changed(state, user_id, v.get("channel_id").and_then(id_of)).await?;
    let m = crate::db::member(&state.db, guild_id, user_id).await?;
    let u = crate::db::user(&state.db, user_id).await?;
    if let Some(m) = m {
        v["member"] = m.json(u.as_ref());
    }
    state.dispatch_guild(guild_id, "VOICE_STATE_UPDATE", v);
    session_times(state, guild_id).await?;
    super::stage::end_empty(state, guild_id).await
}

/// A voice channel's session starts when someone joins it empty and ends when the
/// last one leaves; tell the guild about each change.
async fn session_times(state: &State, guild_id: i64) -> ApiResult<()> {
    let changed: Vec<(i64, Option<chrono::DateTime<chrono::Utc>>)> = sqlx::query_as(
        "WITH cur AS (
             SELECT c.id, c.voice_started_at AS old, EXISTS (SELECT 1 FROM voice_states v WHERE v.channel_id = c.id) AS busy
             FROM channels c WHERE c.guild_id = $1 AND c.type IN (2, 13))
         UPDATE channels c SET voice_started_at = CASE WHEN cur.busy THEN coalesce(cur.old, now()) END
         FROM cur WHERE c.id = cur.id AND (cur.old IS NULL) = cur.busy
         RETURNING c.id, c.voice_started_at",
    )
    .bind(guild_id)
    .fetch_all(&state.db)
    .await?;
    for (id, at) in changed {
        state.dispatch_guild(
            guild_id,
            "VOICE_CHANNEL_START_TIME_UPDATE",
            json!({"id": id.to_string(), "guild_id": guild_id.to_string(), "voice_start_time": at.map(|t| t.timestamp())}),
        );
    }
    Ok(())
}

/// The voice state a user leaves behind: channel_id null.
async fn announce_left(state: &State, r: &VoiceRow) -> ApiResult<()> {
    let mut v = r.json();
    v["channel_id"] = Value::Null;
    announce(state, v, r.guild_id, r.user_id).await
}

// ---- tokens ---------------------------------------------------------------

/// A voice token: base64url("guild.channel.user.session.expiry") + "." + signature.
/// Any voice process holding the same token_secret can check it without a lookup.
pub fn sign_token(secret: &str, guild_id: i64, channel_id: i64, user_id: i64, session_id: &str, ttl_secs: u64) -> String {
    let exp = chrono::Utc::now().timestamp() + ttl_secs as i64;
    let payload = format!("{guild_id}.{channel_id}.{user_id}.{session_id}.{exp}");
    let body = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&payload);
    format!("{body}.{}", token_mac(secret, &body))
}

fn token_mac(secret: &str, body: &str) -> String {
    let mut m = Hmac::<Sha256>::new_from_slice(format!("voice:{secret}").as_bytes()).expect("any key");
    m.update(body.as_bytes());
    m.finalize().into_bytes()[..16].iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Debug, Clone, PartialEq)]
pub struct VoiceGrant {
    pub guild_id: i64,
    pub channel_id: i64,
    pub user_id: i64,
    pub session_id: String,
}

pub fn verify_token(secret: &str, token: &str) -> Option<VoiceGrant> {
    let (body, mac) = token.rsplit_once('.')?;
    let want = token_mac(secret, body);
    if !crate::auth::ct_eq(want.as_bytes(), mac.as_bytes()) {
        return None;
    }
    let payload = String::from_utf8(base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(body).ok()?).ok()?;
    let mut p = payload.splitn(5, '.');
    let (g, c, u, s, e) = (p.next()?, p.next()?, p.next()?, p.next()?, p.next()?);
    if e.parse::<i64>().ok()? < chrono::Utc::now().timestamp() {
        return None;
    }
    Some(VoiceGrant { guild_id: g.parse().ok()?, channel_id: c.parse().ok()?, user_id: u.parse().ok()?, session_id: s.to_string() })
}

/// Which voice process serves a channel.
pub fn endpoint_for(state: &State, channel_id: i64) -> String {
    let eps = &state.cfg.voice.endpoints;
    if eps.is_empty() {
        return String::new();
    }
    eps[(channel_id as u64 % eps.len() as u64) as usize].clone()
}

fn server_update(state: &State, user_id: i64, guild_id: i64, channel_id: i64, session_id: &str) {
    let v = &state.cfg.voice;
    let token = sign_token(&state.cfg.security.token_secret, guild_id, channel_id, user_id, session_id, v.token_ttl_secs);
    state.dispatch_user(user_id, "VOICE_SERVER_UPDATE", json!({"token": token, "guild_id": guild_id.to_string(), "endpoint": endpoint_for(state, channel_id)}));
}

// ---- gateway opcode 4 ---------------------------------------------------------

fn id_of(v: &Value) -> Option<i64> {
    match v {
        Value::String(s) => s.parse().ok(),
        Value::Number(n) => n.as_i64(),
        _ => None,
    }
}

/// Opcode 4 from a gateway session: join, move, change self mute/deafen, or leave.
/// Refusals are silent, as on Discord: the client just doesn't get the updates.
pub async fn gateway_update(state: &State, user_id: i64, session_id: &str, d: &Value) -> ApiResult<()> {
    let Some(guild_id) = d.get("guild_id").and_then(id_of) else {
        // No guild: a DM call, or (with no channel either) "disconnect from voice",
        // which is what the web client's Disconnect button sends. Either way this
        // session leaves the guild voice channel it is in, as a user is in one voice
        // channel at a time.
        leave_guilds(state, user_id, session_id).await?;
        return super::calls::gateway_update(state, user_id, session_id, d).await;
    };
    let old = row(state, guild_id, user_id).await?;
    let Some(channel_id) = d.get("channel_id").and_then(id_of) else {
        // Leave, but only the session that holds the voice state can.
        if let Some(r) = old {
            let gone = sqlx::query("DELETE FROM voice_states WHERE guild_id = $1 AND user_id = $2").bind(guild_id).bind(user_id).execute(&state.db).await?;
            if gone.rows_affected() > 0 {
                announce_left(state, &r).await?;
            }
        }
        return Ok(());
    };
    let flag = |k: &str| d.get(k).and_then(|v| v.as_bool()).unwrap_or(false);
    let a = super::channels::channel_access(state, &channel_id.to_string(), user_id).await?;
    if a.ch.guild_id != Some(guild_id) || !matches!(a.ch.kind, 2 | 13) || !a.has(perm::VIEW_CHANNEL) || !a.has(perm::CONNECT) {
        return Ok(());
    }
    let moving = old.as_ref().map(|o| o.channel_id) != Some(channel_id);
    if moving {
        if let Some(limit) = a.ch.user_limit.filter(|l| *l > 0) {
            let n: i64 = sqlx::query_scalar("SELECT count(*) FROM voice_states WHERE channel_id = $1").bind(channel_id).fetch_one(&state.db).await?;
            if n >= limit as i64 && !a.has(perm::MOVE_MEMBERS) {
                return Ok(());
            }
        }
    }
    // On a stage, everyone joins as audience.
    let suppress = if a.ch.kind == 13 { old.as_ref().filter(|_| !moving).map(|o| o.suppress).unwrap_or(true) } else { false };
    sqlx::query(
        "INSERT INTO voice_states (guild_id, user_id, channel_id, session_id, self_mute, self_deaf, self_video, self_stream, suppress)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT (guild_id, user_id) DO UPDATE SET channel_id = $3, session_id = $4, self_mute = $5, self_deaf = $6, self_video = $7,
             self_stream = $8, suppress = $9,
             request_to_speak_timestamp = CASE WHEN voice_states.channel_id = $3 THEN voice_states.request_to_speak_timestamp END,
             joined_at = CASE WHEN voice_states.channel_id = $3 THEN voice_states.joined_at ELSE now() END",
    )
    .bind(guild_id)
    .bind(user_id)
    .bind(channel_id)
    .bind(session_id)
    .bind(flag("self_mute"))
    .bind(flag("self_deaf"))
    .bind(flag("self_video"))
    .bind(flag("self_stream"))
    .bind(suppress)
    .execute(&state.db)
    .await?;
    let r = row(state, guild_id, user_id).await?.ok_or_else(ApiError::unknown_channel)?;
    announce(state, r.json(), guild_id, user_id).await?;
    let new_session = old.as_ref().map(|o| o.session_id.as_str()) != Some(session_id);
    if moving || new_session {
        server_update(state, user_id, guild_id, channel_id, session_id);
    }
    Ok(())
}

/// Drops every voice state and ongoing call: run at start-up on a single node, when no
/// session from before can still be connected.
pub async fn clear_after_restart(state: &State) -> ApiResult<()> {
    let mut tx = state.db.begin().await?;
    for table in ["voice_states", "private_voice_states", "lobby_voice_states"] {
        sqlx::query(&format!("DELETE FROM {table}")).execute(&mut *tx).await?;
    }
    sqlx::query("UPDATE call_messages SET ended_at = now() WHERE ended_at IS NULL AND message_id IN (SELECT message_id FROM calls)").execute(&mut *tx).await?;
    sqlx::query("DELETE FROM calls").execute(&mut *tx).await?;
    // The channels are empty now, so their session timers stop too.
    sqlx::query("UPDATE channels SET voice_started_at = NULL WHERE voice_started_at IS NOT NULL").execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

/// Takes the user out of every guild voice channel this session joined.
async fn leave_guilds(state: &State, user_id: i64, session_id: &str) -> ApiResult<()> {
    let rows: Vec<VoiceRow> = sqlx::query_as(&format!("{SELECT} WHERE v.user_id = $1 AND v.session_id = $2")).bind(user_id).bind(session_id).fetch_all(&state.db).await?;
    for r in rows {
        let gone = sqlx::query("DELETE FROM voice_states WHERE guild_id = $1 AND user_id = $2 AND session_id = $3")
            .bind(r.guild_id)
            .bind(user_id)
            .bind(session_id)
            .execute(&state.db)
            .await?;
        if gone.rows_affected() > 0 {
            announce_left(state, &r).await?;
        }
    }
    Ok(())
}

/// A gateway session ended for good: its voice states go with it.
pub async fn drop_session(state: &State, session_id: &str) -> ApiResult<()> {
    super::calls::drop_session(state, session_id).await?;
    super::lobbies::drop_voice_session(state, session_id).await?;
    let rows: Vec<VoiceRow> = sqlx::query_as(&format!("{SELECT} WHERE v.session_id = $1")).bind(session_id).fetch_all(&state.db).await?;
    for r in rows {
        let gone = sqlx::query("DELETE FROM voice_states WHERE guild_id = $1 AND user_id = $2 AND session_id = $3")
            .bind(r.guild_id)
            .bind(r.user_id)
            .bind(session_id)
            .execute(&state.db)
            .await?;
        if gone.rows_affected() > 0 {
            announce_left(state, &r).await?;
        }
    }
    Ok(())
}

// ---- moderation, from member PATCH -------------------------------------------

/// Moves a member to another voice channel, or disconnects them (`None`).
/// The caller checks MOVE_MEMBERS on the guild; the target channel needs it too.
pub async fn move_member(state: &State, guild_id: i64, user_id: i64, by: i64, to: Option<i64>) -> ApiResult<()> {
    let Some(r) = row(state, guild_id, user_id).await? else {
        return Err(ApiError::coded(axum::http::StatusCode::BAD_REQUEST, 40032, "Target user is not connected to voice."));
    };
    match to {
        None => {
            sqlx::query("DELETE FROM voice_states WHERE guild_id = $1 AND user_id = $2").bind(guild_id).bind(user_id).execute(&state.db).await?;
            announce_left(state, &r).await
        }
        Some(cid) => {
            let a = super::channels::channel_access(state, &cid.to_string(), by).await?;
            if a.ch.guild_id != Some(guild_id) || !matches!(a.ch.kind, 2 | 13) {
                return Err(ApiError::field("channel_id", "BASE_TYPE_INVALID", "Not a voice channel in this guild"));
            }
            if !a.has(perm::MOVE_MEMBERS) || !a.has(perm::CONNECT) {
                return Err(ApiError::missing_permissions());
            }
            sqlx::query("UPDATE voice_states SET channel_id = $3, suppress = $4, request_to_speak_timestamp = NULL, joined_at = now() WHERE guild_id = $1 AND user_id = $2")
                .bind(guild_id)
                .bind(user_id)
                .bind(cid)
                .bind(a.ch.kind == 13)
                .execute(&state.db)
                .await?;
            let r = row(state, guild_id, user_id).await?.ok_or_else(ApiError::unknown_member)?;
            announce(state, r.json(), guild_id, user_id).await?;
            server_update(state, user_id, guild_id, cid, &r.session_id);
            Ok(())
        }
    }
}

/// After a server mute or deafen changed, tell the channel.
pub async fn member_flags_changed(state: &State, guild_id: i64, user_id: i64) -> ApiResult<()> {
    if let Some(r) = row(state, guild_id, user_id).await? {
        announce(state, r.json(), guild_id, user_id).await?;
    }
    Ok(())
}

// ---- REST ----------------------------------------------------------------------

async fn get_me(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    let r = row(&state, g.id, me.id).await?.ok_or_else(|| ApiError::coded(axum::http::StatusCode::NOT_FOUND, 10065, "Unknown Voice State"))?;
    Ok(Json(r.json()))
}

async fn get_user(AxState(state): AxState<State>, Auth(me): Auth, Path((guild_id, user_id)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    let r = row(&state, g.id, parse_id("user_id", &user_id)?).await?.ok_or_else(|| ApiError::coded(axum::http::StatusCode::NOT_FOUND, 10065, "Unknown Voice State"))?;
    Ok(Json(r.json()))
}

#[derive(Deserialize)]
struct PatchVoice {
    channel_id: Option<String>,
    suppress: Option<bool>,
    #[serde(default, with = "super::users::double_option")]
    request_to_speak_timestamp: Option<Option<chrono::DateTime<chrono::Utc>>>,
}

/// Stage speakers: hand up (request_to_speak_timestamp), step down or invite up (suppress).
async fn patch_stage(state: &State, guild_id: &str, me: i64, target: i64, b: PatchVoice) -> ApiResult<axum::response::Response> {
    let (g, _) = guild_access(state, guild_id, me).await?;
    let r = row(state, g.id, target).await?.ok_or_else(|| ApiError::coded(axum::http::StatusCode::NOT_FOUND, 10065, "Unknown Voice State"))?;
    if let Some(c) = &b.channel_id {
        if parse_id("channel_id", c)? != r.channel_id {
            return Err(ApiError::field("channel_id", "BASE_TYPE_INVALID", "Not the channel the user is in"));
        }
    }
    let a = super::channels::channel_access(state, &r.channel_id.to_string(), me).await?;
    if a.ch.kind != 13 {
        return Err(ApiError::coded(axum::http::StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"));
    }
    let mut suppress = r.suppress;
    let mut hand = r.request_to_speak_timestamp;
    if let Some(s) = b.suppress {
        // Anyone may step down; bringing someone up (or yourself) takes MUTE_MEMBERS.
        if !s && !a.has(perm::MUTE_MEMBERS) {
            return Err(ApiError::missing_permissions());
        }
        if target != me && !a.has(perm::MUTE_MEMBERS) {
            return Err(ApiError::missing_permissions());
        }
        suppress = s;
        if !s {
            hand = None;
        }
    }
    if let Some(t) = b.request_to_speak_timestamp {
        if target != me {
            return Err(ApiError::missing_permissions());
        }
        if t.is_some() && !a.has(perm::REQUEST_TO_SPEAK) {
            return Err(ApiError::missing_permissions());
        }
        hand = t;
    }
    sqlx::query("UPDATE voice_states SET suppress = $3, request_to_speak_timestamp = $4 WHERE guild_id = $1 AND user_id = $2")
        .bind(g.id)
        .bind(target)
        .bind(suppress)
        .bind(hand)
        .execute(&state.db)
        .await?;
    let r = row(state, g.id, target).await?.ok_or_else(ApiError::unknown_member)?;
    announce(state, r.json(), g.id, target).await?;
    Ok(super::no_content())
}

async fn patch_me(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, Json(b): Json<PatchVoice>) -> ApiResult<axum::response::Response> {
    patch_stage(&state, &guild_id, me.id, me.id, b).await
}

async fn patch_user(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((guild_id, user_id)): Path<(String, String)>,
    Json(b): Json<PatchVoice>,
) -> ApiResult<axum::response::Response> {
    let target = if user_id == "@me" { me.id } else { parse_id("user_id", &user_id)? };
    if b.request_to_speak_timestamp.is_some() && target != me.id {
        return Err(ApiError::field("request_to_speak_timestamp", "BASE_TYPE_INVALID", "Only for yourself"));
    }
    patch_stage(&state, &guild_id, me.id, target, b).await
}

#[cfg(test)]
mod tests {
    #[test]
    fn tokens_round_trip_and_reject_tampering() {
        let t = super::sign_token("s", 1, 2, 3, "abc", 60);
        let g = super::verify_token("s", &t).unwrap();
        assert_eq!((g.guild_id, g.channel_id, g.user_id, g.session_id.as_str()), (1, 2, 3, "abc"));
        assert!(super::verify_token("other", &t).is_none());
        let (body, mac) = t.rsplit_once('.').unwrap();
        assert!(super::verify_token("s", &format!("{body}x.{mac}")).is_none());
        let old = super::sign_token("s", 1, 2, 3, "abc", 0);
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert!(super::verify_token("s", &old).is_none());
    }
}
