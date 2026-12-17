//! Calls in DMs and group DMs.
//!
//! Joining a private channel's voice (gateway opcode 4 with no guild) starts a
//! call if there isn't one: a call message (type 3) is posted, the other
//! recipients are rung, and CALL_CREATE goes to everyone in the channel. The
//! call ends when the last person leaves; the message then shows who took part
//! and when it ended. Media uses the same voice servers as guild channels, with
//! the channel id standing in for the guild id.

use axum::extract::{Path, State as AxState};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::channels::channel_access;
use super::{no_content, parse_id, Auth};
use crate::bus::Target;
use crate::error::{ApiError, ApiResult};
use crate::state::State;
use crate::store::NewMessage;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/channels/{channel_id}/call", get(eligibility).patch(modify))
        .route("/channels/{channel_id}/call/ring", post(ring))
        .route("/channels/{channel_id}/call/stop-ringing", post(stop_ringing))
}

#[derive(sqlx::FromRow, Clone, Debug)]
pub struct PrivateVoice {
    pub user_id: i64,
    pub channel_id: i64,
    pub session_id: String,
    pub self_mute: bool,
    pub self_deaf: bool,
    pub self_video: bool,
    pub self_stream: bool,
}

impl PrivateVoice {
    pub fn json(&self) -> Value {
        json!({
            "user_id": self.user_id.to_string(),
            "channel_id": self.channel_id.to_string(),
            "session_id": self.session_id,
            "deaf": false,
            "mute": false,
            "self_deaf": self.self_deaf,
            "self_mute": self.self_mute,
            "self_video": self.self_video,
            "self_stream": self.self_stream,
            "suppress": false,
            "request_to_speak_timestamp": null,
        })
    }
}

#[derive(sqlx::FromRow)]
struct CallRow {
    channel_id: i64,
    message_id: i64,
    region: String,
    ringing: Vec<i64>,
}

const PV: &str = "SELECT user_id, channel_id, session_id, self_mute, self_deaf, self_video, self_stream FROM private_voice_states";

async fn call_row(state: &State, channel_id: i64) -> sqlx::Result<Option<CallRow>> {
    sqlx::query_as("SELECT channel_id, message_id, region, ringing FROM calls WHERE channel_id = $1").bind(channel_id).fetch_optional(&state.db).await
}

async fn states_in(state: &State, channel_id: i64) -> sqlx::Result<Vec<PrivateVoice>> {
    sqlx::query_as(&format!("{PV} WHERE channel_id = $1 ORDER BY joined_at")).bind(channel_id).fetch_all(&state.db).await
}

fn ids(v: &[i64]) -> Vec<String> {
    v.iter().map(|i| i.to_string()).collect()
}

/// Who is being rung, keyed by user id. Newer clients read this in place of `ringing`
/// (only its keys) and reset the gateway connection when it is missing.
fn ongoing_rings(v: &[i64]) -> Value {
    Value::Object(v.iter().map(|i| (i.to_string(), json!({}))).collect())
}

/// The CALL_CREATE payload for a channel's active call, if any.
pub async fn call_json(state: &State, channel_id: i64) -> ApiResult<Option<Value>> {
    let Some(c) = call_row(state, channel_id).await? else { return Ok(None) };
    let states: Vec<Value> = states_in(state, channel_id).await?.iter().map(|s| s.json()).collect();
    Ok(Some(json!({
        "channel_id": c.channel_id.to_string(),
        "message_id": c.message_id.to_string(),
        "region": c.region,
        "ringing": ids(&c.ringing),
        "ongoing_rings": ongoing_rings(&c.ringing),
        "voice_states": states,
        "embedded_activities": [],
    })))
}

/// Active calls in the user's private channels, for AUTO_CALL_CONNECT.
pub async fn calls_for_user(state: &State, user_id: i64) -> ApiResult<Vec<Value>> {
    let chans: Vec<i64> = sqlx::query_scalar("SELECT c.channel_id FROM calls c JOIN channel_recipients r ON r.channel_id = c.channel_id WHERE r.user_id = $1")
        .bind(user_id)
        .fetch_all(&state.db)
        .await?;
    let mut out = vec![];
    for c in chans {
        if let Some(v) = call_json(state, c).await? {
            out.push(v);
        }
    }
    Ok(out)
}

/// `call` on a type 3 message.
pub async fn message_call(state: &State, message_id: i64) -> ApiResult<Value> {
    let row: Option<(Vec<i64>, Option<chrono::DateTime<chrono::Utc>>)> =
        sqlx::query_as("SELECT participants, ended_at FROM call_messages WHERE message_id = $1").bind(message_id).fetch_optional(&state.db).await?;
    let (p, ended) = row.unwrap_or_default();
    Ok(json!({"participants": ids(&p), "ended_timestamp": ended.map(|t| t.to_rfc3339())}))
}

async fn update_call(state: &State, recipients: &[i64], c: &CallRow) {
    state.dispatch(
        Target::Users(recipients.to_vec()),
        "CALL_UPDATE",
        json!({"channel_id": c.channel_id.to_string(), "message_id": c.message_id.to_string(), "region": c.region, "ringing": ids(&c.ringing), "ongoing_rings": ongoing_rings(&c.ringing)}),
    );
}

// ---- gateway opcode 4 ---------------------------------------------------------

/// Opcode 4 without a guild: join or leave a private channel's call.
pub async fn gateway_update(state: &State, user_id: i64, session_id: &str, d: &Value) -> ApiResult<()> {
    let flag = |k: &str| d.get(k).and_then(|v| v.as_bool()).unwrap_or(false);
    let target = d.get("channel_id").and_then(id_of);
    let current: Option<PrivateVoice> = sqlx::query_as(&format!("{PV} WHERE user_id = $1")).bind(user_id).fetch_optional(&state.db).await?;
    let Some(channel_id) = target else {
        if let Some(cur) = current {
            leave(state, &cur).await?;
        }
        return Ok(());
    };
    let a = channel_access(state, &channel_id.to_string(), user_id).await?;
    if !matches!(a.ch.kind, 1 | 3) {
        return Ok(());
    }
    if let Some(cur) = current.as_ref().filter(|c| c.channel_id != channel_id) {
        leave(state, cur).await?;
    }
    let same_session = current.as_ref().is_some_and(|c| c.channel_id == channel_id && c.session_id == session_id);
    sqlx::query(
        "INSERT INTO private_voice_states (user_id, channel_id, session_id, self_mute, self_deaf, self_video, self_stream)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (user_id) DO UPDATE SET channel_id = $2, session_id = $3, self_mute = $4, self_deaf = $5, self_video = $6, self_stream = $7,
             joined_at = CASE WHEN private_voice_states.channel_id = $2 THEN private_voice_states.joined_at ELSE now() END",
    )
    .bind(user_id)
    .bind(channel_id)
    .bind(session_id)
    .bind(flag("self_mute"))
    .bind(flag("self_deaf"))
    .bind(flag("self_video"))
    .bind(flag("self_stream"))
    .execute(&state.db)
    .await?;
    let me: PrivateVoice = sqlx::query_as(&format!("{PV} WHERE user_id = $1")).bind(user_id).fetch_one(&state.db).await?;

    match call_row(state, channel_id).await? {
        None => start_call(state, &a.recipients, channel_id, user_id).await?,
        Some(mut c) => {
            sqlx::query("UPDATE call_messages SET participants = array_append(participants, $2) WHERE message_id = $1 AND NOT ($2 = ANY(participants))")
                .bind(c.message_id)
                .bind(user_id)
                .execute(&state.db)
                .await?;
            if c.ringing.contains(&user_id) {
                c.ringing.retain(|u| *u != user_id);
                sqlx::query("UPDATE calls SET ringing = $2 WHERE channel_id = $1").bind(channel_id).bind(&c.ringing).execute(&state.db).await?;
                update_call(state, &a.recipients, &c).await;
            }
        }
    }
    super::streams::voice_changed(state, user_id, Some(channel_id)).await?;
    state.dispatch(Target::Users(a.recipients.clone()), "VOICE_STATE_UPDATE", me.json());
    if !same_session {
        let v = &state.cfg.voice;
        // The channel stands in for the guild in the voice token and on the voice server.
        let token = super::voice::sign_token(&state.cfg.security.token_secret, channel_id, channel_id, user_id, session_id, v.token_ttl_secs);
        state.dispatch_user(
            user_id,
            "VOICE_SERVER_UPDATE",
            json!({"token": token, "guild_id": null, "channel_id": channel_id.to_string(), "endpoint": super::voice::endpoint_for(state, channel_id)}),
        );
    }
    Ok(())
}

async fn start_call(state: &State, recipients: &[i64], channel_id: i64, user_id: i64) -> ApiResult<()> {
    let id = state.next_id();
    let msg = state
        .messages
        .insert(NewMessage {
            id,
            channel_id,
            guild_id: None,
            author_id: user_id,
            content: String::new(),
            tts: false,
            mention_everyone: false,
            mentions: vec![],
            mention_roles: vec![],
            kind: 3,
            flags: 0,
            nonce: None,
            embeds: json!([]),
            attachments: json!([]),
            sticker_items: json!([]),
            message_reference: None,
            webhook_id: None,
            author_override: None,
            extra: None,
        })
        .await?;
    sqlx::query("INSERT INTO call_messages (message_id, channel_id, participants) VALUES ($1, $2, $3)").bind(id).bind(channel_id).bind(vec![user_id]).execute(&state.db).await?;
    sqlx::query("UPDATE channels SET last_message_id = $2 WHERE id = $1").bind(channel_id).bind(id).execute(&state.db).await?;
    let ringing: Vec<i64> = recipients.iter().copied().filter(|u| *u != user_id).collect();
    // Two calls starting at once: the first wins, the second just joins.
    let made = sqlx::query("INSERT INTO calls (channel_id, message_id, ringing) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING")
        .bind(channel_id)
        .bind(id)
        .bind(&ringing)
        .execute(&state.db)
        .await?;
    if made.rows_affected() == 0 {
        sqlx::query("DELETE FROM call_messages WHERE message_id = $1").bind(id).execute(&state.db).await?;
        state.messages.delete(channel_id, id).await?;
        return Ok(());
    }
    let mut mv = crate::views::messages_json(state, std::slice::from_ref(&msg)).await?.remove(0);
    mv["channel_type"] = json!(1);
    state.dispatch(Target::Users(recipients.to_vec()), "MESSAGE_CREATE", mv);
    if let Some(v) = call_json(state, channel_id).await? {
        state.dispatch(Target::Users(recipients.to_vec()), "CALL_CREATE", v);
    }
    Ok(())
}

async fn leave(state: &State, cur: &PrivateVoice) -> ApiResult<()> {
    let gone = sqlx::query("DELETE FROM private_voice_states WHERE user_id = $1 AND session_id = $2").bind(cur.user_id).bind(&cur.session_id).execute(&state.db).await?;
    if gone.rows_affected() == 0 {
        return Ok(());
    }
    let recipients = crate::db::recipients(&state.db, cur.channel_id).await?;
    super::streams::voice_changed(state, cur.user_id, None).await?;
    let mut v = cur.json();
    v["channel_id"] = Value::Null;
    state.dispatch(Target::Users(recipients.clone()), "VOICE_STATE_UPDATE", v);
    if states_in(state, cur.channel_id).await?.is_empty() {
        end_call(state, cur.channel_id, &recipients).await?;
    }
    Ok(())
}

async fn end_call(state: &State, channel_id: i64, recipients: &[i64]) -> ApiResult<()> {
    let Some(message_id): Option<i64> = sqlx::query_scalar("DELETE FROM calls WHERE channel_id = $1 RETURNING message_id").bind(channel_id).fetch_optional(&state.db).await? else {
        return Ok(());
    };
    sqlx::query("UPDATE call_messages SET ended_at = now() WHERE message_id = $1").bind(message_id).execute(&state.db).await?;
    if let Some(m) = state.messages.get(channel_id, message_id).await? {
        let v = crate::views::messages_json(state, std::slice::from_ref(&m)).await?.remove(0);
        state.dispatch(Target::Users(recipients.to_vec()), "MESSAGE_UPDATE", v);
    }
    state.dispatch(Target::Users(recipients.to_vec()), "CALL_DELETE", json!({"channel_id": channel_id.to_string()}));
    Ok(())
}

/// A gateway session ended for good: it leaves its call.
pub async fn drop_session(state: &State, session_id: &str) -> ApiResult<()> {
    let rows: Vec<PrivateVoice> = sqlx::query_as(&format!("{PV} WHERE session_id = $1")).bind(session_id).fetch_all(&state.db).await?;
    for r in rows {
        leave(state, &r).await?;
    }
    Ok(())
}

/// A recipient removed from a group DM leaves its call.
pub async fn recipient_removed(state: &State, channel_id: i64, user_id: i64) -> ApiResult<()> {
    let cur: Option<PrivateVoice> = sqlx::query_as(&format!("{PV} WHERE user_id = $1 AND channel_id = $2")).bind(user_id).bind(channel_id).fetch_optional(&state.db).await?;
    if let Some(c) = cur {
        leave(state, &c).await?;
    }
    Ok(())
}

fn id_of(v: &Value) -> Option<i64> {
    match v {
        Value::String(s) => s.parse().ok(),
        Value::Number(n) => n.as_i64(),
        _ => None,
    }
}

// ---- REST ---------------------------------------------------------------------

async fn private(state: &State, channel_id: &str, me: i64) -> ApiResult<super::channels::Access> {
    let a = channel_access(state, channel_id, me).await?;
    if !matches!(a.ch.kind, 1 | 3) {
        return Err(ApiError::coded(axum::http::StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"));
    }
    Ok(a)
}

async fn eligibility(AxState(state): AxState<State>, Auth(me): Auth, Path(cid): Path<String>) -> ApiResult<Json<Value>> {
    let a = private(&state, &cid, me.id).await?;
    // A DM with someone who blocked you can't ring.
    let others: Vec<i64> = a.recipients.iter().copied().filter(|u| *u != me.id).collect();
    let blocked: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM relationships WHERE user_id = ANY($1) AND target_id = $2 AND type = 2)")
        .bind(&others)
        .bind(me.id)
        .fetch_one(&state.db)
        .await
        .unwrap_or(false);
    Ok(Json(json!({"ringable": !blocked && !others.is_empty()})))
}

#[derive(Deserialize, Default)]
struct ModifyBody {
    region: Option<String>,
}

async fn modify(AxState(state): AxState<State>, Auth(me): Auth, Path(cid): Path<String>, body: Option<Json<ModifyBody>>) -> ApiResult<Response> {
    let a = private(&state, &cid, me.id).await?;
    let b = body.map(|b| b.0).unwrap_or_default();
    if let (Some(mut c), Some(region)) = (call_row(&state, a.ch.id).await?, b.region) {
        sqlx::query("UPDATE calls SET region = $2 WHERE channel_id = $1").bind(a.ch.id).bind(&region).execute(&state.db).await?;
        c.region = region;
        update_call(&state, &a.recipients, &c).await;
    }
    Ok(no_content())
}

#[derive(Deserialize, Default)]
struct RingBody {
    recipients: Option<Vec<String>>,
}

fn parse_list(v: Option<Vec<String>>) -> ApiResult<Option<Vec<i64>>> {
    v.map(|l| l.iter().map(|s| parse_id("recipients", s)).collect()).transpose()
}

async fn ring(AxState(state): AxState<State>, Auth(me): Auth, Path(cid): Path<String>, body: Option<Json<RingBody>>) -> ApiResult<Response> {
    let a = private(&state, &cid, me.id).await?;
    let want = parse_list(body.and_then(|b| b.0.recipients))?;
    if let Some(mut c) = call_row(&state, a.ch.id).await? {
        let in_call: Vec<i64> = states_in(&state, a.ch.id).await?.iter().map(|s| s.user_id).collect();
        let targets = want.unwrap_or_else(|| a.recipients.clone());
        for u in targets {
            if u != me.id && a.recipients.contains(&u) && !in_call.contains(&u) && !c.ringing.contains(&u) {
                c.ringing.push(u);
            }
        }
        sqlx::query("UPDATE calls SET ringing = $2 WHERE channel_id = $1").bind(a.ch.id).bind(&c.ringing).execute(&state.db).await?;
        update_call(&state, &a.recipients, &c).await;
    }
    Ok(no_content())
}

async fn stop_ringing(AxState(state): AxState<State>, Auth(me): Auth, Path(cid): Path<String>, body: Option<Json<RingBody>>) -> ApiResult<Response> {
    let a = private(&state, &cid, me.id).await?;
    let stop = parse_list(body.and_then(|b| b.0.recipients))?.unwrap_or_else(|| vec![me.id]);
    if let Some(mut c) = call_row(&state, a.ch.id).await? {
        c.ringing.retain(|u| !stop.contains(u));
        sqlx::query("UPDATE calls SET ringing = $2 WHERE channel_id = $1").bind(a.ch.id).bind(&c.ringing).execute(&state.db).await?;
        update_call(&state, &a.recipients, &c).await;
    }
    Ok(no_content())
}
