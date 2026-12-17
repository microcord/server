//! Polls on messages: created with the message, voted on here, and closed
//! either by their author or when their time runs out, which posts a result
//! message like Discord's.

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::channels::channel_access;
use super::{no_content, parse_id, Auth};
use crate::error::{ApiError, ApiResult};
use crate::permissions as perm;
use crate::state::State;
use crate::store::NewMessage;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/channels/{channel_id}/polls/{message_id}/answers/@me", put(vote))
        .route("/channels/{channel_id}/polls/{message_id}/answers/{answer_id}", get(voters))
        .route("/channels/{channel_id}/polls/{message_id}/expire", post(expire))
}

/// A poll as it arrives in a message body, checked.
pub struct NewPoll {
    question: Value,
    answers: Value,
    allow_multiselect: bool,
    layout_type: i32,
    hours: i64,
}

fn media(v: &Value, field: &str, max: usize, needs_text: bool) -> ApiResult<Value> {
    let text = v.get("text").and_then(|t| t.as_str()).unwrap_or("");
    if (needs_text && text.trim().is_empty()) || text.chars().count() > max {
        return Err(ApiError::field(field, "BASE_TYPE_BAD_LENGTH", format!("Must be between 1 and {max} in length.")));
    }
    let mut out = json!({"text": text});
    if let Some(e) = v.get("emoji").filter(|e| e.is_object()) {
        out["emoji"] = json!({"id": e.get("id").cloned().unwrap_or(Value::Null), "name": e.get("name").cloned().unwrap_or(Value::Null)});
    }
    Ok(out)
}

/// Checks a `poll` object from a message body.
pub fn parse(v: &Value, perms_ok: bool) -> ApiResult<NewPoll> {
    if !perms_ok {
        return Err(ApiError::missing_permissions());
    }
    let question = media(v.get("question").unwrap_or(&Value::Null), "poll.question.text", 300, true)?;
    let list = v.get("answers").and_then(|a| a.as_array()).cloned().unwrap_or_default();
    if list.is_empty() || list.len() > 10 {
        return Err(ApiError::field("poll.answers", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 10 in length."));
    }
    let mut answers = vec![];
    for (i, a) in list.iter().enumerate() {
        let m = media(a.get("poll_media").unwrap_or(&Value::Null), &format!("poll.answers.{i}.poll_media.text"), 55, true)?;
        answers.push(json!({"answer_id": i + 1, "poll_media": m}));
    }
    let hours = v.get("duration").and_then(|d| d.as_i64()).unwrap_or(24);
    if !(1..=768).contains(&hours) {
        return Err(ApiError::field("poll.duration", "NUMBER_TYPE_MAX", "int value should be between 1 and 768"));
    }
    Ok(NewPoll {
        question,
        answers: Value::Array(answers),
        allow_multiselect: v.get("allow_multiselect").and_then(|b| b.as_bool()).unwrap_or(false),
        layout_type: v.get("layout_type").and_then(|l| l.as_i64()).unwrap_or(1) as i32,
        hours,
    })
}

pub async fn insert(state: &State, message_id: i64, channel_id: i64, author_id: i64, p: &NewPoll) -> ApiResult<()> {
    sqlx::query(
        "INSERT INTO polls (message_id, channel_id, author_id, question, answers, allow_multiselect, layout_type, expiry)
         VALUES ($1, $2, $3, $4, $5, $6, $7, now() + make_interval(hours => $8::int))",
    )
    .bind(message_id)
    .bind(channel_id)
    .bind(author_id)
    .bind(&p.question)
    .bind(&p.answers)
    .bind(p.allow_multiselect)
    .bind(p.layout_type)
    .bind(p.hours as i32)
    .execute(&state.db)
    .await?;
    Ok(())
}

type PollRow = (i64, Value, Value, bool, i32, Option<chrono::DateTime<chrono::Utc>>, bool);
const POLL_COLS: &str = "message_id, question, answers, allow_multiselect, layout_type, expiry, finalized";

fn render(p: &PollRow, counts: &[(i64, i32, i64)], mine: &[(i64, i32)]) -> Value {
    let (id, question, answers, multi, layout, expiry, finalized) = p;
    let ids: Vec<i64> = answers.as_array().map(|a| a.iter().filter_map(|x| x["answer_id"].as_i64()).collect()).unwrap_or_default();
    let done = *finalized || expiry.is_some_and(|e| e <= chrono::Utc::now());
    json!({
        "question": question,
        "answers": answers,
        "expiry": expiry.map(|e| crate::models::ts(&e)),
        "allow_multiselect": multi,
        "layout_type": layout,
        "results": {
            "is_finalized": done,
            "answer_counts": ids.iter().map(|a| json!({
                "id": a,
                "count": counts.iter().find(|c| c.0 == *id && c.1 as i64 == *a).map(|c| c.2).unwrap_or(0),
                "me_voted": mine.iter().any(|m| m.0 == *id && m.1 as i64 == *a),
            })).collect::<Vec<_>>(),
        },
    })
}

/// Adds `poll` to rendered messages that have one, with `me_voted` for `viewer`.
pub async fn attach(state: &State, viewer: Option<i64>, msgs: &mut [Value]) -> ApiResult<()> {
    let ids: Vec<i64> = msgs.iter().filter_map(|m| m["id"].as_str()?.parse().ok()).collect();
    if ids.is_empty() {
        return Ok(());
    }
    let polls: Vec<PollRow> = sqlx::query_as(&format!("SELECT {POLL_COLS} FROM polls WHERE message_id = ANY($1)")).bind(&ids).fetch_all(&state.db).await?;
    if polls.is_empty() {
        return Ok(());
    }
    let pids: Vec<i64> = polls.iter().map(|p| p.0).collect();
    let counts: Vec<(i64, i32, i64)> =
        sqlx::query_as("SELECT message_id, answer_id, count(*) FROM poll_votes WHERE message_id = ANY($1) GROUP BY 1, 2").bind(&pids).fetch_all(&state.db).await?;
    let mine: Vec<(i64, i32)> = match viewer {
        Some(u) => sqlx::query_as("SELECT message_id, answer_id FROM poll_votes WHERE message_id = ANY($1) AND user_id = $2").bind(&pids).bind(u).fetch_all(&state.db).await?,
        None => vec![],
    };
    for m in msgs.iter_mut() {
        let Some(id) = m["id"].as_str().and_then(|s| s.parse::<i64>().ok()) else { continue };
        if let Some(p) = polls.iter().find(|p| p.0 == id) {
            m["poll"] = render(p, &counts, &mine);
        }
    }
    Ok(())
}

async fn open_poll(state: &State, channel_id: &str, message_id: &str, me: i64) -> ApiResult<(super::channels::Access, PollRow)> {
    let a = channel_access(state, channel_id, me).await?;
    a.require(perm::READ_MESSAGE_HISTORY)?;
    let mid = parse_id("message_id", message_id)?;
    let p: Option<PollRow> = sqlx::query_as(&format!("SELECT {POLL_COLS} FROM polls WHERE message_id = $1 AND channel_id = $2")).bind(mid).bind(a.ch.id).fetch_optional(&state.db).await?;
    let p = p.ok_or_else(ApiError::unknown_message)?;
    Ok((a, p))
}

fn closed(p: &PollRow) -> bool {
    p.6 || p.5.is_some_and(|e| e <= chrono::Utc::now())
}

#[derive(Deserialize)]
struct Vote {
    answer_ids: Vec<Value>,
}

async fn vote(AxState(state): AxState<State>, Auth(me): Auth, Path((cid, mid)): Path<(String, String)>, Json(b): Json<Vote>) -> ApiResult<Response> {
    let (a, p) = open_poll(&state, &cid, &mid, me.id).await?;
    if closed(&p) {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 520001, "This poll has already expired"));
    }
    let valid: Vec<i64> = p.2.as_array().map(|x| x.iter().filter_map(|a| a["answer_id"].as_i64()).collect()).unwrap_or_default();
    let mut want: Vec<i32> = vec![];
    for v in &b.answer_ids {
        let n = v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse().ok())).filter(|n| valid.contains(n));
        let n = n.ok_or_else(|| ApiError::field("answer_ids", "POLL_ANSWER_INVALID", "Invalid answer"))?;
        if !want.contains(&(n as i32)) {
            want.push(n as i32);
        }
    }
    if want.len() > 1 && !p.3 {
        return Err(ApiError::field("answer_ids", "BASE_TYPE_MAX_LENGTH", "Must be 1 or fewer in length."));
    }
    let removed: Vec<i32> = sqlx::query_scalar("DELETE FROM poll_votes WHERE message_id = $1 AND user_id = $2 AND NOT (answer_id = ANY($3)) RETURNING answer_id")
        .bind(p.0)
        .bind(me.id)
        .bind(&want)
        .fetch_all(&state.db)
        .await?;
    let added: Vec<i32> = sqlx::query_scalar(
        "INSERT INTO poll_votes (message_id, answer_id, user_id) SELECT $1, a, $2 FROM unnest($3::int[]) AS a ON CONFLICT DO NOTHING RETURNING answer_id",
    )
    .bind(p.0)
    .bind(me.id)
    .bind(&want)
    .fetch_all(&state.db)
    .await?;
    let ev = |answer: i32| json!({"user_id": me.id.to_string(), "channel_id": a.ch.id.to_string(), "message_id": p.0.to_string(), "guild_id": a.guild_id_json(), "answer_id": answer});
    for r in removed {
        state.dispatch(a.target(), "MESSAGE_POLL_VOTE_REMOVE", ev(r));
    }
    for r in added {
        state.dispatch(a.target(), "MESSAGE_POLL_VOTE_ADD", ev(r));
    }
    Ok(no_content())
}

#[derive(Deserialize)]
struct VotersQuery {
    after: Option<String>,
    limit: Option<i64>,
}

async fn voters(AxState(state): AxState<State>, Auth(me): Auth, Path((cid, mid, answer)): Path<(String, String, String)>, Query(q): Query<VotersQuery>) -> ApiResult<Json<Value>> {
    let (_, p) = open_poll(&state, &cid, &mid, me.id).await?;
    let answer: i32 = answer.parse().map_err(|_| ApiError::field("answer_id", "NUMBER_TYPE_COERCE", "Value is not int."))?;
    let after = match q.after.as_deref() {
        Some(s) => parse_id("after", s)?,
        None => 0,
    };
    let limit = q.limit.unwrap_or(25).clamp(1, 100);
    let ids: Vec<i64> = sqlx::query_scalar("SELECT user_id FROM poll_votes WHERE message_id = $1 AND answer_id = $2 AND user_id > $3 ORDER BY user_id LIMIT $4")
        .bind(p.0)
        .bind(answer)
        .bind(after)
        .bind(limit)
        .fetch_all(&state.db)
        .await?;
    let users = crate::db::users(&state.db, &ids).await?;
    Ok(Json(json!({"users": ids.iter().filter_map(|i| users.get(i).map(|u| u.public_json())).collect::<Vec<_>>()})))
}

async fn expire(AxState(state): AxState<State>, Auth(me): Auth, Path((cid, mid)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let (a, p) = open_poll(&state, &cid, &mid, me.id).await?;
    let author: i64 = sqlx::query_scalar("SELECT author_id FROM polls WHERE message_id = $1").bind(p.0).fetch_one(&state.db).await?;
    if author != me.id && !a.has(perm::MANAGE_MESSAGES) {
        return Err(ApiError::missing_permissions());
    }
    if closed(&p) {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 520001, "This poll has already expired"));
    }
    sqlx::query("UPDATE polls SET expiry = now() WHERE message_id = $1").bind(p.0).execute(&state.db).await?;
    finalize(&state, p.0).await?;
    let m = state.messages.get(a.ch.id, p.0).await?.ok_or_else(ApiError::unknown_message)?;
    let mut v = crate::views::messages_json(&state, &[m]).await?;
    attach(&state, Some(me.id), &mut v).await?;
    Ok(Json(v.remove(0)))
}

/// Closes polls whose time ran out. Run from the housekeeping loop.
pub async fn finish_due(state: &State) -> ApiResult<usize> {
    let due: Vec<i64> = sqlx::query_scalar("SELECT message_id FROM polls WHERE NOT finalized AND expiry <= now() LIMIT 100").fetch_all(&state.db).await?;
    for id in &due {
        finalize(state, *id).await?;
    }
    Ok(due.len())
}

/// Marks a poll final, tells everyone, and posts the result message.
async fn finalize(state: &State, message_id: i64) -> ApiResult<()> {
    let row: Option<(i64, i64)> = sqlx::query_as("UPDATE polls SET finalized = true WHERE message_id = $1 AND NOT finalized RETURNING channel_id, author_id")
        .bind(message_id)
        .fetch_optional(&state.db)
        .await?;
    let Some((channel_id, author_id)) = row else { return Ok(()) };
    let Some(ch) = crate::db::channel(&state.db, channel_id).await? else { return Ok(()) };
    let Some(m) = state.messages.get(channel_id, message_id).await? else { return Ok(()) };
    let target = match ch.guild_id {
        Some(g) => crate::bus::Target::Guild { guild_id: g, channel_id: Some(channel_id) },
        None => {
            let r: Vec<i64> = sqlx::query_scalar("SELECT user_id FROM channel_recipients WHERE channel_id = $1").bind(channel_id).fetch_all(&state.db).await?;
            crate::bus::Target::Users(r)
        }
    };
    let mut v = crate::views::messages_json(state, &[m]).await?;
    attach(state, None, &mut v).await?;
    let poll = v[0]["poll"].clone();
    let mut upd = v.remove(0);
    if let Some(g) = ch.guild_id {
        upd["guild_id"] = json!(g.to_string());
    }
    state.dispatch(target.clone(), "MESSAGE_UPDATE", upd);

    // The result message, like Discord's: an embed of type poll_result.
    let counts = poll["results"]["answer_counts"].as_array().cloned().unwrap_or_default();
    let total: i64 = counts.iter().filter_map(|c| c["count"].as_i64()).sum();
    let winner = counts.iter().max_by_key(|c| c["count"].as_i64().unwrap_or(0)).filter(|c| c["count"].as_i64().unwrap_or(0) > 0);
    let field = |n: &str, v: String| json!({"name": n, "value": v, "inline": false});
    let mut fields = vec![field("poll_question_text", poll["question"]["text"].as_str().unwrap_or("").to_string()), field("total_votes", total.to_string())];
    if let Some(w) = winner {
        let id = w["id"].as_i64().unwrap_or(0);
        let ans = poll["answers"].as_array().and_then(|a| a.iter().find(|x| x["answer_id"].as_i64() == Some(id))).cloned().unwrap_or(Value::Null);
        fields.push(field("victor_answer_votes", w["count"].as_i64().unwrap_or(0).to_string()));
        fields.push(field("victor_answer_id", id.to_string()));
        fields.push(field("victor_answer_text", ans["poll_media"]["text"].as_str().unwrap_or("").to_string()));
        if let Some(e) = ans["poll_media"].get("emoji") {
            if let Some(eid) = e["id"].as_str() {
                fields.push(field("victor_answer_emoji_id", eid.to_string()));
            }
            if let Some(n) = e["name"].as_str() {
                fields.push(field("victor_answer_emoji_name", n.to_string()));
            }
        }
    }
    let result = state
        .messages
        .insert(NewMessage {
            id: state.next_id(),
            channel_id,
            guild_id: ch.guild_id,
            author_id,
            content: String::new(),
            tts: false,
            mention_everyone: false,
            mentions: vec![],
            mention_roles: vec![],
            kind: 46,
            flags: 0,
            nonce: None,
            embeds: json!([{"type": "poll_result", "fields": fields}]),
            attachments: json!([]),
            sticker_items: json!([]),
            message_reference: Some(json!({"type": 0, "message_id": message_id.to_string(), "channel_id": channel_id.to_string(), "guild_id": ch.guild_id.map(|g| g.to_string())})),
            webhook_id: None,
            author_override: None,
            extra: None,
        })
        .await?;
    let mut ev = crate::views::messages_json(state, &[result]).await?.remove(0);
    if let Some(g) = ch.guild_id {
        ev["guild_id"] = json!(g.to_string());
    }
    state.dispatch(target, "MESSAGE_CREATE", ev);
    Ok(())
}
