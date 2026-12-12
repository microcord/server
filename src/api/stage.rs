//! Stage instances: the live "stage" running in a stage channel, with its topic.

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::channels::channel_access;
use super::{no_content, parse_id, Auth};
use crate::error::{ApiError, ApiResult};
use crate::permissions as perm;
use crate::state::State;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/stage-instances", get(recommended).post(create))
        .route("/stage-instances/extra", get(extra))
        .route("/stage-instances/{channel_id}", get(get_one).patch(modify).delete(remove))
}

type Row = (i64, i64, i64, String, i32, Option<i64>);
const COLS: &str = "id, guild_id, channel_id, topic, privacy_level, guild_scheduled_event_id";

fn instance_json(r: &Row) -> Value {
    json!({
        "id": r.0.to_string(),
        "guild_id": r.1.to_string(),
        "channel_id": r.2.to_string(),
        "topic": r.3,
        "privacy_level": r.4,
        "invite_code": null,
        "discoverable_disabled": true,
        "guild_scheduled_event_id": r.5.map(|e| e.to_string()),
    })
}

/// Running stages in a guild, for GUILD_CREATE.
pub async fn guild_instances_json(db: &sqlx::PgPool, guild_id: i64) -> sqlx::Result<Vec<Value>> {
    let rows: Vec<Row> = sqlx::query_as(&format!("SELECT {COLS} FROM stage_instances WHERE guild_id = $1")).bind(guild_id).fetch_all(db).await?;
    Ok(rows.iter().map(instance_json).collect())
}

/// The stage discovery feed. Stages here are never listed publicly, so it's empty.
async fn recommended(Auth(_me): Auth) -> Json<Value> {
    Json(json!([]))
}

/// Running stages for the channels in `channel_ids` that the caller can see, in
/// the discovery feed's shape (Get Stage Instances Extra).
async fn extra(AxState(state): AxState<State>, Auth(me): Auth, axum::extract::RawQuery(raw): axum::extract::RawQuery) -> ApiResult<Json<Value>> {
    let mut ids = vec![];
    for (k, v) in url::form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
        if k == "channel_ids" || k == "channel_ids[]" {
            for part in v.split(',').filter(|p| !p.is_empty()) {
                ids.push(parse_id("channel_ids", part)?);
            }
        }
    }
    ids.sort_unstable();
    ids.dedup();
    let mut out = vec![];
    for cid in ids.into_iter().take(100) {
        let Ok(a) = channel_access(&state, &cid.to_string(), me.id).await else { continue };
        let Some(gid) = a.ch.guild_id else { continue };
        let row: Option<Row> = sqlx::query_as(&format!("SELECT {COLS} FROM stage_instances WHERE channel_id = $1")).bind(cid).fetch_optional(&state.db).await?;
        let Some(row) = row else { continue };
        let Some(g) = crate::db::guild(&state.db, gid).await? else { continue };
        let speakers: Vec<i64> =
            sqlx::query_scalar("SELECT user_id FROM voice_states WHERE channel_id = $1 AND NOT suppress ORDER BY user_id LIMIT 50").bind(cid).fetch_all(&state.db).await?;
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM voice_states WHERE channel_id = $1").bind(cid).fetch_one(&state.db).await?;
        out.push(json!({
            "guild": {"id": gid.to_string(), "name": g.name, "icon": g.icon, "features": g.features},
            "instance": instance_json(&row),
            "speakers": speakers.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            "sample_speaker_members": [],
            "participant_count": count,
            "source": 0,
            "score": 0.0,
        }));
    }
    Ok(Json(Value::Array(out)))
}

/// A stage moderator: may manage the channel, or mute or move people in it.
async fn moderated(state: &State, channel_id: &str, me: i64) -> ApiResult<super::channels::Access> {
    let a = channel_access(state, channel_id, me).await?;
    if a.ch.kind != 13 {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"));
    }
    if !(a.has(perm::MANAGE_CHANNELS) || a.has(perm::MUTE_MEMBERS) || a.has(perm::MOVE_MEMBERS)) {
        return Err(ApiError::missing_permissions());
    }
    Ok(a)
}

fn check_topic(t: &str) -> ApiResult<()> {
    if t.trim().is_empty() || t.chars().count() > 120 {
        return Err(ApiError::field("topic", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 120 in length."));
    }
    Ok(())
}

#[derive(Deserialize)]
struct Create {
    channel_id: String,
    topic: String,
    privacy_level: Option<i32>,
    guild_scheduled_event_id: Option<String>,
}

async fn create(AxState(state): AxState<State>, Auth(me): Auth, Json(b): Json<Create>) -> ApiResult<Json<Value>> {
    let a = moderated(&state, &b.channel_id, me.id).await?;
    check_topic(&b.topic)?;
    let gid = a.ch.guild_id.ok_or_else(ApiError::unknown_channel)?;
    let event = b.guild_scheduled_event_id.as_deref().filter(|s| !s.is_empty()).map(|s| parse_id("guild_scheduled_event_id", s)).transpose()?;
    let r: Option<Row> = sqlx::query_as(&format!(
        "INSERT INTO stage_instances (id, guild_id, channel_id, topic, privacy_level, guild_scheduled_event_id) VALUES ($1,$2,$3,$4,$5,$6)
         ON CONFLICT (channel_id) DO NOTHING RETURNING {COLS}"
    ))
    .bind(state.next_id())
    .bind(gid)
    .bind(a.ch.id)
    .bind(&b.topic)
    .bind(b.privacy_level.unwrap_or(2))
    .bind(event)
    .fetch_optional(&state.db)
    .await?;
    let r = r.ok_or_else(|| ApiError::coded(StatusCode::BAD_REQUEST, 150006, "Stage already open"))?;
    let v = instance_json(&r);
    state.dispatch_guild(gid, "STAGE_INSTANCE_CREATE", v.clone());
    Ok(Json(v))
}

async fn find(state: &State, channel_id: i64) -> ApiResult<Row> {
    let r: Option<Row> = sqlx::query_as(&format!("SELECT {COLS} FROM stage_instances WHERE channel_id = $1")).bind(channel_id).fetch_optional(&state.db).await?;
    r.ok_or_else(|| ApiError::coded(StatusCode::NOT_FOUND, 10067, "Unknown Stage Instance"))
}

async fn get_one(AxState(state): AxState<State>, Auth(me): Auth, Path(cid): Path<String>) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &cid, me.id).await?;
    Ok(Json(instance_json(&find(&state, a.ch.id).await?)))
}

async fn modify(AxState(state): AxState<State>, Auth(me): Auth, Path(cid): Path<String>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let a = moderated(&state, &cid, me.id).await?;
    let cur = find(&state, a.ch.id).await?;
    let topic = match b.get("topic").and_then(|t| t.as_str()) {
        Some(t) => {
            check_topic(t)?;
            t.to_string()
        }
        None => cur.3.clone(),
    };
    let privacy = b.get("privacy_level").and_then(|p| p.as_i64()).map(|p| p as i32).unwrap_or(cur.4);
    let r: Row = sqlx::query_as(&format!("UPDATE stage_instances SET topic = $2, privacy_level = $3 WHERE channel_id = $1 RETURNING {COLS}"))
        .bind(a.ch.id)
        .bind(topic)
        .bind(privacy)
        .fetch_one(&state.db)
        .await?;
    let v = instance_json(&r);
    state.dispatch_guild(r.1, "STAGE_INSTANCE_UPDATE", v.clone());
    Ok(Json(v))
}

async fn remove(AxState(state): AxState<State>, Auth(me): Auth, Path(cid): Path<String>) -> ApiResult<Response> {
    let a = moderated(&state, &cid, me.id).await?;
    end(&state, a.ch.id).await?;
    Ok(no_content())
}

/// Ends the stage in a channel, if one is running.
pub async fn end(state: &State, channel_id: i64) -> ApiResult<()> {
    let r: Option<Row> = sqlx::query_as(&format!("DELETE FROM stage_instances WHERE channel_id = $1 RETURNING {COLS}")).bind(channel_id).fetch_optional(&state.db).await?;
    if let Some(r) = r {
        state.dispatch_guild(r.1, "STAGE_INSTANCE_DELETE", instance_json(&r));
    }
    Ok(())
}

/// Ends stages nobody is left in. Called after voice states in a guild change.
pub async fn end_empty(state: &State, guild_id: i64) -> ApiResult<()> {
    let rows: Vec<Row> = sqlx::query_as(&format!(
        "DELETE FROM stage_instances s WHERE s.guild_id = $1 AND NOT EXISTS (SELECT 1 FROM voice_states v WHERE v.channel_id = s.channel_id) RETURNING {}",
        COLS.split(", ").map(|c| format!("s.{c}")).collect::<Vec<_>>().join(", ")
    ))
    .bind(guild_id)
    .fetch_all(&state.db)
    .await?;
    for r in rows {
        state.dispatch_guild(r.1, "STAGE_INSTANCE_DELETE", instance_json(&r));
    }
    Ok(())
}
