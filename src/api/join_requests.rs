//! Member verification gate and guild join requests.
//!
//! dcb always runs the gate in preview mode: someone who joins a gated guild becomes a
//! `pending` member who can read but not act, and gets a join request. Submitting the
//! form approves it at once when every question is a TERMS one; any other kind of
//! question waits for a moderator (KICK_MEMBERS) to approve or reject it.

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};

use super::guilds::guild_access;
use super::{no_content, parse_id, Auth};
use crate::bus::Target;
use crate::error::{ApiError, ApiResult};
use crate::permissions as perm;
use crate::state::State;

pub const GATE: &str = "MEMBER_VERIFICATION_GATE_ENABLED";

pub fn routes() -> Router<State> {
    Router::new()
        .route("/users/@me/join-request-guilds", get(join_request_guilds))
        .route("/guilds/{guild_id}/requests", get(list).patch(bulk_action))
        .route("/guilds/{guild_id}/requests/@me", get(get_mine).put(submit).post(reset).delete(delete_mine))
        .route("/guilds/{guild_id}/requests/@me/cooldown", get(cooldown))
        .route("/guilds/{guild_id}/requests/{request_id}/ack", post(ack))
        .route("/guilds/{guild_id}/requests/{request_id}", patch(action))
        .route("/guilds/{guild_id}/requests/id/{request_id}", patch(action))
        .route("/join-requests/{request_id}", get(get_one))
        .route("/join-requests/{request_id}/interview", post(interview))
}

#[derive(sqlx::FromRow, Clone)]
pub struct JoinRequest {
    pub id: i64,
    pub guild_id: i64,
    pub user_id: i64,
    pub status: String,
    pub form_responses: Option<Value>,
    pub created_at: DateTime<Utc>,
    pub reviewed_at: Option<DateTime<Utc>>,
    pub actioned_by: Option<i64>,
    pub rejection_reason: Option<String>,
    pub last_seen: Option<DateTime<Utc>>,
    pub interview_channel_id: Option<i64>,
}

const COLS: &str = "id, guild_id, user_id, status, form_responses, created_at, reviewed_at, actioned_by, rejection_reason, last_seen, interview_channel_id";

impl JoinRequest {
    /// `full` adds what moderators and Get Join Request see.
    pub async fn json(&self, state: &State, full: bool) -> ApiResult<Value> {
        let mut v = json!({
            "id": self.id.to_string(),
            "join_request_id": self.id.to_string(),
            "created_at": self.created_at.to_rfc3339(),
            "application_status": self.status,
            "guild_id": self.guild_id.to_string(),
            "last_seen": self.last_seen.map(|t| t.to_rfc3339()),
            "rejection_reason": self.rejection_reason,
            "user_id": self.user_id.to_string(),
            "interview_channel_id": self.interview_channel_id.map(|c| c.to_string()),
        });
        if full {
            v["form_responses"] = self.form_responses.clone().unwrap_or(Value::Null);
            v["reviewed_at"] = json!(self.reviewed_at.map(|t| t.to_rfc3339()));
            v["actioned_at"] = json!(self.reviewed_at.map(|t| t.to_rfc3339()));
            v["actioned_by_user"] = match self.actioned_by {
                Some(u) => crate::db::user(&state.db, u).await?.map(|u| u.public_json()).unwrap_or(Value::Null),
                None => Value::Null,
            };
            v["user"] = crate::db::user(&state.db, self.user_id).await?.map(|u| u.public_json()).unwrap_or(Value::Null);
        }
        Ok(v)
    }
}

async fn by_id(state: &State, id: i64) -> ApiResult<Option<JoinRequest>> {
    Ok(sqlx::query_as::<_, JoinRequest>(&format!("SELECT {COLS} FROM guild_join_requests WHERE id = $1")).bind(id).fetch_optional(&state.db).await?)
}

async fn mine(state: &State, gid: i64, uid: i64) -> ApiResult<Option<JoinRequest>> {
    Ok(sqlx::query_as::<_, JoinRequest>(&format!("SELECT {COLS} FROM guild_join_requests WHERE guild_id = $1 AND user_id = $2"))
        .bind(gid)
        .bind(uid)
        .fetch_optional(&state.db)
        .await?)
}

/// A user's join requests in one guild, as request objects.
pub async fn for_user(state: &State, gid: i64, uid: i64) -> ApiResult<Vec<Value>> {
    let mut out = Vec::new();
    if let Some(r) = mine(state, gid, uid).await? {
        out.push(r.json(state, false).await?);
    }
    Ok(out)
}

fn unknown_request() -> ApiError {
    ApiError::coded(StatusCode::NOT_FOUND, 10068, "Unknown Guild Member Verification Form")
}

/// Members who may review join requests.
async fn moderators(state: &State, gid: i64) -> ApiResult<Vec<i64>> {
    Ok(sqlx::query_scalar(
        "SELECT m.user_id FROM members m JOIN guilds g ON g.id = m.guild_id
         WHERE m.guild_id = $1 AND NOT m.pending AND (m.user_id = g.owner_id OR EXISTS (
            SELECT 1 FROM roles r WHERE r.guild_id = $1 AND (r.id = $1 OR r.id = ANY(m.roles)) AND (r.permissions & $2) <> 0))",
    )
    .bind(gid)
    .bind((perm::KICK_MEMBERS | perm::ADMINISTRATOR) as i64)
    .fetch_all(&state.db)
    .await?)
}

/// Sends a join request event to its user and, once submitted, to the moderators.
async fn announce(state: &State, name: &str, r: &JoinRequest) -> ApiResult<()> {
    let mine = json!({"guild_id": r.guild_id.to_string(), "request": r.json(state, false).await?, "status": r.status});
    state.dispatch(Target::User(r.user_id), name, mine);
    if r.status != "STARTED" {
        let mods: Vec<i64> = moderators(state, r.guild_id).await?;
        if !mods.is_empty() {
            let full = json!({"guild_id": r.guild_id.to_string(), "request": r.json(state, true).await?, "status": r.status});
            state.dispatch(Target::Users(mods), name, full);
        }
    }
    Ok(())
}

pub async fn gate_on(state: &State, gid: i64) -> ApiResult<bool> {
    let g = crate::db::guild(&state.db, gid).await?.ok_or_else(ApiError::unknown_guild)?;
    Ok(g.features.iter().any(|f| f == GATE))
}

/// Called when someone joins a gated guild: they start out pending with a fresh request.
pub async fn start(state: &State, gid: i64, uid: i64) -> ApiResult<()> {
    sqlx::query("UPDATE members SET pending = true WHERE guild_id = $1 AND user_id = $2").bind(gid).bind(uid).execute(&state.db).await?;
    sqlx::query("DELETE FROM guild_join_requests WHERE guild_id = $1 AND user_id = $2").bind(gid).bind(uid).execute(&state.db).await?;
    let r = sqlx::query_as::<_, JoinRequest>(&format!("INSERT INTO guild_join_requests (id, guild_id, user_id) VALUES ($1,$2,$3) RETURNING {COLS}"))
        .bind(state.next_id())
        .bind(gid)
        .bind(uid)
        .fetch_one(&state.db)
        .await?;
    announce(state, "GUILD_JOIN_REQUEST_CREATE", &r).await
}

/// Active requests for READY: everything not yet acknowledged.
pub async fn for_ready(state: &State, uid: i64) -> ApiResult<Vec<Value>> {
    let rows = sqlx::query_as::<_, JoinRequest>(&format!("SELECT {COLS} FROM guild_join_requests WHERE user_id = $1 AND last_seen IS NULL ORDER BY id"))
        .bind(uid)
        .fetch_all(&state.db)
        .await?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.json(state, false).await?);
    }
    Ok(out)
}

async fn set_status(state: &State, r: &JoinRequest, status: &str, by: Option<i64>, reason: Option<String>) -> ApiResult<JoinRequest> {
    let r = sqlx::query_as::<_, JoinRequest>(&format!(
        "UPDATE guild_join_requests SET status = $2, actioned_by = $3, rejection_reason = $4,
            reviewed_at = CASE WHEN $2 IN ('APPROVED', 'REJECTED') THEN now() ELSE reviewed_at END
         WHERE id = $1 RETURNING {COLS}"
    ))
    .bind(r.id)
    .bind(status)
    .bind(by)
    .bind(reason)
    .fetch_one(&state.db)
    .await?;
    match status {
        "APPROVED" => {
            let changed = sqlx::query("UPDATE members SET pending = false WHERE guild_id = $1 AND user_id = $2 AND pending")
                .bind(r.guild_id)
                .bind(r.user_id)
                .execute(&state.db)
                .await?;
            if changed.rows_affected() > 0 {
                super::guilds::member_update_dispatch(state, r.guild_id, r.user_id).await?;
            }
        }
        "REJECTED" => {
            if let Some(u) = crate::db::user(&state.db, r.user_id).await? {
                let _ = super::guilds::remove_member(state, r.guild_id, &u).await;
            }
        }
        _ => {}
    }
    announce(state, "GUILD_JOIN_REQUEST_UPDATE", &r).await?;
    Ok(r)
}

async fn verification_form(state: &State, gid: i64) -> ApiResult<Value> {
    let doc: Option<Value> = sqlx::query_scalar("SELECT data FROM guild_documents WHERE guild_id = $1 AND kind = 'member-verification'")
        .bind(gid)
        .fetch_optional(&state.db)
        .await?;
    Ok(doc.unwrap_or_else(|| json!({"form_fields": []})))
}

fn check_answers(form: &Value, answers: &[Value]) -> ApiResult<Vec<Value>> {
    let fields = form["form_fields"].as_array().cloned().unwrap_or_default();
    let mut out = Vec::new();
    for (i, f) in fields.iter().enumerate() {
        let given = answers.iter().find(|a| a["label"] == f["label"] && a["field_type"] == f["field_type"]).or_else(|| answers.get(i));
        let resp = given.map(|a| a["response"].clone()).unwrap_or(Value::Null);
        let path = format!("form_fields.{i}.response");
        let ok = match f["field_type"].as_str().unwrap_or("") {
            "TERMS" => resp == json!(true) || (resp.is_null() && f["required"] != true),
            "TEXT_INPUT" => resp.is_null() || resp.as_str().is_some_and(|s| s.chars().count() <= 150),
            "PARAGRAPH" => resp.is_null() || resp.as_str().is_some_and(|s| s.chars().count() <= 1000),
            "MULTIPLE_CHOICE" => {
                resp.is_null() || resp.as_u64().is_some_and(|n| (n as usize) < f["choices"].as_array().map(|c| c.len()).unwrap_or(0))
            }
            _ => true,
        };
        let missing = f["required"] == true && (resp.is_null() || resp.as_str().is_some_and(|s| s.trim().is_empty()));
        if !ok || missing {
            return Err(ApiError::field(&path, "BASE_TYPE_REQUIRED", "This field is required"));
        }
        let mut a = f.clone();
        a["response"] = resp;
        out.push(a);
    }
    Ok(out)
}

fn needs_review(form: &Value) -> bool {
    form["form_fields"].as_array().is_some_and(|f| f.iter().any(|x| x["field_type"] != "TERMS"))
}

#[derive(Deserialize)]
struct Submit {
    #[serde(default)]
    form_fields: Vec<Value>,
}

async fn submit(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, Json(body): Json<Submit>) -> ApiResult<Json<Value>> {
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    let r = match mine(&state, g.id, me.id).await? {
        Some(r) => r,
        None => {
            start(&state, g.id, me.id).await?;
            mine(&state, g.id, me.id).await?.ok_or_else(unknown_request)?
        }
    };
    if r.status == "APPROVED" {
        return Ok(Json(r.json(&state, false).await?));
    }
    let form = verification_form(&state, g.id).await?;
    let answers = check_answers(&form, &body.form_fields)?;
    sqlx::query("UPDATE guild_join_requests SET form_responses = $2, status = 'SUBMITTED', rejection_reason = NULL WHERE id = $1")
        .bind(r.id)
        .bind(Value::Array(answers))
        .execute(&state.db)
        .await?;
    let r = by_id(&state, r.id).await?.ok_or_else(unknown_request)?;
    let r = if needs_review(&form) {
        announce(&state, "GUILD_JOIN_REQUEST_UPDATE", &r).await?;
        r
    } else {
        set_status(&state, &r, "APPROVED", None, None).await?
    };
    Ok(Json(r.json(&state, false).await?))
}

async fn get_mine(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let gid = parse_id("guild_id", &guild_id)?;
    let r = mine(&state, gid, me.id).await?.ok_or_else(unknown_request)?;
    Ok(Json(r.json(&state, false).await?))
}

async fn cooldown() -> Json<Value> {
    Json(json!({"cooldown": 0}))
}

async fn reset(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    if let Some(old) = mine(&state, g.id, me.id).await? {
        state.dispatch(Target::User(me.id), "GUILD_JOIN_REQUEST_DELETE", json!({"id": old.id.to_string(), "guild_id": g.id.to_string(), "user_id": me.id.to_string()}));
    }
    start(&state, g.id, me.id).await?;
    let r = mine(&state, g.id, me.id).await?.ok_or_else(unknown_request)?;
    Ok(Json(r.json(&state, false).await?))
}

async fn delete_mine(state: AxState<State>, auth: Auth, path: Path<String>) -> ApiResult<Response> {
    // Every gated guild previews here, so deleting works like a reset.
    Ok(reset(state, auth, path).await?.into_response())
}

async fn ack(AxState(state): AxState<State>, Auth(me): Auth, Path((guild_id, request_id)): Path<(String, String)>) -> ApiResult<Response> {
    let gid = parse_id("guild_id", &guild_id)?;
    let r = mine(&state, gid, me.id).await?.ok_or_else(unknown_request)?;
    if request_id != "@me" && request_id != me.id.to_string() && request_id != r.id.to_string() {
        return Err(ApiError::missing_access());
    }
    if r.status != "APPROVED" || r.last_seen.is_some() {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 130000, "This join request can't be acknowledged."));
    }
    let r = sqlx::query_as::<_, JoinRequest>(&format!("UPDATE guild_join_requests SET last_seen = now() WHERE id = $1 RETURNING {COLS}"))
        .bind(r.id)
        .fetch_one(&state.db)
        .await?;
    state.dispatch(Target::User(me.id), "GUILD_JOIN_REQUEST_UPDATE", json!({"guild_id": gid.to_string(), "request": r.json(&state, false).await?, "status": r.status}));
    Ok(no_content())
}

async fn moderator(state: &State, guild_id: &str, me: i64) -> ApiResult<i64> {
    let (g, ctx) = guild_access(state, guild_id, me).await?;
    if !ctx.has(perm::KICK_MEMBERS) {
        return Err(ApiError::missing_permissions());
    }
    Ok(g.id)
}

#[derive(Deserialize)]
struct ListQuery {
    status: Option<String>,
    limit: Option<i64>,
    before: Option<String>,
    after: Option<String>,
}

async fn list(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, Query(q): Query<ListQuery>) -> ApiResult<Json<Value>> {
    let gid = moderator(&state, &guild_id, me.id).await?;
    let status = q.status.unwrap_or_else(|| "SUBMITTED".into());
    if !["SUBMITTED", "APPROVED", "REJECTED"].contains(&status.as_str()) {
        return Err(ApiError::field("status", "BASE_TYPE_CHOICES", "Value must be one of ('SUBMITTED', 'APPROVED', 'REJECTED')."));
    }
    let limit = q.limit.unwrap_or(100).clamp(1, 100);
    let before = q.before.as_deref().map(|b| parse_id("before", b)).transpose()?.unwrap_or(i64::MAX);
    let after = q.after.as_deref().map(|a| parse_id("after", a)).transpose()?.unwrap_or(0);
    let rows = sqlx::query_as::<_, JoinRequest>(&format!(
        "SELECT {COLS} FROM guild_join_requests WHERE guild_id = $1 AND status = $2 AND id < $3 AND id > $4 ORDER BY id DESC LIMIT $5"
    ))
    .bind(gid)
    .bind(&status)
    .bind(before)
    .bind(after)
    .bind(limit)
    .fetch_all(&state.db)
    .await?;
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM guild_join_requests WHERE guild_id = $1 AND status = $2").bind(gid).bind(&status).fetch_one(&state.db).await?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.json(&state, true).await?);
    }
    Ok(Json(json!({"guild_join_requests": out, "total": total})))
}

async fn get_one(AxState(state): AxState<State>, Auth(me): Auth, Path(request_id): Path<String>) -> ApiResult<Json<Value>> {
    let r = by_id(&state, parse_id("request_id", &request_id)?).await?.ok_or_else(unknown_request)?;
    if r.user_id != me.id {
        moderator(&state, &r.guild_id.to_string(), me.id).await?;
    }
    Ok(Json(r.json(&state, true).await?))
}

#[derive(Deserialize)]
struct ActionBody {
    action: String,
    rejection_reason: Option<String>,
}

fn check_action(b: &ActionBody) -> ApiResult<()> {
    if b.action != "APPROVED" && b.action != "REJECTED" {
        return Err(ApiError::field("action", "BASE_TYPE_CHOICES", "Value must be one of ('APPROVED', 'REJECTED')."));
    }
    if b.rejection_reason.as_ref().is_some_and(|r| r.chars().count() > 160) {
        return Err(ApiError::field("rejection_reason", "BASE_TYPE_MAX_LENGTH", "Must be 160 or fewer in length."));
    }
    Ok(())
}

async fn action(AxState(state): AxState<State>, Auth(me): Auth, Path((guild_id, request_id)): Path<(String, String)>, Json(b): Json<ActionBody>) -> ApiResult<Json<Value>> {
    let gid = moderator(&state, &guild_id, me.id).await?;
    check_action(&b)?;
    let id = parse_id("request_id", &request_id)?;
    // The old form of this route took a user id.
    let r = match by_id(&state, id).await? {
        Some(r) if r.guild_id == gid => r,
        _ => mine(&state, gid, id).await?.ok_or_else(unknown_request)?,
    };
    if r.status == "STARTED" {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 130000, "This join request hasn't been submitted."));
    }
    let reason = if b.action == "REJECTED" { b.rejection_reason } else { None };
    let r = set_status(&state, &r, &b.action, Some(me.id), reason).await?;
    Ok(Json(r.json(&state, true).await?))
}

async fn bulk_action(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, Json(b): Json<ActionBody>) -> ApiResult<Response> {
    let gid = moderator(&state, &guild_id, me.id).await?;
    check_action(&b)?;
    settle_all(&state, gid, &b.action, Some(me.id)).await?;
    Ok(no_content())
}

/// Approves or rejects every request still waiting, e.g. when the gate is turned off.
pub async fn settle_all(state: &State, gid: i64, action: &str, by: Option<i64>) -> ApiResult<()> {
    let rows = sqlx::query_as::<_, JoinRequest>(&format!("SELECT {COLS} FROM guild_join_requests WHERE guild_id = $1 AND status IN ('STARTED', 'SUBMITTED')"))
        .bind(gid)
        .fetch_all(&state.db)
        .await?;
    for r in rows {
        set_status(state, &r, action, by, None).await?;
    }
    Ok(())
}

async fn interview(AxState(state): AxState<State>, Auth(me): Auth, Path(request_id): Path<String>) -> ApiResult<Json<Value>> {
    let r = by_id(&state, parse_id("request_id", &request_id)?).await?.ok_or_else(unknown_request)?;
    moderator(&state, &r.guild_id.to_string(), me.id).await?;
    // The interview channel is a group DM sharing the request's id.
    let exists = crate::db::channel(&state.db, r.id).await?.is_some();
    if !exists {
        sqlx::query("INSERT INTO channels (id, type, owner_id) VALUES ($1, $2, $3)").bind(r.id).bind(crate::models::channel_type::GROUP_DM).bind(me.id).execute(&state.db).await?;
        sqlx::query("UPDATE guild_join_requests SET interview_channel_id = $1 WHERE id = $1").bind(r.id).execute(&state.db).await?;
    }
    for u in [r.user_id, me.id] {
        sqlx::query("INSERT INTO channel_recipients (channel_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING").bind(r.id).bind(u).execute(&state.db).await?;
    }
    let ch = crate::db::channel(&state.db, r.id).await?.ok_or_else(ApiError::unknown_channel)?;
    let rec: Vec<i64> = sqlx::query_scalar("SELECT user_id FROM channel_recipients WHERE channel_id = $1").bind(r.id).fetch_all(&state.db).await?;
    let users = crate::db::users(&state.db, &rec).await?;
    for u in &rec {
        state.dispatch_user(*u, "CHANNEL_CREATE", super::users::private_channel_json(&ch, &rec, &users, *u));
    }
    if !exists {
        let r = by_id(&state, r.id).await?.ok_or_else(unknown_request)?;
        announce(&state, "GUILD_JOIN_REQUEST_UPDATE", &r).await?;
    }
    Ok(Json(super::users::private_channel_json(&ch, &rec, &users, me.id)))
}

async fn join_request_guilds() -> Json<Value> {
    // Gated guilds always preview here, so the user is already a (pending) member.
    Json(json!([]))
}
