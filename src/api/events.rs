//! Guild scheduled events, with "interested" users.

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, put};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};

use super::audit::AuditReason;
use super::guilds::guild_access;
use super::users::double_option;
use super::{no_content, parse_id, Auth};
use crate::db::PermContext;
use crate::error::{ApiError, ApiResult, FormErrors};
use crate::models::{channel_type as ct, ts};
use crate::permissions as perm;
use crate::state::State;

pub mod status {
    pub const SCHEDULED: i16 = 1;
    pub const ACTIVE: i16 = 2;
    pub const COMPLETED: i16 = 3;
    pub const CANCELED: i16 = 4;
}

pub mod entity {
    pub const STAGE: i16 = 1;
    pub const VOICE: i16 = 2;
    pub const EXTERNAL: i16 = 3;
}

const COLUMNS: &str = "id, guild_id, channel_id, creator_id, name, description, scheduled_start_time, scheduled_end_time, privacy_level, status, entity_type, location, image, (SELECT count(*) FROM guild_scheduled_event_users u WHERE u.event_id = e.id) AS user_count";

#[derive(sqlx::FromRow, Clone)]
pub struct EventRow {
    pub id: i64,
    pub guild_id: i64,
    pub channel_id: Option<i64>,
    pub creator_id: Option<i64>,
    pub name: String,
    pub description: Option<String>,
    pub scheduled_start_time: DateTime<Utc>,
    pub scheduled_end_time: Option<DateTime<Utc>>,
    pub privacy_level: i16,
    pub status: i16,
    pub entity_type: i16,
    pub location: Option<String>,
    pub image: Option<String>,
    pub user_count: i64,
}

impl EventRow {
    pub fn json(&self, creator: Option<&crate::models::UserRow>) -> Value {
        let mut v = json!({
            "id": self.id.to_string(),
            "guild_id": self.guild_id.to_string(),
            "channel_id": self.channel_id.map(|c| c.to_string()),
            "creator_id": self.creator_id.map(|c| c.to_string()),
            "name": self.name,
            "description": self.description,
            "scheduled_start_time": ts(&self.scheduled_start_time),
            "scheduled_end_time": self.scheduled_end_time.as_ref().map(ts),
            "privacy_level": self.privacy_level,
            "status": self.status,
            "entity_type": self.entity_type,
            "entity_id": null,
            "entity_metadata": if self.entity_type == entity::EXTERNAL { json!({"location": self.location}) } else { Value::Null },
            "sku_ids": [],
            "image": self.image,
            "user_count": self.user_count,
            "recurrence_rule": null,
            "auto_start": false,
        });
        if let Some(u) = creator {
            v["creator"] = u.public_json();
        }
        v
    }
}

pub fn routes() -> Router<State> {
    Router::new()
        .route("/guilds/{guild_id}/scheduled-events", get(list).post(create))
        .route("/guilds/{guild_id}/scheduled-events/{event_id}", get(get_one).patch(update).delete(remove))
        .route("/guilds/{guild_id}/scheduled-events/{event_id}/users", get(users))
        .route("/guilds/{guild_id}/scheduled-events/{event_id}/users/counts", get(user_counts))
        .route("/users/@me/scheduled-events", get(my_events))
        .route("/guilds/{guild_id}/scheduled-events/{event_id}/users/@me", put(interested).delete(not_interested))
}

fn unknown_event() -> ApiError {
    ApiError::coded(StatusCode::NOT_FOUND, 10070, "Unknown Guild Scheduled Event")
}

/// Upcoming and running events of a guild, for READY and GUILD_CREATE.
pub async fn guild_events_json(state: &State, guild_id: i64) -> ApiResult<Vec<Value>> {
    let rows: Vec<EventRow> = sqlx::query_as(&format!("SELECT {COLUMNS} FROM guild_scheduled_events e WHERE guild_id = $1 AND status IN (1, 2) ORDER BY scheduled_start_time"))
        .bind(guild_id)
        .fetch_all(&state.db)
        .await?;
    let ids: Vec<i64> = rows.iter().filter_map(|r| r.creator_id).collect();
    let users = crate::db::users(&state.db, &ids).await?;
    Ok(rows.iter().map(|r| r.json(r.creator_id.and_then(|c| users.get(&c)))).collect())
}

async fn load(state: &State, guild_id: i64, id: &str) -> ApiResult<EventRow> {
    let id = parse_id("event_id", id)?;
    sqlx::query_as(&format!("SELECT {COLUMNS} FROM guild_scheduled_events e WHERE guild_id = $1 AND id = $2"))
        .bind(guild_id)
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(unknown_event)
}

async fn render(state: &State, e: &EventRow) -> ApiResult<Value> {
    let creator = match e.creator_id {
        Some(c) => crate::db::user(&state.db, c).await?,
        None => None,
    };
    Ok(e.json(creator.as_ref()))
}

/// Who can see an event: everyone in the guild for external ones, otherwise
/// those who can see its channel.
async fn can_see(state: &State, ctx: &PermContext, e: &EventRow) -> ApiResult<bool> {
    let Some(cid) = e.channel_id else { return Ok(true) };
    let Some(ch) = crate::db::channel(&state.db, cid).await? else { return Ok(true) };
    Ok(crate::db::channel_perms(&state.db, ctx, &ch).await? & perm::VIEW_CHANNEL != 0)
}

fn dispatch_target(e: &EventRow) -> crate::bus::Target {
    crate::bus::Target::Guild { guild_id: e.guild_id, channel_id: e.channel_id }
}

#[derive(Deserialize, Default)]
struct ListQuery {
    #[serde(default, deserialize_with = "crate::qbool::opt")]
    with_user_count: Option<bool>,
}

async fn list(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, Query(q): Query<ListQuery>) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    let rows: Vec<EventRow> = sqlx::query_as(&format!("SELECT {COLUMNS} FROM guild_scheduled_events e WHERE guild_id = $1 AND status IN (1, 2) ORDER BY scheduled_start_time"))
        .bind(g.id)
        .fetch_all(&state.db)
        .await?;
    let mut out = vec![];
    for e in rows {
        if can_see(&state, &ctx, &e).await? {
            let mut v = render(&state, &e).await?;
            if q.with_user_count == Some(false) {
                v.as_object_mut().unwrap().remove("user_count");
            }
            out.push(v);
        }
    }
    Ok(Json(Value::Array(out)))
}

async fn get_one(AxState(state): AxState<State>, Auth(me): Auth, Path((guild_id, event_id)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    let e = load(&state, g.id, &event_id).await?;
    if !can_see(&state, &ctx, &e).await? {
        return Err(unknown_event());
    }
    Ok(Json(render(&state, &e).await?))
}

#[derive(Deserialize, Default)]
struct EventBody {
    #[serde(default, with = "double_option")]
    channel_id: Option<Option<String>>,
    entity_metadata: Option<Value>,
    name: Option<String>,
    privacy_level: Option<i16>,
    scheduled_start_time: Option<DateTime<Utc>>,
    #[serde(default, with = "double_option")]
    scheduled_end_time: Option<Option<DateTime<Utc>>>,
    #[serde(default, with = "double_option")]
    description: Option<Option<String>>,
    entity_type: Option<i16>,
    status: Option<i16>,
    #[serde(default, with = "double_option")]
    image: Option<Option<String>>,
}

/// Checks the fields an event ends up with, and the channel it would be in.
async fn validate(state: &State, ctx: &PermContext, guild_id: i64, e: &EventRow, creating: bool) -> ApiResult<()> {
    let mut errs = FormErrors::default();
    let len = e.name.chars().count();
    if !(1..=100).contains(&len) {
        errs.add("name", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 100 in length.");
    }
    if e.description.as_ref().is_some_and(|d| d.chars().count() > 1000) {
        errs.add("description", "BASE_TYPE_MAX_LENGTH", "Must be 1000 or fewer in length.");
    }
    if e.privacy_level != 2 {
        errs.add("privacy_level", "BASE_TYPE_CHOICES", "Value must be one of {2}.");
    }
    if creating && e.scheduled_start_time < Utc::now() - chrono::Duration::minutes(1) {
        errs.add("scheduled_start_time", "GUILD_SCHEDULED_EVENT_SCHEDULE_PAST", "Cannot schedule event in the past.");
    }
    if e.scheduled_end_time.is_some_and(|end| end <= e.scheduled_start_time) {
        errs.add("scheduled_end_time", "GUILD_SCHEDULED_EVENT_END_BEFORE_START", "Cannot schedule event to end before starting.");
    }
    match e.entity_type {
        entity::EXTERNAL => {
            if e.location.as_deref().is_none_or(|l| l.trim().is_empty() || l.chars().count() > 100) {
                errs.add("entity_metadata.location", "BASE_TYPE_REQUIRED", "This field is required");
            }
            if e.scheduled_end_time.is_none() {
                errs.add("scheduled_end_time", "BASE_TYPE_REQUIRED", "This field is required");
            }
            if e.channel_id.is_some() {
                errs.add("channel_id", "GUILD_SCHEDULED_EVENT_CHANNEL_NOT_ALLOWED", "Channel must be null for external events.");
            }
        }
        entity::STAGE | entity::VOICE => match e.channel_id {
            None => errs.add("channel_id", "BASE_TYPE_REQUIRED", "This field is required"),
            Some(cid) => {
                let ch = crate::db::channel(&state.db, cid).await?;
                let want = if e.entity_type == entity::STAGE { ct::GUILD_STAGE_VOICE } else { ct::GUILD_VOICE };
                match ch.filter(|c| c.guild_id == Some(guild_id) && c.kind == want) {
                    None => errs.add("channel_id", "CHANNEL_TYPE_INVALID", "Invalid channel type for this event."),
                    Some(ch) => {
                        let p = crate::db::channel_perms(&state.db, ctx, &ch).await?;
                        if p & perm::VIEW_CHANNEL == 0 {
                            return Err(ApiError::missing_access());
                        }
                    }
                }
            }
        },
        _ => errs.add("entity_type", "BASE_TYPE_CHOICES", "Value must be one of {1, 2, 3}."),
    }
    errs.into_result()
}

fn location_of(meta: &Option<Value>) -> Option<String> {
    meta.as_ref().and_then(|m| m.get("location")).and_then(|l| l.as_str()).map(|s| s.trim().to_string())
}

async fn create(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    AuditReason(reason): AuditReason,
    Path(guild_id): Path<String>,
    Json(b): Json<EventBody>,
) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    if !ctx.has(perm::CREATE_EVENTS) && !ctx.has(perm::MANAGE_EVENTS) {
        return Err(ApiError::missing_permissions());
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM guild_scheduled_events WHERE guild_id = $1 AND status IN (1, 2)").bind(g.id).fetch_one(&state.db).await?;
    if count >= state.cfg.limits.scheduled_events_per_guild as i64 {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 30038, "Maximum number of guild scheduled events reached"));
    }
    let channel_id = match b.channel_id.clone().flatten() {
        Some(s) => Some(parse_id("channel_id", &s)?),
        None => None,
    };
    let id = state.next_id();
    let mut e = EventRow {
        id,
        guild_id: g.id,
        channel_id,
        creator_id: Some(me.id),
        name: b.name.clone().unwrap_or_default().trim().to_string(),
        description: b.description.clone().flatten().filter(|d| !d.trim().is_empty()),
        scheduled_start_time: b.scheduled_start_time.ok_or_else(|| ApiError::field("scheduled_start_time", "BASE_TYPE_REQUIRED", "This field is required"))?,
        scheduled_end_time: b.scheduled_end_time.flatten(),
        privacy_level: b.privacy_level.unwrap_or(2),
        status: status::SCHEDULED,
        entity_type: b.entity_type.ok_or_else(|| ApiError::field("entity_type", "BASE_TYPE_REQUIRED", "This field is required"))?,
        location: location_of(&b.entity_metadata),
        image: None,
        user_count: 0,
    };
    validate(&state, &ctx, g.id, &e, true).await?;
    e.image = crate::storage::store_image(&state, "image", &format!("guild-events/{id}"), b.image.clone().flatten().as_deref()).await?;
    sqlx::query(
        "INSERT INTO guild_scheduled_events (id, guild_id, channel_id, creator_id, name, description, scheduled_start_time, scheduled_end_time, privacy_level, status, entity_type, location, image)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
    )
    .bind(e.id)
    .bind(e.guild_id)
    .bind(e.channel_id)
    .bind(e.creator_id)
    .bind(&e.name)
    .bind(&e.description)
    .bind(e.scheduled_start_time)
    .bind(e.scheduled_end_time)
    .bind(e.privacy_level)
    .bind(e.status)
    .bind(e.entity_type)
    .bind(&e.location)
    .bind(&e.image)
    .execute(&state.db)
    .await?;
    // The creator is interested in their own event.
    sqlx::query("INSERT INTO guild_scheduled_event_users (event_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING").bind(id).bind(me.id).execute(&state.db).await?;
    let e = load(&state, g.id, &id.to_string()).await?;
    let v = render(&state, &e).await?;
    state.dispatch(dispatch_target(&e), "GUILD_SCHEDULED_EVENT_CREATE", v.clone());
    super::audit::log(&state, g.id, me.id, 100, Some(id), reason.as_deref(), json!([{"key": "name", "new_value": e.name}])).await;
    Ok(Json(v))
}

/// Who may edit or delete an event: Manage Events, or its creator with Create Events.
fn may_manage(ctx: &PermContext, e: &EventRow, me: i64) -> bool {
    ctx.has(perm::MANAGE_EVENTS) || (e.creator_id == Some(me) && ctx.has(perm::CREATE_EVENTS))
}

async fn update(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    AuditReason(reason): AuditReason,
    Path((guild_id, event_id)): Path<(String, String)>,
    Json(b): Json<EventBody>,
) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    let old = load(&state, g.id, &event_id).await?;
    if !can_see(&state, &ctx, &old).await? {
        return Err(unknown_event());
    }
    if !may_manage(&ctx, &old, me.id) {
        return Err(ApiError::missing_permissions());
    }
    let mut e = old.clone();
    if matches!(old.status, status::COMPLETED | status::CANCELED) {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 180000, "Cannot update a finished event"));
    }
    if let Some(n) = &b.name {
        e.name = n.trim().to_string();
    }
    if let Some(d) = &b.description {
        e.description = d.clone().filter(|d| !d.trim().is_empty());
    }
    if let Some(t) = b.entity_type {
        e.entity_type = t;
        if t == entity::EXTERNAL && b.channel_id.is_none() {
            e.channel_id = None;
        }
    }
    if let Some(c) = &b.channel_id {
        e.channel_id = match c {
            Some(s) => Some(parse_id("channel_id", s)?),
            None => None,
        };
    }
    if b.entity_metadata.is_some() {
        e.location = location_of(&b.entity_metadata);
    }
    if e.entity_type != entity::EXTERNAL {
        e.location = None;
    }
    if let Some(p) = b.privacy_level {
        e.privacy_level = p;
    }
    if let Some(t) = b.scheduled_start_time {
        if old.status != status::SCHEDULED {
            return Err(ApiError::field("scheduled_start_time", "GUILD_SCHEDULED_EVENT_ALREADY_STARTED", "Cannot change the start time of a started event."));
        }
        e.scheduled_start_time = t;
    }
    if let Some(t) = b.scheduled_end_time {
        e.scheduled_end_time = t;
    }
    if let Some(s) = b.status {
        let ok = matches!((old.status, s), (status::SCHEDULED, status::ACTIVE) | (status::SCHEDULED, status::CANCELED) | (status::ACTIVE, status::COMPLETED)) || s == old.status;
        if !ok {
            return Err(ApiError::field("status", "GUILD_SCHEDULED_EVENT_INVALID_STATUS_TRANSITION", "Invalid status transition."));
        }
        e.status = s;
    }
    validate(&state, &ctx, g.id, &e, b.scheduled_start_time.is_some()).await?;
    if let Some(img) = &b.image {
        e.image = crate::storage::store_image(&state, "image", &format!("guild-events/{}", e.id), img.as_deref()).await?;
    }
    sqlx::query(
        "UPDATE guild_scheduled_events SET channel_id = $2, name = $3, description = $4, scheduled_start_time = $5, scheduled_end_time = $6,
           privacy_level = $7, status = $8, entity_type = $9, location = $10, image = $11 WHERE id = $1",
    )
    .bind(e.id)
    .bind(e.channel_id)
    .bind(&e.name)
    .bind(&e.description)
    .bind(e.scheduled_start_time)
    .bind(e.scheduled_end_time)
    .bind(e.privacy_level)
    .bind(e.status)
    .bind(e.entity_type)
    .bind(&e.location)
    .bind(&e.image)
    .execute(&state.db)
    .await?;
    let e = load(&state, g.id, &event_id).await?;
    let v = render(&state, &e).await?;
    state.dispatch(dispatch_target(&e), "GUILD_SCHEDULED_EVENT_UPDATE", v.clone());
    super::audit::log(&state, g.id, me.id, 101, Some(e.id), reason.as_deref(), json!([])).await;
    Ok(Json(v))
}

async fn remove(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    AuditReason(reason): AuditReason,
    Path((guild_id, event_id)): Path<(String, String)>,
) -> ApiResult<Response> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    let e = load(&state, g.id, &event_id).await?;
    if !can_see(&state, &ctx, &e).await? {
        return Err(unknown_event());
    }
    if !may_manage(&ctx, &e, me.id) {
        return Err(ApiError::missing_permissions());
    }
    let v = render(&state, &e).await?;
    sqlx::query("DELETE FROM guild_scheduled_events WHERE id = $1").bind(e.id).execute(&state.db).await?;
    state.dispatch(dispatch_target(&e), "GUILD_SCHEDULED_EVENT_DELETE", v);
    super::audit::log(&state, g.id, me.id, 102, Some(e.id), reason.as_deref(), json!([{"key": "name", "old_value": e.name}])).await;
    Ok(no_content())
}

async fn set_interest(state: &State, me: i64, guild_id: &str, event_id: &str, on: bool) -> ApiResult<Response> {
    let (g, ctx) = guild_access(state, guild_id, me).await?;
    let e = load(state, g.id, event_id).await?;
    if !can_see(state, &ctx, &e).await? {
        return Err(unknown_event());
    }
    if on && matches!(e.status, status::COMPLETED | status::CANCELED) {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 180000, "Cannot update a finished event"));
    }
    let changed = if on {
        sqlx::query("INSERT INTO guild_scheduled_event_users (event_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING").bind(e.id).bind(me).execute(&state.db).await?
    } else {
        sqlx::query("DELETE FROM guild_scheduled_event_users WHERE event_id = $1 AND user_id = $2").bind(e.id).bind(me).execute(&state.db).await?
    }
    .rows_affected()
        > 0;
    if changed {
        let name = if on { "GUILD_SCHEDULED_EVENT_USER_ADD" } else { "GUILD_SCHEDULED_EVENT_USER_REMOVE" };
        let ev = json!({"guild_scheduled_event_id": e.id.to_string(), "user_id": me.to_string(), "guild_id": g.id.to_string()});
        state.dispatch(dispatch_target(&e), name, ev);
    }
    Ok(no_content())
}

async fn interested(AxState(state): AxState<State>, Auth(me): Auth, Path((guild_id, event_id)): Path<(String, String)>) -> ApiResult<Response> {
    set_interest(&state, me.id, &guild_id, &event_id, true).await
}

async fn not_interested(AxState(state): AxState<State>, Auth(me): Auth, Path((guild_id, event_id)): Path<(String, String)>) -> ApiResult<Response> {
    set_interest(&state, me.id, &guild_id, &event_id, false).await
}

#[derive(Deserialize, Default)]
struct UsersQuery {
    limit: Option<i64>,
    #[serde(default, deserialize_with = "crate::qbool::opt")]
    with_member: Option<bool>,
    before: Option<String>,
    after: Option<String>,
}

async fn user_counts(AxState(state): AxState<State>, Auth(me): Auth, Path((guild_id, event_id)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    let e = load(&state, g.id, &event_id).await?;
    if !can_see(&state, &ctx, &e).await? {
        return Err(unknown_event());
    }
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM guild_scheduled_event_users WHERE event_id = $1").bind(e.id).fetch_one(&state.db).await?;
    Ok(Json(json!({"guild_scheduled_event_count": n, "guild_scheduled_event_exception_counts": {}})))
}

/// The events the current user is interested in, optionally limited to some guilds.
async fn my_events(AxState(state): AxState<State>, Auth(me): Auth, axum::extract::RawQuery(raw): axum::extract::RawQuery) -> ApiResult<Json<Value>> {
    let mut guilds = vec![];
    for (k, v) in url::form_urlencoded::parse(raw.as_deref().unwrap_or("").as_bytes()) {
        if k.trim_end_matches("[]") == "guild_ids" {
            guilds.push(parse_id("guild_ids", &v)?);
        }
    }
    let rows: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT u.event_id, e.guild_id FROM guild_scheduled_event_users u JOIN guild_scheduled_events e ON e.id = u.event_id \
         JOIN members m ON m.guild_id = e.guild_id AND m.user_id = u.user_id \
         WHERE u.user_id = $1 AND (cardinality($2::bigint[]) = 0 OR e.guild_id = ANY($2))",
    )
    .bind(me.id)
    .bind(&guilds)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(Value::Array(
        rows.into_iter()
            .map(|(e, _)| json!({"guild_scheduled_event_id": e.to_string(), "user_id": me.id.to_string(), "guild_scheduled_event_exception_id": null, "response": 1}))
            .collect(),
    )))
}

async fn users(AxState(state): AxState<State>, Auth(me): Auth, Path((guild_id, event_id)): Path<(String, String)>, Query(q): Query<UsersQuery>) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    let e = load(&state, g.id, &event_id).await?;
    if !can_see(&state, &ctx, &e).await? {
        return Err(unknown_event());
    }
    let limit = q.limit.unwrap_or(100).clamp(1, 100);
    let before = q.before.as_deref().map(|s| parse_id("before", s)).transpose()?;
    let after = q.after.as_deref().map(|s| parse_id("after", s)).transpose()?.unwrap_or(0);
    let ids: Vec<i64> = match before {
        Some(b) => sqlx::query_scalar("SELECT user_id FROM guild_scheduled_event_users WHERE event_id = $1 AND user_id < $2 ORDER BY user_id DESC LIMIT $3")
            .bind(e.id)
            .bind(b)
            .bind(limit)
            .fetch_all(&state.db)
            .await?
            .into_iter()
            .rev()
            .collect(),
        None => sqlx::query_scalar("SELECT user_id FROM guild_scheduled_event_users WHERE event_id = $1 AND user_id > $2 ORDER BY user_id LIMIT $3")
            .bind(e.id)
            .bind(after)
            .bind(limit)
            .fetch_all(&state.db)
            .await?,
    };
    let users = crate::db::users(&state.db, &ids).await?;
    let members = if q.with_member == Some(true) { crate::db::members_by_ids(&state.db, g.id, &ids).await? } else { vec![] };
    let out: Vec<Value> = ids
        .iter()
        .filter_map(|id| users.get(id))
        .map(|u| {
            let mut v = json!({"guild_scheduled_event_id": e.id.to_string(), "user_id": u.id.to_string(), "user": u.public_json()});
            if let Some(m) = members.iter().find(|m| m.user_id == u.id) {
                v["member"] = m.json(None);
            }
            v
        })
        .collect();
    Ok(Json(Value::Array(out)))
}

/// Ends external events whose end time has passed.
pub async fn finish_due(state: &State) -> sqlx::Result<usize> {
    let ids: Vec<(i64, i64)> = sqlx::query_as(
        "UPDATE guild_scheduled_events SET status = 3 WHERE status = 2 AND entity_type = 3 AND scheduled_end_time < now() RETURNING id, guild_id",
    )
    .fetch_all(&state.db)
    .await?;
    for (id, gid) in &ids {
        if let Ok(e) = load(state, *gid, &id.to_string()).await {
            if let Ok(v) = render(state, &e).await {
                state.dispatch(dispatch_target(&e), "GUILD_SCHEDULED_EVENT_UPDATE", v);
            }
        }
    }
    Ok(ids.len())
}
