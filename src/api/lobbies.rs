//! Lobbies: app-managed groups of users with their own text chat and an optional linked
//! guild channel. The "application" that owns a lobby is the bot's application, or the
//! user's own id for a plain account.

use axum::extract::{FromRequestParts, Path, Query, State as AxState};
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{delete, patch, post, put};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};

use super::channels::channel_access;
use super::{no_content, parse_id, Auth};
use crate::bus::Target;
use crate::error::{ApiError, ApiResult};
use crate::models::{opt_ts, ts, InviteRow, UserRow};
use crate::permissions as perm;
use crate::state::State;

const MAX_MEMBERS: i64 = 1000;
const CAN_LINK_LOBBY: i32 = 1;
const LOBBY_CHANNEL_TYPE: i32 = 17;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/lobbies", post(create).put(join_or_create))
        .route("/lobbies/{lobby_id}", axum::routing::get(get_lobby).patch(modify).delete(delete_lobby))
        .route("/lobbies/{lobby_id}/channel-linking", patch(link_channel))
        .route("/lobbies/{lobby_id}/members/@me", delete(leave))
        .route("/lobbies/{lobby_id}/members/@me/invites", post(invite_me))
        .route("/lobbies/{lobby_id}/members/bulk", post(bulk_members))
        .route("/lobbies/{lobby_id}/members/{user_id}", put(add_member).delete(remove_member))
        .route("/lobbies/{lobby_id}/members/{user_id}/invites", post(invite_user))
        .route("/lobbies/{lobby_id}/messages", axum::routing::get(list_messages).post(create_message))
        .route("/lobbies/{lobby_id}/messages/{message_id}", delete(delete_message))
        .route("/lobbies/{lobby_id}/messages/{message_id}/moderation-metadata", put(moderation_metadata))
        .route("/channels/{channel_id}/linked-lobby", delete(unlink_channel))
}

#[derive(sqlx::FromRow)]
struct Lobby {
    id: i64,
    application_id: i64,
    metadata: Option<Value>,
    flags: i32,
    linked_channel_id: Option<i64>,
    linked_by: Option<i64>,
    linked_at: Option<DateTime<Utc>>,
}

const COLS: &str = "id, application_id, metadata, flags, linked_channel_id, linked_by, linked_at";

#[derive(sqlx::FromRow)]
struct Msg {
    id: i64,
    author_id: i64,
    content: String,
    metadata: Option<Value>,
    moderation_metadata: Option<Value>,
    edited_at: Option<DateTime<Utc>>,
}

const MSG_COLS: &str = "id, author_id, content, metadata, moderation_metadata, edited_at";

fn unknown_lobby() -> ApiError {
    ApiError::coded(StatusCode::NOT_FOUND, 10031, "Unknown Lobby")
}

fn id_str(id: i64) -> Value {
    json!(id.to_string())
}

/// The application a bot acts for, if it is an application's bot.
async fn bot_app(state: &State, me: &UserRow) -> ApiResult<Option<i64>> {
    if !me.bot {
        return Ok(None);
    }
    Ok(sqlx::query_scalar("SELECT id FROM applications WHERE bot_user_id = $1").bind(me.id).fetch_optional(&state.db).await?)
}

/// The caller and the application it acts for. With an OAuth2 Bearer token (which the
/// router lets through only with `lobbies.write`) that is the token's application; a
/// plain user gets a secret space of their own. Only an application's bot owns its
/// lobbies: a player's token can join and chat, never moderate or add people.
struct Caller {
    me: UserRow,
    app: i64,
    is_app: bool,
}

impl Caller {
    fn require_app(&self) -> ApiResult<()> {
        if self.is_app { Ok(()) } else { Err(ApiError::missing_permissions()) }
    }
}

impl FromRequestParts<State> for Caller {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &State) -> Result<Self, Self::Rejection> {
        let Auth(me) = Auth::from_request_parts(parts, state).await?;
        let (app, is_app) = match parts.extensions.get::<super::OAuthApp>() {
            Some(a) => (a.0, false),
            None => match bot_app(state, &me).await? {
                Some(app) => (app, true),
                None => (me.id, false),
            },
        };
        Ok(Caller { me, app, is_app })
    }
}

struct Ctx {
    lobby: Lobby,
    owner: bool,
    /// The caller's member flags, if they are in the lobby.
    member: Option<i32>,
}

impl Ctx {
    fn require_owner(&self) -> ApiResult<()> {
        if self.owner { Ok(()) } else { Err(ApiError::missing_permissions()) }
    }
    fn require_member(&self) -> ApiResult<()> {
        if self.member.is_some() { Ok(()) } else { Err(unknown_lobby()) }
    }
}

async fn fetch(state: &State, id: i64) -> ApiResult<Option<Lobby>> {
    Ok(sqlx::query_as::<_, Lobby>(&format!("SELECT {COLS} FROM lobbies WHERE id = $1")).bind(id).fetch_optional(&state.db).await?)
}

/// Loads a lobby the caller owns or is in.
async fn load(state: &State, lobby_id: &str, c: &Caller) -> ApiResult<Ctx> {
    let me = &c.me;
    let lobby = fetch(state, parse_id("lobby_id", lobby_id)?).await?.ok_or_else(unknown_lobby)?;
    let owner = c.is_app && lobby.application_id == c.app;
    let member: Option<i32> = sqlx::query_scalar("SELECT flags FROM lobby_members WHERE lobby_id = $1 AND user_id = $2")
        .bind(lobby.id)
        .bind(me.id)
        .fetch_optional(&state.db)
        .await?;
    if !owner && member.is_none() {
        return Err(unknown_lobby());
    }
    Ok(Ctx { lobby, owner, member })
}

async fn member_ids(state: &State, lobby_id: i64) -> ApiResult<Vec<i64>> {
    Ok(sqlx::query_scalar("SELECT user_id FROM lobby_members WHERE lobby_id = $1").bind(lobby_id).fetch_all(&state.db).await?)
}

/// A lobby member; `connected` (in the lobby's call) is only sent over the gateway.
fn member_json(id: i64, metadata: &Option<Value>, flags: i32, connected: Option<bool>) -> Value {
    let mut v = json!({"id": id_str(id), "metadata": metadata, "flags": flags});
    if let Some(c) = connected {
        v["connected"] = json!(c);
    }
    v
}

/// Lobby object; the gateway form adds `connected`, `voice_states` and `region`.
async fn lobby_json(state: &State, l: &Lobby, gateway: bool) -> ApiResult<Value> {
    let rows: Vec<(i64, Option<Value>, i32)> =
        sqlx::query_as("SELECT user_id, metadata, flags FROM lobby_members WHERE lobby_id = $1 ORDER BY user_id").bind(l.id).fetch_all(&state.db).await?;
    let voice = if gateway { voice_states(state, l.id).await? } else { vec![] };
    let members: Vec<Value> = rows
        .iter()
        .map(|(id, m, f)| member_json(*id, m, *f, gateway.then(|| voice.iter().any(|v| v.user_id == *id))))
        .collect();
    let mut v = json!({
        "id": id_str(l.id),
        "application_id": id_str(l.application_id),
        "metadata": l.metadata,
        "members": members,
        "flags": l.flags,
    });
    if let Some(cid) = l.linked_channel_id {
        // Members needn't be in the guild, so they see only what names the channel.
        if let Some(ch) = crate::db::channel(&state.db, cid).await? {
            v["linked_channel"] = json!({"id": id_str(ch.id), "name": ch.name, "type": ch.kind, "guild_id": ch.guild_id.map(id_str)});
        }
    }
    if gateway {
        v["voice_states"] = json!(voice.iter().map(|v| v.json(true)).collect::<Vec<_>>());
        v["region"] = json!(state.cfg.voice.lobby_region);
    }
    Ok(v)
}

/// Gateway lobby objects for every lobby the user is in, for READY (`lobbies`, with
/// AUTO_LOBBY_CONNECT) or the LOBBY_CREATE burst after it.
pub async fn for_user(state: &State, user_id: i64) -> ApiResult<Vec<Value>> {
    let rows = sqlx::query_as::<_, Lobby>(&format!(
        "SELECT {COLS} FROM lobbies WHERE id IN (SELECT lobby_id FROM lobby_members WHERE user_id = $1) ORDER BY id"
    ))
    .bind(user_id)
    .fetch_all(&state.db)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for l in &rows {
        out.push(lobby_json(state, l, true).await?);
    }
    Ok(out)
}

/// Starts a lobby's idle clock when it has become empty, and stops it when it hasn't.
async fn refresh_empty(state: &State, lobby_id: i64) -> ApiResult<()> {
    sqlx::query(
        "UPDATE lobbies SET empty_since = CASE WHEN EXISTS (SELECT 1 FROM lobby_members WHERE lobby_id = $1) THEN NULL
         ELSE coalesce(empty_since, now()) END WHERE id = $1",
    )
    .bind(lobby_id)
    .execute(&state.db)
    .await?;
    Ok(())
}

/// Shuts down lobbies that have had no members for their idle timeout, telling the
/// application that owns each (its bot, or the user that made it). Returns their ids.
pub async fn shut_down_idle(state: &State) -> ApiResult<Vec<i64>> {
    let gone: Vec<(i64, i64, Option<i64>)> = sqlx::query_as(
        "DELETE FROM lobbies l WHERE empty_since IS NOT NULL AND empty_since + make_interval(secs => idle_timeout_seconds) <= now()
             AND NOT EXISTS (SELECT 1 FROM lobby_members m WHERE m.lobby_id = l.id)
         RETURNING id, application_id, linked_channel_id",
    )
    .fetch_all(&state.db)
    .await?;
    for (id, app, linked) in &gone {
        let bot: Option<Option<i64>> = sqlx::query_scalar("SELECT bot_user_id FROM applications WHERE id = $1").bind(app).fetch_optional(&state.db).await?;
        let owner = bot.flatten().unwrap_or(*app);
        state.dispatch_user(owner, "LOBBY_DELETE", json!({"id": id_str(*id), "reason": "deleted"}));
        if let Some(cid) = linked {
            channel_update(state, *cid).await?;
        }
    }
    Ok(gone.into_iter().map(|g| g.0).collect())
}

async fn dispatch_members(state: &State, l: &Lobby, name: &str, data: Value) -> ApiResult<()> {
    state.dispatch(Target::Users(member_ids(state, l.id).await?), name, data);
    Ok(())
}

fn too_long(field: &str, max: usize) -> ApiError {
    ApiError::field(field, "BASE_TYPE_MAX_LENGTH", format!("Must be {max} or fewer in length."))
}

/// Validates a string-to-string metadata map; null or absent is None.
fn metadata(field: &str, v: &Value, max_keys: usize, max_len: usize) -> ApiResult<Option<Value>> {
    match v {
        Value::Null => Ok(None),
        Value::Object(m) => {
            if m.len() > max_keys {
                return Err(too_long(field, max_keys));
            }
            for (k, val) in m {
                let path = format!("{field}.{k}");
                let s = val.as_str().ok_or_else(|| ApiError::field(&path, "BASE_TYPE_STRING", "This field must be a string."))?;
                if k.chars().count() > max_len || s.chars().count() > max_len {
                    return Err(too_long(&path, max_len));
                }
            }
            Ok(Some(v.clone()))
        }
        _ => Err(ApiError::field(field, "MODEL_TYPE_CONVERT", "Only dictionaries may be used in a DictType")),
    }
}

fn meta(body: &Value, key: &str) -> ApiResult<Option<Value>> {
    metadata(key, &body[key], 25, 1024)
}

fn int(field: &str, v: &Value, min: i64, max: i64) -> ApiResult<Option<i64>> {
    if v.is_null() {
        return Ok(None);
    }
    let n = v.as_i64().ok_or_else(|| ApiError::field(field, "NUMBER_TYPE_COERCE", format!("Value \"{v}\" is not int.")))?;
    if n < min {
        return Err(ApiError::field(field, "NUMBER_TYPE_MIN", format!("int value should be greater than or equal to {min}.")));
    }
    if n > max {
        return Err(ApiError::field(field, "NUMBER_TYPE_MAX", format!("int value should be less than or equal to {max}.")));
    }
    Ok(Some(n))
}

fn snowflake(field: &str, v: &Value) -> ApiResult<i64> {
    match v {
        Value::String(s) => parse_id(field, s),
        Value::Number(n) => n.as_i64().filter(|n| *n >= 0).ok_or_else(|| ApiError::field(field, "NUMBER_TYPE_COERCE", format!("Value \"{n}\" is not snowflake."))),
        _ => Err(ApiError::field(field, "BASE_TYPE_REQUIRED", "This field is required")),
    }
}

struct MemberIn {
    id: i64,
    metadata: Option<Value>,
    flags: i32,
    remove: bool,
}

/// Parses a list of (update) lobby member objects.
fn member_list(field: &str, v: &Value, min: usize, max: usize) -> ApiResult<Vec<MemberIn>> {
    let arr = v.as_array().ok_or_else(|| ApiError::field(field, "BASE_TYPE_ARRAY", "This field must be an array."))?;
    if arr.len() > max {
        return Err(too_long(field, max));
    }
    if arr.len() < min {
        return Err(ApiError::field(field, "BASE_TYPE_MIN_LENGTH", format!("Must be {min} or more in length.")));
    }
    arr.iter()
        .enumerate()
        .map(|(i, m)| {
            let p = if field.is_empty() { i.to_string() } else { format!("{field}.{i}") };
            Ok(MemberIn {
                id: snowflake(&format!("{p}.id"), &m["id"])?,
                metadata: metadata(&format!("{p}.metadata"), &m["metadata"], 25, 1024)?,
                flags: int(&format!("{p}.flags"), &m["flags"], 0, 1)?.unwrap_or(0) as i32,
                remove: m["remove_member"].as_bool().unwrap_or(false),
            })
        })
        .collect()
}

fn member_event(l: &Lobby, member: Value) -> Value {
    json!({"member": member, "lobby_id": id_str(l.id), "application_id": id_str(l.application_id)})
}

/// Adds or updates a member and fires the matching events. `flags: None` keeps the
/// current flags (0 for a new member).
async fn put_member(state: &State, l: &Lobby, uid: i64, metadata: Option<Value>, flags: Option<i32>) -> ApiResult<Value> {
    crate::db::user(&state.db, uid).await?.ok_or_else(ApiError::unknown_user)?;
    let current: Option<i32> = sqlx::query_scalar("SELECT flags FROM lobby_members WHERE lobby_id = $1 AND user_id = $2")
        .bind(l.id)
        .bind(uid)
        .fetch_optional(&state.db)
        .await?;
    if current.is_none() {
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM lobby_members WHERE lobby_id = $1").bind(l.id).fetch_one(&state.db).await?;
        if n >= MAX_MEMBERS {
            return Err(too_long("members", MAX_MEMBERS as usize));
        }
    }
    let flags = flags.or(current).unwrap_or(0);
    sqlx::query(
        "INSERT INTO lobby_members (lobby_id, user_id, metadata, flags) VALUES ($1, $2, $3, $4)
         ON CONFLICT (lobby_id, user_id) DO UPDATE SET metadata = EXCLUDED.metadata, flags = EXCLUDED.flags",
    )
    .bind(l.id)
    .bind(uid)
    .bind(&metadata)
    .bind(flags)
    .execute(&state.db)
    .await?;
    if current.is_none() {
        refresh_empty(state, l.id).await?;
    }
    let ev = member_event(l, member_json(uid, &metadata, flags, Some(in_call(state, l.id, uid).await?)));
    let mut ids = member_ids(state, l.id).await?;
    if current.is_some() {
        state.dispatch(Target::Users(ids), "LOBBY_MEMBER_UPDATE", ev);
    } else {
        ids.retain(|i| *i != uid);
        state.dispatch(Target::Users(ids), "LOBBY_MEMBER_ADD", ev);
        state.dispatch_user(uid, "LOBBY_CREATE", lobby_json(state, l, true).await?);
    }
    Ok(member_json(uid, &metadata, flags, None))
}

/// Removes a member, telling everyone in the lobby and the removed user.
async fn drop_member(state: &State, l: &Lobby, uid: i64) -> ApiResult<()> {
    if let Some(v) = voice_state(state, l.id, uid).await? {
        leave_voice(state, &v).await?;
    }
    let gone: Option<(Option<Value>, i32)> = sqlx::query_as("DELETE FROM lobby_members WHERE lobby_id = $1 AND user_id = $2 RETURNING metadata, flags")
        .bind(l.id)
        .bind(uid)
        .fetch_optional(&state.db)
        .await?;
    if let Some((metadata, flags)) = gone {
        refresh_empty(state, l.id).await?;
        let mut ids = member_ids(state, l.id).await?;
        ids.push(uid);
        state.dispatch(Target::Users(ids), "LOBBY_MEMBER_REMOVE", member_event(l, member_json(uid, &metadata, flags, Some(false))));
        state.dispatch_user(uid, "LOBBY_DELETE", json!({"id": id_str(l.id), "reason": "removed"}));
    }
    Ok(())
}

async fn insert_lobby(state: &State, app: i64, secret: Option<&str>, body: &Value, meta_key: &str) -> ApiResult<Lobby> {
    let metadata = meta(body, meta_key)?;
    let idle = int("idle_timeout_seconds", &body["idle_timeout_seconds"], 5, 604_800)?.unwrap_or(300);
    let flags = int("flags", &body["flags"], 0, 1)?.unwrap_or(0);
    Ok(sqlx::query_as::<_, Lobby>(&format!(
        "INSERT INTO lobbies (id, application_id, secret, metadata, flags, idle_timeout_seconds, empty_since)
         VALUES ($1, $2, $3, $4, $5, $6, now()) RETURNING {COLS}"
    ))
    .bind(state.next_id())
    .bind(app)
    .bind(secret)
    .bind(metadata)
    .bind(flags as i32)
    .bind(idle as i32)
    .fetch_one(&state.db)
    .await?)
}

/// Lobbies an application (or a plain user's secret space) may open per minute.
async fn creation_limit(state: &State, app: i64) -> ApiResult<()> {
    state
        .ratelimit
        .check("lobby_create", &app.to_string(), 120, std::time::Duration::from_secs(60))
        .await
        .map(|_| ())
        .map_err(|retry_after| ApiError::RateLimited { retry_after, global: false })
}

async fn create(AxState(state): AxState<State>, caller: Caller, body: Option<Json<Value>>) -> ApiResult<Json<Value>> {
    caller.require_app()?;
    creation_limit(&state, caller.app).await?;
    let body = body.map(|b| b.0).unwrap_or(Value::Null);
    let members = if body["members"].is_null() { vec![] } else { member_list("members", &body["members"], 0, 25)? };
    let users = crate::db::users(&state.db, &members.iter().map(|m| m.id).collect::<Vec<_>>()).await?;
    if let Some((i, _)) = members.iter().enumerate().find(|(_, m)| !users.contains_key(&m.id)) {
        return Err(ApiError::field(&format!("members.{i}.id"), "USER_NOT_FOUND", "Unknown user"));
    }
    let l = insert_lobby(&state, caller.app, None, &body, "metadata").await?;
    for m in &members {
        sqlx::query("INSERT INTO lobby_members (lobby_id, user_id, metadata, flags) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING")
            .bind(l.id)
            .bind(m.id)
            .bind(&m.metadata)
            .bind(m.flags)
            .execute(&state.db)
            .await?;
    }
    refresh_empty(&state, l.id).await?;
    dispatch_members(&state, &l, "LOBBY_CREATE", lobby_json(&state, &l, true).await?).await?;
    Ok(Json(lobby_json(&state, &l, false).await?))
}

async fn join_or_create(AxState(state): AxState<State>, caller: Caller, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    let secret = body["secret"].as_str().ok_or_else(|| ApiError::field("secret", "BASE_TYPE_REQUIRED", "This field is required"))?;
    if secret.chars().count() > 250 {
        return Err(too_long("secret", 250));
    }
    let member_meta = meta(&body, "member_metadata")?;
    let app = caller.app;
    // Secrets stop letting new people in after 30 days.
    let existing = sqlx::query_as::<_, Lobby>(&format!(
        "SELECT {COLS} FROM lobbies WHERE application_id = $1 AND secret = $2 AND created_at > now() - interval '30 days' ORDER BY id DESC LIMIT 1"
    ))
    .bind(app)
    .bind(secret)
    .fetch_optional(&state.db)
    .await?;
    let l = match existing {
        Some(l) => l,
        None => {
            creation_limit(&state, app).await?;
            insert_lobby(&state, app, Some(secret), &body, "lobby_metadata").await?
        }
    };
    put_member(&state, &l, caller.me.id, member_meta, None).await?;
    Ok(Json(lobby_json(&state, &l, false).await?))
}

async fn get_lobby(AxState(state): AxState<State>, caller: Caller, Path(lobby_id): Path<String>) -> ApiResult<Json<Value>> {
    let c = load(&state, &lobby_id, &caller).await?;
    Ok(Json(lobby_json(&state, &c.lobby, false).await?))
}

async fn modify(AxState(state): AxState<State>, caller: Caller, Path(lobby_id): Path<String>, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    let c = load(&state, &lobby_id, &caller).await?;
    c.require_owner()?;
    let mut l = c.lobby;
    if body.get("metadata").is_some() {
        l.metadata = meta(&body, "metadata")?;
    }
    if let Some(f) = int("flags", &body["flags"], 0, 1)? {
        l.flags = f as i32;
    }
    let idle = int("idle_timeout_seconds", &body["idle_timeout_seconds"], 5, 604_800)?;
    let members = if body["members"].is_null() { None } else { Some(member_list("members", &body["members"], 0, 25)?) };
    sqlx::query("UPDATE lobbies SET metadata = $2, flags = $3, idle_timeout_seconds = COALESCE($4, idle_timeout_seconds) WHERE id = $1")
        .bind(l.id)
        .bind(&l.metadata)
        .bind(l.flags)
        .bind(idle.map(|i| i as i32))
        .execute(&state.db)
        .await?;
    if let Some(members) = members {
        for uid in member_ids(&state, l.id).await? {
            if !members.iter().any(|m| m.id == uid) {
                drop_member(&state, &l, uid).await?;
            }
        }
        for m in members {
            put_member(&state, &l, m.id, m.metadata, Some(m.flags)).await?;
        }
    }
    dispatch_members(&state, &l, "LOBBY_UPDATE", lobby_json(&state, &l, true).await?).await?;
    Ok(Json(lobby_json(&state, &l, false).await?))
}

async fn delete_lobby(AxState(state): AxState<State>, caller: Caller, Path(lobby_id): Path<String>) -> ApiResult<Response> {
    let c = load(&state, &lobby_id, &caller).await?;
    c.require_owner()?;
    for v in voice_states(&state, c.lobby.id).await? {
        leave_voice(&state, &v).await?;
    }
    let ids = member_ids(&state, c.lobby.id).await?;
    sqlx::query("DELETE FROM lobbies WHERE id = $1").bind(c.lobby.id).execute(&state.db).await?;
    state.dispatch(Target::Users(ids), "LOBBY_DELETE", json!({"id": id_str(c.lobby.id), "reason": "deleted"}));
    if let Some(cid) = c.lobby.linked_channel_id {
        channel_update(&state, cid).await?;
    }
    Ok(no_content())
}

/// Sends CHANNEL_UPDATE for a channel (with its `linked_lobby`) and returns the object.
async fn channel_update(state: &State, cid: i64) -> ApiResult<Value> {
    let ch = crate::db::channel(&state.db, cid).await?.ok_or_else(ApiError::unknown_channel)?;
    let linked = sqlx::query_as::<_, Lobby>(&format!("SELECT {COLS} FROM lobbies WHERE linked_channel_id = $1")).bind(cid).fetch_optional(&state.db).await?;
    let mut v = ch.json(true);
    v["linked_lobby"] = match linked {
        Some(l) => json!({
            "application_id": id_str(l.application_id),
            "lobby_id": id_str(l.id),
            "linked_by": l.linked_by.map(id_str),
            "linked_at": opt_ts(&l.linked_at),
            "require_application_authorization": l.flags & 1 != 0,
        }),
        None => Value::Null,
    };
    if let Some(guild_id) = ch.guild_id {
        state.dispatch(Target::Guild { guild_id, channel_id: Some(cid) }, "CHANNEL_UPDATE", v.clone());
    }
    Ok(v)
}

async fn set_link(state: &State, l: &mut Lobby, channel: Option<i64>, by: i64) -> ApiResult<()> {
    let old = l.linked_channel_id;
    let r = sqlx::query_as::<_, (Option<i64>, Option<i64>, Option<DateTime<Utc>>)>(
        "UPDATE lobbies SET linked_channel_id = $2, linked_by = CASE WHEN $2 IS NULL THEN NULL ELSE $3 END,
         linked_at = CASE WHEN $2 IS NULL THEN NULL ELSE now() END WHERE id = $1 RETURNING linked_channel_id, linked_by, linked_at",
    )
    .bind(l.id)
    .bind(channel)
    .bind(by)
    .fetch_one(&state.db)
    .await?;
    (l.linked_channel_id, l.linked_by, l.linked_at) = r;
    for cid in [old, channel].into_iter().flatten().collect::<std::collections::BTreeSet<_>>() {
        channel_update(state, cid).await?;
    }
    dispatch_members(state, l, "LOBBY_UPDATE", lobby_json(state, l, true).await?).await
}

async fn link_channel(AxState(state): AxState<State>, caller: Caller, Path(lobby_id): Path<String>, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    let mut c = load(&state, &lobby_id, &caller).await?;
    if !c.owner && c.member.is_none_or(|f| f & CAN_LINK_LOBBY == 0) {
        return Err(ApiError::missing_permissions());
    }
    let channel = if body["channel_id"].is_null() { None } else { Some(snowflake("channel_id", &body["channel_id"])?) };
    if let Some(cid) = channel {
        let a = channel_access(&state, &cid.to_string(), caller.me.id).await?;
        a.require(perm::MANAGE_CHANNELS)?;
        if a.ch.guild_id.is_none() {
            return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"));
        }
        let taken: Option<i64> = sqlx::query_scalar("SELECT id FROM lobbies WHERE linked_channel_id = $1 AND id <> $2")
            .bind(cid)
            .bind(c.lobby.id)
            .fetch_optional(&state.db)
            .await?;
        if taken.is_some() {
            return Err(ApiError::field("channel_id", "CHANNEL_ALREADY_LINKED", "This channel is already linked to a lobby."));
        }
    }
    set_link(&state, &mut c.lobby, channel, caller.me.id).await?;
    Ok(Json(lobby_json(&state, &c.lobby, false).await?))
}

async fn unlink_channel(AxState(state): AxState<State>, caller: Caller, Path(channel_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &channel_id, caller.me.id).await?;
    a.require(perm::MANAGE_CHANNELS)?;
    let linked = sqlx::query_as::<_, Lobby>(&format!("SELECT {COLS} FROM lobbies WHERE linked_channel_id = $1")).bind(a.ch.id).fetch_optional(&state.db).await?;
    let mut l = linked.ok_or_else(unknown_lobby)?;
    set_link(&state, &mut l, None, caller.me.id).await?;
    let mut v = a.ch.json(true);
    v["linked_lobby"] = Value::Null;
    Ok(Json(v))
}

async fn leave(AxState(state): AxState<State>, caller: Caller, Path(lobby_id): Path<String>) -> ApiResult<Response> {
    let c = load(&state, &lobby_id, &caller).await?;
    c.require_member()?;
    drop_member(&state, &c.lobby, caller.me.id).await?;
    Ok(no_content())
}

async fn lobby_invite(state: &State, caller: &Caller, lobby_id: &str, target: Option<&str>) -> ApiResult<Json<Value>> {
    let c = load(state, lobby_id, caller).await?;
    let uid = match target {
        None => {
            c.require_member()?;
            caller.me.id
        }
        Some(u) => {
            let uid = parse_id("user_id", u)?;
            if uid != caller.me.id {
                c.require_owner()?;
            }
            uid
        }
    };
    let in_lobby: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM lobby_members WHERE lobby_id = $1 AND user_id = $2)")
        .bind(c.lobby.id)
        .bind(uid)
        .fetch_one(&state.db)
        .await?;
    if !in_lobby {
        return Err(ApiError::unknown_member());
    }
    let cid = c.lobby.linked_channel_id.ok_or_else(ApiError::unknown_channel)?;
    let ch = crate::db::channel(&state.db, cid).await?.ok_or_else(ApiError::unknown_channel)?;
    // A single-use invite for the linked channel.
    let inv = loop {
        let code: String = {
            use rand::Rng;
            const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
            let mut rng = rand::thread_rng();
            (0..10).map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char).collect()
        };
        let r = sqlx::query_as::<_, InviteRow>(
            "INSERT INTO invites (code, guild_id, channel_id, inviter_id, max_age, max_uses, expires_at)
             VALUES ($1, $2, $3, $4, 86400, 1, now() + interval '1 day') ON CONFLICT (code) DO NOTHING RETURNING *",
        )
        .bind(code)
        .bind(ch.guild_id)
        .bind(cid)
        .bind(caller.me.id)
        .fetch_optional(&state.db)
        .await?;
        if let Some(r) = r {
            break r;
        }
    };
    if let Some(guild_id) = ch.guild_id {
        let mut ev = super::invites::invite_json(state, &inv, true, false).await?;
        ev["guild_id"] = id_str(guild_id);
        ev["channel_id"] = id_str(cid);
        state.dispatch(Target::Guild { guild_id, channel_id: Some(cid) }, "INVITE_CREATE", ev);
    }
    Ok(Json(json!({"code": inv.code})))
}

async fn invite_me(AxState(state): AxState<State>, caller: Caller, Path(lobby_id): Path<String>) -> ApiResult<Json<Value>> {
    lobby_invite(&state, &caller, &lobby_id, None).await
}

async fn invite_user(AxState(state): AxState<State>, caller: Caller, Path((lobby_id, user_id)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    lobby_invite(&state, &caller, &lobby_id, Some(&user_id)).await
}

async fn bulk_members(AxState(state): AxState<State>, caller: Caller, Path(lobby_id): Path<String>, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    let c = load(&state, &lobby_id, &caller).await?;
    c.require_owner()?;
    let mut out = vec![];
    for m in member_list("", &body, 1, 25)? {
        if m.remove {
            drop_member(&state, &c.lobby, m.id).await?;
        } else {
            out.push(put_member(&state, &c.lobby, m.id, m.metadata, Some(m.flags)).await?);
        }
    }
    Ok(Json(json!(out)))
}

async fn add_member(
    AxState(state): AxState<State>,
    caller: Caller,
    Path((lobby_id, user_id)): Path<(String, String)>,
    body: Option<Json<Value>>,
) -> ApiResult<Json<Value>> {
    let c = load(&state, &lobby_id, &caller).await?;
    c.require_owner()?;
    let uid = parse_id("user_id", &user_id)?;
    let body = body.map(|b| b.0).unwrap_or(Value::Null);
    let flags = int("flags", &body["flags"], 0, 1)?.unwrap_or(0) as i32;
    Ok(Json(put_member(&state, &c.lobby, uid, meta(&body, "metadata")?, Some(flags)).await?))
}

async fn remove_member(AxState(state): AxState<State>, caller: Caller, Path((lobby_id, user_id)): Path<(String, String)>) -> ApiResult<Response> {
    let c = load(&state, &lobby_id, &caller).await?;
    c.require_owner()?;
    drop_member(&state, &c.lobby, parse_id("user_id", &user_id)?).await?;
    Ok(no_content())
}

fn message_json(l: &Lobby, m: &Msg, author: Value) -> Value {
    let mut v = json!({
        "id": id_str(m.id),
        "type": 0,
        "content": m.content,
        "channel_id": id_str(l.linked_channel_id.unwrap_or(l.id)),
        "lobby_id": id_str(l.id),
        "channel_type": LOBBY_CHANNEL_TYPE,
        "author": author,
        "timestamp": ts(&crate::snowflake::to_datetime(m.id)),
        "edited_timestamp": opt_ts(&m.edited_at),
        "tts": false,
        "mention_everyone": false,
        "mentions": [],
        "mention_roles": [],
        "attachments": [],
        "embeds": [],
        "components": [],
        "pinned": false,
        "flags": 0,
    });
    if let Some(md) = &m.metadata {
        v["metadata"] = md.clone();
    }
    if let Some(md) = &m.moderation_metadata {
        v["moderation_metadata"] = md.clone();
    }
    v
}

async fn author_json(state: &State, id: i64) -> ApiResult<Value> {
    Ok(crate::db::user(&state.db, id).await?.map(|u| u.public_json()).unwrap_or(Value::Null))
}

#[derive(Deserialize)]
struct ListQuery {
    limit: Option<i64>,
}

async fn list_messages(AxState(state): AxState<State>, caller: Caller, Path(lobby_id): Path<String>, Query(q): Query<ListQuery>) -> ApiResult<Json<Value>> {
    let c = load(&state, &lobby_id, &caller).await?;
    let limit = int("limit", &json!(q.limit), 1, 200)?.unwrap_or(50);
    let rows = sqlx::query_as::<_, Msg>(&format!("SELECT {MSG_COLS} FROM lobby_messages WHERE lobby_id = $1 ORDER BY id DESC LIMIT $2"))
        .bind(c.lobby.id)
        .bind(limit)
        .fetch_all(&state.db)
        .await?;
    let users = crate::db::users(&state.db, &rows.iter().map(|m| m.author_id).collect::<Vec<_>>()).await?;
    let out: Vec<Value> = rows
        .iter()
        .map(|m| message_json(&c.lobby, m, users.get(&m.author_id).map(|u| u.public_json()).unwrap_or(Value::Null)))
        .collect();
    Ok(Json(json!(out)))
}

async fn create_message(AxState(state): AxState<State>, caller: Caller, Path(lobby_id): Path<String>, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    let c = load(&state, &lobby_id, &caller).await?;
    let content = body["content"].as_str().unwrap_or("");
    if content.trim().is_empty() {
        return Err(ApiError::cannot_send_empty());
    }
    if content.chars().count() > 2000 {
        return Err(too_long("content", 2000));
    }
    let metadata = meta(&body, "metadata")?;
    let m = sqlx::query_as::<_, Msg>(&format!(
        "INSERT INTO lobby_messages (id, lobby_id, author_id, content, metadata) VALUES ($1, $2, $3, $4, $5) RETURNING {MSG_COLS}"
    ))
    .bind(state.next_id())
    .bind(c.lobby.id)
    .bind(caller.me.id)
    .bind(content)
    .bind(metadata)
    .fetch_one(&state.db)
    .await?;
    let v = message_json(&c.lobby, &m, caller.me.public_json());
    dispatch_members(&state, &c.lobby, "LOBBY_MESSAGE_CREATE", v.clone()).await?;
    Ok(Json(v))
}

async fn moderation_metadata(
    AxState(state): AxState<State>,
    caller: Caller,
    Path((lobby_id, message_id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> ApiResult<Response> {
    let c = load(&state, &lobby_id, &caller).await?;
    c.require_owner()?;
    let md = metadata("metadata", &body, 5, 2000)?;
    let m = sqlx::query_as::<_, Msg>(&format!(
        "UPDATE lobby_messages SET moderation_metadata = $3 WHERE id = $1 AND lobby_id = $2 RETURNING {MSG_COLS}"
    ))
    .bind(parse_id("message_id", &message_id)?)
    .bind(c.lobby.id)
    .bind(md)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(ApiError::unknown_message)?;
    let v = message_json(&c.lobby, &m, author_json(&state, m.author_id).await?);
    dispatch_members(&state, &c.lobby, "LOBBY_MESSAGE_UPDATE", v).await?;
    Ok(no_content())
}

/// Deletes a lobby message: its author, or the application that owns the lobby.
async fn delete_message(AxState(state): AxState<State>, caller: Caller, Path((lobby_id, message_id)): Path<(String, String)>) -> ApiResult<Response> {
    let c = load(&state, &lobby_id, &caller).await?;
    let mid = parse_id("message_id", &message_id)?;
    let author: i64 = sqlx::query_scalar("SELECT author_id FROM lobby_messages WHERE id = $1 AND lobby_id = $2")
        .bind(mid)
        .bind(c.lobby.id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(ApiError::unknown_message)?;
    if author != caller.me.id && !c.owner {
        return Err(ApiError::missing_permissions());
    }
    let gone = sqlx::query("DELETE FROM lobby_messages WHERE id = $1 AND lobby_id = $2").bind(mid).bind(c.lobby.id).execute(&state.db).await?;
    if gone.rows_affected() > 0 {
        dispatch_members(&state, &c.lobby, "LOBBY_MESSAGE_DELETE", json!({"id": id_str(mid), "lobby_id": id_str(c.lobby.id)})).await?;
    }
    Ok(no_content())
}

// ---- voice calls ----------------------------------------------------------------
//
// Gateway opcode 17 lists the lobbies whose call this session wants to be in; it
// joins those (or updates self mute/deafen/video) and leaves this session's other
// lobby calls. Media goes through the same voice servers as DM calls, with the
// lobby id standing in for the guild and the channel.

/// Lobbies one opcode 17 may name.
const MAX_VOICE_LOBBIES: usize = 25;

#[derive(sqlx::FromRow)]
struct LobbyVoice {
    lobby_id: i64,
    user_id: i64,
    session_id: String,
    self_mute: bool,
    self_deaf: bool,
    self_video: bool,
    joined_at: DateTime<Utc>,
}

const LV_COLS: &str = "lobby_id, user_id, session_id, self_mute, self_deaf, self_video, joined_at";

impl LobbyVoice {
    /// A lobby voice state; `channel_id` is null once the user has left the call.
    fn json(&self, connected: bool) -> Value {
        json!({
            "lobby_id": id_str(self.lobby_id),
            "channel_id": if connected { id_str(self.lobby_id) } else { Value::Null },
            "user_id": id_str(self.user_id),
            "session_id": self.session_id,
            "connected_at": self.joined_at.timestamp(),
            "deaf": false,
            "mute": false,
            "self_deaf": self.self_deaf,
            "self_mute": self.self_mute,
            "self_video": self.self_video,
            "self_stream": false,
            "suppress": false,
            "request_to_speak_timestamp": null,
        })
    }
}

async fn voice_states(state: &State, lobby_id: i64) -> ApiResult<Vec<LobbyVoice>> {
    Ok(sqlx::query_as(&format!("SELECT {LV_COLS} FROM lobby_voice_states WHERE lobby_id = $1 ORDER BY joined_at")).bind(lobby_id).fetch_all(&state.db).await?)
}

async fn voice_state(state: &State, lobby_id: i64, user_id: i64) -> ApiResult<Option<LobbyVoice>> {
    Ok(sqlx::query_as(&format!("SELECT {LV_COLS} FROM lobby_voice_states WHERE lobby_id = $1 AND user_id = $2"))
        .bind(lobby_id)
        .bind(user_id)
        .fetch_optional(&state.db)
        .await?)
}

async fn in_call(state: &State, lobby_id: i64, user_id: i64) -> ApiResult<bool> {
    Ok(voice_state(state, lobby_id, user_id).await?.is_some())
}

fn flag(d: &Value, k: &str) -> bool {
    d.get(k).and_then(|v| v.as_bool()).unwrap_or(false)
}

fn id_of(v: &Value) -> Option<i64> {
    match v {
        Value::String(s) => s.parse().ok(),
        Value::Number(n) => n.as_i64(),
        _ => None,
    }
}

/// Hands the user a voice server for the lobby's call.
fn voice_server_update(state: &State, lobby_id: i64, user_id: i64, session_id: &str) {
    let token = super::voice::sign_token(&state.cfg.security.token_secret, lobby_id, lobby_id, user_id, session_id, state.cfg.voice.token_ttl_secs);
    state.dispatch_user(
        user_id,
        "LOBBY_VOICE_SERVER_UPDATE",
        json!({"token": token, "lobby_id": id_str(lobby_id), "endpoint": super::voice::endpoint_for(state, lobby_id)}),
    );
}

/// Gateway opcode 17 (Update Lobby Voice States). Refusals are silent, as with opcode 4.
pub async fn gateway_voice_states(state: &State, user_id: i64, session_id: &str, d: &Value) -> ApiResult<()> {
    let Some(list) = d.as_array() else { return Ok(()) };
    let wanted: Vec<(i64, &Value)> = list.iter().take(MAX_VOICE_LOBBIES).filter_map(|e| Some((e.get("lobby_id").and_then(id_of)?, e))).collect();
    let mine: Vec<LobbyVoice> = sqlx::query_as(&format!("SELECT {LV_COLS} FROM lobby_voice_states WHERE user_id = $1 AND session_id = $2"))
        .bind(user_id)
        .bind(session_id)
        .fetch_all(&state.db)
        .await?;
    for v in mine.iter().filter(|v| !wanted.iter().any(|(id, _)| *id == v.lobby_id)) {
        leave_voice(state, v).await?;
    }
    for (lobby_id, e) in wanted {
        join_voice(state, user_id, session_id, lobby_id, e).await?;
    }
    Ok(())
}

/// Joins a lobby's call, or updates the user's voice state in it.
async fn join_voice(state: &State, user_id: i64, session_id: &str, lobby_id: i64, d: &Value) -> ApiResult<()> {
    let member: Option<(Option<Value>, i32)> = sqlx::query_as("SELECT metadata, flags FROM lobby_members WHERE lobby_id = $1 AND user_id = $2")
        .bind(lobby_id)
        .bind(user_id)
        .fetch_optional(&state.db)
        .await?;
    let Some((metadata, flags)) = member else { return Ok(()) };
    let old = voice_state(state, lobby_id, user_id).await?;
    let v: LobbyVoice = sqlx::query_as(&format!(
        "INSERT INTO lobby_voice_states (lobby_id, user_id, session_id, self_mute, self_deaf, self_video) VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (lobby_id, user_id) DO UPDATE SET session_id = $3, self_mute = $4, self_deaf = $5, self_video = $6,
             joined_at = CASE WHEN lobby_voice_states.session_id = $3 THEN lobby_voice_states.joined_at ELSE now() END
         RETURNING {LV_COLS}"
    ))
    .bind(lobby_id)
    .bind(user_id)
    .bind(session_id)
    .bind(flag(d, "self_mute"))
    .bind(flag(d, "self_deaf"))
    .bind(flag(d, "self_video"))
    .fetch_one(&state.db)
    .await?;
    let ids = member_ids(state, lobby_id).await?;
    state.dispatch(Target::Users(ids.clone()), "LOBBY_VOICE_STATE_UPDATE", v.json(true));
    if old.is_none() {
        state.dispatch(
            Target::Users(ids),
            "LOBBY_MEMBER_CONNECT",
            json!({"member": member_json(user_id, &metadata, flags, Some(true)), "lobby_id": id_str(lobby_id)}),
        );
    }
    if old.as_ref().map(|o| o.session_id.as_str()) != Some(session_id) {
        voice_server_update(state, lobby_id, user_id, session_id);
    }
    Ok(())
}

/// Leaves a lobby's call: everyone in the lobby (and the user) hears of it, and
/// the voice server drops the connection.
async fn leave_voice(state: &State, v: &LobbyVoice) -> ApiResult<()> {
    let gone = sqlx::query("DELETE FROM lobby_voice_states WHERE lobby_id = $1 AND user_id = $2 AND session_id = $3")
        .bind(v.lobby_id)
        .bind(v.user_id)
        .bind(&v.session_id)
        .execute(&state.db)
        .await?;
    if gone.rows_affected() == 0 {
        return Ok(());
    }
    let mut ids = member_ids(state, v.lobby_id).await?;
    if !ids.contains(&v.user_id) {
        ids.push(v.user_id);
    }
    state.dispatch(Target::Users(ids.clone()), "LOBBY_VOICE_STATE_UPDATE", v.json(false));
    let member: Option<(Option<Value>, i32)> = sqlx::query_as("SELECT metadata, flags FROM lobby_members WHERE lobby_id = $1 AND user_id = $2")
        .bind(v.lobby_id)
        .bind(v.user_id)
        .fetch_optional(&state.db)
        .await?;
    if let Some((metadata, flags)) = member {
        state.dispatch(
            Target::Users(ids),
            "LOBBY_MEMBER_DISCONNECT",
            json!({"member": member_json(v.user_id, &metadata, flags, Some(false)), "lobby_id": id_str(v.lobby_id)}),
        );
    }
    Ok(())
}

/// Gateway opcode 42 (Lobby Voice Server Ping): hands out the voice server again.
pub async fn gateway_ping_voice(state: &State, user_id: i64, session_id: &str, d: &Value) -> ApiResult<()> {
    let Some(lobby_id) = d.get("lobby_id").and_then(id_of) else { return Ok(()) };
    if voice_state(state, lobby_id, user_id).await?.is_some_and(|v| v.session_id == session_id) {
        voice_server_update(state, lobby_id, user_id, session_id);
    }
    Ok(())
}

/// A gateway session ended for good: it leaves its lobby calls.
pub async fn drop_voice_session(state: &State, session_id: &str) -> ApiResult<()> {
    let rows: Vec<LobbyVoice> = sqlx::query_as(&format!("SELECT {LV_COLS} FROM lobby_voice_states WHERE session_id = $1")).bind(session_id).fetch_all(&state.db).await?;
    for v in &rows {
        leave_voice(state, v).await?;
    }
    Ok(())
}
