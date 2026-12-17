//! Threads and forum posts.
//!
//! A thread is a channel of type 10, 11 or 12 whose `parent_id` is the channel it
//! lives in. Visibility and posting rules are in `db::channel_perms`.

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};

use super::audit::AuditReason;
use super::channels::{channel_access, Access};
use super::{no_content, parse_id, Auth};
use crate::bus::Target;
use crate::error::{ApiError, ApiResult};
use crate::models::{channel_type as ct, ts, ChannelRow, CHANNEL_COLUMNS};
use crate::permissions as perm;
use crate::state::State;
use crate::store::NewMessage;

/// Message flag set on a message that has a thread.
pub const HAS_THREAD: i32 = 1 << 5;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/channels/{channel_id}/messages/{message_id}/threads", post(from_message))
        .route("/channels/{channel_id}/threads", post(create))
        .route("/channels/{channel_id}/thread-members", get(list_members))
        .route("/channels/{channel_id}/thread-members/{user_id}", put(add_member).post(add_member).delete(remove_member).get(get_member))
        .route("/guilds/{guild_id}/threads/active", get(active))
        .route("/channels/{channel_id}/threads/active", get(active_in_channel))
        .route("/channels/{channel_id}/threads/archived/public", get(archived_public))
        .route("/channels/{channel_id}/threads/archived/private", get(archived_private))
        .route("/channels/{channel_id}/users/@me/threads/archived/private", get(archived_joined))
        .route("/channels/{channel_id}/threads/search", get(search))
}

fn archived_err() -> ApiError {
    ApiError::coded(StatusCode::BAD_REQUEST, 50083, "Thread is archived")
}

pub fn thread_member_json(thread_id: i64, user_id: i64, joined: DateTime<Utc>, flags: i32) -> Value {
    json!({"id": thread_id.to_string(), "user_id": user_id.to_string(), "join_timestamp": ts(&joined), "flags": flags, "muted": false, "mute_config": null})
}

fn target(t: &ChannelRow) -> Target {
    Target::Guild { guild_id: t.guild_id.unwrap_or(0), channel_id: Some(t.id) }
}

fn with_guild(t: &ChannelRow) -> Value {
    t.json(true)
}

async fn reload(state: &State, id: i64) -> ApiResult<ChannelRow> {
    crate::db::channel(&state.db, id).await?.ok_or_else(ApiError::unknown_channel)
}

/// Thread object plus `member` for `viewer` when they are in it.
pub async fn thread_json_for(state: &State, t: &ChannelRow, viewer: i64) -> ApiResult<Value> {
    let mut v = with_guild(t);
    if let Some((j, f)) = crate::db::thread_member(&state.db, t.id, viewer).await? {
        v["member"] = thread_member_json(t.id, viewer, j, f);
    }
    Ok(v)
}

/// Adds a user to a thread. Returns false when they were already in it.
async fn join(state: &State, t: &ChannelRow, user_id: i64) -> ApiResult<bool> {
    let added = sqlx::query("INSERT INTO thread_members (thread_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(t.id)
        .bind(user_id)
        .execute(&state.db)
        .await?
        .rows_affected()
        > 0;
    if !added {
        return Ok(false);
    }
    let count: i32 = sqlx::query_scalar("UPDATE channels SET member_count = member_count + 1 WHERE id = $1 RETURNING member_count").bind(t.id).fetch_one(&state.db).await?;
    let (joined, flags) = crate::db::thread_member(&state.db, t.id, user_id).await?.unwrap_or((Utc::now(), 0));
    let gid = t.guild_id.unwrap_or(0);
    let mut added_member = thread_member_json(t.id, user_id, joined, flags);
    if let (Some(m), Some(u)) = (crate::db::member(&state.db, gid, user_id).await?, crate::db::user(&state.db, user_id).await?) {
        added_member["member"] = m.json(Some(&u));
    }
    let ev = json!({"id": t.id.to_string(), "guild_id": gid.to_string(), "member_count": count, "added_members": [added_member]});
    state.dispatch(target(t), "THREAD_MEMBERS_UPDATE", ev);
    // The user's own sessions learn about the thread (private ones were invisible until now).
    let t = reload(state, t.id).await?;
    let mut tv = thread_json_for(state, &t, user_id).await?;
    if t.kind == ct::PRIVATE_THREAD {
        tv["newly_created"] = json!(false);
        state.dispatch_user(user_id, "THREAD_CREATE", tv);
    } else {
        state.dispatch_user(user_id, "THREAD_MEMBER_UPDATE", json!({"id": t.id.to_string(), "user_id": user_id.to_string(), "join_timestamp": ts(&joined), "flags": flags, "guild_id": gid.to_string()}));
    }
    Ok(true)
}

async fn leave(state: &State, t: &ChannelRow, user_id: i64) -> ApiResult<()> {
    let removed = sqlx::query("DELETE FROM thread_members WHERE thread_id = $1 AND user_id = $2").bind(t.id).bind(user_id).execute(&state.db).await?.rows_affected() > 0;
    if !removed {
        return Ok(());
    }
    let count: i32 = sqlx::query_scalar("UPDATE channels SET member_count = greatest(member_count - 1, 0) WHERE id = $1 RETURNING member_count").bind(t.id).fetch_one(&state.db).await?;
    let gid = t.guild_id.unwrap_or(0);
    let ev = json!({"id": t.id.to_string(), "guild_id": gid.to_string(), "member_count": count, "removed_member_ids": [user_id.to_string()]});
    state.dispatch(target(t), "THREAD_MEMBERS_UPDATE", ev.clone());
    // They may no longer be able to see it, so tell them directly.
    state.dispatch_user(user_id, "THREAD_MEMBERS_UPDATE", ev);
    if t.kind == ct::PRIVATE_THREAD {
        state.dispatch_user(user_id, "THREAD_DELETE", json!({"id": t.id.to_string(), "guild_id": gid.to_string(), "parent_id": t.parent_id.map(|p| p.to_string()), "type": t.kind}));
    }
    Ok(())
}

#[derive(Deserialize, Default)]
struct ThreadBody {
    name: String,
    auto_archive_duration: Option<i32>,
    rate_limit_per_user: Option<i32>,
    #[serde(rename = "type")]
    kind: Option<i16>,
    invitable: Option<bool>,
    applied_tags: Option<Vec<String>>,
    /// Forum posts: the first message.
    message: Option<Value>,
}

fn clean_name(name: &str) -> ApiResult<String> {
    let n = name.trim();
    let len = n.chars().count();
    if !(1..=100).contains(&len) {
        return Err(ApiError::field("name", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 100 in length."));
    }
    Ok(n.to_string())
}

fn archive_duration(v: Option<i32>, parent: &ChannelRow) -> ApiResult<i32> {
    let d = v.or(parent.default_auto_archive_duration).unwrap_or(4320);
    if ![60, 1440, 4320, 10080].contains(&d) {
        return Err(ApiError::field("auto_archive_duration", "BASE_TYPE_CHOICES", "Value must be one of {60, 1440, 4320, 10080}."));
    }
    Ok(d)
}

#[allow(clippy::too_many_arguments)]
async fn insert_thread(
    state: &State,
    id: i64,
    parent: &ChannelRow,
    kind: i16,
    owner: i64,
    name: &str,
    duration: i32,
    rate_limit: i32,
    invitable: Option<bool>,
    tags: &[i64],
) -> ApiResult<ChannelRow> {
    let gid = parent.guild_id.ok_or_else(ApiError::unknown_channel)?;
    let row: ChannelRow = sqlx::query_as(&format!(
        "INSERT INTO channels (id, type, guild_id, name, parent_id, owner_id, auto_archive_duration, rate_limit_per_user, invitable, applied_tags)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING {CHANNEL_COLUMNS}"
    ))
    .bind(id)
    .bind(kind)
    .bind(gid)
    .bind(name)
    .bind(parent.id)
    .bind(owner)
    .bind(duration)
    .bind(rate_limit.clamp(0, 21600))
    .bind(invitable)
    .bind(tags)
    .fetch_one(&state.db)
    .await?;
    Ok(row)
}

/// Sends THREAD_CREATE to everyone who can see the thread, then joins the owner.
async fn announce(state: &State, t: &ChannelRow, owner: i64) -> ApiResult<Value> {
    let mut v = with_guild(t);
    v["newly_created"] = json!(true);
    state.dispatch(target(t), "THREAD_CREATE", v);
    join(state, t, owner).await?;
    let t = reload(state, t.id).await?;
    thread_json_for(state, &t, owner).await
}

/// A webhook starting a forum post (`thread_name` on execute): the thread is
/// created here and its first message, sharing the thread's id, by the caller.
pub(crate) async fn webhook_post(state: &State, forum: &ChannelRow, hook_id: i64, name: &str, applied_tags: Option<&[String]>) -> ApiResult<ChannelRow> {
    let name = clean_name(name).map_err(|_| ApiError::field("thread_name", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 100 in length."))?;
    let duration = archive_duration(None, forum)?;
    let available = forum.available_tags.0.as_array().cloned().unwrap_or_default();
    let mut tags = vec![];
    for raw in applied_tags.unwrap_or_default().iter().take(5) {
        let id = parse_id("applied_tags", raw)?;
        if !available.iter().any(|t| t["id"].as_str() == Some(raw.as_str())) {
            return Err(ApiError::field("applied_tags", "TAG_INVALID", "Unknown tag"));
        }
        tags.push(id);
    }
    if forum.flags & (1 << 4) != 0 && tags.is_empty() {
        // REQUIRE_TAG
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 40067, "A tag is required to create a forum post in this channel"));
    }
    let t = insert_thread(state, state.next_id(), forum, ct::PUBLIC_THREAD, hook_id, &name, duration, forum.default_thread_rate_limit_per_user, None, &tags).await?;
    sqlx::query("UPDATE channels SET last_message_id = $2 WHERE id = $1").bind(forum.id).bind(t.id).execute(&state.db).await?;
    let mut v = with_guild(&t);
    v["newly_created"] = json!(true);
    state.dispatch(target(&t), "THREAD_CREATE", v);
    Ok(t)
}

#[derive(Deserialize)]
struct FromMessageBody {
    name: String,
    auto_archive_duration: Option<i32>,
    rate_limit_per_user: Option<i32>,
}

async fn from_message(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    AuditReason(_reason): AuditReason,
    Path((channel_id, message_id)): Path<(String, String)>,
    Json(b): Json<FromMessageBody>,
) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    let kind = match a.ch.kind {
        ct::GUILD_TEXT => ct::PUBLIC_THREAD,
        ct::GUILD_NEWS => ct::ANNOUNCEMENT_THREAD,
        _ => return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type")),
    };
    a.require(perm::CREATE_PUBLIC_THREADS)?;
    a.require(perm::READ_MESSAGE_HISTORY)?;
    let mid = parse_id("message_id", &message_id)?;
    let m = state.messages.get(a.ch.id, mid).await?.ok_or_else(ApiError::unknown_message)?;
    if m.flags & HAS_THREAD != 0 || crate::db::channel(&state.db, mid).await?.is_some() {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 160004, "A thread has already been created for this message"));
    }
    let name = clean_name(&b.name)?;
    let duration = archive_duration(b.auto_archive_duration, &a.ch)?;
    let t = insert_thread(&state, mid, &a.ch, kind, me.id, &name, duration, b.rate_limit_per_user.unwrap_or(0), None, &[]).await?;
    // The thread opens with a reference to the message it came from.
    let gid = a.ch.guild_id.unwrap();
    state
        .messages
        .insert(NewMessage {
            id: state.next_id(),
            channel_id: t.id,
            guild_id: Some(gid),
            author_id: m.author_id,
            content: String::new(),
            tts: false,
            mention_everyone: false,
            mentions: vec![],
            mention_roles: vec![],
            kind: 21,
            flags: 0,
            nonce: None,
            embeds: json!([]),
            attachments: json!([]),
            sticker_items: json!([]),
            message_reference: Some(json!({"type": 0, "channel_id": a.ch.id.to_string(), "message_id": mid.to_string(), "guild_id": gid.to_string()})),
            webhook_id: None,
            author_override: None,
            extra: None,
        })
        .await?;
    sqlx::query("UPDATE messages SET flags = flags | $2 WHERE id = $1").bind(mid).bind(HAS_THREAD).execute(&state.db).await?;
    let v = announce(&state, &t, me.id).await?;
    // The parent message now shows its thread.
    if let Some(m) = state.messages.get(a.ch.id, mid).await? {
        let mut mv = crate::views::messages_json(&state, std::slice::from_ref(&m)).await?.remove(0);
        mv["guild_id"] = json!(gid.to_string());
        state.dispatch(a.target(), "MESSAGE_UPDATE", mv);
    }
    Ok(Json(v))
}

async fn create(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    AuditReason(_reason): AuditReason,
    Path(channel_id): Path<String>,
    body: super::uploads::MessageBody<ThreadBody>,
) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    let gid = a.ch.guild_id.ok_or_else(|| ApiError::coded(StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"))?;
    let b = body.payload;
    let name = clean_name(&b.name)?;
    let duration = archive_duration(b.auto_archive_duration, &a.ch)?;
    if ct::is_forum(a.ch.kind) {
        return forum_post(&state, &me, &a, gid, b, name, duration, body.files).await;
    }
    let kind = match (a.ch.kind, b.kind.unwrap_or(ct::PRIVATE_THREAD)) {
        (ct::GUILD_TEXT, k @ (ct::PUBLIC_THREAD | ct::PRIVATE_THREAD)) => k,
        (ct::GUILD_NEWS, ct::ANNOUNCEMENT_THREAD | ct::PUBLIC_THREAD) => ct::ANNOUNCEMENT_THREAD,
        _ => return Err(ApiError::field("type", "BASE_TYPE_CHOICES", "Invalid thread type for this channel.")),
    };
    a.require(if kind == ct::PRIVATE_THREAD { perm::CREATE_PRIVATE_THREADS } else { perm::CREATE_PUBLIC_THREADS })?;
    let id = state.next_id();
    let invitable = (kind == ct::PRIVATE_THREAD).then(|| b.invitable.unwrap_or(true));
    let t = insert_thread(&state, id, &a.ch, kind, me.id, &name, duration, b.rate_limit_per_user.unwrap_or(0), invitable, &[]).await?;
    let v = announce(&state, &t, me.id).await?;
    if kind != ct::PRIVATE_THREAD {
        // "<user> started a thread" in the parent channel.
        let row = state
            .messages
            .insert(NewMessage {
                id: state.next_id(),
                channel_id: a.ch.id,
                guild_id: Some(gid),
                author_id: me.id,
                content: name.clone(),
                tts: false,
                mention_everyone: false,
                mentions: vec![],
                mention_roles: vec![],
                kind: 18,
                flags: 0,
                nonce: None,
                embeds: json!([]),
                attachments: json!([]),
                sticker_items: json!([]),
                message_reference: Some(json!({"type": 0, "channel_id": t.id.to_string(), "guild_id": gid.to_string()})),
                webhook_id: None,
                author_override: None,
                extra: None,
            })
            .await?;
        let mut mv = crate::views::messages_json(&state, std::slice::from_ref(&row)).await?.remove(0);
        mv["guild_id"] = json!(gid.to_string());
        state.dispatch(a.target(), "MESSAGE_CREATE", mv);
    }
    Ok(Json(v))
}

#[allow(clippy::too_many_arguments)]
async fn forum_post(
    state: &State,
    me: &crate::models::UserRow,
    a: &Access,
    gid: i64,
    b: ThreadBody,
    name: String,
    duration: i32,
    files: Vec<super::uploads::InlineFile>,
) -> ApiResult<Json<Value>> {
    a.require(perm::SEND_MESSAGES)?;
    let msg = b.message.clone().ok_or_else(|| ApiError::field("message", "BASE_TYPE_REQUIRED", "This field is required"))?;
    let content = msg.get("content").and_then(|c| c.as_str()).unwrap_or("").to_string();
    let embeds: Vec<Value> = msg.get("embeds").and_then(|e| e.as_array()).cloned().unwrap_or_default().into_iter().take(10).collect();
    let refs: Option<Vec<super::uploads::AttachmentRef>> = msg.get("attachments").and_then(|v| serde_json::from_value(v.clone()).ok());
    if !files.is_empty() || refs.as_ref().is_some_and(|r| !r.is_empty()) {
        a.require(perm::ATTACH_FILES)?;
    }
    if content.trim().is_empty() && embeds.is_empty() && files.is_empty() && refs.as_ref().is_none_or(|r| r.is_empty()) {
        return Err(ApiError::cannot_send_empty());
    }
    if content.chars().count() > state.cfg.limits.message_length {
        return Err(ApiError::field("message.content", "BASE_TYPE_MAX_LENGTH", format!("Must be {} or fewer in length.", state.cfg.limits.message_length)));
    }
    // Tags must exist on the forum; moderated ones need MANAGE_THREADS.
    let available = a.ch.available_tags.0.as_array().cloned().unwrap_or_default();
    let mut tags = vec![];
    for raw in b.applied_tags.unwrap_or_default().iter().take(5) {
        let id = parse_id("applied_tags", raw)?;
        let tag = available.iter().find(|t| t["id"].as_str() == Some(raw.as_str())).ok_or_else(|| ApiError::field("applied_tags", "TAG_INVALID", "Unknown tag"))?;
        if tag["moderated"].as_bool() == Some(true) && !a.has(perm::MANAGE_THREADS) {
            return Err(ApiError::missing_permissions());
        }
        tags.push(id);
    }
    let id = state.next_id();
    let t = insert_thread(state, id, &a.ch, ct::PUBLIC_THREAD, me.id, &name, duration, b.rate_limit_per_user.unwrap_or(a.ch.default_thread_rate_limit_per_user), None, &tags).await?;
    let attachments = super::uploads::build_attachments(state, me.id, t.id, refs, files).await?;
    let parsed = super::messages::parse_mentions(&content);
    let known = crate::db::members_by_ids(&state.db, gid, &parsed.users).await?;
    let mentions: Vec<i64> = parsed.users.iter().copied().filter(|u| known.iter().any(|m| m.user_id == *u)).collect();
    // The starter message shares the thread's id, like Discord's forum posts.
    let first = state
        .messages
        .insert(NewMessage {
            id: t.id,
            channel_id: t.id,
            guild_id: Some(gid),
            author_id: me.id,
            content,
            tts: false,
            mention_everyone: false,
            mentions,
            mention_roles: vec![],
            kind: 0,
            flags: 0,
            nonce: None,
            embeds: Value::Array(embeds),
            attachments: Value::Array(attachments),
            sticker_items: json!([]),
            message_reference: None,
            webhook_id: None,
            author_override: None,
            extra: None,
        })
        .await?;
    sqlx::query("UPDATE channels SET last_message_id = $2 WHERE id = $1").bind(a.ch.id).bind(t.id).execute(&state.db).await?;
    let mut v = announce(state, &t, me.id).await?;
    let mut mv = crate::views::messages_json(state, std::slice::from_ref(&first)).await?.remove(0);
    mv["guild_id"] = json!(gid.to_string());
    state.dispatch(target(&t), "MESSAGE_CREATE", mv.clone());
    crate::unfurl::spawn(state, target(&t), Some(gid), t.id, first.id, first.content.clone(), first.flags as i64);
    v["message"] = mv;
    Ok(Json(v))
}

/// Called after a message is posted in a thread: counts it, reopens an archived
/// thread, and adds the author as a member.
pub async fn on_message(state: &State, t: &ChannelRow, author: i64) -> ApiResult<()> {
    count_message(state, t).await?;
    join(state, t, author).await?;
    Ok(())
}

/// Counts a new message in a thread and unarchives it. Webhooks use this alone: they never join.
pub async fn count_message(state: &State, t: &ChannelRow) -> ApiResult<()> {
    sqlx::query("UPDATE channels SET message_count = message_count + 1, total_message_sent = total_message_sent + 1, archived = FALSE WHERE id = $1")
        .bind(t.id)
        .execute(&state.db)
        .await?;
    if t.archived {
        let t = reload(state, t.id).await?;
        state.dispatch(target(&t), "THREAD_UPDATE", with_guild(&t));
    }
    Ok(())
}

pub async fn on_message_deleted(state: &State, thread_id: i64, count: i64) -> ApiResult<()> {
    sqlx::query("UPDATE channels SET message_count = greatest(message_count - $2, 0) WHERE id = $1 AND type IN (10, 11, 12)").bind(thread_id).bind(count as i32).execute(&state.db).await?;
    Ok(())
}

#[derive(Deserialize, Default)]
pub struct ThreadPatch {
    pub name: Option<String>,
    pub archived: Option<bool>,
    pub locked: Option<bool>,
    pub auto_archive_duration: Option<i32>,
    pub invitable: Option<bool>,
    pub rate_limit_per_user: Option<i32>,
    pub flags: Option<i32>,
    pub applied_tags: Option<Vec<String>>,
}

/// PATCH /channels/{thread}. The owner may rename, (un)archive and retag their
/// thread; everything else needs MANAGE_THREADS.
pub async fn patch(state: &State, me: i64, a: &Access, b: ThreadPatch, reason: Option<&str>) -> ApiResult<Json<Value>> {
    let t = &a.ch;
    let manage = a.has(perm::MANAGE_THREADS);
    let owner = t.owner_id == Some(me);
    let gid = t.guild_id.unwrap_or(0);
    if !manage {
        let owner_only = b.locked.is_none() && b.rate_limit_per_user.is_none() && b.flags.is_none();
        if !(owner && owner_only) {
            return Err(ApiError::missing_permissions());
        }
        if t.locked && b.archived == Some(false) {
            return Err(ApiError::missing_permissions());
        }
    }
    // An archived thread can only be unarchived (other fields may change alongside).
    if t.archived && b.archived != Some(false) && b.archived.is_some() {
        return Err(archived_err());
    }
    let mut tx = state.db.begin().await?;
    if let Some(n) = &b.name {
        sqlx::query("UPDATE channels SET name = $2 WHERE id = $1").bind(t.id).bind(clean_name(n)?).execute(&mut *tx).await?;
    }
    if let Some(d) = b.auto_archive_duration {
        let parent = crate::db::channel(&state.db, t.parent_id.unwrap_or(0)).await?.ok_or_else(ApiError::unknown_channel)?;
        sqlx::query("UPDATE channels SET auto_archive_duration = $2 WHERE id = $1").bind(t.id).bind(archive_duration(Some(d), &parent)?).execute(&mut *tx).await?;
    }
    if let Some(r) = b.rate_limit_per_user {
        sqlx::query("UPDATE channels SET rate_limit_per_user = $2 WHERE id = $1").bind(t.id).bind(r.clamp(0, 21600)).execute(&mut *tx).await?;
    }
    if let Some(i) = b.invitable.filter(|_| t.kind == ct::PRIVATE_THREAD) {
        sqlx::query("UPDATE channels SET invitable = $2 WHERE id = $1").bind(t.id).bind(i).execute(&mut *tx).await?;
    }
    if let Some(l) = b.locked {
        sqlx::query("UPDATE channels SET locked = $2 WHERE id = $1").bind(t.id).bind(l).execute(&mut *tx).await?;
    }
    if let Some(f) = b.flags {
        // PINNED (forum posts) is the only flag a client may set.
        sqlx::query("UPDATE channels SET flags = (flags & ~2) | ($2 & 2) WHERE id = $1").bind(t.id).bind(f).execute(&mut *tx).await?;
    }
    if let Some(tags) = &b.applied_tags {
        let ids: Vec<i64> = tags.iter().take(5).map(|t| parse_id("applied_tags", t)).collect::<Result<_, _>>()?;
        sqlx::query("UPDATE channels SET applied_tags = $2 WHERE id = $1").bind(t.id).bind(&ids).execute(&mut *tx).await?;
    }
    if let Some(arch) = b.archived {
        if arch != t.archived {
            sqlx::query("UPDATE channels SET archived = $2, archive_timestamp = now() WHERE id = $1").bind(t.id).bind(arch).execute(&mut *tx).await?;
        }
    }
    tx.commit().await?;
    let t = reload(state, t.id).await?;
    let v = with_guild(&t);
    state.dispatch(target(&t), "THREAD_UPDATE", v.clone());
    super::audit::log(state, gid, me, 111, Some(t.id), reason, json!([])).await;
    Ok(Json(thread_json_for(state, &t, me).await?))
}

/// DELETE /channels/{thread}: needs MANAGE_THREADS.
pub async fn delete(state: &State, me: i64, a: &Access, reason: Option<&str>) -> ApiResult<Json<Value>> {
    a.require(perm::MANAGE_THREADS)?;
    let t = &a.ch;
    let gid = t.guild_id.unwrap_or(0);
    let v = with_guild(t);
    sqlx::query("DELETE FROM messages WHERE channel_id = $1").bind(t.id).execute(&state.db).await?;
    sqlx::query("DELETE FROM channels WHERE id = $1").bind(t.id).execute(&state.db).await?;
    sqlx::query("UPDATE messages SET flags = flags & ~$2::int WHERE id = $1").bind(t.id).bind(HAS_THREAD).execute(&state.db).await?;
    let ev = json!({"id": t.id.to_string(), "guild_id": gid.to_string(), "parent_id": t.parent_id.map(|p| p.to_string()), "type": t.kind});
    state.dispatch(Target::Guild { guild_id: gid, channel_id: t.parent_id }, "THREAD_DELETE", ev);
    super::audit::log(state, gid, me, 112, Some(t.id), reason, json!([{"key": "name", "old_value": t.name}])).await;
    Ok(Json(v))
}

async fn thread_access(state: &State, channel_id: &str, me: i64) -> ApiResult<Access> {
    let a = channel_access(state, channel_id, me).await?;
    if !ct::is_thread(a.ch.kind) {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"));
    }
    Ok(a)
}

async fn add_member(AxState(state): AxState<State>, Auth(me): Auth, Path((channel_id, user_id)): Path<(String, String)>) -> ApiResult<Response> {
    let a = thread_access(&state, &channel_id, me.id).await?;
    if a.ch.archived {
        return Err(archived_err());
    }
    if user_id == "@me" {
        join(&state, &a.ch, me.id).await?;
        return Ok(no_content());
    }
    a.require(perm::SEND_MESSAGES)?;
    if a.ch.kind == ct::PRIVATE_THREAD && !a.has(perm::MANAGE_THREADS) && !a.ch.invitable.unwrap_or(true) && a.ch.owner_id != Some(me.id) {
        return Err(ApiError::missing_permissions());
    }
    let uid = parse_id("user_id", &user_id)?;
    let gid = a.ch.guild_id.unwrap_or(0);
    // They must be able to see the parent channel.
    let ctx = crate::db::perm_context(&state.db, gid, uid).await?.ok_or_else(ApiError::unknown_member)?;
    let parent = crate::db::channel(&state.db, a.ch.parent_id.unwrap_or(0)).await?.ok_or_else(ApiError::unknown_channel)?;
    if ctx.channel(&parent) & perm::VIEW_CHANNEL == 0 {
        return Err(ApiError::missing_access());
    }
    join(&state, &a.ch, uid).await?;
    Ok(no_content())
}

async fn remove_member(AxState(state): AxState<State>, Auth(me): Auth, Path((channel_id, user_id)): Path<(String, String)>) -> ApiResult<Response> {
    let a = thread_access(&state, &channel_id, me.id).await?;
    let uid = if user_id == "@me" { me.id } else { parse_id("user_id", &user_id)? };
    if uid != me.id {
        if a.ch.archived {
            return Err(archived_err());
        }
        let owner_private = a.ch.kind == ct::PRIVATE_THREAD && a.ch.owner_id == Some(me.id);
        if !a.has(perm::MANAGE_THREADS) && !owner_private {
            return Err(ApiError::missing_permissions());
        }
    }
    leave(&state, &a.ch, uid).await?;
    Ok(no_content())
}

#[derive(Deserialize, Default)]
struct MembersQuery {
    #[serde(default, deserialize_with = "crate::qbool::opt")]
    with_member: Option<bool>,
    after: Option<String>,
    limit: Option<i64>,
}

async fn member_rows(state: &State, t: &ChannelRow, ids: Option<&[i64]>, after: i64, limit: i64, with_member: bool) -> ApiResult<Vec<Value>> {
    let rows: Vec<(i64, DateTime<Utc>, i32)> = sqlx::query_as(
        "SELECT user_id, join_timestamp, flags FROM thread_members WHERE thread_id = $1 AND user_id > $2 AND ($3::bigint[] IS NULL OR user_id = ANY($3)) ORDER BY user_id LIMIT $4",
    )
    .bind(t.id)
    .bind(after)
    .bind(ids)
    .bind(limit)
    .fetch_all(&state.db)
    .await?;
    let gid = t.guild_id.unwrap_or(0);
    let mut out = vec![];
    let uids: Vec<i64> = rows.iter().map(|r| r.0).collect();
    let (members, users) = if with_member {
        (crate::db::members_by_ids(&state.db, gid, &uids).await?, crate::db::users(&state.db, &uids).await?)
    } else {
        (vec![], Default::default())
    };
    for (uid, joined, flags) in rows {
        let mut v = thread_member_json(t.id, uid, joined, flags);
        if let Some(m) = members.iter().find(|m| m.user_id == uid) {
            v["member"] = m.json(users.get(&uid));
        }
        out.push(v);
    }
    Ok(out)
}

async fn list_members(AxState(state): AxState<State>, Auth(me): Auth, Path(channel_id): Path<String>, Query(q): Query<MembersQuery>) -> ApiResult<Json<Value>> {
    let a = thread_access(&state, &channel_id, me.id).await?;
    let after = q.after.as_deref().map(|s| parse_id("after", s)).transpose()?.unwrap_or(0);
    Ok(Json(Value::Array(member_rows(&state, &a.ch, None, after, q.limit.unwrap_or(100).clamp(1, 100), q.with_member.unwrap_or(false)).await?)))
}

async fn get_member(AxState(state): AxState<State>, Auth(me): Auth, Path((channel_id, user_id)): Path<(String, String)>, Query(q): Query<MembersQuery>) -> ApiResult<Json<Value>> {
    let a = thread_access(&state, &channel_id, me.id).await?;
    let uid = if user_id == "@me" { me.id } else { parse_id("user_id", &user_id)? };
    member_rows(&state, &a.ch, Some(&[uid]), 0, 1, q.with_member.unwrap_or(false))
        .await?
        .pop()
        .map(Json)
        .ok_or_else(|| ApiError::coded(StatusCode::NOT_FOUND, 10007, "Unknown Member"))
}

/// Threads `viewer` can see out of `threads`, with `member` where they joined.
pub async fn visible_threads(state: &State, guild_id: i64, viewer: i64, threads: Vec<ChannelRow>) -> ApiResult<(Vec<Value>, Vec<Value>)> {
    let Some(ctx) = crate::db::perm_context(&state.db, guild_id, viewer).await? else { return Ok((vec![], vec![])) };
    let ids: Vec<i64> = threads.iter().map(|t| t.id).collect();
    let mine: Vec<(i64, DateTime<Utc>, i32)> =
        sqlx::query_as("SELECT thread_id, join_timestamp, flags FROM thread_members WHERE user_id = $1 AND thread_id = ANY($2)").bind(viewer).bind(&ids).fetch_all(&state.db).await?;
    let mut parents: std::collections::HashMap<i64, u64> = Default::default();
    let mut out = vec![];
    let mut members = vec![];
    for t in threads {
        let Some(pid) = t.parent_id else { continue };
        let pp = match parents.get(&pid) {
            Some(p) => *p,
            None => {
                let p = match crate::db::channel(&state.db, pid).await? {
                    Some(parent) => ctx.channel(&parent),
                    None => 0,
                };
                parents.insert(pid, p);
                p
            }
        };
        if pp & perm::VIEW_CHANNEL == 0 {
            continue;
        }
        let joined = mine.iter().find(|m| m.0 == t.id);
        if t.kind == ct::PRIVATE_THREAD && joined.is_none() && pp & perm::MANAGE_THREADS == 0 {
            continue;
        }
        let mut v = with_guild(&t);
        if let Some((_, j, f)) = joined {
            let m = thread_member_json(t.id, viewer, *j, *f);
            v["member"] = m.clone();
            members.push(m);
        }
        out.push(v);
    }
    Ok((out, members))
}

async fn active(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let (g, _) = super::guilds::guild_access(&state, &guild_id, me.id).await?;
    let threads = crate::db::active_threads(&state.db, g.id).await?;
    let (threads, members) = visible_threads(&state, g.id, me.id, threads).await?;
    Ok(Json(json!({"threads": threads, "members": members, "has_more": false})))
}

async fn active_in_channel(AxState(state): AxState<State>, Auth(me): Auth, Path(channel_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    let gid = a.ch.guild_id.ok_or_else(ApiError::unknown_channel)?;
    let threads: Vec<ChannelRow> = sqlx::query_as(&format!("SELECT {CHANNEL_COLUMNS} FROM channels WHERE parent_id = $1 AND type IN (10, 11, 12) AND NOT archived ORDER BY id DESC"))
        .bind(a.ch.id)
        .fetch_all(&state.db)
        .await?;
    let (threads, members) = visible_threads(&state, gid, me.id, threads).await?;
    Ok(Json(json!({"threads": threads, "members": members, "has_more": false})))
}

#[derive(Deserialize, Default)]
struct ArchivedQuery {
    before: Option<String>,
    limit: Option<i64>,
}

fn before_time(s: &Option<String>) -> ApiResult<DateTime<Utc>> {
    match s {
        None => Ok(Utc::now() + chrono::Duration::days(1)),
        Some(s) => DateTime::parse_from_rfc3339(s)
            .map(|d| d.with_timezone(&Utc))
            .or_else(|_| s.parse::<i64>().map(crate::snowflake::to_datetime))
            .map_err(|_| ApiError::field("before", "DATE_TIME_TYPE_PARSE", "Could not parse timestamp.")),
    }
}

async fn archived(state: &State, me: i64, a: &Access, kinds: &[i16], only_joined: bool, q: ArchivedQuery) -> ApiResult<Json<Value>> {
    a.require(perm::READ_MESSAGE_HISTORY)?;
    let gid = a.ch.guild_id.ok_or_else(ApiError::unknown_channel)?;
    let limit = q.limit.unwrap_or(50).clamp(1, 100);
    let before = before_time(&q.before)?;
    let rows: Vec<ChannelRow> = sqlx::query_as(&format!(
        "SELECT {CHANNEL_COLUMNS} FROM channels WHERE parent_id = $1 AND type = ANY($2) AND archived AND archive_timestamp < $3
           AND (NOT $4 OR id IN (SELECT thread_id FROM thread_members WHERE user_id = $5))
         ORDER BY archive_timestamp DESC LIMIT $6"
    ))
    .bind(a.ch.id)
    .bind(kinds)
    .bind(before)
    .bind(only_joined)
    .bind(me)
    .bind(limit + 1)
    .fetch_all(&state.db)
    .await?;
    let has_more = rows.len() as i64 > limit;
    let rows: Vec<ChannelRow> = rows.into_iter().take(limit as usize).collect();
    let (threads, members) = visible_threads(state, gid, me, rows).await?;
    Ok(Json(json!({"threads": threads, "members": members, "has_more": has_more})))
}

async fn archived_public(AxState(state): AxState<State>, Auth(me): Auth, Path(channel_id): Path<String>, Query(q): Query<ArchivedQuery>) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    archived(&state, me.id, &a, &[ct::ANNOUNCEMENT_THREAD, ct::PUBLIC_THREAD], false, q).await
}

async fn archived_private(AxState(state): AxState<State>, Auth(me): Auth, Path(channel_id): Path<String>, Query(q): Query<ArchivedQuery>) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    a.require(perm::MANAGE_THREADS)?;
    archived(&state, me.id, &a, &[ct::PRIVATE_THREAD], false, q).await
}

async fn archived_joined(AxState(state): AxState<State>, Auth(me): Auth, Path(channel_id): Path<String>, Query(q): Query<ArchivedQuery>) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    archived(&state, me.id, &a, &[ct::PRIVATE_THREAD], true, q).await
}

#[derive(Deserialize, Default)]
struct SearchQuery {
    #[serde(default, deserialize_with = "crate::qbool::opt")]
    archived: Option<bool>,
    sort_by: Option<String>,
    sort_order: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
    tag: Option<String>,
    tag_setting: Option<String>,
    name: Option<String>,
}

/// Forum post listing as the client loads it: newest activity first, with the
/// starter messages.
async fn search(AxState(state): AxState<State>, Auth(me): Auth, Path(channel_id): Path<String>, Query(q): Query<SearchQuery>) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    let gid = a.ch.guild_id.ok_or_else(ApiError::unknown_channel)?;
    let limit = q.limit.unwrap_or(25).clamp(1, 25);
    let offset = q.offset.unwrap_or(0).clamp(0, 10_000);
    let order = if q.sort_order.as_deref() == Some("asc") { "ASC" } else { "DESC" };
    let sort = match q.sort_by.as_deref() {
        Some("creation_time") => "id",
        _ => "coalesce(last_message_id, id)",
    };
    let tags: Vec<i64> = q.tag.as_deref().unwrap_or("").split(',').filter_map(|t| t.trim().parse().ok()).collect();
    let match_all = q.tag_setting.as_deref() == Some("match_all");
    let rows: Vec<ChannelRow> = sqlx::query_as(&format!(
        "SELECT {CHANNEL_COLUMNS} FROM channels WHERE parent_id = $1 AND type IN (10, 11, 12)
           AND ($2::bool IS NULL OR archived = $2)
           AND (cardinality($3::bigint[]) = 0 OR (CASE WHEN $4 THEN applied_tags @> $3 ELSE applied_tags && $3 END))
           AND ($5::text IS NULL OR name ILIKE '%' || $5 || '%')
         ORDER BY {sort} {order} LIMIT $6 OFFSET $7"
    ))
    .bind(a.ch.id)
    .bind(q.archived)
    .bind(&tags)
    .bind(match_all)
    .bind(q.name.as_deref())
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(&state.db)
    .await?;
    let has_more = rows.len() as i64 > limit;
    let rows: Vec<ChannelRow> = rows.into_iter().take(limit as usize).collect();
    let (threads, members) = visible_threads(&state, gid, me.id, rows).await?;
    let mut first = vec![];
    for t in &threads {
        if let Some(id) = t["id"].as_str().and_then(|s| s.parse::<i64>().ok()) {
            if let Some(m) = state.messages.get(id, id).await? {
                first.push(m);
            }
        }
    }
    let mut first_json = crate::views::messages_json(&state, &first).await?;
    crate::views::with_reactions(&state, me.id, &mut first_json).await?;
    Ok(Json(json!({"threads": threads, "members": members, "has_more": has_more, "total_results": threads.len() as i64 + offset + if has_more { 1 } else { 0 }, "first_messages": first_json})))
}

/// Archives threads idle longer than their auto-archive duration.
pub async fn auto_archive(state: &State) -> sqlx::Result<usize> {
    let rows: Vec<ChannelRow> = sqlx::query_as(&format!(
        "UPDATE channels SET archived = TRUE, archive_timestamp = now()
         WHERE type IN (10, 11, 12) AND NOT archived
           AND to_timestamp((((greatest(id, coalesce(last_message_id, 0)) >> 22) + {}) / 1000.0)) + make_interval(mins => coalesce(auto_archive_duration, 4320)) < now()
         RETURNING {CHANNEL_COLUMNS}",
        crate::snowflake::DISCORD_EPOCH
    ))
    .fetch_all(&state.db)
    .await?;
    for t in &rows {
        state.dispatch(target(t), "THREAD_UPDATE", with_guild(t));
    }
    Ok(rows.len())
}
