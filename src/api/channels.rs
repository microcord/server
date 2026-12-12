//! Channels, messages, pins, typing, read state acks, overwrites, channel invites.

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, patch, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::audit::AuditReason;
use super::guilds::{validate_channel_name, ChannelBody};
use super::{no_content, parse_id, Auth};
use crate::bus::Target;
use crate::db::PermContext;
use crate::error::{ApiError, ApiResult, FormErrors};
use crate::models::*;
use crate::permissions::{self as perm, Overwrite};
use crate::state::State;
use crate::store::{NewMessage, Page};

pub fn routes() -> Router<State> {
    Router::new()
        .route("/channels/{channel_id}", get(get_channel).patch(patch_channel).delete(delete_channel))
        .route(
            "/channels/{channel_id}/messages",
            get(list_messages).post(create_message).layer(axum::extract::DefaultBodyLimit::disable()),
        )
        .route(
            "/users/{user_id}/messages",
            get(list_dm_messages).post(create_dm_message).layer(axum::extract::DefaultBodyLimit::disable()),
        )
        .route("/users/{user_id}/messages/{message_id}", patch(edit_dm_message).delete(delete_dm_message))
        .route("/users/@me/channels/bulk-leave", post(bulk_leave))
        .route("/channels/recipients/@me/batch-reject", put(batch_reject))
        .route("/channels/{channel_id}/greet", post(greet))
        .route("/channels/{channel_id}/messages/{message_id}/interaction-data", get(interaction_data))
        .route("/channels/{channel_id}/summaries", get(summaries))
        .route("/channels/{channel_id}/summaries/{summary_id}", axum::routing::delete(delete_summary))
        .route("/users/@me/message-requests/supplemental-data", get(supplemental_data))
        .route("/channels/{channel_id}/attachments", post(super::uploads::request_slots))
        .route("/attachments/{*name}", axum::routing::delete(super::uploads::cancel))
        .route("/channels/{channel_id}/messages/bulk-delete", post(bulk_delete))
        .route("/channels/{channel_id}/messages/bulk_delete", post(bulk_delete))
        .route("/channels/{channel_id}/messages/pins", get(list_pins_v2))
        .route("/channels/{channel_id}/messages/pins/{message_id}", put(pin).delete(unpin))
        .route("/channels/{channel_id}/messages/{message_id}", get(get_message).patch(edit_message).delete(delete_message))
        .route("/channels/{channel_id}/messages/{message_id}/ack", post(ack_message))
        .route("/channels/{channel_id}/pins", get(list_pins))
        .route("/channels/{channel_id}/pins/{message_id}", put(pin).delete(unpin))
        .route("/channels/{channel_id}/pins/ack", post(ack_pins))
        .route("/channels/{channel_id}/typing", post(typing))
        .route("/channels/{channel_id}/invites", get(list_channel_invites).post(create_invite))
        .route("/channels/{channel_id}/permissions/{overwrite_id}", put(put_overwrite).delete(delete_overwrite))
        .route("/channels/{channel_id}/recipients/{user_id}", put(add_recipient).delete(remove_recipient))
}

/// What the caller may do in a channel.
pub struct Access {
    pub ch: ChannelRow,
    pub perms: u64,
    pub ctx: Option<PermContext>,
    /// Recipients of a private channel.
    pub recipients: Vec<i64>,
}

impl Access {
    pub fn has(&self, p: u64) -> bool {
        self.perms & p == p
    }
    pub fn require(&self, p: u64) -> ApiResult<()> {
        if self.has(p) { Ok(()) } else { Err(ApiError::missing_permissions()) }
    }
    pub fn target(&self) -> Target {
        match self.ch.guild_id {
            Some(g) => Target::Guild { guild_id: g, channel_id: Some(self.ch.id) },
            None => Target::Users(self.recipients.clone()),
        }
    }
    pub fn guild_id_json(&self) -> Value {
        opt_id_str(self.ch.guild_id)
    }
}

const DM_PERMS: u64 = perm::VIEW_CHANNEL
    | perm::SEND_MESSAGES
    | perm::SEND_TTS_MESSAGES
    | perm::EMBED_LINKS
    | perm::ATTACH_FILES
    | perm::READ_MESSAGE_HISTORY
    | perm::ADD_REACTIONS
    | perm::USE_EXTERNAL_EMOJIS
    | perm::CREATE_INSTANT_INVITE;

pub async fn channel_access(state: &State, channel_id: &str, user_id: i64) -> ApiResult<Access> {
    let cid = parse_id("channel_id", channel_id)?;
    let ch = crate::db::channel(&state.db, cid).await?.ok_or_else(ApiError::unknown_channel)?;
    match ch.guild_id {
        Some(gid) => {
            let ctx = crate::db::perm_context(&state.db, gid, user_id).await?.ok_or_else(ApiError::unknown_channel)?;
            let perms = crate::db::channel_perms(&state.db, &ctx, &ch).await?;
            if perms & perm::VIEW_CHANNEL == 0 {
                return Err(ApiError::missing_access());
            }
            Ok(Access { ch, perms, ctx: Some(ctx), recipients: vec![] })
        }
        None => {
            let recipients = crate::db::recipients(&state.db, cid).await?;
            if !recipients.contains(&user_id) {
                return Err(ApiError::unknown_channel());
            }
            let mut perms = DM_PERMS;
            if ch.kind == channel_type::GROUP_DM && ch.owner_id == Some(user_id) {
                perms |= perm::KICK_MEMBERS | perm::MANAGE_CHANNELS;
            }
            Ok(Access { ch, perms, ctx: None, recipients })
        }
    }
}

async fn channel_json(state: &State, a: &Access, viewer: i64) -> ApiResult<Value> {
    if a.ch.guild_id.is_some() {
        Ok(a.ch.json(true))
    } else {
        let users = crate::db::users(&state.db, &a.recipients).await?;
        Ok(super::users::private_channel_json(&a.ch, &a.recipients, &users, viewer))
    }
}

async fn get_channel(AxState(state): AxState<State>, Auth(me): Auth, Path(channel_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    Ok(Json(channel_json(&state, &a, me.id).await?))
}

#[derive(Deserialize)]
struct PatchChannel {
    #[serde(flatten)]
    base: ChannelBody,
    #[serde(default)]
    icon: Option<Value>,
}

async fn patch_channel(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    AuditReason(reason): AuditReason,
    Path(channel_id): Path<String>,
    Json(raw): Json<Value>,
) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    let bad = |e: serde_json::Error| ApiError::coded(StatusCode::BAD_REQUEST, 50109, format!("The request body contains invalid JSON. ({e})"));
    if channel_type::is_thread(a.ch.kind) {
        let b: super::threads::ThreadPatch = serde_json::from_value(raw).map_err(bad)?;
        return super::threads::patch(&state, me.id, &a, b, reason.as_deref()).await;
    }
    let b: PatchChannel = serde_json::from_value(raw).map_err(bad)?;
    let cid = a.ch.id;
    let b_icon = b.icon;
    let b = b.base;
    if a.ch.guild_id.is_none() {
        if a.ch.kind != channel_type::GROUP_DM {
            return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"));
        }
        if let Some(n) = &b.name {
            let n = n.trim();
            let n = if n.is_empty() { None } else { Some(n.chars().take(100).collect::<String>()) };
            sqlx::query("UPDATE channels SET name = $2 WHERE id = $1").bind(cid).bind(n).execute(&state.db).await?;
        }
        match &b_icon {
            Some(Value::Null) => {
                sqlx::query("UPDATE channels SET icon = NULL WHERE id = $1").bind(cid).execute(&state.db).await?;
            }
            Some(Value::String(uri)) => {
                let hash = crate::storage::store_image(&state, "icon", &format!("channel-icons/{cid}"), Some(uri)).await?;
                sqlx::query("UPDATE channels SET icon = $2 WHERE id = $1").bind(cid).bind(hash).execute(&state.db).await?;
            }
            _ => {}
        }
        let a = channel_access(&state, &channel_id, me.id).await?;
        let users = crate::db::users(&state.db, &a.recipients).await?;
        for r in &a.recipients {
            state.dispatch_user(*r, "CHANNEL_UPDATE", super::users::private_channel_json(&a.ch, &a.recipients, &users, *r));
        }
        return Ok(Json(super::users::private_channel_json(&a.ch, &a.recipients, &users, me.id)));
    }

    let gid = a.ch.guild_id.unwrap();
    let editing_overwrites = b.permission_overwrites.is_some();
    a.require(perm::MANAGE_CHANNELS)?;
    if let Some(ow) = &b.permission_overwrites {
        a.require(perm::MANAGE_ROLES)?;
        check_overwrite_edit(&a, a.ch.overwrites(), ow)?;
    }
    let mut errs = FormErrors::default();
    let name = b.name.as_deref().map(|n| validate_channel_name(n, a.ch.kind, state.cfg.limits.channel_name_max, &mut errs));
    if let Some(Some(t)) = &b.topic {
        if t.chars().count() > 1024 {
            errs.add("topic", "BASE_TYPE_MAX_LENGTH", "Must be 1024 or fewer in length.");
        }
    }
    errs.into_result()?;
    let mut tx = state.db.begin().await?;
    if let Some(n) = &name {
        sqlx::query("UPDATE channels SET name = $2 WHERE id = $1").bind(cid).bind(n).execute(&mut *tx).await?;
    }
    if let Some(t) = &b.topic {
        sqlx::query("UPDATE channels SET topic = $2 WHERE id = $1").bind(cid).bind(t.as_deref().filter(|s| !s.is_empty())).execute(&mut *tx).await?;
    }
    if let Some(p) = b.position {
        sqlx::query("UPDATE channels SET position = $2 WHERE id = $1").bind(cid).bind(p).execute(&mut *tx).await?;
    }
    if let Some(p) = &b.parent_id {
        let parent = match p {
            Some(s) if !s.is_empty() => Some(parse_id("parent_id", s)?),
            _ => None,
        };
        if let Some(pid) = parent {
            let pc = crate::db::channel(&state.db, pid).await?;
            if !pc.is_some_and(|c| c.guild_id == Some(gid) && c.kind == channel_type::GUILD_CATEGORY) {
                return Err(ApiError::field("parent_id", "CHANNEL_PARENT_INVALID", "Invalid parent channel."));
            }
        }
        sqlx::query("UPDATE channels SET parent_id = $2 WHERE id = $1").bind(cid).bind(parent).execute(&mut *tx).await?;
    }
    if let Some(n) = b.nsfw {
        sqlx::query("UPDATE channels SET nsfw = $2 WHERE id = $1").bind(cid).bind(n).execute(&mut *tx).await?;
    }
    if let Some(r) = b.rate_limit_per_user {
        sqlx::query("UPDATE channels SET rate_limit_per_user = $2 WHERE id = $1").bind(cid).bind(r.clamp(0, 21600)).execute(&mut *tx).await?;
    }
    if channel_type::is_voice(a.ch.kind) {
        if let Some(br) = b.bitrate {
            sqlx::query("UPDATE channels SET bitrate = $2 WHERE id = $1").bind(cid).bind(br.clamp(8000, 384000)).execute(&mut *tx).await?;
        }
        if let Some(ul) = b.user_limit {
            sqlx::query("UPDATE channels SET user_limit = $2 WHERE id = $1").bind(cid).bind(ul.clamp(0, 99)).execute(&mut *tx).await?;
        }
    }
    if let Some(kind) = b.kind {
        // Only text <-> announcement conversion is allowed.
        let ok = matches!((a.ch.kind, kind), (0, 5) | (5, 0)) || kind == a.ch.kind;
        if !ok {
            return Err(ApiError::field("type", "CHANNEL_TYPE_INVALID", "Invalid channel type change."));
        }
        sqlx::query("UPDATE channels SET type = $2 WHERE id = $1").bind(cid).bind(kind).execute(&mut *tx).await?;
    }
    if let Some(ow) = &b.permission_overwrites {
        sqlx::query("UPDATE channels SET permission_overwrites = $2 WHERE id = $1").bind(cid).bind(sqlx::types::Json(ow)).execute(&mut *tx).await?;
    }
    sqlx::query("UPDATE guilds SET version = version + 1 WHERE id = $1").bind(gid).execute(&mut *tx).await?;
    tx.commit().await?;
    super::guilds::apply_channel_defaults(&state, cid, a.ch.kind, &b).await?;
    let ch = crate::db::channel(&state.db, cid).await?.ok_or_else(ApiError::unknown_channel)?;
    let v = ch.json(true);
    // Overwrite edits can hide the channel from members, so send to the whole guild.
    state.dispatch(Target::Guild { guild_id: gid, channel_id: if editing_overwrites { None } else { Some(cid) } }, "CHANNEL_UPDATE", v.clone());
    super::audit::log(&state, gid, me.id, 11, Some(cid), reason.as_deref(), json!([])).await;
    Ok(Json(v))
}

async fn delete_channel(AxState(state): AxState<State>, Auth(me): Auth,
    AuditReason(reason): AuditReason, Path(channel_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    if channel_type::is_thread(a.ch.kind) {
        return super::threads::delete(&state, me.id, &a, reason.as_deref()).await;
    }
    let v = channel_json(&state, &a, me.id).await?;
    match a.ch.guild_id {
        Some(gid) => {
            a.require(perm::MANAGE_CHANNELS)?;
            let target = a.target();
            sqlx::query("UPDATE channels SET parent_id = NULL WHERE parent_id = $1").bind(a.ch.id).execute(&state.db).await?;
            sqlx::query("DELETE FROM messages WHERE channel_id = $1").bind(a.ch.id).execute(&state.db).await?;
            sqlx::query("DELETE FROM channels WHERE id = $1").bind(a.ch.id).execute(&state.db).await?;
            sqlx::query("UPDATE guilds SET system_channel_id = NULL WHERE id = $1 AND system_channel_id = $2").bind(gid).bind(a.ch.id).execute(&state.db).await?;
            crate::db::bump_guild_version(&state.db, gid).await?;
            state.dispatch(target, "CHANNEL_DELETE", v.clone());
            super::audit::log(&state, gid, me.id, 12, Some(a.ch.id), reason.as_deref(), json!([{"key": "name", "old_value": a.ch.name}])).await;
        }
        None if a.ch.kind == channel_type::GROUP_DM => {
            leave_group(&state, &a, me.id).await?;
        }
        None => {
            // Closing a DM only hides it for the caller.
            state.dispatch_user(me.id, "CHANNEL_DELETE", v.clone());
        }
    }
    Ok(Json(v))
}

async fn leave_group(state: &State, a: &Access, user_id: i64) -> ApiResult<()> {
    super::calls::recipient_removed(state, a.ch.id, user_id).await?;
    sqlx::query("DELETE FROM channel_recipients WHERE channel_id = $1 AND user_id = $2").bind(a.ch.id).bind(user_id).execute(&state.db).await?;
    let remaining: Vec<i64> = a.recipients.iter().copied().filter(|r| *r != user_id).collect();
    let users = crate::db::users(&state.db, &a.recipients).await?;
    state.dispatch_user(user_id, "CHANNEL_DELETE", super::users::private_channel_json(&a.ch, &a.recipients, &users, user_id));
    if remaining.is_empty() {
        sqlx::query("DELETE FROM messages WHERE channel_id = $1").bind(a.ch.id).execute(&state.db).await?;
        sqlx::query("DELETE FROM channels WHERE id = $1").bind(a.ch.id).execute(&state.db).await?;
        return Ok(());
    }
    if a.ch.owner_id == Some(user_id) {
        sqlx::query("UPDATE channels SET owner_id = $2 WHERE id = $1").bind(a.ch.id).bind(remaining[0]).execute(&state.db).await?;
    }
    let user = users.get(&user_id).map(|u| u.public_json()).unwrap_or_else(|| deleted_user_json(user_id));
    state.dispatch(Target::Users(remaining), "CHANNEL_RECIPIENT_REMOVE", json!({"channel_id": a.ch.id.to_string(), "user": user}));
    Ok(())
}

async fn add_recipient(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((channel_id, user_id)): Path<(String, String)>,
) -> ApiResult<Response> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    if a.ch.kind != channel_type::GROUP_DM {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"));
    }
    let uid = parse_id("user_id", &user_id)?;
    let user = crate::db::user(&state.db, uid).await?.ok_or_else(ApiError::unknown_user)?;
    if a.recipients.contains(&uid) {
        return Ok(no_content());
    }
    if a.recipients.len() >= 10 {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 30011, "Maximum number of group DM recipients reached (10)"));
    }
    sqlx::query("INSERT INTO channel_recipients (channel_id, user_id) VALUES ($1,$2) ON CONFLICT DO NOTHING").bind(a.ch.id).bind(uid).execute(&state.db).await?;
    let mut all = a.recipients.clone();
    all.push(uid);
    let users = crate::db::users(&state.db, &all).await?;
    state.dispatch(
        Target::Users(a.recipients.clone()),
        "CHANNEL_RECIPIENT_ADD",
        json!({"channel_id": a.ch.id.to_string(), "user": user.public_json()}),
    );
    state.dispatch_user(uid, "CHANNEL_CREATE", super::users::private_channel_json(&a.ch, &all, &users, uid));
    Ok(no_content())
}

async fn remove_recipient(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((channel_id, user_id)): Path<(String, String)>,
) -> ApiResult<Response> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    if a.ch.kind != channel_type::GROUP_DM {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"));
    }
    let uid = parse_id("user_id", &user_id)?;
    if uid != me.id && a.ch.owner_id != Some(me.id) {
        return Err(ApiError::missing_permissions());
    }
    if !a.recipients.contains(&uid) {
        return Err(ApiError::unknown_user());
    }
    leave_group(&state, &a, uid).await?;
    Ok(no_content())
}

// ----- messages -----

#[derive(Deserialize)]
struct ListQuery {
    limit: Option<i64>,
    before: Option<String>,
    after: Option<String>,
    around: Option<String>,
}

async fn list_messages(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path(channel_id): Path<String>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    if !channel_type::is_text_based(a.ch.kind) {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"));
    }
    if !a.has(perm::READ_MESSAGE_HISTORY) {
        return Ok(Json(json!([])));
    }
    let limit = q.limit.unwrap_or(50).clamp(1, state.cfg.limits.messages_fetch_max);
    let page = if let Some(b) = &q.before {
        Page::Before(parse_id("before", b)?)
    } else if let Some(x) = &q.after {
        Page::After(parse_id("after", x)?)
    } else if let Some(x) = &q.around {
        Page::Around(parse_id("around", x)?)
    } else {
        Page::Latest
    };
    let msgs = state.messages.list(a.ch.id, page, limit).await?;
    let mut v = crate::views::messages_json(&state, &msgs).await?;
    crate::views::with_reactions(&state, me.id, &mut v).await?;
    Ok(Json(Value::Array(v)))
}

async fn get_message(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((channel_id, message_id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    a.require(perm::READ_MESSAGE_HISTORY)?;
    let mid = parse_id("message_id", &message_id)?;
    let m = state.messages.get(a.ch.id, mid).await?.ok_or_else(ApiError::unknown_message)?;
    let mut v = crate::views::messages_json(&state, std::slice::from_ref(&m)).await?;
    crate::views::with_reactions(&state, me.id, &mut v).await?;
    Ok(Json(v.remove(0)))
}

#[derive(Deserialize, Default, Clone)]
pub(crate) struct AllowedMentions {
    pub parse: Option<Vec<String>>,
    pub users: Option<Vec<String>>,
    pub roles: Option<Vec<String>>,
    pub replied_user: Option<bool>,
}

#[derive(Deserialize, Default)]
struct CreateMessage {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    nonce: Option<Value>,
    #[serde(default)]
    tts: Option<bool>,
    #[serde(default)]
    embeds: Option<Vec<Value>>,
    #[serde(default)]
    embed: Option<Value>,
    #[serde(default)]
    message_reference: Option<Value>,
    #[serde(default)]
    allowed_mentions: Option<AllowedMentions>,
    #[serde(default)]
    flags: Option<i32>,
    #[serde(default)]
    sticker_ids: Option<Vec<String>>,
    #[serde(default)]
    attachments: Option<Vec<super::uploads::AttachmentRef>>,
    poll: Option<Value>,
    /// Buttons and menus; only bots may send them.
    #[serde(default)]
    components: Option<Vec<Value>>,
}

/// Parsed mentions of a message.
#[derive(Debug, Default, PartialEq)]
pub struct Mentions {
    pub users: Vec<i64>,
    pub roles: Vec<i64>,
    pub everyone: bool,
}

/// Finds `<@id>`, `<@!id>`, `<@&id>`, `@everyone` and `@here` in message content.
pub fn parse_mentions(content: &str) -> Mentions {
    let mut m = Mentions::default();
    let bytes = content.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' && i + 2 < bytes.len() && bytes[i + 1] == b'@' {
            let mut j = i + 2;
            let role = bytes.get(j) == Some(&b'&');
            if role || bytes.get(j) == Some(&b'!') {
                j += 1;
            }
            let start = j;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > start && j < bytes.len() && bytes[j] == b'>' {
                if let Ok(id) = content[start..j].parse::<i64>() {
                    if role { m.roles.push(id) } else { m.users.push(id) }
                }
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    m.everyone = content.contains("@everyone") || content.contains("@here");
    m.users.sort_unstable();
    m.users.dedup();
    m.roles.sort_unstable();
    m.roles.dedup();
    m
}

fn nonce_string(n: &Option<Value>) -> ApiResult<Option<String>> {
    match n {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.len() <= 25 => Ok(Some(s.clone())),
        Some(Value::Number(n)) => Ok(Some(n.to_string())),
        _ => Err(ApiError::field("nonce", "BASE_TYPE_MAX_LENGTH", "Must be 25 or fewer in length.")),
    }
}

/// Partial member for MESSAGE_CREATE and TYPING_START (no user object).
async fn partial_member(state: &State, gid: i64, uid: i64) -> ApiResult<Value> {
    Ok(match crate::db::member(&state.db, gid, uid).await? {
        Some(m) => {
            let mut v = m.json(None);
            if let Some(o) = v.as_object_mut() {
                o.remove("user_id");
                o.remove("user");
            }
            v
        }
        None => Value::Null,
    })
}

async fn create_message(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path(channel_id): Path<String>,
    super::uploads::MessageBody { payload: b, files }: super::uploads::MessageBody<CreateMessage>,
) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    if !channel_type::is_text_based(a.ch.kind) {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"));
    }
    a.require(perm::SEND_MESSAGES)?;
    if a.ch.kind == channel_type::DM {
        // DMs with a recipient who left (deleted account) cannot receive messages.
        let other = a.recipients.iter().find(|r| **r != me.id).copied();
        if let Some(o) = other {
            // Nor can someone who blocked the sender.
            let blocked: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM relationships WHERE user_id = $1 AND target_id = $2 AND type = 2)")
                .bind(o)
                .bind(me.id)
                .fetch_one(&state.db)
                .await?;
            if blocked || crate::db::user(&state.db, o).await?.is_none_or(|u| u.deleted) {
                return Err(ApiError::coded(StatusCode::FORBIDDEN, 50007, "Cannot send messages to this user"));
            }
        }
    }
    if let Some(ctx) = &a.ctx {
        // Timed out and quarantined members cannot talk.
        if let Some(m) = crate::db::member(&state.db, ctx.guild_id, me.id).await? {
            let timed_out = m.communication_disabled_until.is_some_and(|t| t > chrono::Utc::now());
            let quarantined = m.flags & super::automod::QUARANTINED_NAME != 0;
            if (timed_out || quarantined) && !ctx.has(perm::ADMINISTRATOR) {
                return Err(ApiError::missing_permissions());
            }
        }
        // Slowmode.
        if a.ch.rate_limit_per_user > 0 && !a.has(perm::MANAGE_MESSAGES) && !a.has(perm::MANAGE_CHANNELS) && !a.has(perm::BYPASS_SLOWMODE) {
            let window = std::time::Duration::from_secs(a.ch.rate_limit_per_user as u64);
            state.ratelimit.enforce(&format!("slowmode:{}", a.ch.id), &me.id.to_string(), 1, window).await?;
        }
    }

    let content = b.content.clone().unwrap_or_default();
    let mut embeds = b.embeds.clone().unwrap_or_default();
    if let Some(e) = b.embed.clone() {
        embeds.push(e);
    }
    if !a.has(perm::EMBED_LINKS) {
        embeds.clear();
    }
    embeds.truncate(10);
    let sticker_count = b.sticker_ids.as_ref().map(|s| s.len()).unwrap_or(0);
    let attachment_count = b.attachments.as_ref().map(|a| a.len()).unwrap_or(0) + files.len();
    if attachment_count > 0 {
        a.require(perm::ATTACH_FILES)?;
    }
    let poll = match b.poll.as_ref().filter(|p| !p.is_null()) {
        Some(p) => Some(super::polls::parse(p, a.has(perm::SEND_POLLS))?),
        None => None,
    };
    let components = match &b.components {
        Some(c) if !c.is_empty() => {
            if !me.bot {
                return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50035, "Only bots can send components"));
            }
            Some(super::interactions::check_components(c)?)
        }
        _ => None,
    };
    if content.trim().is_empty() && embeds.is_empty() && sticker_count == 0 && attachment_count == 0 && poll.is_none() && components.is_none() {
        return Err(ApiError::cannot_send_empty());
    }
    if content.chars().count() > state.cfg.limits.message_length {
        return Err(ApiError::field(
            "content",
            "BASE_TYPE_MAX_LENGTH",
            format!("Must be {} or fewer in length.", state.cfg.limits.message_length),
        ));
    }
    let nonce = nonce_string(&b.nonce)?;

    // Replies.
    let mut message_reference = None;
    let mut kind: i16 = 0;
    let mut reply_author = None;
    if let Some(r) = &b.message_reference {
        let mid = r.get("message_id").and_then(|v| v.as_str().map(|s| s.to_string()).or_else(|| v.as_i64().map(|n| n.to_string())));
        if let Some(mid) = mid {
            let mid = parse_id("message_reference.message_id", &mid)?;
            let fail = r.get("fail_if_not_exists").and_then(|v| v.as_bool()).unwrap_or(true);
            match state.messages.get(a.ch.id, mid).await? {
                Some(refd) => {
                    reply_author = Some(refd.author_id);
                    message_reference = Some(json!({
                        "type": 0,
                        "message_id": mid.to_string(),
                        "channel_id": a.ch.id.to_string(),
                        "guild_id": a.guild_id_json(),
                    }));
                    kind = 19;
                }
                None if fail => {
                    return Err(ApiError::field("message_reference", "REPLIES_UNKNOWN_MESSAGE", "Unknown message"));
                }
                None => {}
            }
        }
    }

    // Mentions, filtered by allowed_mentions and permissions.
    let parsed = parse_mentions(&content);
    let am = b.allowed_mentions.unwrap_or_default();
    let parse_all = am.parse.is_none() && am.users.is_none() && am.roles.is_none();
    let parse_has = |k: &str| parse_all || am.parse.as_ref().is_some_and(|p| p.iter().any(|x| x == k));
    let mut users: Vec<i64> = if parse_has("users") {
        parsed.users.clone()
    } else if let Some(list) = &am.users {
        let allow: Vec<i64> = list.iter().filter_map(|s| s.parse().ok()).collect();
        parsed.users.iter().copied().filter(|u| allow.contains(u)).collect()
    } else {
        vec![]
    };
    if let Some(ra) = reply_author {
        if am.replied_user.unwrap_or(true) && ra != me.id && !users.contains(&ra) {
            users.push(ra);
        }
    }
    let mut roles: Vec<i64> = vec![];
    let mut everyone = false;
    if let Some(ctx) = &a.ctx {
        // Only real members (users) and existing roles count.
        let known = crate::db::members_by_ids(&state.db, ctx.guild_id, &users).await?;
        users.retain(|u| known.iter().any(|m| m.user_id == *u));
        let all_roles = crate::db::roles(&state.db, ctx.guild_id).await?;
        let wanted: Vec<i64> = if parse_has("roles") {
            parsed.roles.clone()
        } else if let Some(list) = &am.roles {
            let allow: Vec<i64> = list.iter().filter_map(|s| s.parse().ok()).collect();
            parsed.roles.iter().copied().filter(|r| allow.contains(r)).collect()
        } else {
            vec![]
        };
        roles = wanted
            .into_iter()
            .filter(|r| all_roles.iter().any(|x| x.id == *r && x.id != ctx.guild_id && (x.mentionable || a.has(perm::MENTION_EVERYONE))))
            .collect();
        everyone = parsed.everyone && parse_has("everyone") && a.has(perm::MENTION_EVERYONE);
    } else {
        users.retain(|u| a.recipients.contains(u));
    }
    users.sort_unstable();
    users.dedup();

    let new_id = state.next_id();
    if let Some(ctx) = &a.ctx {
        let member_roles = crate::db::member(&state.db, ctx.guild_id, me.id).await?.map(|m| m.roles).unwrap_or_default();
        super::automod::check_message(
            &state,
            super::automod::Candidate {
                guild_id: ctx.guild_id,
                channel_id: a.ch.id,
                parent_id: a.ch.parent_id,
                author_id: me.id,
                message_id: Some(new_id),
                roles: &member_roles,
                exempt: a.has(perm::MANAGE_GUILD) || a.has(perm::ADMINISTRATOR),
                content: &content,
                mentions: parsed.users.iter().collect::<std::collections::HashSet<_>>().len() + parsed.roles.iter().collect::<std::collections::HashSet<_>>().len(),
            },
        )
        .await?;
    }

    let flags = b.flags.unwrap_or(0) & (1 << 2 | 1 << 12); // SUPPRESS_EMBEDS, SUPPRESS_NOTIFICATIONS
    let sticker_items = match &b.sticker_ids {
        Some(ids) if !ids.is_empty() => super::stickers::message_items(&state, me.id, a.ch.guild_id, ids, a.has(perm::USE_EXTERNAL_STICKERS)).await?,
        _ => vec![],
    };
    let attachments = super::uploads::build_attachments(&state, me.id, a.ch.id, b.attachments.clone(), files).await?;
    let row = state
        .messages
        .insert(NewMessage {
            id: new_id,
            channel_id: a.ch.id,
            guild_id: a.ch.guild_id,
            author_id: me.id,
            content,
            tts: b.tts.unwrap_or(false) && a.has(perm::SEND_TTS_MESSAGES),
            mention_everyone: everyone,
            mentions: users.clone(),
            mention_roles: roles.clone(),
            kind,
            flags,
            nonce: nonce.clone(),
            embeds: Value::Array(embeds),
            attachments: Value::Array(attachments),
            sticker_items: Value::Array(sticker_items),
            webhook_id: None,
            author_override: None,
            message_reference,
        })
        .await?;

    if let Some(p) = &poll {
        super::polls::insert(&state, row.id, a.ch.id, me.id, p).await?;
    }
    let row = match components {
        Some(c) => {
            sqlx::query("UPDATE messages SET components = $2 WHERE id = $1").bind(row.id).bind(sqlx::types::Json(&c)).execute(&state.db).await?;
            crate::models::MessageRow { components: sqlx::types::Json(c), ..row }
        }
        None => row,
    };

    // The author has read their own message.
    sqlx::query(
        "INSERT INTO read_states (user_id, channel_id, last_message_id, mention_count) VALUES ($1,$2,$3,0)
         ON CONFLICT (user_id, channel_id) DO UPDATE SET last_message_id = EXCLUDED.last_message_id, mention_count = 0",
    )
    .bind(me.id)
    .bind(a.ch.id)
    .bind(row.id)
    .execute(&state.db)
    .await?;
    // Mention counters for the badge.
    let notify: Vec<i64> = users.iter().copied().filter(|u| *u != me.id).collect();
    if !notify.is_empty() {
        sqlx::query(
            "INSERT INTO read_states (user_id, channel_id, last_message_id, mention_count)
             SELECT u, $2, 0, 1 FROM unnest($1::bigint[]) AS u
             ON CONFLICT (user_id, channel_id) DO UPDATE SET mention_count = read_states.mention_count + 1",
        )
        .bind(&notify)
        .bind(a.ch.id)
        .execute(&state.db)
        .await?;
    }

    let mut v = crate::views::messages_json(&state, std::slice::from_ref(&row)).await?.remove(0);
    if let Some(n) = &nonce {
        v["nonce"] = json!(n);
    }
    let mut event = v.clone();
    if let Some(gid) = a.ch.guild_id {
        event["guild_id"] = json!(gid.to_string());
        event["member"] = partial_member(&state, gid, me.id).await?;
    } else {
        // A closed DM reopens for the recipient when a message arrives.
        let users_map = crate::db::users(&state.db, &a.recipients).await?;
        for r in a.recipients.iter().filter(|r| **r != me.id) {
            state.dispatch_user(*r, "CHANNEL_CREATE", super::users::private_channel_json(&a.ch, &a.recipients, &users_map, *r));
        }
    }
    state.dispatch(a.target(), "MESSAGE_CREATE", event);
    if channel_type::is_thread(a.ch.kind) {
        super::threads::on_message(&state, &a.ch, me.id).await?;
    }
    if a.ch.guild_id.is_none() || a.has(perm::EMBED_LINKS) {
        crate::unfurl::spawn(&state, a.target(), a.ch.guild_id, a.ch.id, row.id, row.content.clone(), row.flags as i64);
    }
    Ok(Json(v))
}

#[derive(Deserialize)]
struct EditMessage {
    content: Option<String>,
    flags: Option<i32>,
    embeds: Option<Vec<Value>>,
    /// The attachments to keep; any left out are removed.
    attachments: Option<Vec<super::uploads::AttachmentRef>>,
    #[serde(default, with = "super::users::double_option")]
    components: Option<Option<Vec<Value>>>,
}

async fn edit_message(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((channel_id, message_id)): Path<(String, String)>,
    Json(b): Json<EditMessage>,
) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    let mid = parse_id("message_id", &message_id)?;
    let m = state.messages.get(a.ch.id, mid).await?.ok_or_else(ApiError::unknown_message)?;
    let own = m.author_id == me.id;
    if (b.content.is_some() || b.embeds.is_some() || b.attachments.is_some() || b.components.is_some()) && !own {
        return Err(ApiError::coded(StatusCode::FORBIDDEN, 50005, "Cannot edit a message authored by another user"));
    }
    if b.flags.is_some() && !own && !a.has(perm::MANAGE_MESSAGES) {
        return Err(ApiError::missing_permissions());
    }
    let mut mentions = None;
    if let Some(c) = &b.content {
        if c.chars().count() > state.cfg.limits.message_length {
            return Err(ApiError::field("content", "BASE_TYPE_MAX_LENGTH", format!("Must be {} or fewer in length.", state.cfg.limits.message_length)));
        }
        let p = parse_mentions(c);
        let mut users = p.users;
        let mut roles = p.roles;
        let mut everyone = false;
        if let Some(ctx) = &a.ctx {
            let known = crate::db::members_by_ids(&state.db, ctx.guild_id, &users).await?;
            users.retain(|u| known.iter().any(|m| m.user_id == *u));
            let all_roles = crate::db::roles(&state.db, ctx.guild_id).await?;
            roles.retain(|r| all_roles.iter().any(|x| x.id == *r && x.id != ctx.guild_id && (x.mentionable || a.has(perm::MENTION_EVERYONE))));
            everyone = p.everyone && a.has(perm::MENTION_EVERYONE);
        } else {
            users.retain(|u| a.recipients.contains(u));
            roles.clear();
        }
        // Edits never remove the original reply ping.
        for u in &m.mentions {
            if !users.contains(u) && m.kind == 19 {
                users.push(*u);
            }
        }
        mentions = Some((users, roles, everyone));
    }
    let flags = b.flags.map(|f| (m.flags & !(1 << 2)) | (f & (1 << 2)));
    let row = state
        .messages
        .update_content(a.ch.id, mid, b.content.clone(), mentions, flags)
        .await?
        .ok_or_else(ApiError::unknown_message)?;
    if let Some(e) = b.embeds {
        if own {
            sqlx::query("UPDATE messages SET embeds = $2 WHERE id = $1").bind(mid).bind(sqlx::types::Json(Value::Array(e))).execute(&state.db).await?;
        }
    }
    if let Some(c) = &b.components {
        let c = match c {
            Some(c) if !c.is_empty() && !me.bot => return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50035, "Only bots can send components")),
            Some(c) => super::interactions::check_components(c)?,
            None => Value::Array(vec![]),
        };
        sqlx::query("UPDATE messages SET components = $2 WHERE id = $1").bind(mid).bind(sqlx::types::Json(c)).execute(&state.db).await?;
    }
    if let Some(keep) = &b.attachments {
        let keep: Vec<String> = keep.iter().filter_map(|r| r.id.as_ref()).map(|v| v.as_str().map(|s| s.to_string()).unwrap_or_else(|| v.to_string())).collect();
        let (kept, removed): (Vec<Value>, Vec<Value>) =
            row.attachments.0.as_array().cloned().unwrap_or_default().into_iter().partition(|a| a["id"].as_str().is_some_and(|id| keep.iter().any(|k| k == id)));
        if !removed.is_empty() {
            sqlx::query("UPDATE messages SET attachments = $2 WHERE id = $1").bind(mid).bind(sqlx::types::Json(Value::Array(kept))).execute(&state.db).await?;
            super::uploads::delete_files(&state, a.ch.id, &removed).await;
        }
    }
    let row = state.messages.get(a.ch.id, row.id).await?.ok_or_else(ApiError::unknown_message)?;
    let v = crate::views::messages_json(&state, std::slice::from_ref(&row)).await?.remove(0);
    let mut event = v.clone();
    if let Some(gid) = a.ch.guild_id {
        event["guild_id"] = json!(gid.to_string());
    }
    state.dispatch(a.target(), "MESSAGE_UPDATE", event);
    if (b.content.is_some() || b.flags.is_some()) && (a.ch.guild_id.is_none() || a.has(perm::EMBED_LINKS)) {
        crate::unfurl::spawn(&state, a.target(), a.ch.guild_id, a.ch.id, row.id, row.content.clone(), row.flags as i64);
    }
    Ok(Json(v))
}

async fn delete_message(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    AuditReason(reason): AuditReason,
    Path((channel_id, message_id)): Path<(String, String)>,
) -> ApiResult<Response> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    let mid = parse_id("message_id", &message_id)?;
    let m = state.messages.get(a.ch.id, mid).await?.ok_or_else(ApiError::unknown_message)?;
    if m.author_id != me.id && !(a.ch.guild_id.is_some() && a.has(perm::MANAGE_MESSAGES)) {
        return Err(ApiError::missing_permissions());
    }
    state.messages.delete(a.ch.id, mid).await?;
    let mut ev = json!({"id": mid.to_string(), "channel_id": a.ch.id.to_string()});
    if let Some(g) = a.ch.guild_id {
        ev["guild_id"] = json!(g.to_string());
    }
    sqlx::query("DELETE FROM reactions WHERE message_id = $1").bind(mid).execute(&state.db).await?;
    super::uploads::delete_files(&state, a.ch.id, m.attachments.0.as_array().map(|v| v.as_slice()).unwrap_or(&[])).await;
    state.dispatch(a.target(), "MESSAGE_DELETE", ev);
    if channel_type::is_thread(a.ch.kind) {
        super::threads::on_message_deleted(&state, a.ch.id, 1).await?;
    }
    if let (Some(gid), true) = (a.ch.guild_id, m.author_id != me.id) {
        super::audit::log_with(&state, gid, me.id, 72, Some(m.author_id), reason.as_deref(), json!([]), Some(json!({"channel_id": a.ch.id.to_string(), "count": "1"}))).await;
    }
    Ok(no_content())
}

#[derive(Deserialize)]
struct BulkDelete {
    messages: Vec<String>,
}

async fn bulk_delete(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path(channel_id): Path<String>,
    Json(b): Json<BulkDelete>,
) -> ApiResult<Response> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    if a.ch.guild_id.is_none() {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"));
    }
    a.require(perm::MANAGE_MESSAGES)?;
    if b.messages.len() < 2 || b.messages.len() > 100 {
        return Err(ApiError::field("messages", "BASE_TYPE_BAD_LENGTH", "Must be between 2 and 100 in length."));
    }
    let two_weeks_ago = chrono::Utc::now().timestamp_millis() - 14 * 86400 * 1000;
    let min_id = crate::snowflake::from_timestamp_ms(two_weeks_ago.max(0) as u64);
    let mut ids = vec![];
    for s in &b.messages {
        let id = parse_id("messages", s)?;
        if id < min_id {
            return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50034, "You can only bulk delete messages that are under 14 days old."));
        }
        ids.push(id);
    }
    let deleted = state.messages.bulk_delete(a.ch.id, &ids).await?;
    sqlx::query("DELETE FROM reactions WHERE message_id = ANY($1)").bind(&deleted).execute(&state.db).await?;
    if channel_type::is_thread(a.ch.kind) {
        super::threads::on_message_deleted(&state, a.ch.id, deleted.len() as i64).await?;
    }
    state.dispatch(
        a.target(),
        "MESSAGE_DELETE_BULK",
        json!({"ids": deleted.iter().map(|i| i.to_string()).collect::<Vec<_>>(), "channel_id": a.ch.id.to_string(), "guild_id": a.guild_id_json()}),
    );
    Ok(no_content())
}

// ----- pins -----

// ----- DMs addressed by user -----

/// The DM channel between two users, if there is one.
async fn dm_with(state: &State, me: i64, other: &str) -> ApiResult<Option<i64>> {
    let other = parse_id("user_id", other)?;
    Ok(sqlx::query_scalar(
        "SELECT c.id FROM channels c
         JOIN channel_recipients a ON a.channel_id = c.id AND a.user_id = $1
         JOIN channel_recipients b ON b.channel_id = c.id AND b.user_id = $2
         WHERE c.type = 1 LIMIT 1",
    )
    .bind(me)
    .bind(other)
    .fetch_optional(&state.db)
    .await?)
}

async fn list_dm_messages(state: AxState<State>, auth: Auth, Path(user_id): Path<String>, q: Query<ListQuery>) -> ApiResult<Json<Value>> {
    let cid = dm_with(&state.0, auth.0.id, &user_id).await?.ok_or_else(ApiError::unknown_channel)?;
    list_messages(state, auth, Path(cid.to_string()), q).await
}

async fn create_dm_message(
    state: AxState<State>,
    auth: Auth,
    Path(user_id): Path<String>,
    body: super::uploads::MessageBody<CreateMessage>,
) -> ApiResult<Json<Value>> {
    let cid = match dm_with(&state.0, auth.0.id, &user_id).await? {
        Some(c) => c,
        None => {
            let other = parse_id("user_id", &user_id)?;
            let ch = super::users::create_private(&state.0, &auth.0, vec![other], false).await?;
            parse_id("channel_id", ch["id"].as_str().unwrap_or_default())?
        }
    };
    create_message(state, auth, Path(cid.to_string()), body).await
}

async fn edit_dm_message(
    state: AxState<State>,
    auth: Auth,
    Path((user_id, message_id)): Path<(String, String)>,
    body: Json<EditMessage>,
) -> ApiResult<Json<Value>> {
    let cid = dm_with(&state.0, auth.0.id, &user_id).await?.ok_or_else(ApiError::unknown_channel)?;
    edit_message(state, auth, Path((cid.to_string(), message_id)), body).await
}

async fn delete_dm_message(
    state: AxState<State>,
    auth: Auth,
    reason: AuditReason,
    Path((user_id, message_id)): Path<(String, String)>,
) -> ApiResult<Response> {
    let cid = dm_with(&state.0, auth.0.id, &user_id).await?.ok_or_else(ApiError::unknown_channel)?;
    delete_message(state, auth, reason, Path((cid.to_string(), message_id))).await
}

#[derive(Deserialize)]
struct ChannelIds {
    channel_ids: Vec<String>,
}

/// POST /users/@me/channels/bulk-leave: leave many group DMs at once.
async fn bulk_leave(AxState(state): AxState<State>, Auth(me): Auth, Json(b): Json<ChannelIds>) -> ApiResult<Response> {
    if b.channel_ids.is_empty() || b.channel_ids.len() > 1000 {
        return Err(ApiError::field("channel_ids", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 1000 in length."));
    }
    for id in &b.channel_ids {
        let Ok(a) = channel_access(&state, id, me.id).await else { continue };
        if a.ch.kind == channel_type::GROUP_DM {
            leave_group(&state, &a, me.id).await?;
        }
    }
    Ok(no_content())
}

/// PUT /channels/recipients/@me/batch-reject: there are no message requests here, so this
/// just closes the listed DMs for the caller, like rejecting would.
async fn batch_reject(AxState(state): AxState<State>, Auth(me): Auth, Json(b): Json<ChannelIds>) -> ApiResult<Json<Value>> {
    if b.channel_ids.len() > 50 {
        return Err(ApiError::field("channel_ids", "BASE_TYPE_MAX_LENGTH", "Must be 50 or fewer in length."));
    }
    let mut out = Vec::new();
    for id in &b.channel_ids {
        let a = channel_access(&state, id, me.id).await?;
        if a.ch.kind != channel_type::DM {
            return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"));
        }
        let v = channel_json(&state, &a, me.id).await?;
        state.dispatch_user(me.id, "CHANNEL_DELETE", v.clone());
        out.push(v);
    }
    Ok(Json(Value::Array(out)))
}

async fn supplemental_data(Auth(_me): Auth) -> Json<Value> {
    Json(json!([]))
}

async fn list_pins(AxState(state): AxState<State>, Auth(me): Auth, Path(channel_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    if !a.has(perm::READ_MESSAGE_HISTORY) {
        return Ok(Json(json!([])));
    }
    let msgs = state.messages.pinned(a.ch.id).await?;
    let mut v = crate::views::messages_json(&state, &msgs).await?;
    crate::views::with_reactions(&state, me.id, &mut v).await?;
    Ok(Json(Value::Array(v)))
}

async fn list_pins_v2(AxState(state): AxState<State>, Auth(me): Auth, Path(channel_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    if !a.has(perm::READ_MESSAGE_HISTORY) {
        return Ok(Json(json!({"items": [], "has_more": false})));
    }
    let msgs = state.messages.pinned(a.ch.id).await?;
    let rendered = crate::views::messages_json(&state, &msgs).await?;
    let pinned_at = a.ch.last_pin_timestamp.map(|t| ts(&t));
    let items: Vec<Value> = rendered.into_iter().map(|m| json!({"pinned_at": pinned_at, "message": m})).collect();
    Ok(Json(json!({"items": items, "has_more": false})))
}

async fn set_pin(state: &State, me: &UserRow, channel_id: &str, message_id: &str, pinned: bool) -> ApiResult<Response> {
    let a = channel_access(state, channel_id, me.id).await?;
    if a.ch.guild_id.is_some() && !(a.has(perm::MANAGE_MESSAGES) || a.has(perm::PIN_MESSAGES)) {
        return Err(ApiError::missing_permissions());
    }
    let mid = parse_id("message_id", message_id)?;
    state.messages.get(a.ch.id, mid).await?.ok_or_else(ApiError::unknown_message)?;
    if pinned {
        let count = state.messages.pinned(a.ch.id).await?.len();
        if count >= 50 {
            return Err(ApiError::coded(StatusCode::BAD_REQUEST, 30003, "Maximum number of pins reached (50)"));
        }
    }
    if !state.messages.set_pinned(a.ch.id, mid, pinned).await? {
        return Ok(no_content());
    }
    let now = chrono::Utc::now();
    sqlx::query("UPDATE channels SET last_pin_timestamp = $2 WHERE id = $1").bind(a.ch.id).bind(now).execute(&state.db).await?;
    state.dispatch(
        a.target(),
        "CHANNEL_PINS_UPDATE",
        json!({"guild_id": a.guild_id_json(), "channel_id": a.ch.id.to_string(), "last_pin_timestamp": ts(&now)}),
    );
    if let Some(m) = state.messages.get(a.ch.id, mid).await? {
        let mut v = crate::views::messages_json(state, std::slice::from_ref(&m)).await?.remove(0);
        if let Some(g) = a.ch.guild_id {
            v["guild_id"] = json!(g.to_string());
        }
        state.dispatch(a.target(), "MESSAGE_UPDATE", v);
        if let Some(gid) = a.ch.guild_id {
            super::audit::log_with(state, gid, me.id, if pinned { 74 } else { 75 }, Some(m.author_id), None, json!([]), Some(json!({"channel_id": a.ch.id.to_string(), "message_id": m.id.to_string()}))).await;
        }
    }
    Ok(no_content())
}

async fn pin(AxState(state): AxState<State>, Auth(me): Auth, Path((c, m)): Path<(String, String)>) -> ApiResult<Response> {
    set_pin(&state, &me, &c, &m, true).await
}

async fn unpin(AxState(state): AxState<State>, Auth(me): Auth, Path((c, m)): Path<(String, String)>) -> ApiResult<Response> {
    set_pin(&state, &me, &c, &m, false).await
}

async fn ack_pins(AxState(state): AxState<State>, Auth(me): Auth, Path(channel_id): Path<String>) -> ApiResult<Response> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    sqlx::query(
        "INSERT INTO read_states (user_id, channel_id, last_pin_timestamp) VALUES ($1,$2,now())
         ON CONFLICT (user_id, channel_id) DO UPDATE SET last_pin_timestamp = now()",
    )
    .bind(me.id)
    .bind(a.ch.id)
    .execute(&state.db)
    .await?;
    state.dispatch_user(me.id, "CHANNEL_PINS_ACK", json!({"channel_id": a.ch.id.to_string(), "timestamp": chrono::Utc::now().to_rfc3339(), "version": 0}));
    Ok(no_content())
}

// ----- typing and acks -----

async fn typing(AxState(state): AxState<State>, Auth(me): Auth, Path(channel_id): Path<String>) -> ApiResult<Response> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    a.require(perm::SEND_MESSAGES)?;
    let mut ev = json!({
        "channel_id": a.ch.id.to_string(),
        "user_id": me.id.to_string(),
        "timestamp": chrono::Utc::now().timestamp(),
    });
    if let Some(g) = a.ch.guild_id {
        ev["guild_id"] = json!(g.to_string());
        let mut member = partial_member(&state, g, me.id).await?;
        member["user"] = me.public_json();
        ev["member"] = member;
    }
    state.dispatch(a.target(), "TYPING_START", ev);
    Ok(no_content())
}

#[derive(Deserialize, Default)]
struct AckBody {
    #[serde(default)]
    manual: Option<bool>,
    #[serde(default)]
    mention_count: Option<i32>,
}

pub async fn ack(state: &State, user_id: i64, channel_id: i64, message_id: i64, mention_count: i32, manual: bool) -> ApiResult<()> {
    sqlx::query(
        "INSERT INTO read_states (user_id, channel_id, last_message_id, mention_count) VALUES ($1,$2,$3,$4)
         ON CONFLICT (user_id, channel_id) DO UPDATE SET last_message_id = EXCLUDED.last_message_id, mention_count = EXCLUDED.mention_count",
    )
    .bind(user_id)
    .bind(channel_id)
    .bind(message_id)
    .bind(mention_count)
    .execute(&state.db)
    .await?;
    let mut ev = json!({
        "channel_id": channel_id.to_string(),
        "message_id": message_id.to_string(),
        "version": chrono::Utc::now().timestamp_millis(),
        "ack_type": 0,
    });
    if manual {
        ev["manual"] = json!(true);
        ev["mention_count"] = json!(mention_count);
    }
    state.dispatch_user(user_id, "MESSAGE_ACK", ev);
    Ok(())
}

async fn ack_message(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((channel_id, message_id)): Path<(String, String)>,
    body: Option<Json<AckBody>>,
) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    let mid = parse_id("message_id", &message_id)?;
    let b = body.map(|b| b.0).unwrap_or_default();
    ack(&state, me.id, a.ch.id, mid, b.mention_count.unwrap_or(0).max(0), b.manual.unwrap_or(false)).await?;
    Ok(Json(json!({"token": null})))
}

// ----- invites and overwrites -----

#[derive(Deserialize, Default)]
struct CreateInvite {
    max_age: Option<i64>,
    max_uses: Option<i32>,
    temporary: Option<bool>,
    unique: Option<bool>,
    /// Only these users may see and accept it (at most 1000).
    target_user_ids: Option<Vec<String>>,
    /// Roles given to those who join with it.
    role_ids: Option<Vec<String>>,
}

/// The body of an invite request: JSON, or a form with `payload_json` and a
/// `target_users_file` CSV. Err is the 400 for a bad CSV.
async fn invite_body(state: &State, req: axum::extract::Request) -> ApiResult<Result<(CreateInvite, Option<Vec<i64>>), Response>> {
    use axum::extract::FromRequest;
    let multipart = req.headers().get(axum::http::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|v| v.starts_with("multipart/form-data"));
    let bad_json = |e: serde_json::Error| ApiError::coded(StatusCode::BAD_REQUEST, 50109, format!("The request body contains invalid JSON. ({e})"));
    if !multipart {
        let bytes = axum::body::Bytes::from_request(req, state).await.map_err(|_| ApiError::coded(StatusCode::BAD_REQUEST, 50109, "The request body contains invalid JSON."))?;
        if bytes.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(Ok((CreateInvite::default(), None)));
        }
        return Ok(Ok((serde_json::from_slice(&bytes).map_err(bad_json)?, None)));
    }
    let mut mp = axum::extract::Multipart::from_request(req, state).await.map_err(|e| ApiError::coded(StatusCode::BAD_REQUEST, 50109, format!("Invalid form body ({e})")))?;
    let bad = |e: axum::extract::multipart::MultipartError| ApiError::coded(StatusCode::BAD_REQUEST, 50109, format!("Invalid form body ({e})"));
    let (mut body, mut file) = (CreateInvite::default(), None);
    while let Some(mut f) = mp.next_field().await.map_err(bad)? {
        let name = f.name().unwrap_or("").to_string();
        let mut data = Vec::new();
        while let Some(c) = f.chunk().await.map_err(bad)? {
            data.extend_from_slice(&c);
            if data.len() > 64 * 1024 {
                return Err(ApiError::field(&name, "BINARY_TYPE_MAX_SIZE", "File cannot be larger than 64 kb."));
            }
        }
        match name.as_str() {
            "payload_json" => body = serde_json::from_slice(&data).map_err(bad_json)?,
            "target_users_file" => match super::invite_targets::parse_csv(&String::from_utf8_lossy(&data)) {
                Ok(ids) => file = Some(ids),
                Err(errs) => return Ok(Err(super::invite_targets::csv_error(errs))),
            },
            _ => {}
        }
    }
    Ok(Ok((body, file)))
}

fn invite_code() -> String {
    use rand::Rng;
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rng = rand::thread_rng();
    (0..8).map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char).collect()
}

async fn create_invite(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    AuditReason(reason): AuditReason,
    Path(channel_id): Path<String>,
    req: axum::extract::Request,
) -> ApiResult<Response> {
    use axum::response::IntoResponse;
    let a = channel_access(&state, &channel_id, me.id).await?;
    let Some(gid) = a.ch.guild_id else {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"));
    };
    a.require(perm::CREATE_INSTANT_INVITE)?;
    let (b, file) = match invite_body(&state, req).await? {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    if file.is_some() && b.target_user_ids.is_some() {
        return Err(ApiError::field("target_user_ids", "BASE_TYPE_INVALID", "target_user_ids and target_users_file can't be sent together."));
    }
    let targets = match (file, &b.target_user_ids) {
        (Some(ids), _) if ids.len() > super::invite_targets::MAX_TARGETS => {
            return Ok(super::invite_targets::csv_error(vec![format!("A file can list at most {} users", super::invite_targets::MAX_TARGETS)]))
        }
        (Some(ids), _) => Some(ids),
        (None, Some(list)) => Some(super::invite_targets::parse_targets("target_user_ids", list)?),
        (None, None) => None,
    };
    let role_ids = invite_roles(&state, gid, a.ctx.as_ref(), b.role_ids.as_deref().unwrap_or(&[])).await?;
    let max_age = b.max_age.unwrap_or(86400).clamp(0, state.cfg.limits.invite_max_age_secs.max(0));
    let max_uses = b.max_uses.unwrap_or(0).clamp(0, 100);
    let temporary = b.temporary.unwrap_or(false);
    // Reuse a matching invite unless asked for a unique one.
    if b.unique != Some(true) && targets.is_none() && role_ids.is_empty() {
        let existing = sqlx::query_as::<_, InviteRow>(
            "SELECT * FROM invites WHERE channel_id = $1 AND inviter_id = $2 AND max_age = $3 AND max_uses = $4 AND temporary = $5
             AND (expires_at IS NULL OR expires_at > now() + interval '1 hour') LIMIT 1",
        )
        .bind(a.ch.id)
        .bind(me.id)
        .bind(max_age as i32)
        .bind(max_uses)
        .bind(temporary)
        .fetch_optional(&state.db)
        .await?;
        // Never hand back a targeted invite or one that gives roles.
        let existing = match existing {
            Some(i) if super::invite_targets::extras(&state, &i.code).await?.0 || !super::invite_targets::extras(&state, &i.code).await?.1.is_empty() => None,
            e => e,
        };
        if let Some(inv) = existing.filter(|i| !i.expired()) {
            return Ok(Json(super::invites::invite_json(&state, &inv, true, false).await?).into_response());
        }
    }
    let expires_at = if max_age > 0 { Some(chrono::Utc::now() + chrono::Duration::seconds(max_age)) } else { None };
    let mut inv = None;
    for _ in 0..5 {
        let r = sqlx::query_as::<_, InviteRow>(
            "INSERT INTO invites (code, guild_id, channel_id, inviter_id, max_age, max_uses, temporary, expires_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT (code) DO NOTHING RETURNING *",
        )
        .bind(invite_code())
        .bind(gid)
        .bind(a.ch.id)
        .bind(me.id)
        .bind(max_age as i32)
        .bind(max_uses)
        .bind(temporary)
        .bind(expires_at)
        .fetch_optional(&state.db)
        .await?;
        if r.is_some() {
            inv = r;
            break;
        }
    }
    let inv = inv.ok_or_else(|| ApiError::Internal("could not allocate invite code".into()))?;
    if !role_ids.is_empty() {
        sqlx::query("UPDATE invites SET role_ids = $2 WHERE code = $1").bind(&inv.code).bind(&role_ids).execute(&state.db).await?;
    }
    if let Some(ids) = &targets {
        super::invite_targets::set_targets(&state, &inv.code, ids, true).await?;
    }
    let v = super::invites::invite_json(&state, &inv, true, false).await?;
    let mut ev = v.clone();
    ev["guild_id"] = json!(gid.to_string());
    ev["channel_id"] = json!(a.ch.id.to_string());
    state.dispatch(Target::Guild { guild_id: gid, channel_id: Some(a.ch.id) }, "INVITE_CREATE", ev);
    super::audit::log(&state, gid, me.id, 40, None, reason.as_deref(), json!([{"key": "code", "new_value": inv.code}, {"key": "channel_id", "new_value": a.ch.id.to_string()}, {"key": "max_uses", "new_value": inv.max_uses}, {"key": "max_age", "new_value": inv.max_age}])).await;
    Ok(Json(v).into_response())
}

/// Checks the roles an invite would give: needs MANAGE_ROLES, and each role must be
/// below the creator's highest, grant nothing they lack, and not be @everyone or managed.
async fn invite_roles(state: &State, gid: i64, ctx: Option<&PermContext>, ids: &[String]) -> ApiResult<Vec<i64>> {
    if ids.is_empty() {
        return Ok(vec![]);
    }
    let ctx = ctx.ok_or_else(ApiError::missing_permissions)?;
    if !ctx.has(perm::MANAGE_ROLES) {
        return Err(ApiError::missing_permissions());
    }
    let roles = crate::db::roles(&state.db, gid).await?;
    let (top, base) = (ctx.top_position(&roles), ctx.base());
    let mut out = vec![];
    for (i, s) in ids.iter().enumerate() {
        let id = s.parse::<i64>().map_err(|_| ApiError::field(&format!("role_ids.{i}"), "NUMBER_TYPE_COERCE", format!("Value \"{s}\" is not snowflake.")))?;
        let r = roles.iter().find(|r| r.id == id && r.id != gid && !r.managed).ok_or_else(ApiError::unknown_role)?;
        if r.position >= top || (r.permissions as u64) & !base != 0 {
            return Err(ApiError::missing_permissions());
        }
        if !out.contains(&id) {
            out.push(id);
        }
    }
    Ok(out)
}

async fn list_channel_invites(AxState(state): AxState<State>, Auth(me): Auth, Path(channel_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    a.require(perm::MANAGE_CHANNELS)?;
    let rows = sqlx::query_as::<_, InviteRow>("SELECT * FROM invites WHERE channel_id = $1 ORDER BY created_at DESC")
        .bind(a.ch.id)
        .fetch_all(&state.db)
        .await?;
    let mut out = vec![];
    for inv in rows.iter().filter(|i| !i.expired()) {
        out.push(super::invites::invite_json(&state, inv, true, false).await?);
    }
    Ok(Json(Value::Array(out)))
}

#[derive(Deserialize)]
struct OverwriteBody {
    #[serde(rename = "type", deserialize_with = "crate::models::int_or_string")]
    kind: i64,
    #[serde(default, with = "crate::models::perm_string")]
    allow: u64,
    #[serde(default, with = "crate::models::perm_string")]
    deny: u64,
}

async fn put_overwrite(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((channel_id, overwrite_id)): Path<(String, String)>,
    Json(b): Json<OverwriteBody>,
) -> ApiResult<Response> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    let Some(gid) = a.ch.guild_id else {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"));
    };
    a.require(perm::MANAGE_ROLES)?;
    let oid = parse_id("overwrite_id", &overwrite_id)?;
    let mut ows: Vec<Overwrite> = a.ch.overwrites().to_vec();
    ows.retain(|o| o.id != oid);
    ows.push(Overwrite { id: oid, kind: b.kind, allow: b.allow, deny: b.deny });
    check_overwrite_edit(&a, a.ch.overwrites(), &ows)?;
    save_overwrites(&state, gid, a.ch.id, &ows).await?;
    Ok(no_content())
}

async fn delete_overwrite(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((channel_id, overwrite_id)): Path<(String, String)>,
) -> ApiResult<Response> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    let Some(gid) = a.ch.guild_id else {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"));
    };
    a.require(perm::MANAGE_ROLES)?;
    let oid = parse_id("overwrite_id", &overwrite_id)?;
    let mut ows: Vec<Overwrite> = a.ch.overwrites().to_vec();
    ows.retain(|o| o.id != oid);
    check_overwrite_edit(&a, a.ch.overwrites(), &ows)?;
    save_overwrites(&state, gid, a.ch.id, &ows).await?;
    Ok(no_content())
}

/// Overwrites may only allow, deny or clear permissions the editor holds in
/// the channel, as on Discord. Administrators may change anything.
fn check_overwrite_edit(a: &Access, old: &[Overwrite], new: &[Overwrite]) -> ApiResult<()> {
    if !crate::permissions::overwrites_valid(new) {
        return Err(ApiError::field("permission_overwrites", "BASE_TYPE_BAD_LENGTH", "Invalid permission overwrites."));
    }
    let admin = a.ctx.as_ref().is_some_and(|c| c.has(perm::ADMINISTRATOR));
    if !admin && crate::permissions::overwrite_changes(old, new) & !a.perms != 0 {
        return Err(ApiError::missing_permissions());
    }
    Ok(())
}

async fn save_overwrites(state: &State, gid: i64, cid: i64, ows: &[Overwrite]) -> ApiResult<()> {
    sqlx::query("UPDATE channels SET permission_overwrites = $2 WHERE id = $1").bind(cid).bind(sqlx::types::Json(ows)).execute(&state.db).await?;
    crate::db::bump_guild_version(&state.db, gid).await?;
    let ch = crate::db::channel(&state.db, cid).await?.ok_or_else(ApiError::unknown_channel)?;
    state.dispatch(Target::Guild { guild_id: gid, channel_id: None }, "CHANNEL_UPDATE", ch.json(true));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mentions_are_parsed() {
        let m = parse_mentions("hi <@123> and <@!456> <@&789> @everyone <@abc> <@>");
        assert_eq!(m.users, vec![123, 456]);
        assert_eq!(m.roles, vec![789]);
        assert!(m.everyone);
        let m = parse_mentions("no pings here");
        assert_eq!(m, Mentions::default());
    }
}

#[derive(Deserialize)]
struct Greet {
    sticker_ids: Vec<String>,
    #[serde(default)]
    allowed_mentions: Option<AllowedMentions>,
    #[serde(default)]
    message_reference: Option<Value>,
}

/// A sticker "wave" in a DM, or as a reply to a member-join system message.
async fn greet(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path(channel_id): Path<String>,
    Json(b): Json<Greet>,
) -> ApiResult<Json<Value>> {
    if b.sticker_ids.len() != 1 {
        return Err(ApiError::field("sticker_ids", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 1 in length."));
    }
    let a = channel_access(&state, &channel_id, me.id).await?;
    let is_dm = a.ch.kind == channel_type::DM || a.ch.kind == channel_type::GROUP_DM;
    if !is_dm {
        let reply_to = b.message_reference.as_ref().and_then(|r| r["message_id"].as_str()).and_then(|m| m.parse::<i64>().ok());
        let target = match reply_to {
            Some(mid) => state.messages.get(a.ch.id, mid).await?,
            None => None,
        };
        if !target.is_some_and(|m| m.kind == 7) {
            return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"));
        }
    }
    let body = CreateMessage {
        sticker_ids: Some(b.sticker_ids),
        allowed_mentions: b.allowed_mentions,
        message_reference: b.message_reference,
        ..Default::default()
    };
    create_message(AxState(state), Auth(me), Path(channel_id), super::uploads::MessageBody { payload: body, files: vec![] }).await
}

/// The command, its name and options behind a message an interaction created.
async fn interaction_data(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((channel_id, message_id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    if a.ch.guild_id.is_some() && a.perms & perm::READ_MESSAGE_HISTORY == 0 {
        return Err(ApiError::missing_permissions());
    }
    let mid = parse_id("message_id", &message_id)?;
    let m = state.messages.get(a.ch.id, mid).await?.ok_or_else(ApiError::unknown_message)?;
    let extra = m.extra.as_ref().map(|e| e.0.clone()).unwrap_or(Value::Null);
    let meta = &extra["interaction_metadata"];
    let ix_id = meta["id"].as_str().and_then(|s| s.parse::<i64>().ok()).ok_or_else(unknown_interaction)?;
    let app_id = extra["application_id"].as_str().and_then(|s| s.parse::<i64>().ok());
    // The interaction row only lives as long as its token; after that the message's metadata is all there is.
    let (kind, name, cmd_id, options) = match super::interactions::lookup(&state, ix_id).await? {
        Some(ix) => (
            ix.kind,
            ix.data.0["name"].as_str().unwrap_or("").to_string(),
            ix.data.0["id"].as_str().and_then(|s| s.parse::<i64>().ok()),
            ix.data.0.get("options").cloned(),
        ),
        None => (meta["type"].as_i64().unwrap_or(2) as i16, meta["name"].as_str().unwrap_or("").to_string(), None, None),
    };
    if name.is_empty() {
        return Err(unknown_interaction());
    }
    let cmd = match cmd_id {
        Some(id) => super::applications::command(&state, id).await?,
        None => match app_id {
            Some(app) => {
                let root = name.split(' ').next().unwrap_or("").to_string();
                super::applications::command_by_name(&state, app, a.ch.guild_id, &root).await?
            }
            None => None,
        },
    };
    let mut full = name.clone();
    let mut opts = options.clone().unwrap_or(Value::Null);
    // Subcommand groups and subcommands become part of the name.
    while let Some(first) = opts.as_array().and_then(|o| o.first()).cloned() {
        if matches!(first["type"].as_i64(), Some(1) | Some(2)) {
            full.push(' ');
            full.push_str(first["name"].as_str().unwrap_or(""));
            opts = first.get("options").cloned().unwrap_or(Value::Null);
        } else {
            break;
        }
    }
    let mut v = json!({
        "id": ix_id.to_string(),
        "type": kind,
        "name": full,
        "application_command": cmd.map(|c| c.json(false)),
    });
    if let Some(o) = options {
        v["options"] = o;
    }
    Ok(Json(v))
}

fn unknown_interaction() -> ApiError {
    ApiError::coded(StatusCode::NOT_FOUND, 10062, "Unknown interaction")
}

/// Conversation summaries are written by a language model on Discord; none are made here.
async fn summaries(AxState(state): AxState<State>, Auth(me): Auth, Path(channel_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    if a.ch.guild_id.is_some() && a.perms & perm::READ_MESSAGE_HISTORY == 0 {
        return Err(ApiError::missing_permissions());
    }
    Ok(Json(json!({"summaries": []})))
}

async fn delete_summary(AxState(state): AxState<State>, Auth(me): Auth, Path((channel_id, _)): Path<(String, String)>) -> ApiResult<Response> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    if a.ch.guild_id.is_some() && a.perms & perm::MANAGE_MESSAGES == 0 {
        return Err(ApiError::missing_permissions());
    }
    Err(ApiError::coded(StatusCode::NOT_FOUND, 10000, "Unknown summary"))
}
