//! Channels: get, edit and delete, group DM recipients, typing, read state acks,
//! permission overwrites and channel invites. Messages are in `messages.rs`.

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::audit::AuditReason;
use super::guild_channels::{validate_channel_name, ChannelBody};
use super::{no_content, parse_id, Auth};
use crate::bus::Target;
use crate::db::PermContext;
use crate::error::{ApiError, ApiResult, FormErrors};
use crate::models::*;
use crate::permissions::{self as perm, Overwrite};
use crate::state::State;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/channels/{channel_id}", get(get_channel).patch(patch_channel).delete(delete_channel))
        .route("/channels/{channel_id}/messages/{message_id}/interaction-data", get(interaction_data))
        .route("/channels/{channel_id}/summaries", get(summaries))
        .route("/channels/{channel_id}/summaries/{summary_id}", axum::routing::delete(delete_summary))
        .route("/channels/{channel_id}/attachments", post(super::uploads::request_slots))
        .route("/attachments/{*name}", axum::routing::delete(super::uploads::cancel))
        .route("/channels/{channel_id}/messages/{message_id}/ack", post(ack_message))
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

pub(super) async fn channel_json(state: &State, a: &Access, viewer: i64) -> ApiResult<Value> {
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
    if channel_type::is_thread(a.ch.kind) {
        let b: super::threads::ThreadPatch = crate::error::from_value(raw)?;
        return super::threads::patch(&state, me.id, &a, b, reason.as_deref()).await;
    }
    let b: PatchChannel = crate::error::from_value(raw)?;
    let cid = a.ch.id;
    let b_icon = b.icon;
    let b = b.base;
    if a.ch.guild_id.is_none() {
        if a.ch.kind != channel_type::GROUP_DM {
            return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"));
        }
        let mut notices = vec![];
        if let Some(n) = &b.name {
            let n = n.trim();
            let n = if n.is_empty() { None } else { Some(n.chars().take(100).collect::<String>()) };
            if n != a.ch.name {
                sqlx::query("UPDATE channels SET name = $2 WHERE id = $1").bind(cid).bind(&n).execute(&state.db).await?;
                notices.push((4, n.unwrap_or_default()));
            }
        }
        match &b_icon {
            Some(Value::Null) => {
                sqlx::query("UPDATE channels SET icon = NULL WHERE id = $1").bind(cid).execute(&state.db).await?;
                notices.push((5, String::new()));
            }
            Some(Value::String(uri)) => {
                let hash = crate::storage::store_image(&state, "icon", &format!("channel-icons/{cid}"), Some(uri)).await?;
                sqlx::query("UPDATE channels SET icon = $2 WHERE id = $1").bind(cid).bind(hash).execute(&state.db).await?;
                notices.push((5, String::new()));
            }
            _ => {}
        }
        let a = channel_access(&state, &channel_id, me.id).await?;
        let users = crate::db::users(&state.db, &a.recipients).await?;
        for r in &a.recipients {
            state.dispatch_user(*r, "CHANNEL_UPDATE", super::users::private_channel_json(&a.ch, &a.recipients, &users, *r));
        }
        for (kind, content) in notices {
            group_notice(&state, cid, &a.recipients, me.id, kind, content, vec![]).await?;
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
    super::guild_channels::apply_channel_defaults(&state, cid, a.ch.kind, &b).await?;
    let ch = crate::db::channel(&state.db, cid).await?.ok_or_else(ApiError::unknown_channel)?;
    let v = ch.json(true);
    // Overwrite edits can hide the channel from members, so send to the whole guild.
    state.dispatch(Target::Guild { guild_id: gid, channel_id: if editing_overwrites { None } else { Some(cid) } }, "CHANNEL_UPDATE", v.clone());
    super::audit::log(&state, gid, me.id, 11, Some(cid), reason.as_deref(), json!([])).await;
    Ok(Json(v))
}

#[derive(Deserialize, Default)]
struct LeaveQuery {
    #[serde(default, deserialize_with = "crate::qbool::opt")]
    silent: Option<bool>,
}

async fn delete_channel(AxState(state): AxState<State>, Auth(me): Auth,
    AuditReason(reason): AuditReason, Path(channel_id): Path<String>,
    axum::extract::Query(q): axum::extract::Query<LeaveQuery>) -> ApiResult<Json<Value>> {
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
            leave_group(&state, &a, me.id, me.id, q.silent.unwrap_or(false)).await?;
        }
        None => {
            // Closing a DM only hides it for the caller.
            state.dispatch_user(me.id, "CHANNEL_DELETE", v.clone());
        }
    }
    Ok(Json(v))
}

/// A group DM's system message (recipient added or removed, name or icon changed), sent to
/// `to`, as Discord shows them in the conversation.
async fn group_notice(state: &State, channel_id: i64, to: &[i64], author: i64, kind: i16, content: String, mentions: Vec<i64>) -> ApiResult<()> {
    let id = state.next_id();
    let row = state
        .messages
        .insert(crate::store::NewMessage {
            id,
            channel_id,
            guild_id: None,
            author_id: author,
            content,
            tts: false,
            mention_everyone: false,
            mentions,
            mention_roles: vec![],
            kind,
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
    sqlx::query("UPDATE channels SET last_message_id = $2 WHERE id = $1").bind(channel_id).bind(id).execute(&state.db).await?;
    let mut v = crate::views::messages_json(state, std::slice::from_ref(&row)).await?.remove(0);
    v["channel_type"] = json!(channel_type::GROUP_DM);
    state.dispatch(Target::Users(to.to_vec()), "MESSAGE_CREATE", v);
    Ok(())
}

/// `actor` removed `user_id` (or left, when they're the same). `silent` skips the notice.
pub(super) async fn leave_group(state: &State, a: &Access, user_id: i64, actor: i64, silent: bool) -> ApiResult<()> {
    super::calls::recipient_removed(state, a.ch.id, user_id).await?;
    sqlx::query("DELETE FROM channel_recipients WHERE channel_id = $1 AND user_id = $2").bind(a.ch.id).bind(user_id).execute(&state.db).await?;
    if a.ch.e2ee_ciphersuite.is_some() {
        // The server asks the remaining members to drop that user's devices
        // from the MLS group; the next commit must include the removal.
        crate::e2ee::on_recipient_removed(state, a.ch.id, user_id).await?;
    }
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
    state.dispatch(Target::Users(remaining.clone()), "CHANNEL_RECIPIENT_REMOVE", json!({"channel_id": a.ch.id.to_string(), "user": user}));
    if !silent {
        group_notice(state, a.ch.id, &remaining, actor, 2, String::new(), vec![user_id]).await?;
    }
    Ok(())
}

async fn add_recipient(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((channel_id, user_id)): Path<(String, String)>,
) -> ApiResult<Response> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    // Adding someone to a 1:1 DM starts a new group DM with all three, which
    // comes back as the answer; the DM itself stays as it was.
    if a.ch.kind == channel_type::DM {
        let uid = parse_id("user_id", &user_id)?;
        let mut targets: Vec<i64> = a.recipients.iter().copied().filter(|r| *r != me.id).collect();
        targets.push(uid);
        let ch = super::users::create_private(&state, &me, targets, true).await?;
        return Ok(axum::response::IntoResponse::into_response(Json(ch)));
    }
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
    if a.ch.e2ee_ciphersuite.is_some() && state.cfg.e2ee.require_devices_to_add {
        crate::e2ee::require_devices(&state, "user_id", &[uid]).await?;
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
    group_notice(&state, a.ch.id, &all, me.id, 1, String::new(), vec![uid]).await?;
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
    leave_group(&state, &a, uid, me.id, false).await?;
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
        let mut member = super::messages::partial_member(&state, g, me.id).await?;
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
        "version": chrono::Utc::now().timestamp(), // seconds: clients read it as an int32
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
    if !multipart {
        let bytes = axum::body::Bytes::from_request(req, state).await.map_err(|_| ApiError::invalid_json())?;
        if bytes.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(Ok((CreateInvite::default(), None)));
        }
        return Ok(Ok((crate::error::from_slice(&bytes)?, None)));
    }
    let mut mp = axum::extract::Multipart::from_request(req, state).await.map_err(ApiError::multipart)?;
    let bad = |e: axum::extract::multipart::MultipartError| ApiError::multipart(e);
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
            "payload_json" => body = crate::error::from_slice(&data)?,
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
    if ids.len() > 250 {
        return Err(ApiError::field("role_ids", "BASE_TYPE_MAX_LENGTH", "Must be 250 or fewer in length."));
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
