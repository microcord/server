//! Messages: listing, sending (with attachments, replies, mentions and polls),
//! editing, deleting, bulk delete, pins, greetings, DMs addressed by user id and
//! message requests.

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, patch, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::audit::AuditReason;
use super::{no_content, parse_id, Auth};
use crate::error::{ApiError, ApiResult};
use crate::models::*;
use crate::permissions as perm;
use crate::state::State;
use crate::store::{NewMessage, Page};
use super::channels::{channel_access, channel_json, leave_group};

pub fn routes() -> Router<State> {
    Router::new()
        .route("/channels/{channel_id}/greet", post(greet))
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
        .route("/users/@me/message-requests/supplemental-data", get(supplemental_data))
        .route("/channels/{channel_id}/messages/bulk-delete", post(bulk_delete))
        .route("/channels/{channel_id}/messages/bulk_delete", post(bulk_delete))
        .route("/channels/{channel_id}/messages/pins", get(list_pins_v2))
        .route("/channels/{channel_id}/messages/pins/{message_id}", put(pin).delete(unpin))
        .route("/channels/{channel_id}/messages/{message_id}", get(get_message).patch(edit_message).delete(delete_message))
        .route("/channels/{channel_id}/pins", get(list_pins))
        .route("/channels/{channel_id}/pins/{message_id}", put(pin).delete(unpin))
        .route("/channels/{channel_id}/pins/ack", post(ack_pins))
}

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
    enforce_nonce: Option<bool>,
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
    /// An end-to-end encrypted message (see docs/e2ee.md).
    #[serde(default)]
    microcord_e2ee: Option<Value>,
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
pub(super) async fn partial_member(state: &State, gid: i64, uid: i64) -> ApiResult<Value> {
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

    let encrypted = crate::e2ee::prepare_message(
        &state,
        &a.ch,
        &a.recipients,
        b.microcord_e2ee.as_ref(),
        crate::e2ee::PlainParts {
            content: b.content.as_deref().is_some_and(|c| !c.is_empty()),
            embeds: b.embeds.as_ref().is_some_and(|e| !e.is_empty()) || b.embed.as_ref().is_some_and(|e| !e.is_null()),
            stickers: b.sticker_ids.as_ref().is_some_and(|s| !s.is_empty()),
            poll: b.poll.as_ref().is_some_and(|p| !p.is_null()),
            components: b.components.as_ref().is_some_and(|c| !c.is_empty()),
            tts: b.tts.unwrap_or(false),
        },
    )
    .await?;
    let content = match &encrypted {
        Some(_) => state.cfg.e2ee.placeholder_text.clone(),
        None => b.content.clone().unwrap_or_default(),
    };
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
    // A client that resends after a timeout repeats its nonce: answer with the message it
    // already created. Bots only get this when they ask (enforce_nonce), as on Discord.
    // shortcut: two retries racing each other can both pass this check, upgrade with a unique index if it shows up.
    if let Some(n) = nonce.as_deref().filter(|_| b.enforce_nonce.unwrap_or(false) || !me.bot) {
        let since = crate::snowflake::from_timestamp_ms((chrono::Utc::now().timestamp_millis() as u64).saturating_sub(300_000));
        let dup: Option<i64> = sqlx::query_scalar("SELECT id FROM messages WHERE channel_id = $1 AND id > $2 AND author_id = $3 AND nonce = $4 ORDER BY id DESC LIMIT 1")
            .bind(a.ch.id)
            .bind(since)
            .bind(me.id)
            .bind(n)
            .fetch_optional(&state.db)
            .await?;
        if let Some(id) = dup {
            if let Some(m) = state.messages.get(a.ch.id, id).await? {
                let mut v = crate::views::messages_json(&state, std::slice::from_ref(&m)).await?.remove(0);
                v["nonce"] = json!(n);
                return Ok(Json(v));
            }
        }
    }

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
    if let Some(p) = &encrypted {
        users.extend(p.mentions.iter().copied());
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
    let attachments = super::uploads::build_attachments_as(&state, me.id, a.ch.id, b.attachments.clone(), files, encrypted.is_some()).await?;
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
            extra: encrypted.as_ref().map(|p| p.extra.clone()),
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
    if (a.ch.guild_id.is_none() || a.has(perm::EMBED_LINKS)) && a.ch.e2ee_ciphersuite.is_none() {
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
    #[serde(default)]
    microcord_e2ee: Option<Value>,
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
    let encrypted = crate::e2ee::prepare_edit(&state, &a.ch, &a.recipients, b.microcord_e2ee.as_ref(), b.content.is_some() || b.embeds.is_some()).await?;
    if (b.content.is_some() || b.embeds.is_some() || b.attachments.is_some() || b.components.is_some() || encrypted.is_some()) && !own {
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
    if let Some(p) = &encrypted {
        let mut mentions = p.mentions.clone();
        // Edits never remove the original reply ping.
        for u in &m.mentions {
            if !mentions.contains(u) && m.kind == 19 {
                mentions.push(*u);
            }
        }
        sqlx::query("UPDATE messages SET extra = COALESCE(extra, '{}'::jsonb) || $2, edited_timestamp = now(), mentions = $3 WHERE id = $1")
            .bind(mid)
            .bind(sqlx::types::Json(&p.extra))
            .bind(&mentions)
            .execute(&state.db)
            .await?;
    }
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
    if (b.content.is_some() || b.flags.is_some()) && (a.ch.guild_id.is_none() || a.has(perm::EMBED_LINKS)) && a.ch.e2ee_ciphersuite.is_none() {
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
            leave_group(&state, &a, me.id, me.id, false).await?;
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
