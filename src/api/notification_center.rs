//! The notification center (friend request items, plus recent mentions on request)
//! and the recent mentions list.

use axum::extract::{Path, Query, RawQuery, State as AxState};
use axum::response::Response;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::{no_content, parse_id, Auth};
use crate::error::{ApiError, ApiResult};
use crate::models::{MessageRow, MESSAGE_COLUMNS};
use crate::permissions as perm;
use crate::state::State;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/users/@me/notification-center/items", get(list))
        .route("/users/@me/notification-center/items/bulk-ack", post(bulk_ack))
        .route("/users/@me/notification-center/items/{item_id}", delete(delete_item))
        .route("/users/@me/notification-center/items/{item_id}/ack", post(ack))
        .route("/users/@me/mentions", get(recent_mentions))
        .route("/users/@me/mentions/{message_id}", delete(dismiss_mention))
}

#[derive(sqlx::FromRow)]
struct Item {
    id: i64,
    #[sqlx(rename = "type")]
    kind: String,
    other_user_id: Option<i64>,
    guild_id: Option<i64>,
    channel_id: Option<i64>,
    message_id: Option<i64>,
    item_enum: Option<i16>,
    body: String,
    deeplink: String,
    icon_name: Option<String>,
    acked: bool,
    completed: bool,
}

const ITEM_COLUMNS: &str = "id, type, other_user_id, guild_id, channel_id, message_id, item_enum, body, deeplink, icon_name, acked, completed";

fn sid(v: Option<i64>) -> Value {
    v.map(|i| json!(i.to_string())).unwrap_or(Value::Null)
}

fn blank_item(id: i64, kind: &str) -> Value {
    json!({
        "id": id.to_string(), "bundle_id": format!("{kind}:{id}"), "type": kind, "item_enum": null,
        "body": "", "acked": false, "deeplink": "", "icon_url": null, "icon_name": null,
        "other_user": null, "message": null, "completed": false, "guild_id": null,
        "message_id": null, "message_channel_id": null, "guild_scheduled_event_id": null,
        "disable_action": false, "callout": null, "application": null, "emoji_id": null, "emoji_name": null,
        "message_content": null, "message_embed_count": null, "message_attachment_count": null,
        "message_sticker_count": null, "is_voice_message": false,
    })
}

async fn item_json(state: &State, it: &Item) -> ApiResult<Value> {
    let mut v = blank_item(it.id, &it.kind);
    v["item_enum"] = json!(it.item_enum);
    v["body"] = json!(it.body);
    v["deeplink"] = json!(it.deeplink);
    v["icon_name"] = json!(it.icon_name);
    v["acked"] = json!(it.acked);
    v["completed"] = json!(it.completed);
    v["guild_id"] = sid(it.guild_id);
    v["message_id"] = sid(it.message_id);
    v["message_channel_id"] = sid(it.channel_id);
    if let Some(uid) = it.other_user_id {
        if let Some(u) = crate::db::user(&state.db, uid).await? {
            v["bundle_id"] = json!(format!("{}:{uid}", it.kind));
            v["other_user"] = u.public_json();
        }
    }
    Ok(v)
}

/// Adds an item for `user_id` and tells their sessions. Failures are logged, not returned,
/// since the item is a side effect of something that already happened.
pub async fn create(state: &State, user_id: i64, kind: &str, other_user: Option<i64>, body: &str, deeplink: &str) {
    let id = state.ids.next();
    let res: sqlx::Result<Item> = sqlx::query_as(&format!(
        "INSERT INTO notification_items (id, user_id, type, other_user_id, body, deeplink) VALUES ($1,$2,$3,$4,$5,$6) RETURNING {ITEM_COLUMNS}"
    ))
    .bind(id)
    .bind(user_id)
    .bind(kind)
    .bind(other_user)
    .bind(body)
    .bind(deeplink)
    .fetch_one(&state.db)
    .await;
    match res {
        Ok(it) => match item_json(state, &it).await {
            Ok(v) => state.dispatch_user(user_id, "NOTIFICATION_CENTER_ITEM_CREATE", v),
            Err(e) => tracing::warn!("notification item render: {e:?}"),
        },
        Err(e) => tracing::warn!("notification item insert: {e}"),
    }
}

/// Marks a user's items of `kind` about `other_user` as done (a friend request was answered).
pub async fn complete(state: &State, user_id: i64, kind: &str, other_user: i64) {
    let ids: sqlx::Result<Vec<i64>> = sqlx::query_scalar(
        "UPDATE notification_items SET completed = TRUE, acked = TRUE WHERE user_id = $1 AND type = $2 AND other_user_id = $3 AND NOT completed RETURNING id",
    )
    .bind(user_id)
    .bind(kind)
    .bind(other_user)
    .fetch_all(&state.db)
    .await;
    for id in ids.unwrap_or_default() {
        state.dispatch_user(user_id, "NOTIFICATION_CENTER_ITEMS_ACK", json!({"id": id.to_string()}));
    }
}

fn flag(v: Option<&String>, default: bool) -> bool {
    v.map(|s| matches!(s.as_str(), "true" | "True" | "1")).unwrap_or(default)
}

#[derive(Deserialize)]
struct ListQuery {
    after: Option<String>,
    with_mentions: Option<String>,
    roles_filter: Option<String>,
    everyone_filter: Option<String>,
    limit: Option<i64>,
}

fn limit_of(l: Option<i64>) -> ApiResult<i64> {
    let l = l.unwrap_or(25);
    if !(1..=100).contains(&l) {
        return Err(ApiError::field("limit", "NUMBER_TYPE_MAX", "int value should be between 1 and 100."));
    }
    Ok(l)
}

async fn list(AxState(state): AxState<State>, Auth(me): Auth, Query(q): Query<ListQuery>) -> ApiResult<Json<Value>> {
    let limit = limit_of(q.limit)?;
    // `after` pages towards older items, as the client passes the last cursor it got.
    let before = q.after.as_deref().map(|a| parse_id("after", a)).transpose()?.unwrap_or(i64::MAX);
    let rows: Vec<Item> = sqlx::query_as(&format!(
        "SELECT {ITEM_COLUMNS} FROM notification_items WHERE user_id = $1 AND id < $2 ORDER BY id DESC LIMIT $3"
    ))
    .bind(me.id)
    .bind(before)
    .bind(limit + 1)
    .fetch_all(&state.db)
    .await?;
    let mut items: Vec<(i64, Value)> = vec![];
    for it in &rows {
        items.push((it.id, item_json(&state, it).await?));
    }
    if flag(q.with_mentions.as_ref(), false) {
        let f = MentionFilter { before, guild_id: None, roles: flag(q.roles_filter.as_ref(), true), everyone: flag(q.everyone_filter.as_ref(), true) };
        let msgs = mentions(&state, me.id, &f, limit + 1).await?;
        let rendered = crate::views::messages_json(&state, &msgs).await?;
        for (m, v) in msgs.iter().zip(rendered) {
            let kind = if m.kind == 19 && m.mentions.contains(&me.id) { "reply_mention" } else { "recent_mention" };
            let mut it = blank_item(m.id, kind);
            it["bundle_id"] = json!(format!("mention:{}", m.id));
            it["acked"] = json!(false);
            it["guild_id"] = sid(m.guild_id);
            it["message_id"] = json!(m.id.to_string());
            it["message_channel_id"] = json!(m.channel_id.to_string());
            it["other_user"] = v["author"].clone();
            it["message_content"] = json!(m.content);
            it["message_embed_count"] = json!(m.embeds.0.as_array().map(|a| a.len()).unwrap_or(0));
            it["message_attachment_count"] = json!(m.attachments.0.as_array().map(|a| a.len()).unwrap_or(0));
            it["message_sticker_count"] = json!(m.sticker_items.0.as_array().map(|a| a.len()).unwrap_or(0));
            it["is_voice_message"] = json!(m.flags & (1 << 13) != 0);
            it["deeplink"] = json!(format!("https://discord.com/channels/{}/{}/{}", m.guild_id.map(|g| g.to_string()).unwrap_or("@me".into()), m.channel_id, m.id));
            it["message"] = v;
            items.push((m.id, it));
        }
        items.sort_by_key(|i| std::cmp::Reverse(i.0));
    }
    let has_more = items.len() as i64 > limit;
    items.truncate(limit as usize);
    let cursor = if has_more { items.last().map(|(id, _)| json!(id.to_string())).unwrap_or(Value::Null) } else { Value::Null };
    Ok(Json(json!({
        "limit": limit,
        "items": items.into_iter().map(|(_, v)| v).collect::<Vec<_>>(),
        "cursor": cursor,
        "has_more": has_more,
    })))
}

#[derive(Deserialize, Default)]
struct DeleteBody {
    item_type: Option<String>,
}

async fn delete_item(AxState(state): AxState<State>, Auth(me): Auth, Path(item_id): Path<String>, body: Option<Json<DeleteBody>>) -> ApiResult<Response> {
    let id = parse_id("item_id", &item_id)?;
    let kind = body.and_then(|b| b.0.item_type);
    let removed = if kind.as_deref() == Some("mention") {
        dismiss(&state, me.id, id).await?;
        true
    } else {
        let n = sqlx::query("DELETE FROM notification_items WHERE user_id = $1 AND id = $2").bind(me.id).bind(id).execute(&state.db).await?.rows_affected();
        if n == 0 && kind.is_none() {
            // Mentions carry the message id; without a type, treat an unknown id as one.
            dismiss(&state, me.id, id).await?;
        }
        true
    };
    if removed {
        state.dispatch_user(me.id, "NOTIFICATION_CENTER_ITEM_DELETE", json!({"id": id.to_string(), "user_id": me.id.to_string()}));
    }
    Ok(no_content())
}

async fn ack_ids(state: &State, uid: i64, ids: &[i64]) -> ApiResult<()> {
    let done: Vec<i64> = sqlx::query_scalar("UPDATE notification_items SET acked = TRUE WHERE user_id = $1 AND id = ANY($2) RETURNING id")
        .bind(uid)
        .bind(ids)
        .fetch_all(&state.db)
        .await?;
    for id in done {
        state.dispatch_user(uid, "NOTIFICATION_CENTER_ITEMS_ACK", json!({"id": id.to_string()}));
    }
    Ok(())
}

async fn ack(AxState(state): AxState<State>, Auth(me): Auth, Path(item_id): Path<String>) -> ApiResult<Response> {
    let id = parse_id("item_id", &item_id)?;
    ack_ids(&state, me.id, &[id]).await?;
    Ok(no_content())
}

/// item_ids can come repeated (`item_ids=1&item_ids=2`) or comma separated, in the query or a JSON body.
async fn bulk_ack(AxState(state): AxState<State>, Auth(me): Auth, RawQuery(raw): RawQuery, body: Option<Json<Value>>) -> ApiResult<Response> {
    let mut ids = vec![];
    for (k, v) in url::form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
        if k == "item_ids" || k == "item_ids[]" {
            for part in v.split(',').filter(|p| !p.is_empty()) {
                ids.push(parse_id("item_ids", part)?);
            }
        }
    }
    if let Some(Json(b)) = body {
        for v in b["item_ids"].as_array().into_iter().flatten() {
            let s = v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string());
            ids.push(parse_id("item_ids", &s)?);
        }
    }
    if ids.len() > 100 {
        return Err(ApiError::field("item_ids", "BASE_TYPE_MAX_LENGTH", "Must be 100 or fewer in length."));
    }
    ack_ids(&state, me.id, &ids).await?;
    Ok(no_content())
}

struct MentionFilter {
    before: i64,
    guild_id: Option<i64>,
    roles: bool,
    everyone: bool,
}

/// Messages from the last 7 days that mention the user (directly, by role or by @everyone),
/// that they can still read and haven't dismissed, newest first.
async fn mentions(state: &State, uid: i64, f: &MentionFilter, limit: i64) -> ApiResult<Vec<MessageRow>> {
    let week_ago = crate::snowflake::from_timestamp_ms((chrono::Utc::now() - chrono::Duration::days(7)).timestamp_millis() as u64);
    let mut out = vec![];
    let mut before = f.before;
    let mut perms: std::collections::HashMap<i64, bool> = std::collections::HashMap::new();
    // Read in pages, since some candidates are in channels the user can't see.
    for _ in 0..5 {
        let rows: Vec<MessageRow> = sqlx::query_as(&format!(
            "SELECT {MESSAGE_COLUMNS} FROM messages m
             WHERE m.id > $2 AND m.id < $3 AND m.author_id <> $1
               AND ($4::bigint IS NULL OR m.guild_id = $4)
               AND NOT EXISTS (SELECT 1 FROM mention_dismissals d WHERE d.user_id = $1 AND d.message_id = m.id)
               AND ($1 = ANY(m.mentions)
                    OR ($5 AND m.guild_id IS NOT NULL AND cardinality(m.mention_roles) > 0
                        AND m.mention_roles && (SELECT roles FROM members WHERE guild_id = m.guild_id AND user_id = $1))
                    OR ($6 AND m.mention_everyone AND m.guild_id IN (SELECT guild_id FROM members WHERE user_id = $1)))
             ORDER BY m.id DESC LIMIT $7"
        ))
        .bind(uid)
        .bind(week_ago)
        .bind(before)
        .bind(f.guild_id)
        .bind(f.roles)
        .bind(f.everyone)
        .bind(limit * 2)
        .fetch_all(&state.db)
        .await?;
        let done = (rows.len() as i64) < limit * 2;
        for m in rows {
            before = m.id;
            let ok = match perms.get(&m.channel_id) {
                Some(ok) => *ok,
                None => {
                    let ok = can_read(state, uid, m.channel_id).await?;
                    perms.insert(m.channel_id, ok);
                    ok
                }
            };
            if ok {
                out.push(m);
                if out.len() as i64 >= limit {
                    return Ok(out);
                }
            }
        }
        if done {
            break;
        }
    }
    Ok(out)
}

async fn can_read(state: &State, uid: i64, channel_id: i64) -> ApiResult<bool> {
    let Some(ch) = crate::db::channel(&state.db, channel_id).await? else { return Ok(false) };
    match ch.guild_id {
        Some(gid) => {
            let Some(ctx) = crate::db::perm_context(&state.db, gid, uid).await? else { return Ok(false) };
            let p = crate::db::channel_perms(&state.db, &ctx, &ch).await?;
            Ok(p & (perm::VIEW_CHANNEL | perm::READ_MESSAGE_HISTORY) == perm::VIEW_CHANNEL | perm::READ_MESSAGE_HISTORY)
        }
        None => Ok(sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM channel_recipients WHERE channel_id = $1 AND user_id = $2)")
            .bind(channel_id)
            .bind(uid)
            .fetch_one(&state.db)
            .await?),
    }
}

#[derive(Deserialize)]
struct MentionsQuery {
    before: Option<String>,
    limit: Option<i64>,
    guild_id: Option<String>,
    roles: Option<String>,
    everyone: Option<String>,
}

async fn recent_mentions(AxState(state): AxState<State>, Auth(me): Auth, Query(q): Query<MentionsQuery>) -> ApiResult<Json<Vec<Value>>> {
    let limit = limit_of(q.limit)?;
    let f = MentionFilter {
        before: q.before.as_deref().map(|b| parse_id("before", b)).transpose()?.unwrap_or(i64::MAX),
        guild_id: q.guild_id.as_deref().filter(|g| !g.is_empty() && *g != "null").map(|g| parse_id("guild_id", g)).transpose()?,
        roles: flag(q.roles.as_ref(), true),
        everyone: flag(q.everyone.as_ref(), true),
    };
    let msgs = mentions(&state, me.id, &f, limit).await?;
    let mut out = crate::views::messages_json(&state, &msgs).await?;
    crate::views::with_reactions(&state, me.id, &mut out).await?;
    for (v, m) in out.iter_mut().zip(&msgs) {
        if let Some(g) = m.guild_id {
            v["guild_id"] = json!(g.to_string());
        }
    }
    Ok(Json(out))
}

async fn dismiss(state: &State, uid: i64, message_id: i64) -> ApiResult<()> {
    sqlx::query("INSERT INTO mention_dismissals (user_id, message_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(uid)
        .bind(message_id)
        .execute(&state.db)
        .await?;
    state.dispatch_user(uid, "RECENT_MENTION_DELETE", json!({"message_id": message_id.to_string()}));
    Ok(())
}

async fn dismiss_mention(AxState(state): AxState<State>, Auth(me): Auth, Path(message_id): Path<String>) -> ApiResult<Response> {
    let id = parse_id("message_id", &message_id)?;
    dismiss(&state, me.id, id).await?;
    Ok(no_content())
}
