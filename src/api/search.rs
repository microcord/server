//! Message search: `GET /guilds/{id}/messages/search` and
//! `GET /channels/{id}/messages/search`, with Discord's filters.
//!
//! Content is matched word by word (each word as a prefix) against a Postgres
//! text index, so this runs on the Postgres message store.

use axum::extract::{Path, RawQuery, State as AxState};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use sqlx::{Postgres, QueryBuilder};

use super::channels::channel_access;
use super::guilds::guild_access;
use super::{parse_id, Auth};
use crate::error::{ApiError, ApiResult};
use crate::models::{channel_type as ct, ChannelRow, MessageRow, CHANNEL_COLUMNS, MESSAGE_COLUMNS};
use crate::permissions as perm;
use crate::state::State;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/guilds/{guild_id}/messages/search", get(guild_search))
        .route("/channels/{channel_id}/messages/search", get(channel_search))
        .route("/guilds/{guild_id}/messages/search/tabs", post(guild_tabs))
        .route("/channels/{channel_id}/messages/search/tabs", post(channel_tabs))
        .route("/users/@me/messages/search/tabs", post(dm_tabs))
}

#[derive(Debug, Default, Clone)]
pub struct Filters {
    pub content: Option<String>,
    pub author_ids: Vec<i64>,
    pub author_types: Vec<String>,
    pub mentions: Vec<i64>,
    pub mention_everyone: Option<bool>,
    pub has: Vec<String>,
    pub channel_ids: Vec<i64>,
    pub min_id: Option<i64>,
    pub max_id: Option<i64>,
    pub pinned: Option<bool>,
    pub include_nsfw: bool,
    pub relevance: bool,
    pub ascending: bool,
    pub offset: i64,
    pub limit: i64,
}

fn bool_param(v: &str) -> bool {
    crate::qbool::parse(v) == Some(true)
}

/// Parses the query string. Lists come as repeated keys (`author_id=1&author_id=2`).
pub fn parse_filters(raw: &str) -> ApiResult<Filters> {
    let mut f = Filters { limit: 25, ..Default::default() };
    for (k, v) in url::form_urlencoded::parse(raw.as_bytes()) {
        let k = k.trim_end_matches("[]");
        match k {
            "content" => f.content = Some(v.into_owned()).filter(|s| !s.trim().is_empty()),
            "author_id" => f.author_ids.push(parse_id("author_id", &v)?),
            "author_type" => f.author_types.push(v.into_owned()),
            "mentions" => f.mentions.push(parse_id("mentions", &v)?),
            "mention_everyone" => f.mention_everyone = Some(bool_param(&v)),
            "has" => f.has.push(v.into_owned()),
            "channel_id" => f.channel_ids.push(parse_id("channel_id", &v)?),
            "min_id" => f.min_id = Some(parse_id("min_id", &v)?),
            "max_id" => f.max_id = Some(parse_id("max_id", &v)?),
            "pinned" => f.pinned = Some(bool_param(&v)),
            "include_nsfw" => f.include_nsfw = bool_param(&v),
            "sort_by" => f.relevance = v == "relevance",
            "sort_order" => f.ascending = v == "asc",
            "offset" => f.offset = v.parse().map_err(|_| ApiError::field("offset", "NUMBER_TYPE_COERCE", "Value is not int."))?,
            "limit" => f.limit = v.parse().map_err(|_| ApiError::field("limit", "NUMBER_TYPE_COERCE", "Value is not int."))?,
            _ => {}
        }
    }
    f.limit = f.limit.clamp(1, 25);
    Ok(f)
}

/// Turns free text into a prefix-matching tsquery, or None when it has no words.
pub fn ts_query(content: &str) -> Option<String> {
    let words: Vec<String> = content
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .take(16)
        .map(|w| format!("{}:*", w.to_lowercase()))
        .collect();
    (!words.is_empty()).then(|| words.join(" & "))
}

fn push_where<'a>(qb: &mut QueryBuilder<'a, Postgres>, channels: &'a [i64], f: &'a Filters) {
    qb.push(" WHERE channel_id = ANY(").push_bind(channels).push(") AND type IN (0, 19, 20, 23)");
    if let Some(c) = &f.content {
        match ts_query(c) {
            Some(q) => {
                qb.push(" AND search @@ to_tsquery('simple', ").push_bind(q).push(")");
            }
            None => {
                qb.push(" AND content ILIKE '%' || ").push_bind(c.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")).push(" || '%'");
            }
        }
    }
    if !f.author_ids.is_empty() {
        qb.push(" AND author_id = ANY(").push_bind(&f.author_ids).push(")");
    }
    for t in &f.author_types {
        let (neg, t) = match t.strip_prefix('-') {
            Some(t) => (true, t),
            None => (false, t.as_str()),
        };
        let cond = match t {
            "webhook" => "webhook_id IS NOT NULL",
            "bot" => "(webhook_id IS NULL AND author_id IN (SELECT id FROM users WHERE bot))",
            "user" => "(webhook_id IS NULL AND author_id NOT IN (SELECT id FROM users WHERE bot))",
            _ => continue,
        };
        qb.push(if neg { " AND NOT " } else { " AND " }).push(cond);
    }
    if !f.mentions.is_empty() {
        qb.push(" AND mentions && ").push_bind(&f.mentions);
    }
    if let Some(e) = f.mention_everyone {
        qb.push(" AND mention_everyone = ").push_bind(e);
    }
    for h in &f.has {
        let (neg, h) = match h.strip_prefix('-') {
            Some(h) => (true, h),
            None => (false, h.as_str()),
        };
        let cond = match h {
            "link" => "content ~* 'https?://'",
            "embed" => "jsonb_array_length(embeds) > 0",
            "file" => "jsonb_array_length(attachments) > 0",
            "sticker" => "jsonb_array_length(sticker_items) > 0",
            "image" => "(EXISTS (SELECT 1 FROM jsonb_array_elements(attachments) a WHERE a->>'content_type' LIKE 'image/%') OR EXISTS (SELECT 1 FROM jsonb_array_elements(embeds) e WHERE e ? 'image' OR e->>'type' IN ('image', 'gifv')))",
            "video" => "(EXISTS (SELECT 1 FROM jsonb_array_elements(attachments) a WHERE a->>'content_type' LIKE 'video/%') OR EXISTS (SELECT 1 FROM jsonb_array_elements(embeds) e WHERE e ? 'video'))",
            "sound" => "EXISTS (SELECT 1 FROM jsonb_array_elements(attachments) a WHERE a->>'content_type' LIKE 'audio/%')",
            "poll" => "EXISTS (SELECT 1 FROM polls p WHERE p.message_id = id)",
            // No forwarded messages yet.
            "snapshot" => "FALSE",
            _ => continue,
        };
        qb.push(if neg { " AND NOT " } else { " AND " }).push(cond);
    }
    if let Some(id) = f.min_id {
        qb.push(" AND id > ").push_bind(id);
    }
    if let Some(id) = f.max_id {
        qb.push(" AND id < ").push_bind(id);
    }
    if let Some(p) = f.pinned {
        qb.push(" AND pinned = ").push_bind(p);
    }
}

/// Runs a search over `channels` (already checked for access) for `viewer`.
async fn run(state: &State, viewer: i64, guild_id: Option<i64>, channels: Vec<i64>, f: Filters) -> ApiResult<Json<Value>> {
    run_value(state, viewer, guild_id, channels, f).await.map(Json)
}

async fn run_value(state: &State, viewer: i64, guild_id: Option<i64>, channels: Vec<i64>, f: Filters) -> ApiResult<Value> {
    if !state.cfg.search.enabled {
        return Err(ApiError::coded(StatusCode::FORBIDDEN, 50001, "Missing Access"));
    }
    if f.offset < 0 || f.offset > state.cfg.search.max_offset {
        return Err(ApiError::field("offset", "NUMBER_TYPE_MAX", format!("int value should be less than or equal to {}.", state.cfg.search.max_offset)));
    }
    let channels: Vec<i64> = if f.channel_ids.is_empty() { channels } else { channels.into_iter().filter(|c| f.channel_ids.contains(c)).collect() };

    let mut count = QueryBuilder::<Postgres>::new("SELECT count(*) FROM (SELECT 1 FROM messages");
    push_where(&mut count, &channels, &f);
    count.push(" LIMIT ").push_bind(state.cfg.search.max_counted).push(") x");
    let total: i64 = count.build_query_scalar().fetch_one(&state.db).await?;

    let mut q = QueryBuilder::<Postgres>::new(format!("SELECT {MESSAGE_COLUMNS} FROM messages"));
    push_where(&mut q, &channels, &f);
    let dir = if f.ascending { "ASC" } else { "DESC" };
    match (f.relevance, f.content.as_deref().and_then(ts_query)) {
        (true, Some(tq)) => {
            q.push(" ORDER BY ts_rank(search, to_tsquery('simple', ").push_bind(tq).push(format!(")) {dir}, id DESC"));
        }
        _ => {
            q.push(format!(" ORDER BY id {dir}"));
        }
    }
    q.push(" LIMIT ").push_bind(f.limit).push(" OFFSET ").push_bind(f.offset);
    let rows: Vec<MessageRow> = q.build_query_as().fetch_all(&state.db).await?;

    let mut msgs = crate::views::messages_json(state, &rows).await?;
    crate::views::with_reactions(state, viewer, &mut msgs).await?;
    let mut thread_ids: Vec<i64> = vec![];
    let hits: Vec<Value> = msgs
        .into_iter()
        .zip(rows.iter())
        .map(|(mut m, row)| {
            if let Some(g) = guild_id {
                m["guild_id"] = json!(g.to_string());
            }
            m["hit"] = json!(true);
            if !thread_ids.contains(&row.channel_id) {
                thread_ids.push(row.channel_id);
            }
            json!([m])
        })
        .collect();

    // Threads the hits are in, so the client can label them.
    let (mut threads, mut members) = (vec![], vec![]);
    if let Some(g) = guild_id {
        let rows: Vec<ChannelRow> = sqlx::query_as(&format!("SELECT {CHANNEL_COLUMNS} FROM channels WHERE id = ANY($1) AND type IN (10, 11, 12)"))
            .bind(&thread_ids)
            .fetch_all(&state.db)
            .await?;
        if !rows.is_empty() {
            (threads, members) = super::threads::visible_threads(state, g, viewer, rows).await?;
        }
    }
    Ok(json!({
        "analytics_id": format!("{:032x}", rand::random::<u128>()),
        "doing_deep_historical_index": false,
        "total_results": total,
        "messages": hits,
        "threads": threads,
        "members": members,
    }))
}

async fn guild_search(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, RawQuery(raw): RawQuery) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    let f = parse_filters(raw.as_deref().unwrap_or(""))?;
    let channels = searchable_guild_channels(&state, g.id, &ctx, f.include_nsfw, &f.channel_ids).await?;
    run(&state, me.id, Some(g.id), channels, f).await
}

/// Text channels in the guild the viewer may read history in, newest activity first.
async fn searchable_guild_channels(state: &State, gid: i64, ctx: &crate::db::PermContext, include_nsfw: bool, only: &[i64]) -> ApiResult<Vec<i64>> {
    let all: Vec<ChannelRow> = sqlx::query_as(&format!("SELECT {CHANNEL_COLUMNS} FROM channels WHERE guild_id = $1 ORDER BY coalesce(last_message_id, id) DESC"))
        .bind(gid)
        .fetch_all(&state.db)
        .await?;
    let mut channels = vec![];
    for ch in all.iter().filter(|c| ct::is_text_based(c.kind)) {
        if channels.len() >= state.cfg.search.max_channels {
            break;
        }
        if ch.nsfw && !include_nsfw {
            continue;
        }
        if !only.is_empty() && !only.contains(&ch.id) {
            continue;
        }
        let p = crate::db::channel_perms(&state.db, ctx, ch).await?;
        if p & (perm::VIEW_CHANNEL | perm::READ_MESSAGE_HISTORY) == perm::VIEW_CHANNEL | perm::READ_MESSAGE_HISTORY {
            channels.push(ch.id);
        }
    }
    Ok(channels)
}

async fn channel_search(AxState(state): AxState<State>, Auth(me): Auth, Path(channel_id): Path<String>, RawQuery(raw): RawQuery) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    a.require(perm::READ_MESSAGE_HISTORY)?;
    let mut f = parse_filters(raw.as_deref().unwrap_or(""))?;
    f.channel_ids.clear();
    run(&state, me.id, a.ch.guild_id, vec![a.ch.id], f).await
}

const TAB_NAMES: &[&str] = &["messages", "links", "media", "files", "pins"];

fn id_list(v: &Value, key: &str) -> ApiResult<Vec<i64>> {
    let mut out = vec![];
    for x in v[key].as_array().map(|a| a.as_slice()).unwrap_or(&[]).iter().take(100) {
        let s = match x {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            _ => continue,
        };
        out.push(parse_id(key, &s)?);
    }
    Ok(out)
}

fn str_list(v: &Value, key: &str) -> Vec<String> {
    v[key].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).take(100).collect()).unwrap_or_default()
}

fn opt_id(v: &Value, key: &str) -> ApiResult<Option<i64>> {
    match &v[key] {
        Value::String(s) => parse_id(key, s).map(Some),
        Value::Number(n) => Ok(n.as_i64()),
        _ => Ok(None),
    }
}

/// One tab's query, from the JSON form the tabs endpoints take.
pub fn tab_filters(t: &Value, include_nsfw: bool) -> ApiResult<Filters> {
    let mut content = t["content"].as_str().map(str::to_string);
    let contents = str_list(t, "contents");
    if !contents.is_empty() {
        content = Some(contents.join(" "));
    }
    let mut f = Filters {
        content: content.filter(|c| !c.trim().is_empty()),
        author_ids: id_list(t, "author_id")?,
        author_types: str_list(t, "author_type"),
        mentions: id_list(t, "mentions")?,
        mention_everyone: t["mention_everyone"].as_bool(),
        has: str_list(t, "has"),
        min_id: opt_id(t, "min_id")?,
        max_id: opt_id(t, "max_id")?,
        pinned: t["pinned"].as_bool(),
        include_nsfw,
        relevance: t["sort_by"].as_str() == Some("relevance"),
        ascending: t["sort_order"].as_str() == Some("asc"),
        offset: t["offset"].as_i64().unwrap_or(0),
        limit: t["limit"].as_i64().unwrap_or(25).clamp(1, 25),
        ..Default::default()
    };
    // A timestamp cursor carries the last message id of the previous page.
    if let Some(ts) = opt_id(&t["cursor"], "timestamp")? {
        if f.ascending {
            f.min_id = Some(f.min_id.map_or(ts, |m| m.max(ts)));
        } else {
            f.max_id = Some(f.max_id.map_or(ts, |m| m.min(ts)));
        }
        f.offset = 0;
    }
    Ok(f)
}

async fn run_tabs(state: &State, viewer: i64, guild_id: Option<i64>, channels: Vec<i64>, body: &Value) -> ApiResult<Json<Value>> {
    let tabs = body["tabs"].as_object().ok_or_else(|| ApiError::field("tabs", "BASE_TYPE_REQUIRED", "This field is required"))?;
    let include_nsfw = body["include_nsfw"].as_bool().unwrap_or(false);
    let mut out = serde_json::Map::new();
    for (name, t) in tabs {
        if !TAB_NAMES.contains(&name.as_str()) {
            return Err(ApiError::field(&format!("tabs.{name}"), "BASE_TYPE_CHOICES", "Value must be one of ('messages', 'links', 'media', 'files', 'pins')."));
        }
        let started = std::time::Instant::now();
        let f = tab_filters(t, include_nsfw)?;
        let (limit, relevance) = (f.limit as usize, f.relevance);
        let mut r = run_value(state, viewer, guild_id, channels.clone(), f).await?;
        let msgs = r["messages"].as_array().cloned().unwrap_or_default();
        let cursor = match msgs.last().and_then(|m| m[0]["id"].as_str()) {
            Some(last) if msgs.len() >= limit && !relevance => json!({"type": "timestamp", "timestamp": last}),
            _ => json!({}),
        };
        let mut channel_ids: Vec<i64> = msgs.iter().filter_map(|m| m[0]["channel_id"].as_str()?.parse().ok()).collect();
        channel_ids.sort_unstable();
        channel_ids.dedup();
        let rows: Vec<ChannelRow> = sqlx::query_as(&format!("SELECT {CHANNEL_COLUMNS} FROM channels WHERE id = ANY($1) AND type NOT IN (10, 11, 12)"))
            .bind(&channel_ids)
            .fetch_all(&state.db)
            .await?;
        let mut chans = vec![];
        for c in &rows {
            if c.guild_id.is_some() {
                chans.push(c.json(true));
            } else {
                let recipients = crate::db::recipients(&state.db, c.id).await?;
                let users = crate::db::users(&state.db, &recipients).await?;
                chans.push(super::users::private_channel_json(c, &recipients, &users, viewer));
            }
        }
        out.insert(
            name.clone(),
            json!({
                "messages": r["messages"].take(),
                "channels": chans,
                "threads": r["threads"].take(),
                "members": r["members"].take(),
                "cursor": cursor,
                "total_results": r["total_results"],
                "time_spent_ms": started.elapsed().as_millis() as u64,
            }),
        );
    }
    Ok(Json(json!({
        "analytics_id": format!("{:032x}", rand::random::<u128>()),
        "doing_deep_historical_index": false,
        "tabs": out,
    })))
}

async fn guild_tabs(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    let only = id_list(&body, "channel_ids")?;
    let channels = searchable_guild_channels(&state, g.id, &ctx, body["include_nsfw"].as_bool().unwrap_or(false), &only).await?;
    run_tabs(&state, me.id, Some(g.id), channels, &body).await
}

async fn channel_tabs(AxState(state): AxState<State>, Auth(me): Auth, Path(channel_id): Path<String>, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    a.require(perm::READ_MESSAGE_HISTORY)?;
    run_tabs(&state, me.id, a.ch.guild_id, vec![a.ch.id], &body).await
}

/// Searches every DM and group DM the user is in.
async fn dm_tabs(AxState(state): AxState<State>, Auth(me): Auth, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    let channels: Vec<i64> = crate::db::private_channels(&state.db, me.id).await?.into_iter().map(|c| c.id).take(state.cfg.search.max_channels).collect();
    run_tabs(&state, me.id, None, channels, &body).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_prefix_queries() {
        assert_eq!(ts_query("Hello, wörld!").as_deref(), Some("hello:* & wörld:*"));
        assert_eq!(ts_query("'; DROP TABLE x --").as_deref(), Some("drop:* & table:* & x:*"));
        assert_eq!(ts_query("!!!"), None);
    }

    #[test]
    fn reads_repeated_params() {
        let f = parse_filters("content=hi&author_id=1&author_id=2&has=-link&has=image&sort_by=relevance&sort_order=asc&offset=25").unwrap();
        assert_eq!(f.author_ids, vec![1, 2]);
        assert_eq!(f.has, vec!["-link", "image"]);
        assert!(f.relevance && f.ascending);
        assert_eq!(f.offset, 25);
        assert!(parse_filters("author_id=abc").is_err());
    }
}
