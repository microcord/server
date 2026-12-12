//! A guild's channels: list, create and reorder.

use axum::extract::{Path, State as AxState};
use axum::response::Response;
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::audit::AuditReason;
use super::users::double_option;
use super::{no_content, parse_id, Auth};
use crate::bus::Target;
use crate::error::{ApiError, ApiResult, FormErrors};
use crate::models::*;
use crate::permissions::{self as perm, Overwrite};
use crate::state::State;
use super::guilds::{guild_access, opt_channel, opt_id, require};

pub fn routes() -> Router<State> {
    Router::new()
        .route("/guilds/{guild_id}/channels", get(list_channels).post(create_channel).patch(channel_positions))
}


async fn list_channels(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    let chans = crate::db::channels(&state.db, g.id).await?;
    let out: Vec<Value> = chans
        .iter()
        .filter(|c| ctx.channel(c) & perm::VIEW_CHANNEL != 0)
        .map(|c| c.json(true))
        .collect();
    Ok(Json(Value::Array(out)))
}

#[derive(Deserialize)]
pub struct ChannelBody {
    pub name: Option<String>,
    #[serde(rename = "type")]
    pub kind: Option<i16>,
    #[serde(default, with = "double_option")]
    pub topic: Option<Option<String>>,
    pub position: Option<i32>,
    #[serde(default, with = "double_option")]
    pub parent_id: Option<Option<String>>,
    pub nsfw: Option<bool>,
    pub rate_limit_per_user: Option<i32>,
    pub bitrate: Option<i32>,
    pub user_limit: Option<i32>,
    pub permission_overwrites: Option<Vec<Overwrite>>,
    // Forum and thread defaults.
    pub available_tags: Option<Vec<Value>>,
    #[serde(default, with = "double_option")]
    pub default_reaction_emoji: Option<Option<Value>>,
    #[serde(default, with = "double_option")]
    pub default_sort_order: Option<Option<i16>>,
    pub default_forum_layout: Option<i16>,
    pub default_thread_rate_limit_per_user: Option<i32>,
    pub default_auto_archive_duration: Option<i32>,
}

/// Saves the forum and thread-default fields of a channel body.
pub async fn apply_channel_defaults(state: &State, cid: i64, kind: i16, b: &ChannelBody) -> ApiResult<()> {
    if let Some(d) = b.default_auto_archive_duration {
        if ![60, 1440, 4320, 10080].contains(&d) {
            return Err(ApiError::field("default_auto_archive_duration", "BASE_TYPE_CHOICES", "Value must be one of {60, 1440, 4320, 10080}."));
        }
        sqlx::query("UPDATE channels SET default_auto_archive_duration = $2 WHERE id = $1").bind(cid).bind(d).execute(&state.db).await?;
    }
    if let Some(r) = b.default_thread_rate_limit_per_user {
        sqlx::query("UPDATE channels SET default_thread_rate_limit_per_user = $2 WHERE id = $1").bind(cid).bind(r.clamp(0, 21600)).execute(&state.db).await?;
    }
    if !channel_type::is_forum(kind) {
        return Ok(());
    }
    if let Some(tags) = &b.available_tags {
        if tags.len() > 20 {
            return Err(ApiError::field("available_tags", "BASE_TYPE_MAX_LENGTH", "Must be 20 or fewer in length."));
        }
        let mut out = vec![];
        for t in tags {
            let name: String = t["name"].as_str().unwrap_or("").trim().chars().take(20).collect();
            if name.is_empty() {
                return Err(ApiError::field("available_tags", "BASE_TYPE_REQUIRED", "Tag name is required."));
            }
            let id = t["id"].as_str().and_then(|s| s.parse::<i64>().ok()).unwrap_or_else(|| state.next_id());
            out.push(json!({
                "id": id.to_string(),
                "name": name,
                "moderated": t["moderated"].as_bool().unwrap_or(false),
                "emoji_id": t["emoji_id"].as_str(),
                "emoji_name": t["emoji_name"].as_str(),
            }));
        }
        sqlx::query("UPDATE channels SET available_tags = $2 WHERE id = $1").bind(cid).bind(Value::Array(out)).execute(&state.db).await?;
    }
    if let Some(e) = &b.default_reaction_emoji {
        let e = e.as_ref().filter(|v| !v.is_null()).map(|v| json!({"emoji_id": v["emoji_id"].as_str(), "emoji_name": v["emoji_name"].as_str()}));
        sqlx::query("UPDATE channels SET default_reaction_emoji = $2 WHERE id = $1").bind(cid).bind(e).execute(&state.db).await?;
    }
    if let Some(o) = &b.default_sort_order {
        sqlx::query("UPDATE channels SET default_sort_order = $2 WHERE id = $1").bind(cid).bind(o.map(|v| v.clamp(0, 1))).execute(&state.db).await?;
    }
    if let Some(l) = b.default_forum_layout {
        sqlx::query("UPDATE channels SET default_forum_layout = $2 WHERE id = $1").bind(cid).bind(l.clamp(0, 2)).execute(&state.db).await?;
    }
    Ok(())
}

pub fn validate_channel_name(name: &str, kind: i16, max: usize, errs: &mut FormErrors) -> String {
    let n = name.trim();
    let n = if kind == channel_type::GUILD_TEXT || kind == channel_type::GUILD_NEWS || kind == channel_type::GUILD_FORUM {
        // Discord lowercases and dashes text channel names.
        n.to_lowercase().split_whitespace().collect::<Vec<_>>().join("-")
    } else {
        n.to_string()
    };
    let l = n.chars().count();
    if l < 1 || l > max {
        errs.add("name", "BASE_TYPE_BAD_LENGTH", format!("Must be between 1 and {max} in length."));
    }
    n
}

async fn create_channel(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    AuditReason(reason): AuditReason,
    Path(guild_id): Path<String>,
    Json(b): Json<ChannelBody>,
) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    require(&ctx, perm::MANAGE_CHANNELS)?;
    let cfg = &state.cfg;
    if crate::db::channel_count(&state.db, g.id).await? >= cfg.limits.channels_per_guild {
        return Err(ApiError::max_channels(cfg.limits.channels_per_guild));
    }
    let kind = b.kind.unwrap_or(channel_type::GUILD_TEXT);
    let mut errs = FormErrors::default();
    if !channel_type::creatable(kind) {
        errs.add("type", "BASE_TYPE_CHOICES", "Value must be one of (0, 2, 4, 5, 13, 15, 16).");
    }
    let name = validate_channel_name(b.name.as_deref().unwrap_or(""), kind, cfg.limits.channel_name_max, &mut errs);
    let parent = match &b.parent_id {
        Some(p) => opt_id("parent_id", p)?,
        None => None,
    };
    if let Some(p) = parent {
        let pc = crate::db::channel(&state.db, p).await?;
        if !pc.is_some_and(|c| c.guild_id == Some(g.id) && c.kind == channel_type::GUILD_CATEGORY) || kind == channel_type::GUILD_CATEGORY {
            errs.add("parent_id", "CHANNEL_PARENT_INVALID", "Invalid parent channel.");
        }
    }
    errs.into_result()?;
    let position = match b.position {
        Some(p) => p,
        None => sqlx::query_scalar::<_, Option<i32>>("SELECT max(position) + 1 FROM channels WHERE guild_id = $1 AND parent_id IS NOT DISTINCT FROM $2")
            .bind(g.id)
            .bind(parent)
            .fetch_one(&state.db)
            .await?
            .unwrap_or(0),
    };
    let overwrites = b.permission_overwrites.clone().unwrap_or_default();
    if !overwrites.is_empty() {
        require(&ctx, perm::MANAGE_ROLES)?;
        if !crate::permissions::overwrites_valid(&overwrites) {
            return Err(ApiError::field("permission_overwrites", "BASE_TYPE_BAD_LENGTH", "Invalid permission overwrites."));
        }
        if !ctx.has(perm::ADMINISTRATOR) && crate::permissions::overwrite_changes(&[], &overwrites) & !ctx.base() != 0 {
            return Err(ApiError::missing_permissions());
        }
    }
    let id = state.next_id();
    let voice = channel_type::is_voice(kind);
    let ch = sqlx::query_as::<_, ChannelRow>(&format!(
        "INSERT INTO channels (id, type, guild_id, name, topic, position, parent_id, nsfw, rate_limit_per_user, bitrate, user_limit, permission_overwrites)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING {CHANNEL_COLUMNS}"
    ))
    .bind(id)
    .bind(kind)
    .bind(g.id)
    .bind(&name)
    .bind(b.topic.clone().flatten())
    .bind(position)
    .bind(parent)
    .bind(b.nsfw.unwrap_or(false))
    .bind(b.rate_limit_per_user.unwrap_or(0).clamp(0, 21600))
    .bind(if voice { Some(b.bitrate.unwrap_or(64000).clamp(8000, 384000)) } else { None })
    .bind(if voice { Some(b.user_limit.unwrap_or(0).clamp(0, 99)) } else { None })
    .bind(sqlx::types::Json(&overwrites))
    .fetch_one(&state.db)
    .await?;
    apply_channel_defaults(&state, ch.id, ch.kind, &b).await?;
    let ch = crate::db::channel(&state.db, ch.id).await?.ok_or_else(ApiError::unknown_channel)?;
    crate::db::bump_guild_version(&state.db, g.id).await?;
    let v = ch.json(true);
    state.dispatch(Target::Guild { guild_id: g.id, channel_id: Some(ch.id) }, "CHANNEL_CREATE", v.clone());
    super::audit::log(&state, g.id, me.id, 10, Some(ch.id), reason.as_deref(), json!([{"key": "name", "new_value": ch.name}, {"key": "type", "new_value": ch.kind}])).await;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct PositionItem {
    id: String,
    position: Option<i32>,
    #[serde(default, with = "double_option")]
    parent_id: Option<Option<String>>,
    #[serde(default)]
    lock_permissions: Option<bool>,
}

async fn channel_positions(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path(guild_id): Path<String>,
    Json(items): Json<Vec<PositionItem>>,
) -> ApiResult<Response> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    require(&ctx, perm::MANAGE_CHANNELS)?;
    let mut tx = state.db.begin().await?;
    let mut changed = vec![];
    for it in &items {
        let cid = parse_id("id", &it.id)?;
        if let Some(p) = it.position {
            sqlx::query("UPDATE channels SET position = $3 WHERE id = $1 AND guild_id = $2").bind(cid).bind(g.id).bind(p).execute(&mut *tx).await?;
        }
        if let Some(parent) = &it.parent_id {
            // Only a category of this guild: lock_permissions copies its overwrites.
            let parent = opt_channel(&state, g.id, "parent_id", parent, &[channel_type::GUILD_CATEGORY]).await?;
            sqlx::query("UPDATE channels SET parent_id = $3 WHERE id = $1 AND guild_id = $2").bind(cid).bind(g.id).bind(parent).execute(&mut *tx).await?;
            if it.lock_permissions == Some(true) {
                if let Some(p) = parent {
                    sqlx::query("UPDATE channels SET permission_overwrites = (SELECT permission_overwrites FROM channels WHERE id = $2) WHERE id = $1")
                        .bind(cid)
                        .bind(p)
                        .execute(&mut *tx)
                        .await?;
                }
            }
        }
        changed.push(cid);
    }
    sqlx::query("UPDATE guilds SET version = version + 1 WHERE id = $1").bind(g.id).execute(&mut *tx).await?;
    tx.commit().await?;
    for cid in changed {
        if let Some(ch) = crate::db::channel(&state.db, cid).await? {
            if ch.guild_id == Some(g.id) {
                state.dispatch(Target::Guild { guild_id: g.id, channel_id: Some(cid) }, "CHANNEL_UPDATE", ch.json(true));
            }
        }
    }
    Ok(no_content())
}
