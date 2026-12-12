//! Guilds, roles, members, bans and guild channels.

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::audit::AuditReason;
use super::users::double_option;
use super::{no_content, parse_id, Auth};
use crate::bus::Target;
use crate::db::PermContext;
use crate::error::{ApiError, ApiResult, FormErrors};
use crate::models::*;
use crate::permissions::{self as perm, Overwrite};
use crate::state::State;
use crate::views::{gateway_guild, GuildView};

pub fn routes() -> Router<State> {
    Router::new()
        .route("/guilds", post(create_guild))
        .route("/guilds/{guild_id}", get(get_guild).patch(patch_guild).delete(delete_guild))
        .route("/guilds/{guild_id}/delete", post(delete_guild))
        .route("/guilds/{guild_id}/channels", get(list_channels).post(create_channel).patch(channel_positions))
        .route("/guilds/{guild_id}/roles", get(list_roles).post(create_role).patch(role_positions))
        .route("/guilds/{guild_id}/roles/{role_id}", patch(patch_role).delete(delete_role))
        .route("/guilds/{guild_id}/members", get(list_members))
        .route("/guilds/{guild_id}/members/@me", patch(patch_me_member).put(join_guild))
        .route("/guilds/{guild_id}/members/@me/nick", patch(patch_me_nick))
        .route("/guilds/{guild_id}/members/{user_id}", get(get_member).patch(patch_member).put(add_guild_member).delete(kick_member))
        .route("/guilds/{guild_id}/members/{user_id}/roles/{role_id}", put(add_member_role).delete(remove_member_role))
        .route("/guilds/{guild_id}/bans", get(list_bans))
        .route("/guilds/{guild_id}/bans/{user_id}", get(get_ban).put(ban).delete(unban))
        .route("/guilds/{guild_id}/bulk-ban", post(bulk_ban))
        .route("/guilds/{guild_id}/bulk-ban/v2", post(bulk_ban_v2))
        .route("/guilds/{guild_id}/mfa", post(set_mfa_level))
        .route("/guilds/{guild_id}/invites", get(list_invites))
        .route("/guilds/{guild_id}/leave", delete(leave_alias))
}

/// Loads the guild and the caller's permission context, failing like Discord when not a member.
pub async fn guild_access(state: &State, guild_id: &str, user_id: i64) -> ApiResult<(GuildRow, PermContext)> {
    let gid = parse_id("guild_id", guild_id)?;
    let g = crate::db::guild(&state.db, gid).await?.ok_or_else(ApiError::unknown_guild)?;
    let ctx = crate::db::perm_context(&state.db, gid, user_id).await?.ok_or_else(ApiError::unknown_guild)?;
    Ok((g, ctx))
}

fn require(ctx: &PermContext, p: u64) -> ApiResult<()> {
    if ctx.has(p) { Ok(()) } else { Err(ApiError::missing_permissions()) }
}

/// GUILD_UPDATE payload: the properties plus roles, like Discord sends.
pub(crate) async fn guild_update_payload(state: &State, gid: i64) -> ApiResult<Value> {
    let g = crate::db::guild(&state.db, gid).await?.ok_or_else(ApiError::unknown_guild)?;
    let roles = crate::db::roles(&state.db, gid).await?;
    let mut v = g.rest_json(&roles, &state.cfg.features.guild_features);
    v["emojis"] = super::emojis::guild_emojis_json(&state.db, gid).await?;
    v["stickers"] = super::stickers::guild_stickers_json(&state.db, gid).await?;
    v["guild_id"] = json!(gid.to_string());
    Ok(v)
}

#[derive(Deserialize)]
struct CreateGuild {
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    icon: Option<String>,
    #[serde(default)]
    roles: Option<Vec<Value>>,
    #[serde(default)]
    channels: Option<Vec<Value>>,
    #[serde(default)]
    verification_level: Option<i16>,
    #[serde(default)]
    default_message_notifications: Option<i16>,
    #[serde(default)]
    explicit_content_filter: Option<i16>,
    #[serde(default)]
    preferred_locale: Option<String>,
    #[serde(default)]
    afk_channel_id: Option<Value>,
    #[serde(default)]
    afk_timeout: Option<i32>,
    #[serde(default)]
    system_channel_id: Option<Value>,
    #[serde(default)]
    system_channel_flags: Option<i32>,
    #[serde(default)]
    guild_template_code: Option<String>,
}

/// POST /guilds. Anything left out comes from the blank template, like Discord.
async fn create_guild(AxState(state): AxState<State>, Auth(me): Auth, Json(body): Json<CreateGuild>) -> ApiResult<Json<Value>> {
    let _ = (&body.region, &body.guild_template_code);
    let mut bp = super::templates::blank_blueprint();
    bp["description"] = json!(body.description);
    if let Some(roles) = body.roles.filter(|r| !r.is_empty()) {
        // The first role edits @everyone; keep the default permissions unless it sets them.
        let mut roles = roles;
        if roles[0].get("permissions").map(Value::is_null).unwrap_or(true) {
            roles[0]["permissions"] = json!(perm::DEFAULT_EVERYONE.to_string());
        }
        bp["roles"] = Value::Array(roles);
    }
    if let Some(channels) = body.channels {
        bp["channels"] = Value::Array(channels);
        bp["system_channel_id"] = Value::Null;
    }
    for (key, v) in [
        ("verification_level", body.verification_level.map(|v| json!(v))),
        ("default_message_notifications", body.default_message_notifications.map(|v| json!(v))),
        ("explicit_content_filter", body.explicit_content_filter.map(|v| json!(v))),
        ("preferred_locale", body.preferred_locale.map(|v| json!(v))),
        ("afk_channel_id", body.afk_channel_id),
        ("afk_timeout", body.afk_timeout.map(|v| json!(v))),
        ("system_channel_id", body.system_channel_id),
        ("system_channel_flags", body.system_channel_flags.map(|v| json!(v))),
    ] {
        if let Some(v) = v {
            bp[key] = v;
        }
    }
    let gid = super::templates::create_checked(&state, me.id, &body.name, body.icon.as_deref(), &bp).await?;
    let g = crate::db::guild(&state.db, gid).await?.ok_or_else(ApiError::unknown_guild)?;
    let roles = crate::db::roles(&state.db, gid).await?;
    Ok(Json(g.rest_json(&roles, &state.cfg.features.guild_features)))
}

/// Sends GUILD_CREATE to one user. Sessions render it per their capabilities, so this
/// publishes the legacy (non-v2, non-deduped) form plus a marker the gateway expands.
pub async fn send_guild_create(state: &State, g: &GuildRow, user_id: i64) -> ApiResult<()> {
    let (v, _, _) = gateway_guild(state, g, user_id, GuildView::default()).await?;
    state.dispatch_user(user_id, "GUILD_CREATE", v);
    Ok(())
}

#[derive(Deserialize)]
struct WithCounts {
    #[serde(default)]
    with_counts: Option<String>,
}

async fn get_guild(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path(guild_id): Path<String>,
    Query(q): Query<WithCounts>,
) -> ApiResult<Json<Value>> {
    let (g, _ctx) = guild_access(&state, &guild_id, me.id).await?;
    let roles = crate::db::roles(&state.db, g.id).await?;
    let mut v = g.rest_json(&roles, &state.cfg.features.guild_features);
    v["emojis"] = super::emojis::guild_emojis_json(&state.db, g.id).await?;
    v["stickers"] = super::stickers::guild_stickers_json(&state.db, g.id).await?;
    if q.with_counts.as_deref().and_then(crate::qbool::parse) == Some(true) {
        let count = crate::db::member_count(&state.db, g.id).await?;
        v["approximate_member_count"] = json!(count);
        v["approximate_presence_count"] = json!(0);
    }
    Ok(Json(v))
}

#[derive(Deserialize)]
struct PatchGuild {
    name: Option<String>,
    #[serde(default, with = "double_option")]
    description: Option<Option<String>>,
    #[serde(default, with = "double_option")]
    afk_channel_id: Option<Option<String>>,
    afk_timeout: Option<i32>,
    #[serde(default, with = "double_option")]
    system_channel_id: Option<Option<String>>,
    system_channel_flags: Option<i32>,
    verification_level: Option<i16>,
    default_message_notifications: Option<i16>,
    explicit_content_filter: Option<i16>,
    #[serde(default, with = "double_option")]
    rules_channel_id: Option<Option<String>>,
    #[serde(default, with = "double_option")]
    public_updates_channel_id: Option<Option<String>>,
    preferred_locale: Option<String>,
    premium_progress_bar_enabled: Option<bool>,
    features: Option<Vec<String>>,
    owner_id: Option<String>,
    #[serde(default, with = "double_option")]
    icon: Option<Option<String>>,
    #[serde(default, with = "double_option")]
    banner: Option<Option<String>>,
    #[serde(default, with = "double_option")]
    splash: Option<Option<String>>,
    #[serde(default, with = "double_option")]
    discovery_splash: Option<Option<String>>,
}

fn opt_id(field: &str, v: &Option<String>) -> ApiResult<Option<i64>> {
    match v {
        None => Ok(None),
        Some(s) if s.is_empty() => Ok(None),
        Some(s) => parse_id(field, s).map(Some),
    }
}

/// A guild setting that points at one of the guild's own channels, of one of
/// these types (or none). Pointing it at another guild's channel would leak
/// that channel's name and make join and update messages land there.
async fn opt_channel(state: &State, guild_id: i64, field: &str, v: &Option<String>, kinds: &[i16]) -> ApiResult<Option<i64>> {
    let id = match v {
        None => return Ok(None),
        Some(s) if s.is_empty() => return Ok(None),
        Some(s) => parse_id(field, s)?,
    };
    match crate::db::channel(&state.db, id).await? {
        Some(c) if c.guild_id == Some(guild_id) && kinds.contains(&c.kind) => Ok(Some(id)),
        _ => Err(ApiError::field(field, "CHANNEL_INVALID", "Invalid channel")),
    }
}

async fn patch_guild(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    AuditReason(reason): AuditReason,
    Path(guild_id): Path<String>,
    Json(b): Json<PatchGuild>,
) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    require(&ctx, perm::MANAGE_GUILD)?;
    let mut errs = FormErrors::default();
    if let Some(n) = &b.name {
        let l = n.trim().chars().count();
        if l < 2 || l > state.cfg.limits.guild_name_max {
            errs.add("name", "BASE_TYPE_BAD_LENGTH", "Must be between 2 and 100 in length.");
        }
    }
    if let Some(t) = b.afk_timeout {
        if ![60, 300, 900, 1800, 3600].contains(&t) {
            errs.add("afk_timeout", "BASE_TYPE_CHOICES", "Value must be one of (60, 300, 900, 1800, 3600).");
        }
    }
    errs.into_result()?;
    use crate::models::channel_type::{GUILD_NEWS as NEWS, GUILD_TEXT as TEXT, GUILD_VOICE as VOICE};
    let afk = match &b.afk_channel_id { Some(c) => Some(opt_channel(&state, g.id, "afk_channel_id", c, &[VOICE]).await?), None => None };
    let system = match &b.system_channel_id { Some(c) => Some(opt_channel(&state, g.id, "system_channel_id", c, &[TEXT]).await?), None => None };
    let rules = match &b.rules_channel_id { Some(c) => Some(opt_channel(&state, g.id, "rules_channel_id", c, &[TEXT, NEWS]).await?), None => None };
    let updates = match &b.public_updates_channel_id {
        Some(c) => Some(opt_channel(&state, g.id, "public_updates_channel_id", c, &[TEXT, NEWS]).await?),
        None => None,
    };
    let db = &state.db;
    let mut tx = db.begin().await?;
    macro_rules! set {
        ($col:literal, $val:expr) => {
            sqlx::query(concat!("UPDATE guilds SET ", $col, " = $2 WHERE id = $1")).bind(g.id).bind($val).execute(&mut *tx).await?;
        };
    }
    if let Some(n) = &b.name { set!("name", n.trim()); }
    if let Some(d) = &b.description { set!("description", d); }
    if let Some(c) = afk { set!("afk_channel_id", c); }
    if let Some(t) = b.afk_timeout { set!("afk_timeout", t); }
    if let Some(c) = system { set!("system_channel_id", c); }
    if let Some(f) = b.system_channel_flags { set!("system_channel_flags", f); }
    if let Some(v) = b.verification_level { set!("verification_level", v); }
    if let Some(v) = b.default_message_notifications { set!("default_message_notifications", v); }
    if let Some(v) = b.explicit_content_filter { set!("explicit_content_filter", v); }
    if let Some(c) = rules { set!("rules_channel_id", c); }
    if let Some(c) = updates { set!("public_updates_channel_id", c); }
    if let Some(l) = &b.preferred_locale { set!("preferred_locale", l); }
    if let Some(p) = b.premium_progress_bar_enabled { set!("premium_progress_bar_enabled", p); }
    if let Some(v) = &b.icon { set!("icon", crate::storage::store_image(&state, "icon", &format!("icons/{}", g.id), v.as_deref()).await?); }
    if let Some(v) = &b.banner { set!("banner", crate::storage::store_image(&state, "banner", &format!("banners/{}", g.id), v.as_deref()).await?); }
    if let Some(v) = &b.splash { set!("splash", crate::storage::store_image(&state, "splash", &format!("splashes/{}", g.id), v.as_deref()).await?); }
    if let Some(v) = &b.discovery_splash {
        set!("discovery_splash", crate::storage::store_image(&state, "discovery_splash", &format!("discovery-splashes/{}", g.id), v.as_deref()).await?);
    }
    if let Some(f) = &b.features {
        // Only the toggleable community features; the rest come from config.
        let allowed = ["COMMUNITY", "NEWS", "DISCOVERABLE", "INVITES_DISABLED", "RAID_ALERTS_DISABLED"];
        let f: Vec<String> = f.iter().filter(|x| allowed.contains(&x.as_str())).cloned().collect();
        set!("features", f);
    }
    if let Some(o) = &b.owner_id {
        if g.owner_id != me.id {
            return Err(ApiError::missing_permissions());
        }
        let new_owner = parse_id("owner_id", o)?;
        if crate::db::member(db, g.id, new_owner).await?.is_none() {
            return Err(ApiError::unknown_member());
        }
        set!("owner_id", new_owner);
    }
    sqlx::query("UPDATE guilds SET version = version + 1 WHERE id = $1").bind(g.id).execute(&mut *tx).await?;
    tx.commit().await?;
    let payload = guild_update_payload(&state, g.id).await?;
    state.dispatch_guild(g.id, "GUILD_UPDATE", payload.clone());
    super::audit::log(&state, g.id, me.id, 1, Some(g.id), reason.as_deref(), json!([])).await;
    Ok(Json(payload))
}

async fn delete_guild(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Response> {
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    if g.owner_id != me.id {
        return Err(ApiError::missing_permissions());
    }
    let members = crate::db::member_ids(&state.db, g.id).await?;
    sqlx::query("DELETE FROM messages WHERE guild_id = $1").bind(g.id).execute(&state.db).await?;
    sqlx::query("DELETE FROM guilds WHERE id = $1").bind(g.id).execute(&state.db).await?;
    state.dispatch(Target::Users(members), "GUILD_DELETE", json!({"id": g.id.to_string()}));
    Ok(no_content())
}

async fn leave_alias(state: AxState<State>, auth: Auth, path: Path<String>) -> ApiResult<Response> {
    let AxState(state) = state;
    let Auth(me) = auth;
    let Path(guild_id) = path;
    let gid = parse_id("guild_id", &guild_id)?;
    remove_member(&state, gid, &me).await?;
    Ok(no_content())
}

pub async fn remove_member(state: &State, gid: i64, user: &UserRow) -> ApiResult<()> {
    let r = sqlx::query("DELETE FROM members WHERE guild_id = $1 AND user_id = $2")
        .bind(gid)
        .bind(user.id)
        .execute(&state.db)
        .await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::unknown_member());
    }
    state.dispatch_user(user.id, "GUILD_DELETE", json!({"id": gid.to_string()}));
    state.dispatch_guild(gid, "GUILD_MEMBER_REMOVE", json!({"guild_id": gid.to_string(), "user": user.public_json()}));
    if user.bot {
        // The app goes with its bot.
        super::applications::on_bot_removed(state, gid, user.id).await?;
    }
    Ok(())
}

pub async fn add_member(state: &State, gid: i64, user: &UserRow) -> ApiResult<bool> {
    let gated = !user.bot && super::join_requests::gate_on(state, gid).await?;
    let r = sqlx::query("INSERT INTO members (guild_id, user_id, pending) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING")
        .bind(gid)
        .bind(user.id)
        .bind(gated)
        .execute(&state.db)
        .await?;
    if r.rows_affected() == 0 {
        return Ok(false);
    }
    let m = crate::db::member(&state.db, gid, user.id).await?.ok_or_else(ApiError::unknown_member)?;
    let mut mv = m.json(Some(user));
    mv["guild_id"] = json!(gid.to_string());
    state.dispatch_guild(gid, "GUILD_MEMBER_ADD", mv);
    let g = crate::db::guild(&state.db, gid).await?.ok_or_else(ApiError::unknown_guild)?;
    send_guild_create(state, &g, user.id).await?;
    super::automod::screen_member(state, gid, user.id, "guild_join").await?;
    if gated {
        super::join_requests::start(state, gid, user.id).await?;
    }
    Ok(true)
}

// ----- channels -----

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

// ----- roles -----

async fn list_roles(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    let roles = crate::db::roles(&state.db, g.id).await?;
    Ok(Json(Value::Array(roles.iter().map(|r| r.json()).collect())))
}

#[derive(Deserialize)]
struct RoleBody {
    name: Option<String>,
    #[serde(default, with = "crate::models::perm_string")]
    permissions: u64,
    #[serde(skip)]
    _has_permissions: (),
    color: Option<i32>,
    hoist: Option<bool>,
    mentionable: Option<bool>,
    #[serde(default, with = "double_option")]
    unicode_emoji: Option<Option<String>>,
}

async fn create_role(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    AuditReason(reason): AuditReason,
    Path(guild_id): Path<String>,
    Json(raw): Json<Value>,
) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    require(&ctx, perm::MANAGE_ROLES)?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM roles WHERE guild_id = $1").bind(g.id).fetch_one(&state.db).await?;
    if count >= state.cfg.limits.roles_per_guild {
        return Err(ApiError::max_roles(state.cfg.limits.roles_per_guild));
    }
    let has_perms = raw.get("permissions").is_some();
    let b: RoleBody = serde_json::from_value(raw).map_err(|e| ApiError::field("", "BASE_TYPE_INVALID", e.to_string()))?;
    let base = ctx.base();
    let permissions = if has_perms { b.permissions } else { 0 };
    // You cannot grant permissions you do not have.
    if permissions & !base != 0 {
        return Err(ApiError::missing_permissions());
    }
    let id = state.next_id();
    let mut tx = state.db.begin().await?;
    sqlx::query("UPDATE roles SET position = position + 1 WHERE guild_id = $1 AND id <> $1").bind(g.id).execute(&mut *tx).await?;
    let role = sqlx::query_as::<_, RoleRow>(
        "INSERT INTO roles (id, guild_id, name, permissions, color, hoist, mentionable, unicode_emoji, position) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,1) RETURNING *",
    )
    .bind(id)
    .bind(g.id)
    .bind(b.name.unwrap_or_else(|| "new role".into()))
    .bind(permissions as i64)
    .bind(b.color.unwrap_or(0))
    .bind(b.hoist.unwrap_or(false))
    .bind(b.mentionable.unwrap_or(false))
    .bind(b.unicode_emoji.flatten())
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query("UPDATE guilds SET version = version + 1 WHERE id = $1").bind(g.id).execute(&mut *tx).await?;
    tx.commit().await?;
    let rj = role.json();
    state.dispatch_guild(g.id, "GUILD_ROLE_CREATE", json!({"guild_id": g.id.to_string(), "role": rj}));
    super::audit::log(&state, g.id, me.id, 30, Some(role.id), reason.as_deref(), json!([{"key": "name", "new_value": role.name}])).await;
    Ok(Json(rj))
}

async fn patch_role(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    AuditReason(reason): AuditReason,
    Path((guild_id, role_id)): Path<(String, String)>,
    Json(raw): Json<Value>,
) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    require(&ctx, perm::MANAGE_ROLES)?;
    let rid = parse_id("role_id", &role_id)?;
    let roles = crate::db::roles(&state.db, g.id).await?;
    let role = roles.iter().find(|r| r.id == rid).ok_or_else(ApiError::unknown_role)?;
    if rid != g.id && role.position >= ctx.top_position(&roles) {
        return Err(ApiError::missing_permissions());
    }
    let has_perms = raw.get("permissions").is_some();
    let b: RoleBody = serde_json::from_value(raw).map_err(|e| ApiError::field("", "BASE_TYPE_INVALID", e.to_string()))?;
    if has_perms && (b.permissions & !ctx.base()) & !(role.permissions as u64) != 0 {
        return Err(ApiError::missing_permissions());
    }
    let mut tx = state.db.begin().await?;
    if let Some(n) = &b.name {
        if rid != g.id {
            sqlx::query("UPDATE roles SET name = $2 WHERE id = $1").bind(rid).bind(n).execute(&mut *tx).await?;
        }
    }
    if has_perms {
        sqlx::query("UPDATE roles SET permissions = $2 WHERE id = $1").bind(rid).bind(b.permissions as i64).execute(&mut *tx).await?;
    }
    if let Some(c) = b.color {
        sqlx::query("UPDATE roles SET color = $2 WHERE id = $1").bind(rid).bind(c).execute(&mut *tx).await?;
    }
    if let Some(h) = b.hoist {
        sqlx::query("UPDATE roles SET hoist = $2 WHERE id = $1").bind(rid).bind(h).execute(&mut *tx).await?;
    }
    if let Some(m) = b.mentionable {
        sqlx::query("UPDATE roles SET mentionable = $2 WHERE id = $1").bind(rid).bind(m).execute(&mut *tx).await?;
    }
    if let Some(e) = &b.unicode_emoji {
        sqlx::query("UPDATE roles SET unicode_emoji = $2 WHERE id = $1").bind(rid).bind(e).execute(&mut *tx).await?;
    }
    sqlx::query("UPDATE guilds SET version = version + 1 WHERE id = $1").bind(g.id).execute(&mut *tx).await?;
    tx.commit().await?;
    let role = crate::db::role(&state.db, g.id, rid).await?.ok_or_else(ApiError::unknown_role)?;
    let rj = role.json();
    state.dispatch_guild(g.id, "GUILD_ROLE_UPDATE", json!({"guild_id": g.id.to_string(), "role": rj}));
    super::audit::log(&state, g.id, me.id, 31, Some(rid), reason.as_deref(), json!([])).await;
    Ok(Json(rj))
}

#[derive(Deserialize)]
struct RolePosition {
    id: String,
    position: Option<i32>,
}

async fn role_positions(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path(guild_id): Path<String>,
    Json(items): Json<Vec<RolePosition>>,
) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    require(&ctx, perm::MANAGE_ROLES)?;
    let roles = crate::db::roles(&state.db, g.id).await?;
    let top = ctx.top_position(&roles);
    let mut tx = state.db.begin().await?;
    for it in &items {
        let rid = parse_id("id", &it.id)?;
        let Some(r) = roles.iter().find(|r| r.id == rid) else { continue };
        if rid == g.id {
            continue;
        }
        if let Some(p) = it.position {
            if r.position >= top || p >= top {
                return Err(ApiError::missing_permissions());
            }
            sqlx::query("UPDATE roles SET position = $2 WHERE id = $1").bind(rid).bind(p.max(1)).execute(&mut *tx).await?;
        }
    }
    sqlx::query("UPDATE guilds SET version = version + 1 WHERE id = $1").bind(g.id).execute(&mut *tx).await?;
    tx.commit().await?;
    let roles = crate::db::roles(&state.db, g.id).await?;
    for r in &roles {
        state.dispatch_guild(g.id, "GUILD_ROLE_UPDATE", json!({"guild_id": g.id.to_string(), "role": r.json()}));
    }
    Ok(Json(Value::Array(roles.iter().map(|r| r.json()).collect())))
}

async fn delete_role(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    AuditReason(reason): AuditReason,
    Path((guild_id, role_id)): Path<(String, String)>,
) -> ApiResult<Response> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    require(&ctx, perm::MANAGE_ROLES)?;
    let rid = parse_id("role_id", &role_id)?;
    if rid == g.id {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50028, "Invalid Role"));
    }
    let roles = crate::db::roles(&state.db, g.id).await?;
    let role = roles.iter().find(|r| r.id == rid).ok_or_else(ApiError::unknown_role)?;
    if role.position >= ctx.top_position(&roles) {
        return Err(ApiError::missing_permissions());
    }
    let mut tx = state.db.begin().await?;
    sqlx::query("DELETE FROM roles WHERE id = $1").bind(rid).execute(&mut *tx).await?;
    sqlx::query("UPDATE members SET roles = array_remove(roles, $2) WHERE guild_id = $1").bind(g.id).bind(rid).execute(&mut *tx).await?;
    sqlx::query("UPDATE guilds SET version = version + 1 WHERE id = $1").bind(g.id).execute(&mut *tx).await?;
    tx.commit().await?;
    state.dispatch_guild(g.id, "GUILD_ROLE_DELETE", json!({"guild_id": g.id.to_string(), "role_id": rid.to_string()}));
    super::audit::log(&state, g.id, me.id, 32, Some(rid), reason.as_deref(), json!([])).await;
    Ok(no_content())
}

// ----- members -----

#[derive(Deserialize)]
struct ListMembersQuery {
    limit: Option<i64>,
    after: Option<String>,
}

async fn list_members(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path(guild_id): Path<String>,
    Query(q): Query<ListMembersQuery>,
) -> ApiResult<Json<Value>> {
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    let limit = q.limit.unwrap_or(1).clamp(1, 1000);
    let after = match &q.after {
        Some(a) => parse_id("after", a)?,
        None => 0,
    };
    let members = crate::db::members(&state.db, g.id, after, limit).await?;
    let ids: Vec<i64> = members.iter().map(|m| m.user_id).collect();
    let users = crate::db::users(&state.db, &ids).await?;
    Ok(Json(Value::Array(members.iter().map(|m| m.json(users.get(&m.user_id))).collect())))
}

async fn get_member(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((guild_id, user_id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    let uid = if user_id == "@me" { me.id } else { parse_id("user_id", &user_id)? };
    let m = crate::db::member(&state.db, g.id, uid).await?.ok_or_else(ApiError::unknown_member)?;
    let u = crate::db::user(&state.db, uid).await?;
    Ok(Json(m.json(u.as_ref())))
}

#[derive(Deserialize)]
struct PatchMember {
    #[serde(default, with = "double_option")]
    nick: Option<Option<String>>,
    roles: Option<Vec<String>>,
    mute: Option<bool>,
    deaf: Option<bool>,
    /// Move to another voice channel, or null to disconnect.
    #[serde(default, with = "double_option")]
    channel_id: Option<Option<String>>,
    #[serde(default, with = "double_option")]
    communication_disabled_until: Option<Option<chrono::DateTime<chrono::Utc>>>,
    /// Per-guild profile, only for yourself.
    #[serde(default, with = "double_option")]
    avatar: Option<Option<String>>,
    #[serde(default, with = "double_option")]
    banner: Option<Option<String>>,
    #[serde(default, with = "double_option")]
    bio: Option<Option<String>>,
}

pub(crate) async fn member_update_dispatch(state: &State, gid: i64, uid: i64) -> ApiResult<Value> {
    let m = crate::db::member(&state.db, gid, uid).await?.ok_or_else(ApiError::unknown_member)?;
    let u = crate::db::user(&state.db, uid).await?;
    let mut v = m.json(u.as_ref());
    state.dispatch_guild(gid, "GUILD_MEMBER_UPDATE", {
        let mut d = v.clone();
        d["guild_id"] = json!(gid.to_string());
        d
    });
    v.as_object_mut().unwrap().remove("guild_id");
    Ok(v)
}

async fn patch_member(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    AuditReason(reason): AuditReason,
    Path((guild_id, user_id)): Path<(String, String)>,
    Json(b): Json<PatchMember>,
) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    let uid = if user_id == "@me" { me.id } else { parse_id("user_id", &user_id)? };
    let target = crate::db::member(&state.db, g.id, uid).await?.ok_or_else(ApiError::unknown_member)?;
    let roles = crate::db::roles(&state.db, g.id).await?;
    let my_top = ctx.top_position(&roles);
    let target_top = if uid == g.owner_id {
        i32::MAX
    } else {
        roles.iter().filter(|r| target.roles.contains(&r.id)).map(|r| r.position).max().unwrap_or(0)
    };
    let outranks = uid == me.id || my_top > target_top;

    let mut tx = state.db.begin().await?;
    if let Some(nick) = &b.nick {
        let allowed = if uid == me.id { ctx.has(perm::CHANGE_NICKNAME) || ctx.has(perm::MANAGE_NICKNAMES) } else { ctx.has(perm::MANAGE_NICKNAMES) && outranks };
        if !allowed {
            return Err(ApiError::missing_permissions());
        }
        let nick = nick.as_ref().filter(|n| !n.is_empty());
        if nick.is_some_and(|n| n.chars().count() > 32) {
            return Err(ApiError::field("nick", "BASE_TYPE_MAX_LENGTH", "Must be 32 or fewer in length."));
        }
        if let (Some(n), true) = (nick, uid == me.id) {
            super::automod::check_nick(&state, g.id, uid, n).await?;
        }
        sqlx::query("UPDATE members SET nick = $3 WHERE guild_id = $1 AND user_id = $2").bind(g.id).bind(uid).bind(nick).execute(&mut *tx).await?;
    }
    if let Some(new_roles) = &b.roles {
        if !ctx.has(perm::MANAGE_ROLES) || (!outranks && uid != me.id) {
            return Err(ApiError::missing_permissions());
        }
        let mut ids = Vec::new();
        for r in new_roles {
            let rid = parse_id("roles", r)?;
            let role = roles.iter().find(|x| x.id == rid).ok_or_else(ApiError::unknown_role)?;
            if rid == g.id {
                continue;
            }
            let changed = !target.roles.contains(&rid);
            if changed && role.position >= my_top {
                return Err(ApiError::missing_permissions());
            }
            ids.push(rid);
        }
        // Roles being removed must also be below the caller.
        for old in &target.roles {
            if !ids.contains(old) {
                if let Some(role) = roles.iter().find(|x| x.id == *old) {
                    if role.position >= my_top {
                        return Err(ApiError::missing_permissions());
                    }
                }
            }
        }
        ids.sort_unstable();
        ids.dedup();
        sqlx::query("UPDATE members SET roles = $3 WHERE guild_id = $1 AND user_id = $2").bind(g.id).bind(uid).bind(&ids).execute(&mut *tx).await?;
    }
    if b.avatar.is_some() || b.banner.is_some() || b.bio.is_some() {
        if uid != me.id {
            return Err(ApiError::missing_permissions());
        }
        if let Some(v) = &b.avatar {
            let h = crate::storage::store_image(&state, "avatar", &format!("guilds/{}/users/{uid}/avatars", g.id), v.as_deref()).await?;
            sqlx::query("UPDATE members SET avatar = $3 WHERE guild_id = $1 AND user_id = $2").bind(g.id).bind(uid).bind(h).execute(&mut *tx).await?;
        }
        if let Some(v) = &b.banner {
            let h = crate::storage::store_image(&state, "banner", &format!("guilds/{}/users/{uid}/banners", g.id), v.as_deref()).await?;
            sqlx::query("UPDATE members SET banner = $3 WHERE guild_id = $1 AND user_id = $2").bind(g.id).bind(uid).bind(h).execute(&mut *tx).await?;
        }
        if let Some(v) = &b.bio {
            let bio = v.as_deref().filter(|s| !s.is_empty()).map(|s| s.chars().take(190).collect::<String>());
            sqlx::query("UPDATE members SET bio = $3 WHERE guild_id = $1 AND user_id = $2").bind(g.id).bind(uid).bind(bio).execute(&mut *tx).await?;
        }
    }
    if b.mute.is_some() || b.deaf.is_some() {
        if (b.mute.is_some() && !ctx.has(perm::MUTE_MEMBERS)) || (b.deaf.is_some() && !ctx.has(perm::DEAFEN_MEMBERS)) {
            return Err(ApiError::missing_permissions());
        }
        if let Some(m) = b.mute {
            sqlx::query("UPDATE members SET mute = $3 WHERE guild_id = $1 AND user_id = $2").bind(g.id).bind(uid).bind(m).execute(&mut *tx).await?;
        }
        if let Some(d) = b.deaf {
            sqlx::query("UPDATE members SET deaf = $3 WHERE guild_id = $1 AND user_id = $2").bind(g.id).bind(uid).bind(d).execute(&mut *tx).await?;
        }
    }
    if let Some(until) = &b.communication_disabled_until {
        if !ctx.has(perm::MODERATE_MEMBERS) || !outranks || uid == me.id {
            return Err(ApiError::missing_permissions());
        }
        // Like Discord: administrators can't be timed out, and a timeout lasts 28 days at most.
        let target_ctx = crate::db::perm_context(&state.db, g.id, uid).await?;
        if until.is_some() && target_ctx.as_ref().is_some_and(|c| c.has(perm::ADMINISTRATOR)) {
            return Err(ApiError::missing_permissions());
        }
        if until.is_some_and(|t| t > chrono::Utc::now() + chrono::Duration::days(28)) {
            return Err(ApiError::field("communication_disabled_until", "COMMUNICATION_DISABLED_TIMESTAMP_TOO_FAR", "Timeouts can last at most 28 days."));
        }
        sqlx::query("UPDATE members SET communication_disabled_until = $3 WHERE guild_id = $1 AND user_id = $2")
            .bind(g.id)
            .bind(uid)
            .bind(until)
            .execute(&mut *tx)
            .await?;
    }
    if b.channel_id.is_some() && !ctx.has(perm::MOVE_MEMBERS) && uid != me.id {
        return Err(ApiError::missing_permissions());
    }
    tx.commit().await?;
    if b.nick.is_some() {
        super::automod::screen_member(&state, g.id, uid, "username_update").await?;
    }
    if b.mute.is_some() || b.deaf.is_some() {
        super::voice::member_flags_changed(&state, g.id, uid).await?;
    }
    if let Some(to) = &b.channel_id {
        let to = to.as_deref().map(|c| parse_id("channel_id", c)).transpose()?;
        super::voice::move_member(&state, g.id, uid, me.id, to).await?;
        // 26: member moved, 27: member disconnected.
        let action = if to.is_some() { 26 } else { 27 };
        super::audit::log(&state, g.id, me.id, action, Some(uid), reason.as_deref(), json!([])).await;
    }
    super::audit::log(&state, g.id, me.id, 24, Some(uid), reason.as_deref(), json!([])).await;
    Ok(Json(member_update_dispatch(&state, g.id, uid).await?))
}

async fn patch_me_member(
    state: AxState<State>,
    auth: Auth,
    reason: AuditReason,
    Path(guild_id): Path<String>,
    body: Json<PatchMember>,
) -> ApiResult<Json<Value>> {
    patch_member(state, auth, reason, Path((guild_id, "@me".to_string())), body).await
}

/// PATCH /guilds/{id}/members/@me/nick: the deprecated way to set your own nickname,
/// which older bot libraries still use. Answers with just the nickname.
async fn patch_me_nick(
    state: AxState<State>,
    auth: Auth,
    reason: AuditReason,
    Path(guild_id): Path<String>,
    Json(b): Json<Value>,
) -> ApiResult<Json<Value>> {
    let mut body = json!({});
    if let Some(n) = b.get("nick") {
        body["nick"] = n.clone();
    }
    let body: PatchMember = serde_json::from_value(body).map_err(|_| ApiError::field("nick", "BASE_TYPE_STRING", "Must be a string."))?;
    let m = patch_member(state, auth, reason, Path((guild_id, "@me".to_string())), Json(body)).await?;
    Ok(Json(json!({ "nick": m.0.get("nick").cloned().unwrap_or(Value::Null) })))
}

#[derive(Deserialize)]
struct AddMember {
    access_token: String,
    nick: Option<String>,
    roles: Option<Vec<String>>,
    mute: Option<bool>,
    deaf: Option<bool>,
}

/// PUT /guilds/{id}/members/{user}: a bot adds a user who granted its app `guilds.join`.
async fn add_guild_member(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    reason: AuditReason,
    Path((guild_id, user_id)): Path<(String, String)>,
    Json(b): Json<AddMember>,
) -> ApiResult<Response> {
    if !me.bot {
        return Err(ApiError::coded(StatusCode::FORBIDDEN, 20001, "Bots cannot use this endpoint"));
    }
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    let uid = parse_id("user_id", &user_id)?;
    let app = super::applications::app_by_bot(&state, me.id).await?.ok_or_else(ApiError::missing_permissions)?;
    let grant = super::oauth2::lookup(&state, &b.access_token).await?;
    let valid = grant.as_ref().is_some_and(|gr| {
        gr.application_id == app.id && gr.user.as_ref().is_some_and(|u| u.id == uid) && gr.scopes.iter().any(|s| s == "guilds.join")
    });
    if !valid {
        return Err(ApiError::field("access_token", "INVALID_ACCESS_TOKEN", "Invalid OAuth2 access token"));
    }
    require(&ctx, perm::CREATE_INSTANT_INVITE)?;
    if b.nick.is_some() { require(&ctx, perm::MANAGE_NICKNAMES)?; }
    if b.roles.is_some() { require(&ctx, perm::MANAGE_ROLES)?; }
    if b.mute.is_some() { require(&ctx, perm::MUTE_MEMBERS)?; }
    if b.deaf.is_some() { require(&ctx, perm::DEAFEN_MEMBERS)?; }
    if crate::db::member(&state.db, g.id, uid).await?.is_some() {
        return Ok(no_content());
    }
    if crate::db::is_banned(&state.db, g.id, uid).await? {
        return Err(ApiError::coded(StatusCode::FORBIDDEN, 40007, "The user is banned from this guild."));
    }
    if crate::db::guild_count_for_user(&state.db, uid).await? >= state.cfg.limits.guilds_per_user {
        return Err(ApiError::max_guilds(state.cfg.limits.guilds_per_user));
    }
    let user = crate::db::user(&state.db, uid).await?.ok_or_else(ApiError::unknown_user)?;
    if !add_member(&state, g.id, &user).await? {
        return Ok(no_content());
    }
    super::invites::post_join_message(&state, g.id, uid).await?;
    let v = if b.nick.is_some() || b.roles.is_some() || b.mute.is_some() || b.deaf.is_some() {
        let patch = PatchMember {
            nick: b.nick.map(Some),
            roles: b.roles,
            mute: b.mute,
            deaf: b.deaf,
            channel_id: None,
            communication_disabled_until: None,
            avatar: None,
            banner: None,
            bio: None,
        };
        patch_member(AxState(state.clone()), Auth(me), reason, Path((guild_id, user_id)), Json(patch)).await?.0
    } else {
        let m = crate::db::member(&state.db, g.id, uid).await?.ok_or_else(ApiError::unknown_member)?;
        m.json(Some(&user))
    };
    Ok((StatusCode::CREATED, Json(v)).into_response())
}

/// PUT /guilds/{id}/members/@me: join a discoverable guild without an invite.
async fn join_guild(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Response> {
    let gid = parse_id("guild_id", &guild_id)?;
    let g = crate::db::guild(&state.db, gid).await?.ok_or_else(ApiError::unknown_guild)?;
    if crate::db::member(&state.db, gid, me.id).await?.is_some() {
        return Ok(no_content());
    }
    if !g.features.iter().any(|f| f == "DISCOVERABLE") {
        return Err(ApiError::unknown_guild());
    }
    if crate::db::is_banned(&state.db, gid, me.id).await? {
        return Err(ApiError::coded(StatusCode::FORBIDDEN, 40007, "The user is banned from this guild."));
    }
    if crate::db::guild_count_for_user(&state.db, me.id).await? >= state.cfg.limits.guilds_per_user {
        return Err(ApiError::max_guilds(state.cfg.limits.guilds_per_user));
    }
    if !add_member(&state, gid, &me).await? {
        return Ok(no_content());
    }
    super::invites::post_join_message(&state, gid, me.id).await?;
    let roles = crate::db::roles(&state.db, gid).await?;
    let mut v = g.rest_json(&roles, &state.cfg.features.guild_features);
    v["emojis"] = super::emojis::guild_emojis_json(&state.db, gid).await?;
    v["stickers"] = super::stickers::guild_stickers_json(&state.db, gid).await?;
    let welcome = super::guild_pages::doc(&state, gid, "welcome-screen").await?;
    v["welcome_screen"] = welcome.unwrap_or(Value::Null);
    let pending = crate::db::member(&state.db, gid, me.id).await?.map(|m| m.pending).unwrap_or(false);
    v["show_verification_form"] = json!(pending);
    Ok((StatusCode::CREATED, Json(v)).into_response())
}

async fn change_member_role(state: &State, me: &UserRow, guild_id: &str, user_id: &str, role_id: &str, add: bool) -> ApiResult<Response> {
    let (g, ctx) = guild_access(state, guild_id, me.id).await?;
    require(&ctx, perm::MANAGE_ROLES)?;
    let uid = parse_id("user_id", user_id)?;
    let rid = parse_id("role_id", role_id)?;
    let roles = crate::db::roles(&state.db, g.id).await?;
    let role = roles.iter().find(|r| r.id == rid).ok_or_else(ApiError::unknown_role)?;
    if role.position >= ctx.top_position(&roles) || rid == g.id {
        return Err(ApiError::missing_permissions());
    }
    crate::db::member(&state.db, g.id, uid).await?.ok_or_else(ApiError::unknown_member)?;
    let sql = if add {
        "UPDATE members SET roles = array_append(array_remove(roles, $3), $3) WHERE guild_id = $1 AND user_id = $2"
    } else {
        "UPDATE members SET roles = array_remove(roles, $3) WHERE guild_id = $1 AND user_id = $2"
    };
    sqlx::query(sql).bind(g.id).bind(uid).bind(rid).execute(&state.db).await?;
    member_update_dispatch(state, g.id, uid).await?;
    let name = crate::db::role(&state.db, g.id, rid).await?.map(|r| r.name).unwrap_or_default();
    super::audit::log(state, g.id, me.id, 25, Some(uid), None, json!([{"key": if add { "$add" } else { "$remove" }, "new_value": [{"id": rid.to_string(), "name": name}]}])).await;
    Ok(no_content())
}

async fn add_member_role(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((guild_id, user_id, role_id)): Path<(String, String, String)>,
) -> ApiResult<Response> {
    change_member_role(&state, &me, &guild_id, &user_id, &role_id, true).await
}

async fn remove_member_role(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((guild_id, user_id, role_id)): Path<(String, String, String)>,
) -> ApiResult<Response> {
    change_member_role(&state, &me, &guild_id, &user_id, &role_id, false).await
}

async fn check_can_moderate(state: &State, g: &GuildRow, ctx: &PermContext, me: i64, uid: i64, p: u64) -> ApiResult<()> {
    require(ctx, p)?;
    if uid == g.owner_id || uid == me {
        return Err(ApiError::missing_permissions());
    }
    if let Some(target) = crate::db::member(&state.db, g.id, uid).await? {
        let roles = crate::db::roles(&state.db, g.id).await?;
        let target_top = roles.iter().filter(|r| target.roles.contains(&r.id)).map(|r| r.position).max().unwrap_or(0);
        if ctx.top_position(&roles) <= target_top {
            return Err(ApiError::missing_permissions());
        }
    }
    Ok(())
}

async fn kick_member(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    AuditReason(reason): AuditReason,
    Path((guild_id, user_id)): Path<(String, String)>,
) -> ApiResult<Response> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    let uid = parse_id("user_id", &user_id)?;
    check_can_moderate(&state, &g, &ctx, me.id, uid, perm::KICK_MEMBERS).await?;
    let user = crate::db::user(&state.db, uid).await?.ok_or_else(ApiError::unknown_user)?;
    remove_member(&state, g.id, &user).await?;
    super::audit::log(&state, g.id, me.id, 20, Some(uid), reason.as_deref(), json!([])).await;
    Ok(no_content())
}

async fn list_bans(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    require(&ctx, perm::BAN_MEMBERS)?;
    let rows: Vec<(i64, Option<String>)> = sqlx::query_as("SELECT user_id, reason FROM bans WHERE guild_id = $1 ORDER BY user_id LIMIT 1000")
        .bind(g.id)
        .fetch_all(&state.db)
        .await?;
    let ids: Vec<i64> = rows.iter().map(|r| r.0).collect();
    let users = crate::db::users(&state.db, &ids).await?;
    Ok(Json(Value::Array(
        rows.iter()
            .map(|(id, reason)| {
                json!({"reason": reason, "user": users.get(id).map(|u| u.public_json()).unwrap_or_else(|| deleted_user_json(*id))})
            })
            .collect(),
    )))
}

async fn get_ban(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((guild_id, user_id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    require(&ctx, perm::BAN_MEMBERS)?;
    let uid = parse_id("user_id", &user_id)?;
    let reason: Option<Option<String>> = sqlx::query_scalar("SELECT reason FROM bans WHERE guild_id = $1 AND user_id = $2")
        .bind(g.id)
        .bind(uid)
        .fetch_optional(&state.db)
        .await?;
    let Some(reason) = reason else {
        return Err(ApiError::coded(StatusCode::NOT_FOUND, 10026, "Unknown Ban"));
    };
    let u = crate::db::user(&state.db, uid).await?;
    Ok(Json(json!({"reason": reason, "user": u.map(|u| u.public_json()).unwrap_or_else(|| deleted_user_json(uid))})))
}

#[derive(Deserialize, Default)]
struct BanBody {
    #[serde(default)]
    delete_message_seconds: Option<i64>,
    #[serde(default)]
    delete_message_days: Option<i64>,
}

async fn ban(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((guild_id, user_id)): Path<(String, String)>,
    AuditReason(reason): AuditReason,
    body: Option<Json<BanBody>>,
) -> ApiResult<Response> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    require_mfa(&g, &me)?;
    let uid = parse_id("user_id", &user_id)?;
    check_can_moderate(&state, &g, &ctx, me.id, uid, perm::BAN_MEMBERS).await?;
    let body = body.map(|b| b.0).unwrap_or_default();
    let delete_secs = body.delete_message_seconds.or(body.delete_message_days.map(|d| d * 86400)).unwrap_or(0).clamp(0, 604800);
    ban_user(&state, g.id, me.id, uid, delete_secs, reason.as_deref()).await?;
    Ok(no_content())
}

/// Guilds that require 2FA for moderation refuse moderators without it.
fn require_mfa(g: &GuildRow, me: &UserRow) -> ApiResult<()> {
    if g.mfa_level >= 1 && !me.mfa_enabled && !me.bot {
        return Err(ApiError::coded(StatusCode::FORBIDDEN, 60003, "Two factor is required for this operation"));
    }
    Ok(())
}

/// Records a ban, removes the member and optionally their recent messages.
async fn ban_user(state: &State, gid: i64, me: i64, uid: i64, delete_secs: i64, reason: Option<&str>) -> ApiResult<()> {
    let user = crate::db::user(&state.db, uid).await?.ok_or_else(ApiError::unknown_user)?;
    sqlx::query("INSERT INTO bans (guild_id, user_id, reason) VALUES ($1,$2,$3) ON CONFLICT (guild_id, user_id) DO UPDATE SET reason = EXCLUDED.reason")
        .bind(gid)
        .bind(uid)
        .bind(reason)
        .execute(&state.db)
        .await?;
    if delete_secs > 0 {
        let since = crate::snowflake::from_timestamp_ms((chrono::Utc::now().timestamp_millis() - delete_secs * 1000).max(0) as u64);
        sqlx::query("DELETE FROM messages WHERE guild_id = $1 AND author_id = $2 AND id >= $3").bind(gid).bind(uid).bind(since).execute(&state.db).await?;
    }
    if crate::db::member(&state.db, gid, uid).await?.is_some() {
        remove_member(state, gid, &user).await?;
    }
    state.dispatch_guild(gid, "GUILD_BAN_ADD", json!({"guild_id": gid.to_string(), "user": user.public_json()}));
    super::audit::log(state, gid, me, 22, Some(uid), reason, json!([])).await;
    Ok(())
}

#[derive(Deserialize)]
struct BulkBan {
    user_ids: Vec<String>,
    #[serde(default)]
    delete_message_seconds: Option<i64>,
}

async fn run_bulk_ban(state: &State, me: &UserRow, guild_id: &str, reason: Option<&str>, b: BulkBan) -> ApiResult<(i64, Vec<String>, Vec<String>)> {
    let (g, ctx) = guild_access(state, guild_id, me.id).await?;
    require_mfa(&g, me)?;
    require(&ctx, perm::BAN_MEMBERS | perm::MANAGE_GUILD)?;
    if b.user_ids.is_empty() || b.user_ids.len() > 200 {
        return Err(ApiError::field("user_ids", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 200 in length."));
    }
    let secs = b.delete_message_seconds.unwrap_or(0);
    if !(0..=604800).contains(&secs) {
        return Err(ApiError::field("delete_message_seconds", "NUMBER_TYPE_MAX", "int value should be between 0 and 604800."));
    }
    let (mut banned, mut failed) = (vec![], vec![]);
    for raw in &b.user_ids {
        let uid = parse_id("user_ids", raw)?;
        let ok = check_can_moderate(state, &g, &ctx, me.id, uid, perm::BAN_MEMBERS).await.is_ok()
            && !crate::db::is_banned(&state.db, g.id, uid).await?
            && crate::db::user(&state.db, uid).await?.is_some();
        if ok {
            ban_user(state, g.id, me.id, uid, secs, reason).await?;
            banned.push(uid.to_string());
        } else {
            failed.push(uid.to_string());
        }
    }
    if banned.is_empty() {
        return Err(ApiError::coded(StatusCode::INTERNAL_SERVER_ERROR, 500000, "Failed to ban users"));
    }
    Ok((g.id, banned, failed))
}

/// POST /guilds/{id}/bulk-ban: the older form that answers with the result.
async fn bulk_ban(AxState(state): AxState<State>, Auth(me): Auth, AuditReason(reason): AuditReason, Path(guild_id): Path<String>, Json(b): Json<BulkBan>) -> ApiResult<Json<Value>> {
    let (_, banned, failed) = run_bulk_ban(&state, &me, &guild_id, reason.as_deref(), b).await?;
    Ok(Json(json!({"banned_users": banned, "failed_users": failed})))
}

/// POST /guilds/{id}/bulk-ban/v2: the result arrives as GUILD_BULK_BAN_UPDATE.
async fn bulk_ban_v2(AxState(state): AxState<State>, Auth(me): Auth, AuditReason(reason): AuditReason, Path(guild_id): Path<String>, Json(b): Json<BulkBan>) -> ApiResult<Response> {
    if b.user_ids.len() == 1 && b.user_ids[0] == me.id.to_string() {
        return Err(ApiError::coded(StatusCode::INTERNAL_SERVER_ERROR, 500000, "Failed to ban users"));
    }
    let (gid, banned, failed) = run_bulk_ban(&state, &me, &guild_id, reason.as_deref(), b).await?;
    state.dispatch_user(me.id, "GUILD_BULK_BAN_UPDATE", json!({"guild_id": gid.to_string(), "bulk_ban": {"banned_users": banned, "failed_users": failed}}));
    Ok(no_content())
}

#[derive(Deserialize)]
struct MfaBody {
    level: i16,
}

/// POST /guilds/{id}/mfa: the owner turns the moderation 2FA requirement on or off.
async fn set_mfa_level(AxState(state): AxState<State>, Auth(me): Auth, AuditReason(reason): AuditReason, Path(guild_id): Path<String>, Json(b): Json<MfaBody>) -> ApiResult<Json<Value>> {
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    if g.owner_id != me.id {
        return Err(ApiError::missing_permissions());
    }
    if !(0..=1).contains(&b.level) {
        return Err(ApiError::field("level", "BASE_TYPE_CHOICES", "Value must be one of (0, 1)."));
    }
    if b.level == 1 && !me.mfa_enabled {
        return Err(ApiError::coded(StatusCode::FORBIDDEN, 60003, "Two factor is required for this operation"));
    }
    if g.mfa_level != b.level {
        sqlx::query("UPDATE guilds SET mfa_level = $2 WHERE id = $1").bind(g.id).bind(b.level).execute(&state.db).await?;
        crate::db::bump_guild_version(&state.db, g.id).await?;
        let payload = guild_update_payload(&state, g.id).await?;
        state.dispatch_guild(g.id, "GUILD_UPDATE", payload);
        super::audit::log(&state, g.id, me.id, 1, Some(g.id), reason.as_deref(), json!([{"key": "mfa_level", "old_value": g.mfa_level, "new_value": b.level}])).await;
    }
    Ok(Json(json!({"level": b.level})))
}

async fn unban(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    AuditReason(reason): AuditReason,
    Path((guild_id, user_id)): Path<(String, String)>,
) -> ApiResult<Response> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    require(&ctx, perm::BAN_MEMBERS)?;
    let uid = parse_id("user_id", &user_id)?;
    let r = sqlx::query("DELETE FROM bans WHERE guild_id = $1 AND user_id = $2").bind(g.id).bind(uid).execute(&state.db).await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::coded(StatusCode::NOT_FOUND, 10026, "Unknown Ban"));
    }
    let u = crate::db::user(&state.db, uid).await?;
    state.dispatch_guild(
        g.id,
        "GUILD_BAN_REMOVE",
        json!({"guild_id": g.id.to_string(), "user": u.map(|u| u.public_json()).unwrap_or_else(|| deleted_user_json(uid))}),
    );
    super::audit::log(&state, g.id, me.id, 23, Some(uid), reason.as_deref(), json!([])).await;
    Ok(no_content())
}

async fn list_invites(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    require(&ctx, perm::MANAGE_GUILD)?;
    let rows = sqlx::query_as::<_, InviteRow>("SELECT * FROM invites WHERE guild_id = $1 ORDER BY created_at DESC")
        .bind(g.id)
        .fetch_all(&state.db)
        .await?;
    let mut out = vec![];
    for inv in rows.iter().filter(|i| !i.expired()) {
        out.push(super::invites::invite_json(&state, inv, true, false).await?);
    }
    Ok(Json(Value::Array(out)))
}
