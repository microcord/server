//! Guilds: create, get, edit and delete, the GUILD_CREATE and GUILD_UPDATE payloads,
//! and the access check every guild route starts with. Channels, roles and members
//! are in `guild_channels.rs`, `roles.rs` and `members.rs`.

use axum::extract::{Path, Query, State as AxState};
use axum::response::Response;
use axum::routing::{delete, get, post};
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
use crate::permissions as perm;
use crate::state::State;
use crate::views::{gateway_guild, GuildView};

pub fn routes() -> Router<State> {
    Router::new()
        .route("/guilds", post(create_guild))
        .route("/guilds/{guild_id}", get(get_guild).patch(patch_guild).delete(delete_guild))
        .route("/guilds/{guild_id}/delete", post(delete_guild))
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

pub(super) fn require(ctx: &PermContext, p: u64) -> ApiResult<()> {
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

pub(super) fn opt_id(field: &str, v: &Option<String>) -> ApiResult<Option<i64>> {
    match v {
        None => Ok(None),
        Some(s) if s.is_empty() => Ok(None),
        Some(s) => parse_id(field, s).map(Some),
    }
}

/// A guild setting that points at one of the guild's own channels, of one of
/// these types (or none). Pointing it at another guild's channel would leak
/// that channel's name and make join and update messages land there.
pub(super) async fn opt_channel(state: &State, guild_id: i64, field: &str, v: &Option<String>, kinds: &[i16]) -> ApiResult<Option<i64>> {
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
    erase_guild(&state, g.id).await?;
    Ok(no_content())
}

/// Deletes a guild with its messages and tells its members. Also used by the admin panel.
pub async fn erase_guild(state: &State, guild_id: i64) -> ApiResult<()> {
    let members = crate::db::member_ids(&state.db, guild_id).await?;
    sqlx::query("DELETE FROM messages WHERE guild_id = $1").bind(guild_id).execute(&state.db).await?;
    sqlx::query("DELETE FROM guilds WHERE id = $1").bind(guild_id).execute(&state.db).await?;
    state.dispatch(Target::Users(members), "GUILD_DELETE", json!({"id": guild_id.to_string()}));
    Ok(())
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
