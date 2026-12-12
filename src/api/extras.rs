//! Smaller endpoints the official client calls from its settings pages and
//! menus: notification settings, the welcome screen, onboarding, membership
//! screening, the widget, forum tags, saved messages, voice channel status and
//! a few lookups. Pages whose content this server doesn't act on (onboarding,
//! screening) are stored as given and handed back, so the settings UI works.

use axum::extract::{Path, Query, State as AxState};
use axum::response::Response;
use axum::routing::{get, patch, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};

use super::channels::channel_access;
use super::guilds::guild_access;
use super::{no_content, parse_id, Auth};
use crate::bus::Target;
use crate::error::{ApiError, ApiResult};
use crate::permissions as perm;
use crate::state::State;

pub fn routes() -> Router<State> {
    Router::new()
        // Notification settings.
        .route("/users/@me/guilds/settings", patch(bulk_guild_settings))
        .route("/users/@me/guilds/{guild_id}/settings", patch(guild_settings))
        // Guild settings pages.
        .route("/guilds/{guild_id}/welcome-screen", get(get_welcome).patch(patch_welcome))
        .route("/guilds/{guild_id}/onboarding", get(get_onboarding).put(put_onboarding))
        .route("/guilds/{guild_id}/member-verification", get(get_verification).patch(patch_verification))
        .route("/guilds/{guild_id}/widget", get(get_widget).patch(patch_widget))
        .route("/guilds/{guild_id}/widget.json", get(widget_json))
        .route("/guilds/{guild_id}/vanity-url", get(vanity).patch(set_vanity))
        .route("/guilds/{guild_id}/prune", get(prune_count).post(prune))
        .route("/guilds/{guild_id}/preview", get(preview))
        .route("/guilds/{guild_id}/basic", get(basic))
        .route("/users/@me/guilds/{guild_id}/member", get(my_member))
        // Roles.
        .route("/guilds/{guild_id}/roles/member-counts", get(role_member_counts))
        .route("/guilds/{guild_id}/roles/{role_id}/member-ids", get(role_member_ids))
        .route("/guilds/{guild_id}/roles/{role_id}/members", patch(add_role_members))
        // Channels.
        .route("/channels/{channel_id}/tags", post(create_tag))
        .route("/channels/{channel_id}/tags/{tag_id}", put(modify_tag).delete(delete_tag))
        .route("/channels/{channel_id}/voice-status", put(voice_status))
        .route("/users/@me/dms/{user_id}", get(dm_with))
        // Saved messages.
        .route("/users/@me/saved-messages", get(list_saved))
        .route("/users/@me/saved-messages/{channel_id}/{message_id}", put(save).delete(unsave))
        // Account pages that only need an answer.
        .route("/users/@me/consent", get(consent).post(accepted))
        .route("/users/@me/email-settings", get(email_settings).patch(email_settings_patch))
        .route("/tutorial", get(tutorial))
        .route("/tutorial/indicators/suppress", post(accepted))
        .route("/tutorial/indicators/{indicator}", put(accepted))
        .route("/users/@me/meaningfully-online", post(accepted))
        .route("/users/@me/survey/{survey_id}/seen", post(accepted))
}

async fn accepted() -> Response {
    no_content()
}

// ---- notification settings ------------------------------------------------------

/// The settings Discord reports for a guild nobody changed (guild 0 = DMs).
fn default_settings(guild_id: i64) -> Value {
    json!({
        "guild_id": if guild_id == 0 { Value::Null } else { json!(guild_id.to_string()) },
        "channel_overrides": [],
        "flags": 0,
        "hide_muted_channels": false,
        "message_notifications": if guild_id == 0 { 0 } else { 1 },
        "mobile_push": true,
        "mute_scheduled_events": false,
        "muted": false,
        "mute_config": null,
        "notify_highlights": 0,
        "suppress_everyone": false,
        "suppress_roles": false,
        "version": 0,
    })
}

/// Stored settings are kept with channel_overrides as a map by channel id;
/// clients see a list.
pub(crate) fn render(guild_id: i64, data: &Value, version: i64) -> Value {
    let mut v = default_settings(guild_id);
    if let Some(o) = data.as_object() {
        for (k, val) in o {
            if k != "channel_overrides" {
                v[k] = val.clone();
            }
        }
        if let Some(co) = o.get("channel_overrides").and_then(|c| c.as_object()) {
            v["channel_overrides"] = Value::Array(co.values().cloned().collect());
        }
    }
    v["version"] = json!(version);
    v
}

/// Every guild the user changed settings for, for READY.
pub async fn ready_entries(state: &State, user_id: i64) -> ApiResult<Vec<Value>> {
    let rows: Vec<(i64, Value, i64)> = sqlx::query_as("SELECT guild_id, data, version FROM user_guild_settings WHERE user_id = $1").bind(user_id).fetch_all(&state.db).await?;
    Ok(rows.iter().map(|(g, d, v)| render(*g, d, *v)).collect())
}

const FIELDS: [&str; 10] = [
    "flags",
    "hide_muted_channels",
    "message_notifications",
    "mobile_push",
    "mute_scheduled_events",
    "muted",
    "mute_config",
    "notify_highlights",
    "suppress_everyone",
    "suppress_roles",
];

async fn apply(state: &State, user_id: i64, guild_id: i64, patch: &Value) -> ApiResult<Value> {
    let Some(p) = patch.as_object() else { return Err(ApiError::field("_", "DICT_TYPE_CONVERT", "Only dictionaries may be used in a DictType")) };
    let row: Option<(Value,)> = sqlx::query_as("SELECT data FROM user_guild_settings WHERE user_id = $1 AND guild_id = $2").bind(user_id).bind(guild_id).fetch_optional(&state.db).await?;
    let mut data = row.map(|r| r.0).filter(|d| d.is_object()).unwrap_or_else(|| json!({}));
    for f in FIELDS {
        if let Some(v) = p.get(f) {
            data[f] = v.clone();
        }
    }
    if let Some(co) = p.get("channel_overrides").and_then(|c| c.as_object()) {
        let mut cur: Map<String, Value> = data.get("channel_overrides").and_then(|c| c.as_object()).cloned().unwrap_or_default();
        for (cid, o) in co {
            let mut entry = cur.get(cid).cloned().unwrap_or_else(|| {
                json!({"channel_id": cid, "collapsed": false, "flags": 0, "message_notifications": 3, "muted": false, "mute_config": null})
            });
            if let Some(o) = o.as_object() {
                for (k, v) in o {
                    if k != "channel_id" {
                        entry[k] = v.clone();
                    }
                }
            }
            cur.insert(cid.clone(), entry);
        }
        data["channel_overrides"] = Value::Object(cur);
    }
    let (data, version): (Value, i64) = sqlx::query_as(
        "INSERT INTO user_guild_settings (user_id, guild_id, data, version) VALUES ($1, $2, $3, 1)
         ON CONFLICT (user_id, guild_id) DO UPDATE SET data = $3, version = user_guild_settings.version + 1
         RETURNING data, version",
    )
    .bind(user_id)
    .bind(guild_id)
    .bind(&data)
    .fetch_one(&state.db)
    .await?;
    let v = render(guild_id, &data, version);
    state.dispatch_user(user_id, "USER_GUILD_SETTINGS_UPDATE", v.clone());
    Ok(v)
}

async fn settings_guild(state: &State, guild_id: &str, me: i64) -> ApiResult<i64> {
    if guild_id == "@me" || guild_id == "null" {
        return Ok(0);
    }
    let (g, _) = guild_access(state, guild_id, me).await?;
    Ok(g.id)
}

async fn guild_settings(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let gid = settings_guild(&state, &guild_id, me.id).await?;
    Ok(Json(apply(&state, me.id, gid, &b).await?))
}

#[derive(Deserialize)]
struct Bulk {
    guilds: Map<String, Value>,
}

async fn bulk_guild_settings(AxState(state): AxState<State>, Auth(me): Auth, Json(b): Json<Bulk>) -> ApiResult<Json<Value>> {
    let mut out = vec![];
    for (gid, p) in &b.guilds {
        let g = settings_guild(&state, gid, me.id).await?;
        out.push(apply(&state, me.id, g, p).await?);
    }
    Ok(Json(Value::Array(out)))
}

// ---- stored guild pages -----------------------------------------------------------

pub(crate) async fn doc(state: &State, guild_id: i64, kind: &str) -> ApiResult<Option<Value>> {
    Ok(sqlx::query_scalar("SELECT data FROM guild_documents WHERE guild_id = $1 AND kind = $2").bind(guild_id).bind(kind).fetch_optional(&state.db).await?)
}

pub(crate) async fn put_doc(state: &State, guild_id: i64, kind: &str, data: &Value) -> ApiResult<()> {
    sqlx::query("INSERT INTO guild_documents (guild_id, kind, data) VALUES ($1, $2, $3) ON CONFLICT (guild_id, kind) DO UPDATE SET data = $3")
        .bind(guild_id)
        .bind(kind)
        .bind(data)
        .execute(&state.db)
        .await?;
    Ok(())
}

/// Copies the fields a PATCH names over what is stored.
fn merge(base: &mut Value, patch: &Value, allowed: &[&str]) {
    if let Some(p) = patch.as_object() {
        for k in allowed {
            if let Some(v) = p.get(*k) {
                base[*k] = v.clone();
            }
        }
    }
}

async fn managed(state: &State, guild_id: &str, me: i64) -> ApiResult<i64> {
    let (g, ctx) = guild_access(state, guild_id, me).await?;
    if !ctx.has(perm::MANAGE_GUILD) {
        return Err(ApiError::missing_permissions());
    }
    Ok(g.id)
}

async fn get_welcome(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    Ok(Json(doc(&state, g.id, "welcome-screen").await?.unwrap_or_else(|| json!({"description": null, "welcome_channels": []}))))
}

async fn patch_welcome(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let gid = managed(&state, &guild_id, me.id).await?;
    let mut cur = doc(&state, gid, "welcome-screen").await?.unwrap_or_else(|| json!({"description": null, "welcome_channels": []}));
    merge(&mut cur, &b, &["description", "welcome_channels"]);
    if let Some(enabled) = b.get("enabled").and_then(|v| v.as_bool()) {
        cur["enabled"] = json!(enabled);
    }
    put_doc(&state, gid, "welcome-screen", &cur).await?;
    Ok(Json(cur))
}

fn default_onboarding(gid: i64) -> Value {
    json!({"guild_id": gid.to_string(), "prompts": [], "default_channel_ids": [], "enabled": false, "mode": 0, "below_requirements": false, "responses": [], "onboarding_prompts_seen": {}, "onboarding_responses_seen": {}})
}

async fn get_onboarding(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    Ok(Json(doc(&state, g.id, "onboarding").await?.unwrap_or_else(|| default_onboarding(g.id))))
}

/// Role ids an onboarding document hands out through its prompt options.
pub(crate) fn onboarding_roles(ob: &Value) -> Vec<i64> {
    let mut out = vec![];
    for p in ob["prompts"].as_array().into_iter().flatten() {
        for o in p["options"].as_array().into_iter().flatten() {
            out.extend(o["role_ids"].as_array().into_iter().flatten().filter_map(|r| r.as_str().and_then(|s| s.parse::<i64>().ok())));
        }
    }
    out
}

async fn put_onboarding(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    if !ctx.has(perm::MANAGE_GUILD) {
        return Err(ApiError::missing_permissions());
    }
    let gid = g.id;
    let mut cur = doc(&state, gid, "onboarding").await?.unwrap_or_else(|| default_onboarding(gid));
    let before = onboarding_roles(&cur);
    merge(&mut cur, &b, &["prompts", "default_channel_ids", "enabled", "mode"]);
    let prompts = cur["prompts"].as_array().map(Vec::len).unwrap_or(0);
    let options = cur["prompts"].as_array().into_iter().flatten().map(|p| p["options"].as_array().map(Vec::len).unwrap_or(0)).max().unwrap_or(0);
    if prompts > 15 || options > 50 {
        return Err(ApiError::field("prompts", "BASE_TYPE_MAX_LENGTH", "Too many prompts or options."));
    }
    // Members pick these roles for themselves, so whoever adds a role to an
    // option must be able to hand it out: MANAGE_ROLES and a role below their own.
    let added: Vec<i64> = onboarding_roles(&cur).into_iter().filter(|r| !before.contains(r)).collect();
    if !added.is_empty() {
        if !ctx.has(perm::MANAGE_ROLES) {
            return Err(ApiError::missing_permissions());
        }
        let roles = crate::db::roles(&state.db, gid).await?;
        let top = ctx.top_position(&roles);
        for rid in added {
            let role = roles.iter().find(|r| r.id == rid).ok_or_else(ApiError::unknown_role)?;
            if rid == gid || role.managed || role.position >= top {
                return Err(ApiError::missing_permissions());
            }
        }
    }
    let channels: Vec<i64> = cur["default_channel_ids"].as_array().into_iter().flatten().filter_map(|c| c.as_str().and_then(|s| s.parse().ok())).collect();
    if channels.len() > 500 {
        return Err(ApiError::field("default_channel_ids", "BASE_TYPE_MAX_LENGTH", "Too many channels."));
    }
    if !channels.is_empty() {
        let ours: i64 = sqlx::query_scalar("SELECT count(*) FROM channels WHERE guild_id = $1 AND id = ANY($2)").bind(gid).bind(&channels).fetch_one(&state.db).await?;
        if ours != channels.len() as i64 {
            return Err(ApiError::field("default_channel_ids", "CHANNEL_INVALID", "Unknown channel."));
        }
    }
    put_doc(&state, gid, "onboarding", &cur).await?;
    state.dispatch_guild(gid, "GUILD_ONBOARDING_UPDATE", cur.clone());
    Ok(Json(cur))
}

async fn get_verification(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    Ok(Json(doc(&state, g.id, "member-verification").await?.unwrap_or_else(|| json!({"version": null, "form_fields": [], "description": null, "guild": null}))))
}

async fn patch_verification(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let gid = managed(&state, &guild_id, me.id).await?;
    let mut cur = doc(&state, gid, "member-verification").await?.unwrap_or_else(|| json!({"form_fields": [], "description": null}));
    merge(&mut cur, &b, &["form_fields", "description"]);
    cur["version"] = json!(chrono::Utc::now().to_rfc3339());
    put_doc(&state, gid, "member-verification", &cur).await?;
    if let Some(on) = b["enabled"].as_bool() {
        let g = crate::db::guild(&state.db, gid).await?.ok_or_else(ApiError::unknown_guild)?;
        let mut feats: Vec<String> = g.features.iter().filter(|f| *f != super::join_requests::GATE && *f != "PREVIEW_ENABLED").cloned().collect();
        if on {
            feats.push(super::join_requests::GATE.into());
            feats.push("PREVIEW_ENABLED".into());
        }
        if feats != g.features {
            sqlx::query("UPDATE guilds SET features = $2, version = version + 1 WHERE id = $1").bind(gid).bind(&feats).execute(&state.db).await?;
            let payload = super::guilds::guild_update_payload(&state, gid).await?;
            state.dispatch_guild(gid, "GUILD_UPDATE", payload);
        }
        if !on {
            // Turning the gate off lets everyone waiting in, unless the client asked otherwise.
            let act = match b["bulk_action"].as_str() { Some("REJECTED") => "REJECTED", _ => "APPROVED" };
            super::join_requests::settle_all(&state, gid, act, Some(me.id)).await?;
        }
    }
    Ok(Json(cur))
}

async fn get_widget(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let gid = managed(&state, &guild_id, me.id).await?;
    Ok(Json(doc(&state, gid, "widget").await?.unwrap_or_else(|| json!({"enabled": false, "channel_id": null}))))
}

async fn patch_widget(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let gid = managed(&state, &guild_id, me.id).await?;
    let mut cur = doc(&state, gid, "widget").await?.unwrap_or_else(|| json!({"enabled": false, "channel_id": null}));
    merge(&mut cur, &b, &["enabled", "channel_id"]);
    put_doc(&state, gid, "widget", &cur).await?;
    Ok(Json(cur))
}

/// The public widget: online members and voice channels, if the guild turned it on.
async fn widget_json(AxState(state): AxState<State>, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let gid = parse_id("guild_id", &guild_id)?;
    let g = crate::db::guild(&state.db, gid).await?.ok_or_else(ApiError::unknown_guild)?;
    let w = doc(&state, gid, "widget").await?;
    if !w.as_ref().and_then(|w| w["enabled"].as_bool()).unwrap_or(false) {
        return Err(ApiError::coded(axum::http::StatusCode::FORBIDDEN, 50004, "Widget Disabled"));
    }
    let ids: Vec<i64> = sqlx::query_scalar("SELECT user_id FROM members WHERE guild_id = $1 LIMIT 1000").bind(gid).fetch_all(&state.db).await?;
    let online: Vec<i64> = ids.into_iter().filter(|u| state.gateway.presences.is_online(*u)).take(100).collect();
    let users = crate::db::users(&state.db, &online).await?;
    let members: Vec<Value> = users.values().map(|u| json!({"id": u.id.to_string(), "username": u.username, "discriminator": "0000", "avatar": null, "status": "online", "avatar_url": ""}))
        .collect();
    // Only voice channels that @everyone can see and join, as on Discord.
    let everyone = crate::db::roles(&state.db, gid).await?.iter().find(|r| r.id == gid).map(|r| r.permissions as u64).unwrap_or(0);
    let mut chans: Vec<(i64, Option<String>, i32)> = crate::db::channels(&state.db, gid)
        .await?
        .into_iter()
        .filter(|c| matches!(c.kind, 2 | 13))
        .filter(|c| {
            let need = perm::VIEW_CHANNEL | perm::CONNECT;
            let p = if everyone & perm::ADMINISTRATOR != 0 { everyone } else { crate::permissions::channel_permissions(everyone, gid, 0, &[], c.overwrites()) };
            p & need == need
        })
        .map(|c| (c.id, c.name.clone(), c.position))
        .collect();
    chans.sort_by_key(|c| c.2);
    Ok(Json(json!({
        "id": gid.to_string(),
        "name": g.name,
        "instant_invite": null,
        "channels": chans.iter().map(|(id, n, p)| json!({"id": id.to_string(), "name": n, "position": p})).collect::<Vec<_>>(),
        "members": members,
        "presence_count": members.len(),
    })))
}

async fn vanity(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let gid = managed(&state, &guild_id, me.id).await?;
    let g = crate::db::guild(&state.db, gid).await?.ok_or_else(ApiError::unknown_guild)?;
    let uses: i64 = match &g.vanity_url_code {
        Some(c) => sqlx::query_scalar("SELECT coalesce(max(uses), 0)::bigint FROM invites WHERE code = $1").bind(c).fetch_one(&state.db).await.unwrap_or(0),
        None => 0,
    };
    Ok(Json(json!({"code": g.vanity_url_code, "uses": uses})))
}

#[derive(Deserialize)]
struct VanityBody {
    code: Option<String>,
}

/// PATCH /guilds/{id}/vanity-url: needs the VANITY_URL feature (from the guild or
/// `features.guild_features`); without it the code can only be cleared.
async fn set_vanity(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, Json(b): Json<VanityBody>) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    if !ctx.has(perm::MANAGE_GUILD | perm::CREATE_INSTANT_INVITE) {
        return Err(ApiError::missing_permissions());
    }
    let has = |f: &str| g.features.iter().chain(state.cfg.features.guild_features.iter()).any(|x| x == f);
    let code = b.code.filter(|c| !c.is_empty());
    if code.is_some() && !has("VANITY_URL") {
        return Err(ApiError::missing_permissions());
    }
    if let Some(c) = &code {
        let valid = (2..=25).contains(&c.chars().count()) && c.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-');
        if !valid {
            return Err(ApiError::field("code", "INVALID_VANITY_URL", "Invalid vanity URL code."));
        }
    }
    if code == g.vanity_url_code {
        return vanity(AxState(state), Auth(me), Path(guild_id)).await;
    }
    let mut tx = state.db.begin().await?;
    if let Some(old) = &g.vanity_url_code {
        sqlx::query("DELETE FROM invites WHERE code = $1 AND guild_id = $2").bind(old).bind(g.id).execute(&mut *tx).await?;
    }
    if let Some(c) = &code {
        // The invite lands in the rules, system or first text channel.
        let channel: Option<i64> = sqlx::query_scalar(
            "SELECT id FROM channels WHERE guild_id = $1 AND type IN (0, 5)
             ORDER BY (id = $2) DESC, (id = $3) DESC, position, id LIMIT 1",
        )
        .bind(g.id)
        .bind(g.rules_channel_id.unwrap_or(0))
        .bind(g.system_channel_id.unwrap_or(0))
        .fetch_optional(&mut *tx)
        .await?;
        let channel = channel.ok_or_else(ApiError::unknown_channel)?;
        let taken = sqlx::query("INSERT INTO invites (code, guild_id, channel_id, inviter_id, max_age, max_uses) VALUES ($1,$2,$3,NULL,0,0) ON CONFLICT (code) DO NOTHING")
            .bind(c)
            .bind(g.id)
            .bind(channel)
            .execute(&mut *tx)
            .await?
            .rows_affected()
            == 0;
        if taken {
            return Err(ApiError::coded(axum::http::StatusCode::BAD_REQUEST, 50020, "Invite code is either invalid or taken."));
        }
    }
    sqlx::query("UPDATE guilds SET vanity_url_code = $2 WHERE id = $1").bind(g.id).bind(&code).execute(&mut *tx).await?;
    tx.commit().await?;
    crate::db::bump_guild_version(&state.db, g.id).await?;
    let payload = super::guilds::guild_update_payload(&state, g.id).await?;
    state.dispatch_guild(g.id, "GUILD_UPDATE", payload);
    super::audit::log(&state, g.id, me.id, 1, Some(g.id), None, json!([{"key": "vanity_url_code", "old_value": g.vanity_url_code, "new_value": code}])).await;
    Ok(Json(json!({"code": code, "uses": 0})))
}

#[derive(Deserialize)]
struct PruneQuery {
    days: Option<i64>,
    include_roles: Option<String>,
}

/// Members who would be pruned: no roles (beyond any named), joined more than
/// `days` ago and not online now. This server doesn't track last activity, so
/// "inactive" means offline.
async fn prune_targets(state: &State, gid: i64, owner: i64, days: i64, roles: &[i64]) -> ApiResult<Vec<i64>> {
    let ids: Vec<i64> = sqlx::query_scalar(
        "SELECT user_id FROM members WHERE guild_id = $1 AND user_id <> $2 AND joined_at < now() - make_interval(days => $3::int) AND roles <@ $4",
    )
    .bind(gid)
    .bind(owner)
    .bind(days as i32)
    .bind(roles)
    .fetch_all(&state.db)
    .await?;
    Ok(ids.into_iter().filter(|u| !state.gateway.presences.is_online(*u)).collect())
}

/// Pruning members who hold a role is kicking them, so each named role must
/// be one of this guild's and sit below the caller's highest role.
async fn prunable_roles(state: &State, gid: i64, ctx: &crate::db::PermContext, wanted: &[i64]) -> ApiResult<()> {
    if wanted.is_empty() {
        return Ok(());
    }
    let roles = crate::db::roles(&state.db, gid).await?;
    let top = ctx.top_position(&roles);
    for id in wanted {
        let role = roles.iter().find(|r| r.id == *id).ok_or_else(ApiError::unknown_role)?;
        if role.position >= top {
            return Err(ApiError::missing_permissions());
        }
    }
    Ok(())
}

fn prune_params(days: Option<i64>, include_roles: Option<&str>) -> ApiResult<(i64, Vec<i64>)> {
    let days = days.unwrap_or(7);
    if !(1..=30).contains(&days) {
        return Err(ApiError::field("days", "NUMBER_TYPE_MAX", "int value should be between 1 and 30"));
    }
    let roles = include_roles.unwrap_or("").split(',').filter(|s| !s.is_empty()).map(|s| parse_id("include_roles", s)).collect::<Result<Vec<_>, _>>()?;
    Ok((days, roles))
}

async fn prune_count(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, Query(q): Query<PruneQuery>) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    if !ctx.has(perm::KICK_MEMBERS) {
        return Err(ApiError::missing_permissions());
    }
    let (days, roles) = prune_params(q.days, q.include_roles.as_deref())?;
    prunable_roles(&state, g.id, &ctx, &roles).await?;
    Ok(Json(json!({"pruned": prune_targets(&state, g.id, g.owner_id, days, &roles).await?.len()})))
}

#[derive(Deserialize, Default)]
struct PruneBody {
    days: Option<i64>,
    compute_prune_count: Option<bool>,
    include_roles: Option<Vec<String>>,
}

async fn prune(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, body: Option<Json<PruneBody>>) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    if !ctx.has(perm::KICK_MEMBERS) {
        return Err(ApiError::missing_permissions());
    }
    let b = body.map(|b| b.0).unwrap_or_default();
    let (days, roles) = prune_params(b.days, Some(&b.include_roles.unwrap_or_default().join(",")))?;
    prunable_roles(&state, g.id, &ctx, &roles).await?;
    if let Err(retry_after) = state.ratelimit.check("guild_prune", &g.id.to_string(), 1, std::time::Duration::from_secs(10)).await {
        return Err(ApiError::RateLimited { retry_after, global: false });
    }
    let targets = prune_targets(&state, g.id, g.owner_id, days, &roles).await?;
    let users = crate::db::users(&state.db, &targets).await?;
    for uid in &targets {
        if let Some(u) = users.get(uid) {
            super::guilds::remove_member(&state, g.id, u).await?;
        }
    }
    let n = targets.len();
    Ok(Json(json!({"pruned": if b.compute_prune_count.unwrap_or(true) { json!(n) } else { Value::Null }})))
}

async fn preview(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let gid = parse_id("guild_id", &guild_id)?;
    let g = crate::db::guild(&state.db, gid).await?.ok_or_else(ApiError::unknown_guild)?;
    let member = crate::db::member(&state.db, gid, me.id).await?.is_some();
    if !member && !g.features.iter().any(|f| f == "DISCOVERABLE" || f == "PREVIEW_ENABLED") {
        return Err(ApiError::unknown_guild());
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM members WHERE guild_id = $1").bind(gid).fetch_one(&state.db).await?;
    let emojis = super::emojis::guild_emojis_json(&state.db, gid).await?;
    Ok(Json(json!({
        "id": gid.to_string(),
        "name": g.name,
        "icon": g.icon,
        "splash": g.splash,
        "discovery_splash": g.discovery_splash,
        "home_header": null,
        "features": g.features,
        "description": g.description,
        "emojis": emojis,
        "stickers": [],
        "approximate_member_count": count,
        "approximate_presence_count": 0,
    })))
}

async fn basic(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    Ok(Json(json!({"id": g.id.to_string(), "name": g.name, "icon": g.icon, "banner": g.banner, "owner_id": g.owner_id.to_string(), "features": g.features})))
}

async fn my_member(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let gid = parse_id("guild_id", &guild_id)?;
    let m = crate::db::member(&state.db, gid, me.id).await?.ok_or_else(ApiError::unknown_guild)?;
    Ok(Json(m.json(Some(&me))))
}

// ---- roles ------------------------------------------------------------------------

async fn role_member_counts(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    let rows: Vec<(i64, i64)> = sqlx::query_as("SELECT r, count(*) FROM members, unnest(roles) AS r WHERE guild_id = $1 GROUP BY r").bind(g.id).fetch_all(&state.db).await?;
    let mut out = Map::new();
    for r in crate::db::roles(&state.db, g.id).await? {
        if r.id != g.id {
            out.insert(r.id.to_string(), json!(rows.iter().find(|(id, _)| *id == r.id).map(|x| x.1).unwrap_or(0)));
        }
    }
    Ok(Json(Value::Object(out)))
}

async fn role_member_ids(AxState(state): AxState<State>, Auth(me): Auth, Path((guild_id, role_id)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    let rid = parse_id("role_id", &role_id)?;
    let ids: Vec<i64> = sqlx::query_scalar("SELECT user_id FROM members WHERE guild_id = $1 AND $2 = ANY(roles) LIMIT 100").bind(g.id).bind(rid).fetch_all(&state.db).await?;
    Ok(Json(json!(ids.iter().map(|i| i.to_string()).collect::<Vec<_>>())))
}

#[derive(Deserialize)]
struct AddRoleMembers {
    member_ids: Vec<String>,
}

async fn add_role_members(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((guild_id, role_id)): Path<(String, String)>,
    Json(b): Json<AddRoleMembers>,
) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    let rid = parse_id("role_id", &role_id)?;
    let roles = crate::db::roles(&state.db, g.id).await?;
    let role = roles.iter().find(|r| r.id == rid && r.id != g.id).ok_or_else(|| ApiError::coded(axum::http::StatusCode::NOT_FOUND, 10011, "Unknown Role"))?;
    if !ctx.has(perm::MANAGE_ROLES) || role.position >= ctx.top_position(&roles) {
        return Err(ApiError::missing_permissions());
    }
    if b.member_ids.len() > 30 {
        return Err(ApiError::field("member_ids", "BASE_TYPE_MAX_LENGTH", "Must be 30 or fewer in length."));
    }
    let mut out = Map::new();
    for s in &b.member_ids {
        let uid = parse_id("member_ids", s)?;
        let changed = sqlx::query("UPDATE members SET roles = array_append(roles, $3) WHERE guild_id = $1 AND user_id = $2 AND NOT ($3 = ANY(roles))")
            .bind(g.id)
            .bind(uid)
            .bind(rid)
            .execute(&state.db)
            .await?;
        if changed.rows_affected() > 0 || crate::db::member(&state.db, g.id, uid).await?.is_some() {
            out.insert(uid.to_string(), super::guilds::member_update_dispatch(&state, g.id, uid).await?);
        }
    }
    Ok(Json(Value::Object(out)))
}

// ---- channels ---------------------------------------------------------------------

fn tag_json(id: i64, b: &Value) -> Value {
    json!({
        "id": id.to_string(),
        "name": b.get("name").cloned().unwrap_or(json!("")),
        "moderated": b.get("moderated").and_then(|v| v.as_bool()).unwrap_or(false),
        "emoji_id": b.get("emoji_id").cloned().unwrap_or(Value::Null),
        "emoji_name": b.get("emoji_name").cloned().unwrap_or(Value::Null),
    })
}

async fn tags_channel(state: &State, channel_id: &str, me: i64) -> ApiResult<super::channels::Access> {
    let a = channel_access(state, channel_id, me).await?;
    if !matches!(a.ch.kind, 15 | 16) {
        return Err(ApiError::coded(axum::http::StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"));
    }
    a.require(perm::MANAGE_CHANNELS)?;
    Ok(a)
}

async fn save_tags(state: &State, a: &super::channels::Access, tags: Vec<Value>) -> ApiResult<Json<Value>> {
    if tags.len() > 20 {
        return Err(ApiError::field("available_tags", "BASE_TYPE_MAX_LENGTH", "Must be 20 or fewer in length."));
    }
    sqlx::query("UPDATE channels SET available_tags = $2 WHERE id = $1").bind(a.ch.id).bind(Value::Array(tags)).execute(&state.db).await?;
    let ch = crate::db::channel(&state.db, a.ch.id).await?.ok_or_else(ApiError::unknown_channel)?;
    let v = ch.json(true);
    if let Some(gid) = ch.guild_id {
        state.dispatch(Target::Guild { guild_id: gid, channel_id: Some(ch.id) }, "CHANNEL_UPDATE", v.clone());
    }
    Ok(Json(v))
}

fn check_tag_name(b: &Value) -> ApiResult<()> {
    let n = b.get("name").and_then(|v| v.as_str()).unwrap_or("");
    if n.is_empty() || n.chars().count() > 20 {
        return Err(ApiError::field("name", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 20 in length."));
    }
    Ok(())
}

async fn create_tag(AxState(state): AxState<State>, Auth(me): Auth, Path(cid): Path<String>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let a = tags_channel(&state, &cid, me.id).await?;
    check_tag_name(&b)?;
    let mut tags: Vec<Value> = a.ch.available_tags.0.as_array().cloned().unwrap_or_default();
    tags.push(tag_json(state.next_id(), &b));
    save_tags(&state, &a, tags).await
}

async fn modify_tag(AxState(state): AxState<State>, Auth(me): Auth, Path((cid, tag)): Path<(String, String)>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let a = tags_channel(&state, &cid, me.id).await?;
    check_tag_name(&b)?;
    let tid = parse_id("tag_id", &tag)?;
    let mut tags: Vec<Value> = a.ch.available_tags.0.as_array().cloned().unwrap_or_default();
    let slot = tags.iter_mut().find(|t| t["id"].as_str().and_then(|s| s.parse::<i64>().ok()) == Some(tid)).ok_or_else(|| ApiError::coded(axum::http::StatusCode::NOT_FOUND, 10087, "Unknown Tag"))?;
    *slot = tag_json(tid, &b);
    save_tags(&state, &a, tags).await
}

async fn delete_tag(AxState(state): AxState<State>, Auth(me): Auth, Path((cid, tag)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let a = tags_channel(&state, &cid, me.id).await?;
    let tid = parse_id("tag_id", &tag)?.to_string();
    let tags: Vec<Value> = a.ch.available_tags.0.as_array().cloned().unwrap_or_default().into_iter().filter(|t| t["id"] != tid.as_str()).collect();
    save_tags(&state, &a, tags).await
}

#[derive(Deserialize)]
struct VoiceStatus {
    status: Option<String>,
}

async fn voice_status(AxState(state): AxState<State>, Auth(me): Auth, Path(cid): Path<String>, Json(b): Json<VoiceStatus>) -> ApiResult<Response> {
    let a = channel_access(&state, &cid, me.id).await?;
    let Some(gid) = a.ch.guild_id.filter(|_| a.ch.kind == 2) else {
        return Err(ApiError::coded(axum::http::StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"));
    };
    // Whoever is in the channel may set it; others need Manage Channels.
    let inside: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM voice_states WHERE channel_id = $1 AND user_id = $2)").bind(a.ch.id).bind(me.id).fetch_one(&state.db).await?;
    if !inside {
        a.require(perm::MANAGE_CHANNELS)?;
    }
    let status = b.status.filter(|s| !s.is_empty()).map(|s| s.chars().take(500).collect::<String>());
    sqlx::query("UPDATE channels SET voice_status = $2 WHERE id = $1").bind(a.ch.id).bind(&status).execute(&state.db).await?;
    state.dispatch(Target::Guild { guild_id: gid, channel_id: Some(a.ch.id) }, "VOICE_CHANNEL_STATUS_UPDATE", json!({"id": a.ch.id.to_string(), "guild_id": gid.to_string(), "status": status}));
    Ok(no_content())
}

async fn dm_with(AxState(state): AxState<State>, Auth(me): Auth, Path(uid): Path<String>) -> ApiResult<Json<Value>> {
    let other = parse_id("user_id", &uid)?;
    let cid: Option<i64> = sqlx::query_scalar(
        "SELECT c.id FROM channels c JOIN channel_recipients a ON a.channel_id = c.id AND a.user_id = $1
         JOIN channel_recipients b ON b.channel_id = c.id AND b.user_id = $2 WHERE c.type = 1 LIMIT 1",
    )
    .bind(me.id)
    .bind(other)
    .fetch_optional(&state.db)
    .await?;
    let cid = cid.ok_or_else(ApiError::unknown_channel)?;
    let a = channel_access(&state, &cid.to_string(), me.id).await?;
    let users = crate::db::users(&state.db, &a.recipients).await?;
    Ok(Json(super::users::private_channel_json(&a.ch, &a.recipients, &users, me.id)))
}

// ---- saved messages -----------------------------------------------------------------

async fn list_saved(AxState(state): AxState<State>, Auth(me): Auth) -> ApiResult<Json<Value>> {
    let rows: Vec<(i64, i64, chrono::DateTime<chrono::Utc>)> =
        sqlx::query_as("SELECT channel_id, message_id, saved_at FROM saved_messages WHERE user_id = $1 ORDER BY saved_at DESC LIMIT 200").bind(me.id).fetch_all(&state.db).await?;
    let mut out = vec![];
    for (cid, mid, at) in rows {
        let msg = match channel_access(&state, &cid.to_string(), me.id).await {
            Ok(_) => match state.messages.get(cid, mid).await? {
                Some(m) => crate::views::messages_json(&state, &[m]).await?.pop(),
                None => None,
            },
            Err(_) => None,
        };
        out.push(json!({
            "save_data": {"channel_id": cid.to_string(), "message_id": mid.to_string(), "guild_id": null, "saved_at": at.to_rfc3339(), "notes": "", "due_at": null},
            "message": msg,
        }));
    }
    Ok(Json(json!({"saved_messages": out})))
}

async fn save(AxState(state): AxState<State>, Auth(me): Auth, Path((cid, mid)): Path<(String, String)>) -> ApiResult<Response> {
    let a = channel_access(&state, &cid, me.id).await?;
    let mid = parse_id("message_id", &mid)?;
    state.messages.get(a.ch.id, mid).await?.ok_or_else(ApiError::unknown_message)?;
    sqlx::query("INSERT INTO saved_messages (user_id, channel_id, message_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING").bind(me.id).bind(a.ch.id).bind(mid).execute(&state.db).await?;
    state.dispatch_user(me.id, "SAVED_MESSAGE_CREATE", json!({"channel_id": a.ch.id.to_string(), "message_id": mid.to_string()}));
    Ok(no_content())
}

async fn unsave(AxState(state): AxState<State>, Auth(me): Auth, Path((cid, mid)): Path<(String, String)>) -> ApiResult<Response> {
    let mid = parse_id("message_id", &mid)?;
    let cid = parse_id("channel_id", &cid)?;
    sqlx::query("DELETE FROM saved_messages WHERE user_id = $1 AND message_id = $2").bind(me.id).bind(mid).execute(&state.db).await?;
    state.dispatch_user(me.id, "SAVED_MESSAGE_DELETE", json!({"channel_id": cid.to_string(), "message_id": mid.to_string()}));
    Ok(no_content())
}

// ---- account pages ------------------------------------------------------------------

async fn consent(Auth(_me): Auth) -> Json<Value> {
    Json(json!({"usage_statistics": {"consented": false}, "personalization": {"consented": false}}))
}

async fn email_settings(Auth(_me): Auth) -> Json<Value> {
    Json(json!({"initialized": true, "categories": {"social": false, "communication": false, "tips": false, "updates_and_announcements": false, "recommendations_and_events": false, "family_center_digest": false}}))
}

async fn email_settings_patch(Auth(_me): Auth, Json(b): Json<Value>) -> Json<Value> {
    let mut v = json!({"initialized": true, "categories": {"social": false, "communication": false, "tips": false, "updates_and_announcements": false, "recommendations_and_events": false, "family_center_digest": false}});
    if let Some(c) = b.pointer("/settings/categories").or_else(|| b.get("categories")).and_then(|c| c.as_object()) {
        for (k, val) in c {
            v["categories"][k] = val.clone();
        }
    }
    Json(v)
}

async fn tutorial(Auth(_me): Auth) -> Json<Value> {
    Json(json!({"indicators_suppressed": true, "indicators_confirmed": []}))
}

// ---- gateway requests ---------------------------------------------------------------

/// Gateway opcodes that ask for data: 31 soundboard sounds, 34 last messages,
/// 36 voice channel statuses, 39 channel member count, 43 channel info.
/// Returns the events to send back to the asking session.
pub async fn gateway_request(state: &State, user_id: i64, op: u64, d: &Value) -> ApiResult<Vec<(&'static str, Value)>> {
    let id = |v: Option<&Value>| v.and_then(|x| x.as_str().map(|s| s.to_string()).or_else(|| x.as_i64().map(|n| n.to_string()))).and_then(|s| s.parse::<i64>().ok());
    let member_of = |gid: i64| async move { crate::db::member(&state.db, gid, user_id).await.ok().flatten().is_some() };
    let mut out = vec![];
    match op {
        31 => {
            for g in d.get("guild_ids").and_then(|v| v.as_array()).into_iter().flatten().take(200) {
                let Some(gid) = id(Some(g)) else { continue };
                if member_of(gid).await {
                    out.push(("SOUNDBOARD_SOUNDS", json!({"guild_id": gid.to_string(), "soundboard_sounds": super::soundboard::guild_sounds_json(state, gid).await?})));
                }
            }
        }
        34 => {
            let Some(gid) = id(d.get("guild_id")) else { return Ok(out) };
            if !member_of(gid).await {
                return Ok(out);
            }
            let mut msgs = vec![];
            for c in d.get("channel_ids").and_then(|v| v.as_array()).into_iter().flatten().take(100) {
                let Some(cid) = id(Some(c)) else { continue };
                let Ok(a) = channel_access(state, &cid.to_string(), user_id).await else { continue };
                if a.ch.guild_id != Some(gid) || !a.has(perm::READ_MESSAGE_HISTORY) {
                    continue;
                }
                if let Some(last) = a.ch.last_message_id {
                    if let Some(m) = state.messages.get(a.ch.id, last).await? {
                        msgs.push(m);
                    }
                }
            }
            let mut v = crate::views::messages_json(state, &msgs).await?;
            for m in &mut v {
                m["guild_id"] = json!(gid.to_string());
            }
            out.push(("LAST_MESSAGES", json!({"guild_id": gid.to_string(), "messages": v})));
        }
        36 | 43 => {
            let Some(gid) = id(d.get("guild_id")) else { return Ok(out) };
            if !member_of(gid).await {
                return Ok(out);
            }
            let rows: Vec<(i64, Option<String>, Option<chrono::DateTime<chrono::Utc>>)> = sqlx::query_as(
                "SELECT c.id, c.voice_status, c.voice_started_at
                 FROM channels c WHERE c.guild_id = $1 AND c.type IN (2, 13)",
            )
            .bind(gid)
            .fetch_all(&state.db)
            .await?;
            if op == 36 {
                let list: Vec<Value> = rows.iter().filter(|r| r.1.is_some()).map(|r| json!({"id": r.0.to_string(), "status": r.1})).collect();
                out.push(("CHANNEL_STATUSES", json!({"guild_id": gid.to_string(), "channels": list})));
            } else {
                let fields: Vec<&str> = d.get("fields").and_then(|f| f.as_array()).map(|f| f.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
                let list: Vec<Value> = rows
                    .iter()
                    .map(|r| {
                        let mut c = json!({"id": r.0.to_string()});
                        if fields.contains(&"status") {
                            c["status"] = json!(r.1);
                        }
                        if fields.contains(&"voice_start_time") {
                            c["voice_start_time"] = json!(r.2.map(|t| t.timestamp()));
                        }
                        c
                    })
                    .collect();
                out.push(("CHANNEL_INFO", json!({"guild_id": gid.to_string(), "channels": list})));
            }
        }
        39 => {
            let (Some(gid), Some(cid)) = (id(d.get("guild_id")), id(d.get("channel_id"))) else { return Ok(out) };
            let Ok(a) = channel_access(state, &cid.to_string(), user_id).await else { return Ok(out) };
            if a.ch.guild_id != Some(gid) {
                return Ok(out);
            }
            // Counts members who can see the channel, working out each one's permissions.
            let ids: Vec<i64> = sqlx::query_scalar("SELECT user_id FROM members WHERE guild_id = $1 LIMIT 5000").bind(gid).fetch_all(&state.db).await?;
            let (mut total, mut online) = (0, 0);
            for u in ids {
                if channel_access(state, &cid.to_string(), u).await.is_ok() {
                    total += 1;
                    if state.gateway.presences.is_online(u) {
                        online += 1;
                    }
                }
            }
            out.push(("CHANNEL_MEMBER_COUNT_UPDATE", json!({"guild_id": gid.to_string(), "channel_id": cid.to_string(), "member_count": total, "presence_count": online})));
        }
        // Get Deleted Entity IDs Not Matching Hash: the IDs of each kind whose hash differs.
        30 => {
            let Some(gid) = id(d.get("guild_id")) else { return Ok(out) };
            if !member_of(gid).await {
                return Ok(out);
            }
            let mut v = json!({"guild_id": gid.to_string()});
            for (field, hash_key, sql) in [
                ("channels", "channel_ids_hash", "SELECT id FROM channels WHERE guild_id = $1 ORDER BY id"),
                ("roles", "role_ids_hash", "SELECT id FROM roles WHERE guild_id = $1 ORDER BY id"),
                ("emojis", "emoji_ids_hash", "SELECT id FROM emojis WHERE guild_id = $1 ORDER BY id"),
                ("stickers", "sticker_ids_hash", "SELECT id FROM stickers WHERE guild_id = $1 ORDER BY id"),
            ] {
                let ids: Vec<i64> = sqlx::query_scalar(sql).bind(gid).fetch_all(&state.db).await?;
                let joined = ids.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(",");
                let ours = murmur3_32(joined.as_bytes(), 0);
                let theirs = d.get(hash_key).and_then(|h| h.as_str().and_then(|s| s.parse::<u64>().ok()).or_else(|| h.as_u64()));
                if theirs != Some(ours as u64) {
                    v[field] = json!(ids.iter().map(|i| i.to_string()).collect::<Vec<_>>());
                }
            }
            out.push(("DELETED_ENTITY_IDS", v));
        }
        // Search Recent Members: the newest members first, up to 10,000 back.
        35 => {
            let Some(gid) = id(d.get("guild_id")) else { return Ok(out) };
            if !member_of(gid).await {
                return Ok(out);
            }
            let query = d.get("query").and_then(|v| v.as_str()).unwrap_or("");
            let after = id(d.get("continuation_token"));
            let limit: i64 = if query.is_empty() { 1000 } else { 1 };
            let pattern = format!("{}%", query.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
            let cols = crate::models::MEMBER_COLUMNS.split(", ").map(|c| format!("m.{c}")).collect::<Vec<_>>().join(", ");
            let members: Vec<crate::models::MemberRow> = sqlx::query_as(&format!(
                "WITH recent AS (SELECT user_id, joined_at FROM members WHERE guild_id = $1 ORDER BY joined_at DESC, user_id DESC LIMIT 10000)
                 SELECT {cols} FROM members m JOIN recent r ON r.user_id = m.user_id JOIN users u ON u.id = m.user_id
                 WHERE m.guild_id = $1 AND ($2 = '%' OR u.username ILIKE $2 OR m.nick ILIKE $2 OR u.global_name ILIKE $2)
                   AND ($3::bigint IS NULL OR (m.joined_at, m.user_id) < (SELECT joined_at, user_id FROM recent WHERE user_id = $3))
                 ORDER BY m.joined_at DESC, m.user_id DESC LIMIT $4"
            ))
            .bind(gid)
            .bind(&pattern)
            .bind(after)
            .bind(limit)
            .fetch_all(&state.db)
            .await?;
            let ids: Vec<i64> = members.iter().map(|m| m.user_id).collect();
            let users = crate::db::users(&state.db, &ids).await?;
            let mut v = json!({
                "guild_id": gid.to_string(),
                "members": members.iter().map(|m| m.json(users.get(&m.user_id))).collect::<Vec<_>>(),
                "chunk_index": 0,
                "chunk_count": 1,
                "not_found": [],
            });
            if let Some(n) = d.get("nonce").and_then(|n| n.as_str()).filter(|n| n.len() <= 32) {
                v["nonce"] = json!(n);
            }
            out.push(("GUILD_MEMBERS_CHUNK", v));
        }
        // Resync Guild Channels: the asked-for channels the user can see.
        38 => {
            let Some(gid) = id(d.get("guild_id")) else { return Ok(out) };
            if !member_of(gid).await {
                return Ok(out);
            }
            let mut list = vec![];
            for c in d.get("obfuscated_channel_ids").and_then(|v| v.as_array()).into_iter().flatten().take(500) {
                let Some(cid) = id(Some(c)) else { continue };
                if let Ok(a) = channel_access(state, &cid.to_string(), user_id).await {
                    if a.ch.guild_id == Some(gid) {
                        list.push(a.ch.json(true));
                    }
                }
            }
            out.push(("CHANNEL_SYNC", json!({"guild_id": gid.to_string(), "channels": list, "integrity_check": false})));
        }
        _ => {}
    }
    Ok(out)
}

/// MurmurHash3, x86 32-bit: how clients hash their cached ID lists (opcode 30).
pub fn murmur3_32(data: &[u8], seed: u32) -> u32 {
    let (c1, c2) = (0xcc9e2d51u32, 0x1b873593u32);
    let mut h = seed;
    let chunks = data.chunks_exact(4);
    let tail = chunks.remainder();
    for c in chunks {
        let mut k = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        k = k.wrapping_mul(c1).rotate_left(15).wrapping_mul(c2);
        h ^= k;
        h = h.rotate_left(13).wrapping_mul(5).wrapping_add(0xe6546b64);
    }
    let mut k = 0u32;
    for (i, b) in tail.iter().enumerate() {
        k |= (*b as u32) << (8 * i);
    }
    if !tail.is_empty() {
        h ^= k.wrapping_mul(c1).rotate_left(15).wrapping_mul(c2);
    }
    h ^= data.len() as u32;
    h ^= h >> 16;
    h = h.wrapping_mul(0x85ebca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2ae35);
    h ^= h >> 16;
    h
}

#[cfg(test)]
mod murmur_tests {
    #[test]
    fn known_values() {
        assert_eq!(super::murmur3_32(b"", 0), 0);
        assert_eq!(super::murmur3_32(b"hello", 0), 0x248bfa47);
        assert_eq!(super::murmur3_32(b"The quick brown fox jumps over the lazy dog", 0), 0x2e4ff723);
    }
}
