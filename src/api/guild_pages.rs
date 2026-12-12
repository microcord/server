//! Guild settings pages: the welcome screen, onboarding, membership screening, the
//! widget, the vanity URL, prune, the guild preview and the caller's own member.
//! Pages whose content this server doesn't act on (onboarding, screening) are stored
//! as given and handed back, so the settings UI works.

use axum::extract::{Path, Query, State as AxState};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::guilds::guild_access;
use super::{parse_id, Auth};
use crate::error::{ApiError, ApiResult};
use crate::permissions as perm;
use crate::state::State;

pub fn routes() -> Router<State> {
    Router::new()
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
}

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
    state.ratelimit.enforce("guild_prune", &g.id.to_string(), 1, std::time::Duration::from_secs(10)).await?;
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
