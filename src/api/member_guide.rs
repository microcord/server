//! Member-side guild pages: the per-guild profile, onboarding answers, the
//! server guide (new member welcome, actions and resource channels), a user's
//! own join requests and the top games list.

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};

use super::guild_pages::{doc, put_doc};
use super::guilds::guild_access;
use super::users::double_option;
use super::{no_content, parse_id, Auth};
use crate::error::{ApiError, ApiResult};
use crate::permissions as perm;
use crate::state::State;

const COMPLETED_ONBOARDING: i32 = 1 << 1;
const STARTED_ONBOARDING: i32 = 1 << 3;
const STARTED_HOME_ACTIONS: i32 = 1 << 5;
const COMPLETED_HOME_ACTIONS: i32 = 1 << 6;
const GUIDE: &str = "GUILD_SERVER_GUIDE";

pub fn routes() -> Router<State> {
    Router::new()
        .route("/guilds/{guild_id}/profile/@me", patch(patch_profile))
        .route("/guilds/{guild_id}/onboarding-responses", post(onboarding_responses).put(onboarding_responses))
        .route("/guilds/{guild_id}/new-member-welcome", get(get_welcome).put(put_welcome))
        .route("/guilds/{guild_id}/new-member-actions/{channel_id}", patch(patch_action))
        .route("/guilds/{guild_id}/resource-channels/{channel_id}", put(put_resource))
        .route("/guilds/{guild_id}/new-member-actions", get(get_progress))
        .route("/guilds/{guild_id}/new-member-action/{channel_id}", post(complete_action))
        .route("/guilds/{guild_id}/requests/users/{user_id}", get(user_requests))
        .route("/guilds/{guild_id}/top-games", get(top_games))
}

fn require(ctx: &crate::db::PermContext, p: u64) -> ApiResult<()> {
    if ctx.has(p) { Ok(()) } else { Err(ApiError::missing_permissions()) }
}

// ---- Guild member profile ----

/// The profile metadata object for a member's guild profile.
pub async fn profile_json(state: &State, gid: i64, uid: i64) -> ApiResult<Option<Value>> {
    let row: Option<(String, Option<String>, Value)> =
        sqlx::query_as("SELECT bio, banner, profile FROM members WHERE guild_id = $1 AND user_id = $2")
            .bind(gid)
            .bind(uid)
            .fetch_optional(&state.db)
            .await?;
    Ok(row.map(|(bio, banner, p)| {
        json!({
            "guild_id": gid.to_string(),
            "pronouns": p["pronouns"].as_str().unwrap_or(""),
            "bio": bio,
            "banner": banner,
            "accent_color": p["accent_color"],
            "theme_colors": p["theme_colors"],
            "popout_animation_particle_type": p["popout_animation_particle_type"],
            "emoji": p["emoji"],
            "profile_effect": p["profile_effect"],
        })
    }))
}

#[derive(Deserialize)]
struct PatchProfile {
    #[serde(default, with = "double_option")]
    pronouns: Option<Option<String>>,
    #[serde(default, with = "double_option")]
    bio: Option<Option<String>>,
    #[serde(default, with = "double_option")]
    banner: Option<Option<String>>,
    #[serde(default, with = "double_option")]
    accent_color: Option<Option<u32>>,
    #[serde(default, with = "double_option")]
    theme_colors: Option<Option<Vec<u32>>>,
    #[serde(default, with = "double_option")]
    popout_animation_particle_type: Option<Option<String>>,
    #[serde(default, with = "double_option")]
    emoji_id: Option<Option<String>>,
    #[serde(default, with = "double_option")]
    profile_effect_id: Option<Option<String>>,
}

async fn patch_profile(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, Json(b): Json<PatchProfile>) -> ApiResult<Json<Value>> {
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    let gid = g.id;
    let mut p: Value = sqlx::query_scalar("SELECT profile FROM members WHERE guild_id = $1 AND user_id = $2")
        .bind(gid)
        .bind(me.id)
        .fetch_one(&state.db)
        .await?;
    if let Some(v) = b.pronouns {
        let v = v.unwrap_or_default();
        if v.chars().count() > 40 {
            return Err(ApiError::field("pronouns", "BASE_TYPE_MAX_LENGTH", "Must be 40 or fewer in length."));
        }
        p["pronouns"] = json!(v);
    }
    if let Some(v) = b.accent_color {
        if v.is_some_and(|c| c > 0xFFFFFF) {
            return Err(ApiError::field("accent_color", "NUMBER_TYPE_MAX", "int value should be less than or equal to 16777215."));
        }
        p["accent_color"] = json!(v);
    }
    if let Some(v) = b.theme_colors {
        if v.as_ref().is_some_and(|c| c.len() != 2 || c.iter().any(|x| *x > 0xFFFFFF)) {
            return Err(ApiError::field("theme_colors", "BASE_TYPE_BAD_LENGTH", "Must be two colors."));
        }
        p["theme_colors"] = json!(v);
    }
    if let Some(v) = b.popout_animation_particle_type {
        p["popout_animation_particle_type"] = json!(v);
    }
    if let Some(v) = b.emoji_id {
        p["emoji"] = match v {
            Some(id) => {
                let eid = parse_id("emoji_id", &id)?;
                let row: Option<(String, bool)> = sqlx::query_as("SELECT name, animated FROM emojis WHERE id = $1")
                    .bind(eid)
                    .fetch_optional(&state.db)
                    .await?;
                let (name, animated) = row.ok_or_else(|| ApiError::coded(StatusCode::NOT_FOUND, 10014, "Unknown Emoji"))?;
                json!({"id": id, "name": name, "animated": animated})
            }
            None => Value::Null,
        };
    }
    if let Some(v) = b.profile_effect_id {
        p["profile_effect"] = match v {
            Some(id) => json!({"id": parse_id("profile_effect_id", &id)?.to_string(), "expires_at": null}),
            None => Value::Null,
        };
    }
    if let Some(v) = &b.bio {
        let bio = v.clone().unwrap_or_default();
        if bio.chars().count() > 190 {
            return Err(ApiError::field("bio", "BASE_TYPE_MAX_LENGTH", "Must be 190 or fewer in length."));
        }
        sqlx::query("UPDATE members SET bio = $3 WHERE guild_id = $1 AND user_id = $2").bind(gid).bind(me.id).bind(bio).execute(&state.db).await?;
    }
    if let Some(v) = &b.banner {
        let h = crate::storage::store_image(&state, "banner", &format!("guilds/{gid}/users/{}/banners", me.id), v.as_deref()).await?;
        sqlx::query("UPDATE members SET banner = $3 WHERE guild_id = $1 AND user_id = $2").bind(gid).bind(me.id).bind(h).execute(&state.db).await?;
    }
    sqlx::query("UPDATE members SET profile = $3 WHERE guild_id = $1 AND user_id = $2").bind(gid).bind(me.id).bind(&p).execute(&state.db).await?;
    super::members::member_update_dispatch(&state, gid, me.id).await?;
    Ok(Json(profile_json(&state, gid, me.id).await?.unwrap_or(Value::Null)))
}

// ---- Onboarding responses ----

#[derive(Deserialize, Default)]
struct Responses {
    onboarding_responses: Option<Vec<String>>,
    onboarding_prompts_seen: Option<Map<String, Value>>,
    onboarding_responses_seen: Option<Map<String, Value>>,
}

async fn onboarding_responses(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, Json(b): Json<Responses>) -> ApiResult<Response> {
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    let gid = g.id;
    let chosen = b.onboarding_responses.unwrap_or_default();
    if chosen.len() > 750 {
        return Err(ApiError::field("onboarding_responses", "BASE_TYPE_MAX_LENGTH", "Must be 750 or fewer in length."));
    }
    let chosen: Vec<i64> = chosen.iter().map(|c| parse_id("onboarding_responses", c)).collect::<ApiResult<_>>()?;
    let ob = doc(&state, gid, "onboarding").await?.unwrap_or(Value::Null);
    let prompts = ob["prompts"].as_array().cloned().unwrap_or_default();

    // Roles from chosen options are added; roles only reachable through unchosen options go.
    // Integration-managed roles are never handed out this way.
    let guild_roles: Vec<i64> = sqlx::query_scalar("SELECT id FROM roles WHERE guild_id = $1 AND NOT managed").bind(gid).fetch_all(&state.db).await?;
    let ids = |o: &Value, k: &str| -> Vec<i64> {
        o[k].as_array().map(|a| a.iter().filter_map(|x| x.as_str().and_then(|s| s.parse().ok())).collect()).unwrap_or_default()
    };
    let (mut add, mut all, mut complete) = (Vec::new(), Vec::new(), true);
    for p in &prompts {
        let opts = p["options"].as_array().cloned().unwrap_or_default();
        let mut answered = false;
        for o in &opts {
            let oid: Option<i64> = o["id"].as_str().and_then(|s| s.parse().ok());
            let roles = ids(o, "role_ids");
            all.extend(roles.iter().copied());
            if oid.is_some_and(|id| chosen.contains(&id)) {
                answered = true;
                add.extend(roles);
            }
        }
        if p["required"].as_bool() == Some(true) && !answered {
            complete = false;
        }
    }
    let member = crate::db::member(&state.db, gid, me.id).await?.ok_or_else(ApiError::unknown_member)?;
    let mut roles: Vec<i64> = member.roles.iter().copied().filter(|r| !all.contains(r) || add.contains(r)).collect();
    for r in add {
        if guild_roles.contains(&r) && r != gid && !roles.contains(&r) {
            roles.push(r);
        }
    }
    let mut flags = member.flags | STARTED_ONBOARDING;
    if complete {
        flags |= COMPLETED_ONBOARDING;
    }
    let seen = |m: Option<Map<String, Value>>| Value::Object(m.unwrap_or_default());
    let stored = json!({
        "guild_id": gid.to_string(),
        "user_id": me.id.to_string(),
        "onboarding_responses": chosen.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
        "onboarding_prompts_seen": seen(b.onboarding_prompts_seen),
        "onboarding_responses_seen": seen(b.onboarding_responses_seen),
    });
    sqlx::query("UPDATE members SET roles = $3, flags = $4, onboarding = $5 WHERE guild_id = $1 AND user_id = $2")
        .bind(gid)
        .bind(me.id)
        .bind(&roles)
        .bind(flags)
        .bind(&stored)
        .execute(&state.db)
        .await?;
    if roles != member.roles || flags != member.flags {
        super::members::member_update_dispatch(&state, gid, me.id).await?;
    }
    if chosen.is_empty() {
        return Ok(no_content());
    }
    Ok(Json(stored).into_response())
}

// ---- Server guide ----

fn default_welcome(gid: i64) -> Value {
    json!({
        "guild_id": gid.to_string(),
        "enabled": false,
        "welcome_message": {"author_ids": [], "message": ""},
        "new_member_actions": [],
        "resource_channels": [],
    })
}

async fn get_welcome(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Response> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    let on = g.features.iter().any(|f| f == GUIDE);
    if !on {
        require(&ctx, perm::MANAGE_GUILD)?;
    }
    Ok(match doc(&state, g.id, "new-member-welcome").await? {
        Some(v) => Json(v).into_response(),
        None => no_content(),
    })
}

fn text(v: &Value, field: &str, max: usize, required: bool) -> ApiResult<Value> {
    match v.as_str() {
        Some(s) if s.chars().count() <= max => Ok(json!(s)),
        Some(_) => Err(ApiError::field(field, "BASE_TYPE_MAX_LENGTH", format!("Must be {max} or fewer in length."))),
        None if !required && v.is_null() => Ok(json!("")),
        None => Err(ApiError::field(field, "BASE_TYPE_REQUIRED", "This field is required")),
    }
}

/// Validates action or resource entries against the guild's channels and keeps known icons.
async fn entries(state: &State, gid: i64, field: &str, list: &Value, max: usize, actions: bool, old: &Value) -> ApiResult<Value> {
    let Some(items) = list.as_array() else { return Err(ApiError::field(field, "BASE_TYPE_ARRAY", "Must be an array.")) };
    if items.len() > max {
        return Err(ApiError::field(field, "BASE_TYPE_MAX_LENGTH", format!("Must be {max} or fewer in length.")));
    }
    let mut out = Vec::new();
    for it in items {
        let cid = it["channel_id"].as_str().ok_or_else(|| ApiError::field(field, "BASE_TYPE_REQUIRED", "channel_id is required"))?;
        let cid = parse_id("channel_id", cid)?;
        let ch = crate::db::channel(&state.db, cid).await?.filter(|c| c.guild_id == Some(gid)).ok_or_else(ApiError::unknown_channel)?;
        let title = text(&it["title"], "title", 60, true)?;
        let mut e = json!({
            "channel_id": ch.id.to_string(),
            "title": title,
            "description": text(&it["description"], "description", 200, false)?,
            "emoji": it.get("emoji").cloned().unwrap_or(Value::Null),
            "icon": old.as_array().and_then(|a| a.iter().find(|o| o["channel_id"] == json!(ch.id.to_string()))).map(|o| o["icon"].clone()).unwrap_or(Value::Null),
        });
        if actions {
            let t = it["action_type"].as_i64().unwrap_or(0);
            if !(0..=1).contains(&t) {
                return Err(ApiError::field("action_type", "BASE_TYPE_CHOICES", "Value must be one of {0, 1}."));
            }
            e["action_type"] = json!(t);
        }
        out.push(e);
    }
    Ok(Value::Array(out))
}

async fn put_welcome(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    require(&ctx, perm::MANAGE_GUILD)?;
    let gid = g.id;
    let mut cur = doc(&state, gid, "new-member-welcome").await?.unwrap_or_else(|| default_welcome(gid));
    if let Some(m) = b.get("welcome_message").filter(|m| !m.is_null()) {
        let msg = text(&m["message"], "message", 300, true)?;
        let authors: Vec<String> = m["author_ids"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
        if authors.len() > 10 {
            return Err(ApiError::field("author_ids", "BASE_TYPE_MAX_LENGTH", "Must be 10 or fewer in length."));
        }
        for a in &authors {
            let uid = parse_id("author_ids", a)?;
            let ok = crate::db::perm_context(&state.db, gid, uid).await?.is_some_and(|c| c.has(perm::MANAGE_GUILD) || c.has(perm::MANAGE_ROLES));
            if !ok {
                return Err(ApiError::field("author_ids", "INVALID_AUTHOR", "Authors must be able to manage the server or roles."));
            }
        }
        cur["welcome_message"] = json!({"author_ids": authors, "message": msg});
    }
    if let Some(l) = b.get("new_member_actions") {
        cur["new_member_actions"] = entries(&state, gid, "new_member_actions", l, 5, true, &cur["new_member_actions"]).await?;
    }
    if let Some(l) = b.get("resource_channels") {
        cur["resource_channels"] = entries(&state, gid, "resource_channels", l, 7, false, &cur["resource_channels"]).await?;
    }
    if let Some(on) = b["enabled"].as_bool() {
        if on && cur["new_member_actions"].as_array().map_or(0, |a| a.len()) < 3 {
            return Err(ApiError::field("new_member_actions", "GUILD_SERVER_GUIDE_TOO_FEW_ACTIONS", "The server guide needs at least 3 new member actions."));
        }
        cur["enabled"] = json!(on);
        let mut feats: Vec<String> = g.features.iter().filter(|f| *f != GUIDE).cloned().collect();
        if on {
            feats.push(GUIDE.into());
        }
        if feats != g.features {
            sqlx::query("UPDATE guilds SET features = $2, version = version + 1 WHERE id = $1").bind(gid).bind(&feats).execute(&state.db).await?;
            let payload = super::guilds::guild_update_payload(&state, gid).await?;
            state.dispatch_guild(gid, "GUILD_UPDATE", payload);
        }
    }
    put_doc(&state, gid, "new-member-welcome", &cur).await?;
    Ok(Json(cur))
}

#[derive(Deserialize)]
struct IconBody {
    #[serde(default, with = "double_option")]
    icon: Option<Option<String>>,
}

/// Sets the icon of one action or resource channel entry in the server guide.
async fn set_icon(state: &State, me: i64, guild_id: &str, channel_id: &str, list: &str, icon: Option<Option<String>>) -> ApiResult<Value> {
    let (g, ctx) = guild_access(state, guild_id, me).await?;
    require(&ctx, perm::MANAGE_GUILD)?;
    let cid = parse_id("channel_id", channel_id)?.to_string();
    let mut cur = doc(state, g.id, "new-member-welcome").await?.ok_or_else(ApiError::unknown_channel)?;
    let idx = cur[list].as_array().and_then(|a| a.iter().position(|e| e["channel_id"] == json!(cid))).ok_or_else(ApiError::unknown_channel)?;
    let hash = match icon.flatten() {
        Some(data) => crate::storage::store_image(state, "icon", &format!("guilds/{}/{list}/{cid}", g.id), Some(&data)).await?,
        None => None,
    };
    cur[list][idx]["icon"] = json!(hash);
    put_doc(state, g.id, "new-member-welcome", &cur).await?;
    Ok(cur[list][idx].clone())
}

async fn patch_action(AxState(state): AxState<State>, Auth(me): Auth, Path((g, c)): Path<(String, String)>, Json(b): Json<IconBody>) -> ApiResult<Json<Value>> {
    Ok(Json(set_icon(&state, me.id, &g, &c, "new_member_actions", b.icon).await?))
}

async fn put_resource(AxState(state): AxState<State>, Auth(me): Auth, Path((g, c)): Path<(String, String)>, Json(b): Json<IconBody>) -> ApiResult<Json<Value>> {
    // Omitted or null resets to the default (no icon).
    Ok(Json(set_icon(&state, me.id, &g, &c, "resource_channels", Some(b.icon.flatten())).await?))
}

async fn progress_json(state: &State, gid: i64, uid: i64) -> ApiResult<Value> {
    let p: Value = sqlx::query_scalar("SELECT guide_progress FROM members WHERE guild_id = $1 AND user_id = $2")
        .bind(gid)
        .bind(uid)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(ApiError::unknown_member)?;
    Ok(json!({"guild_id": gid.to_string(), "user_id": uid.to_string(), "channel_actions": p}))
}

async fn get_progress(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Response> {
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    if doc(&state, g.id, "new-member-welcome").await?.is_none() {
        return Ok(no_content());
    }
    Ok(Json(progress_json(&state, g.id, me.id).await?).into_response())
}

async fn complete_action(AxState(state): AxState<State>, Auth(me): Auth, Path((guild_id, channel_id)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    let cid = parse_id("channel_id", &channel_id)?.to_string();
    let welcome = doc(&state, g.id, "new-member-welcome").await?.ok_or_else(ApiError::unknown_channel)?;
    let actions: Vec<String> = welcome["new_member_actions"].as_array().map(|a| a.iter().filter_map(|e| e["channel_id"].as_str().map(String::from)).collect()).unwrap_or_default();
    if !actions.contains(&cid) {
        return Err(ApiError::unknown_channel());
    }
    let member = crate::db::member(&state.db, g.id, me.id).await?.ok_or_else(ApiError::unknown_member)?;
    let mut p: Value = sqlx::query_scalar("SELECT guide_progress FROM members WHERE guild_id = $1 AND user_id = $2")
        .bind(g.id)
        .bind(me.id)
        .fetch_one(&state.db)
        .await?;
    p[&cid] = json!({"completed": true});
    let done = actions.iter().all(|a| p[a]["completed"] == json!(true));
    let flags = member.flags | STARTED_HOME_ACTIONS | if done { COMPLETED_HOME_ACTIONS } else { 0 };
    sqlx::query("UPDATE members SET guide_progress = $3, flags = $4 WHERE guild_id = $1 AND user_id = $2")
        .bind(g.id)
        .bind(me.id)
        .bind(&p)
        .bind(flags)
        .execute(&state.db)
        .await?;
    if flags != member.flags {
        super::members::member_update_dispatch(&state, g.id, me.id).await?;
    }
    Ok(Json(progress_json(&state, g.id, me.id).await?))
}

// ---- Join requests by user, top games ----

async fn user_requests(AxState(state): AxState<State>, Auth(me): Auth, Path((guild_id, user_id)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let gid = parse_id("guild_id", &guild_id)?;
    let uid = if user_id == "@me" { me.id } else { parse_id("user_id", &user_id)? };
    if uid != me.id {
        let ctx = crate::db::perm_context(&state.db, gid, me.id).await?.ok_or_else(ApiError::unknown_guild)?;
        if !(ctx.has(perm::KICK_MEMBERS) || ctx.has(perm::MANAGE_GUILD)) {
            return Err(ApiError::missing_permissions());
        }
    }
    Ok(Json(Value::Array(super::join_requests::for_user(&state, gid, uid).await?)))
}

async fn top_games(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let (_, ctx) = guild_access(&state, &guild_id, me.id).await?;
    require(&ctx, perm::MANAGE_GUILD)?;
    // Game activity isn't tracked per guild, so there is nothing to rank.
    Ok(Json(json!({"top_games": []})))
}
