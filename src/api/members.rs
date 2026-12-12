//! Guild members: listing, editing, joining and adding, member roles, kicks and
//! bans, and the guild's two-factor requirement for moderators.

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::audit::AuditReason;
use super::users::double_option;
use super::{no_content, parse_id, Auth};
use crate::db::PermContext;
use crate::error::{ApiError, ApiResult};
use crate::models::*;
use crate::permissions as perm;
use crate::state::State;
use super::guilds::{add_member, guild_access, guild_update_payload, remove_member, require};

pub fn routes() -> Router<State> {
    Router::new()
        .route("/guilds/{guild_id}/members", get(list_members))
        .route("/guilds/{guild_id}/members/@me", patch(patch_me_member).put(join_guild))
        .route("/guilds/{guild_id}/members/@me/nick", patch(patch_me_nick))
        .route("/guilds/{guild_id}/members/{user_id}", get(get_member).patch(patch_member).put(add_guild_member).delete(kick_member))
        .route("/guilds/{guild_id}/members/{user_id}/roles/{role_id}", put(add_member_role).delete(remove_member_role))
        .route("/guilds/{guild_id}/bans", get(list_bans))
        .route("/guilds/{guild_id}/bans/search", get(search_bans))
        .route("/guilds/{guild_id}/bans/{user_id}", get(get_ban).put(ban).delete(unban))
        .route("/guilds/{guild_id}/bulk-ban", post(bulk_ban))
        .route("/guilds/{guild_id}/bulk-ban/v2", post(bulk_ban_v2))
        .route("/guilds/{guild_id}/mfa", post(set_mfa_level))
}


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
    let body: PatchMember = crate::error::from_value(body)?;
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
/// Answers the guild, 201 on joining and 200 when already a member, as Discord does.
async fn join_guild(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Response> {
    let gid = parse_id("guild_id", &guild_id)?;
    let g = crate::db::guild(&state.db, gid).await?.ok_or_else(ApiError::unknown_guild)?;
    if crate::db::member(&state.db, gid, me.id).await?.is_some() {
        return Ok((StatusCode::OK, Json(joined_guild_json(&state, &g, me.id).await?)).into_response());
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
        return Ok((StatusCode::OK, Json(joined_guild_json(&state, &g, me.id).await?)).into_response());
    }
    super::invites::post_join_message(&state, gid, me.id).await?;
    Ok((StatusCode::CREATED, Json(joined_guild_json(&state, &g, me.id).await?)).into_response())
}

async fn joined_guild_json(state: &State, g: &GuildRow, me: i64) -> ApiResult<Value> {
    let roles = crate::db::roles(&state.db, g.id).await?;
    let mut v = g.rest_json(&roles, &state.cfg.features.guild_features);
    v["emojis"] = super::emojis::guild_emojis_json(&state.db, g.id).await?;
    v["stickers"] = super::stickers::guild_stickers_json(&state.db, g.id).await?;
    let welcome = super::guild_pages::doc(state, g.id, "welcome-screen").await?;
    v["welcome_screen"] = welcome.unwrap_or(Value::Null);
    let pending = crate::db::member(&state.db, g.id, me).await?.map(|m| m.pending).unwrap_or(false);
    v["show_verification_form"] = json!(pending);
    Ok(v)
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

#[derive(Deserialize)]
struct BanPage {
    limit: Option<i64>,
    before: Option<String>,
    after: Option<String>,
}

fn bans_json(state_users: &std::collections::HashMap<i64, UserRow>, rows: &[(i64, Option<String>)]) -> Value {
    Value::Array(
        rows.iter()
            .map(|(id, reason)| json!({"reason": reason, "user": state_users.get(id).map(|u| u.public_json()).unwrap_or_else(|| deleted_user_json(*id))}))
            .collect(),
    )
}

/// The guild's bans by user id: `after` pages up, `before` pages down, and
/// `limit` is 1 to 1000 (1000 when missing), as on Discord.
async fn list_bans(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, Query(q): Query<BanPage>) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    require(&ctx, perm::BAN_MEMBERS)?;
    let limit = q.limit.unwrap_or(1000).clamp(1, 1000);
    let before = q.before.as_deref().map(|v| parse_id("before", v)).transpose()?;
    let after = q.after.as_deref().map(|v| parse_id("after", v)).transpose()?;
    let mut rows: Vec<(i64, Option<String>)> = if let (Some(b), None) = (before, after) {
        sqlx::query_as("SELECT user_id, reason FROM bans WHERE guild_id = $1 AND user_id < $2 ORDER BY user_id DESC LIMIT $3")
            .bind(g.id)
            .bind(b)
            .bind(limit)
            .fetch_all(&state.db)
            .await?
    } else {
        sqlx::query_as("SELECT user_id, reason FROM bans WHERE guild_id = $1 AND user_id > $2 AND user_id < $3 ORDER BY user_id LIMIT $4")
            .bind(g.id)
            .bind(after.unwrap_or(0))
            .bind(before.unwrap_or(i64::MAX))
            .bind(limit)
            .fetch_all(&state.db)
            .await?
    };
    rows.sort_by_key(|r| r.0);
    let ids: Vec<i64> = rows.iter().map(|r| r.0).collect();
    let users = crate::db::users(&state.db, &ids).await?;
    Ok(Json(bans_json(&users, &rows)))
}

/// Search Guild Bans: bans whose user's username or display name starts with
/// `query`, or whose id is in `user_ids`; `limit` is 1 to 10.
async fn search_bans(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, axum::extract::RawQuery(raw): axum::extract::RawQuery) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    require(&ctx, perm::BAN_MEMBERS)?;
    let (mut query, mut ids, mut limit) = (None::<String>, vec![], 10i64);
    for (k, v) in url::form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
        match &*k {
            "query" => query = Some(v.trim().to_string()).filter(|s| !s.is_empty()),
            "user_ids" | "user_ids[]" => {
                for part in v.split(',').filter(|p| !p.is_empty()) {
                    ids.push(parse_id("user_ids", part)?);
                }
            }
            "limit" => limit = v.parse::<i64>().map_err(|_| ApiError::field("limit", "NUMBER_TYPE_COERCE", format!("Value \"{v}\" is not int.")))?,
            _ => {}
        }
    }
    let limit = limit.clamp(1, 10);
    ids.truncate(10);
    if query.is_none() && ids.is_empty() {
        return Err(ApiError::field("query", "BASE_TYPE_REQUIRED", "This field is required"));
    }
    let pattern = query.map(|q| format!("{}%", q.to_lowercase().replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")));
    let rows: Vec<(i64, Option<String>)> = sqlx::query_as(
        "SELECT b.user_id, b.reason FROM bans b LEFT JOIN users u ON u.id = b.user_id WHERE b.guild_id = $1 AND ( \
           b.user_id = ANY($2) OR ($3::text IS NOT NULL AND (lower(u.username) LIKE $3 OR lower(coalesce(u.global_name, '')) LIKE $3))) \
         ORDER BY b.user_id LIMIT $4",
    )
    .bind(g.id)
    .bind(&ids)
    .bind(&pattern)
    .bind(limit)
    .fetch_all(&state.db)
    .await?;
    let found: Vec<i64> = rows.iter().map(|r| r.0).collect();
    let users = crate::db::users(&state.db, &found).await?;
    Ok(Json(bans_json(&users, &rows)))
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
