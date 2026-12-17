//! Users, the current user, DMs and settings.

use std::collections::HashMap;

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};

use super::{no_content, parse_id, Auth};
use crate::error::{ApiError, ApiResult, FormErrors};
use crate::models::{channel_type, ChannelRow, UserRow, CHANNEL_COLUMNS};
use crate::state::State;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/users/@me", get(get_me).patch(patch_me))
        .route("/users/@me/guilds", get(my_guilds))
        .route("/users/@me/guilds/{guild_id}", delete(leave_guild))
        .route("/users/@me/channels", get(my_channels).post(create_dm))
        .route("/users/@me/channels/group-dm-shell", post(group_dm_shell))
        .route("/users/@me/settings", get(get_settings).patch(patch_settings))
        .route("/users/@me/settings-proto/{kind}", get(get_settings_proto).patch(patch_settings_proto))
        .route("/users/{user_id}", get(get_user))
        .route("/users/{user_id}/profile", get(get_profile).patch(patch_profile))
}

async fn get_me(AxState(state): AxState<State>, Auth(me): Auth, oauth: Option<axum::Extension<super::OAuthScopes>>) -> Json<Value> {
    let mut v = me.private_json(state.cfg.features.premium_type);
    // An app with only `identify` doesn't see the email address or phone.
    if let Some(axum::Extension(super::OAuthScopes(scopes))) = oauth {
        if !scopes.iter().any(|s| s == "email") {
            if let Some(o) = v.as_object_mut() {
                o.remove("email");
                o.remove("verified");
            }
        }
        if let Some(o) = v.as_object_mut() {
            o.remove("phone");
        }
    }
    Json(v)
}

#[derive(Deserialize)]
struct PatchMe {
    username: Option<String>,
    #[serde(default, with = "double_option")]
    global_name: Option<Option<String>>,
    bio: Option<String>,
    pronouns: Option<String>,
    #[serde(default, with = "double_option")]
    accent_color: Option<Option<i32>>,
    email: Option<String>,
    /// From POST /users/@me/email/verify-code, needed to move off a verified address.
    email_token: Option<String>,
    password: Option<String>,
    new_password: Option<String>,
    #[serde(default, with = "double_option")]
    avatar: Option<Option<String>>,
    #[serde(default, with = "double_option")]
    banner: Option<Option<String>>,
    /// One of the recent avatars, instead of a new upload.
    avatar_id: Option<String>,
    avatar_description: Option<String>,
}

/// Tells "missing" apart from "null" for PATCH bodies.
pub mod double_option {
    use serde::{Deserialize, Deserializer};
    pub fn deserialize<'de, T: Deserialize<'de>, D: Deserializer<'de>>(d: D) -> Result<Option<Option<T>>, D::Error> {
        Ok(Some(Option::deserialize(d)?))
    }
}

async fn patch_me(AxState(state): AxState<State>, Auth(me): Auth, headers: axum::http::HeaderMap, Json(body): Json<PatchMe>) -> ApiResult<Json<Value>> {
    let cfg = &state.cfg;
    let mut errs = FormErrors::default();
    let needs_password = body.username.as_ref().is_some_and(|u| *u != me.username)
        || body.email.is_some()
        || body.new_password.is_some();
    if needs_password {
        let hash: Option<String> = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
            .bind(me.id)
            .fetch_one(&state.db)
            .await?;
        let ok = match (body.password.clone(), hash) {
            (Some(p), Some(h)) => crate::auth::verify_password(p, h).await,
            _ => false,
        };
        if !ok {
            errs.add("password", "PASSWORD_DOES_NOT_MATCH", "Password does not match.");
            return Err(ApiError::Form(errs));
        }
    }
    if let Some(u) = &body.username {
        if *u != me.username {
            super::auth::validate_username(u, cfg.limits.username_min, cfg.limits.username_max, &mut errs, "username");
            if crate::db::username_taken(&state.db, u).await? {
                errs.add("username", "USERNAME_ALREADY_TAKEN", "Username is unavailable.");
            }
        }
    }
    if let Some(Some(g)) = &body.global_name {
        if g.chars().count() > 32 {
            errs.add("global_name", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 32 in length.");
        }
    }
    if let Some(b) = &body.bio {
        if b.chars().count() > 190 {
            errs.add("bio", "BASE_TYPE_MAX_LENGTH", "Must be 190 or fewer in length.");
        }
    }
    if let Some(e) = &body.email {
        if !e.contains('@') {
            errs.add("email", "EMAIL_TYPE_INVALID_EMAIL", "Not a well formed email address.");
        } else if crate::db::email_taken(&state.db, e).await? {
            errs.add("email", "EMAIL_ALREADY_REGISTERED", "Email is already registered.");
        }
        if me.verified && me.email.is_some() {
            let ok = match &body.email_token {
                Some(t) => super::email::peek(&state, t, super::email::EMAIL_CHANGE).await?.is_some_and(|(uid, _)| uid == me.id),
                None => false,
            };
            if !ok {
                errs.add("email_token", "INVALID_EMAIL_TOKEN", "A code sent to your current email address is needed to change it.");
            }
        }
    }
    if let Some(p) = &body.new_password {
        if p.chars().count() < cfg.security.min_password_length {
            errs.add("new_password", "PASSWORD_TOO_SHORT", "Password is too short.");
        }
    }
    errs.into_result()?;

    let mut tx = state.db.begin().await?;
    if let Some(u) = &body.username {
        sqlx::query("UPDATE users SET username = $2, discriminator = 0 WHERE id = $1").bind(me.id).bind(u).execute(&mut *tx).await?;
    }
    if let Some(g) = &body.global_name {
        let g = g.as_ref().filter(|s| !s.is_empty());
        sqlx::query("UPDATE users SET global_name = $2 WHERE id = $1").bind(me.id).bind(g).execute(&mut *tx).await?;
    }
    if let Some(b) = &body.bio {
        sqlx::query("UPDATE users SET bio = $2 WHERE id = $1").bind(me.id).bind(b).execute(&mut *tx).await?;
    }
    if let Some(p) = &body.pronouns {
        sqlx::query("UPDATE users SET pronouns = $2 WHERE id = $1").bind(me.id).bind(p).execute(&mut *tx).await?;
    }
    if let Some(c) = &body.accent_color {
        sqlx::query("UPDATE users SET accent_color = $2 WHERE id = $1").bind(me.id).bind(c).execute(&mut *tx).await?;
    }
    let recent = match body.avatar_id.as_deref().filter(|_| body.avatar.is_none()) {
        Some(id) => {
            let id = id.parse::<i64>().map_err(|_| ApiError::field("avatar_id", "INVALID_RECENT_AVATAR", "Unknown recent avatar."))?;
            let hash: Option<String> = sqlx::query_scalar("SELECT hash FROM recent_avatars WHERE id = $1 AND user_id = $2").bind(id).bind(me.id).fetch_optional(&mut *tx).await?;
            Some(hash.ok_or_else(|| ApiError::field("avatar_id", "INVALID_RECENT_AVATAR", "Unknown recent avatar."))?)
        }
        None => None,
    };
    if let Some(hash) = recent {
        sqlx::query("UPDATE users SET avatar = $2 WHERE id = $1").bind(me.id).bind(hash).execute(&mut *tx).await?;
    }
    if let Some(a) = &body.avatar {
        let hash = crate::storage::store_image(&state, "avatar", &format!("avatars/{}", me.id), a.as_deref()).await?;
        sqlx::query("UPDATE users SET avatar = $2 WHERE id = $1").bind(me.id).bind(&hash).execute(&mut *tx).await?;
        if let Some(h) = &hash {
            let desc = body.avatar_description.as_deref().map(|d| d.chars().take(1024).collect::<String>());
            sqlx::query("INSERT INTO recent_avatars (id, user_id, hash, description) VALUES ($1, $2, $3, $4) ON CONFLICT (user_id, hash) DO NOTHING")
                .bind(state.next_id())
                .bind(me.id)
                .bind(h)
                .bind(desc)
                .execute(&mut *tx)
                .await?;
        }
    }
    if let Some(a) = &body.banner {
        let hash = crate::storage::store_image(&state, "banner", &format!("banners/{}", me.id), a.as_deref()).await?;
        sqlx::query("UPDATE users SET banner = $2 WHERE id = $1").bind(me.id).bind(hash).execute(&mut *tx).await?;
    }
    if let Some(e) = &body.email {
        if me.verified && me.email.is_some() {
            let t = body.email_token.as_deref().unwrap_or_default();
            if super::email::take(&state, t, super::email::EMAIL_CHANGE).await?.is_none_or(|(uid, _)| uid != me.id) {
                return Err(ApiError::field("email_token", "INVALID_EMAIL_TOKEN", "A code sent to your current email address is needed to change it."));
            }
        }
        sqlx::query("UPDATE users SET email = $2, verified = false WHERE id = $1").bind(me.id).bind(e).execute(&mut *tx).await?;
        super::email::drop_sign_in_links(&mut tx, me.id).await?;
    }
    let mut new_token = None;
    if let Some(p) = body.new_password.clone() {
        let hash = crate::auth::hash_password(p).await?;
        let now = Utc::now();
        // Invalidate every older token; tokens carry whole seconds, so round down.
        let cutoff = crate::auth::cutoff(now);
        sqlx::query("UPDATE users SET password_hash = $2, tokens_valid_after = $3 WHERE id = $1")
            .bind(me.id)
            .bind(hash)
            .bind(cutoff)
            .execute(&mut *tx)
            .await?;
        super::email::drop_sign_in_links(&mut tx, me.id).await?;
        new_token = Some(crate::auth::create_token(&cfg.security.token_secret, me.id, now.timestamp_millis()));
    }
    tx.commit().await?;
    if new_token.is_some() && !me.bot {
        // Everywhere else is logged out; this client carries on with the new token.
        let current = headers.get("authorization").and_then(|v| v.to_str().ok()).map(crate::auth::session_hash);
        super::auth::revoke_other_sessions(&state, me.id, current.as_deref()).await?;
    }
    if let Some(e) = &body.email {
        super::email::send_verification(&state, me.id, e).await?;
    }

    let user = crate::db::user(&state.db, me.id).await?.ok_or(ApiError::Unauthorized)?;
    let mut out = user.private_json(cfg.features.premium_type);
    state.dispatch_user(me.id, "USER_UPDATE", out.clone());
    // Other people see profile changes through each shared guild.
    if body.username.is_some() || body.global_name.is_some() {
        for gid in crate::db::guild_ids_for_user(&state.db, me.id).await? {
            super::automod::screen_member(&state, gid, me.id, "username_update").await?;
        }
    }
    if body.avatar.is_some() || body.avatar_id.is_some() || body.username.is_some() || body.global_name.is_some() || body.banner.is_some() {
        for gid in crate::db::guild_ids_for_user(&state.db, me.id).await? {
            let _ = super::members::member_update_dispatch(&state, gid, me.id).await;
        }
    }
    if let Some(t) = new_token {
        out["token"] = json!(t);
    }
    Ok(Json(out))
}

async fn get_user(AxState(state): AxState<State>, Auth(_me): Auth, Path(user_id): Path<String>) -> ApiResult<Json<Value>> {
    let id = parse_id("user_id", &user_id)?;
    let u = crate::db::user(&state.db, id).await?.ok_or_else(ApiError::unknown_user)?;
    Ok(Json(u.public_json()))
}

#[derive(Deserialize)]
struct ProfileQuery {
    guild_id: Option<String>,
}

/// The profile editor saves bio, pronouns, accent colour and banner here; they
/// are the same fields PATCH /users/@me takes.
async fn patch_profile(st: AxState<State>, auth: Auth, Path(user_id): Path<String>, headers: axum::http::HeaderMap, body: Json<PatchMe>) -> ApiResult<Json<Value>> {
    if user_id != "@me" {
        return Err(ApiError::missing_access());
    }
    let user = patch_me(st, auth, headers, body).await?;
    Ok(Json(json!({"bio": user.0.get("bio"), "accent_color": user.0.get("accent_color"), "banner": user.0.get("banner"), "pronouns": user.0.get("pronouns").cloned().unwrap_or(json!("")), "theme_colors": null, "popout_animation_particle_type": null, "emoji": null, "profile_effect": null})))
}

async fn get_profile(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path(user_id): Path<String>,
    Query(q): Query<ProfileQuery>,
) -> ApiResult<Json<Value>> {
    let id = if user_id == "@me" { me.id } else { parse_id("user_id", &user_id)? };
    let u = crate::db::user(&state.db, id).await?.ok_or_else(ApiError::unknown_user)?;
    let mutual: Vec<i64> = sqlx::query_scalar(
        "SELECT a.guild_id FROM members a JOIN members b ON a.guild_id = b.guild_id WHERE a.user_id = $1 AND b.user_id = $2",
    )
    .bind(me.id)
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    let mut v = json!({
        "user": u.public_json(),
        "user_profile": {
            "bio": u.bio,
            "accent_color": u.accent_color,
            "pronouns": u.pronouns,
            "banner": u.banner,
            "theme_colors": null,
            "popout_animation_particle_type": null,
            "emoji": null,
            "profile_effect": null,
        },
        "badges": [],
        "guild_badges": [],
        "widgets": super::app_widgets::profile_widgets(&state, id).await?,
        "mutual_guilds": mutual.iter().map(|g| json!({"id": g.to_string(), "nick": null})).collect::<Vec<_>>(),
        "mutual_friends_count": 0,
        "mutual_friends": [],
        "connected_accounts": [],
        "application_role_connections": [],
        "premium_type": null,
        "premium_since": null,
        "premium_guild_since": null,
        "legacy_username": null,
    });
    if let Some(gid) = q.guild_id.as_deref().and_then(|g| g.parse::<i64>().ok()) {
        if mutual.contains(&gid) || id == me.id {
            if let Some(m) = crate::db::member(&state.db, gid, id).await? {
                v["guild_member"] = m.json(Some(&u));
                v["guild_member_profile"] = super::member_guide::profile_json(&state, gid, id).await?.unwrap_or(Value::Null);
            }
        }
    }
    Ok(Json(v))
}

async fn my_guilds(AxState(state): AxState<State>, Auth(me): Auth) -> ApiResult<Json<Value>> {
    let guilds = crate::db::guilds_for_user(&state.db, me.id).await?;
    let mut out = Vec::with_capacity(guilds.len());
    for g in guilds {
        let perms = crate::db::perm_context(&state.db, g.id, me.id).await?.map(|p| p.base()).unwrap_or(0);
        let props = g.properties_json(&state.cfg.features.guild_features);
        out.push(json!({
            "id": g.id.to_string(),
            "name": g.name,
            "icon": g.icon,
            "banner": g.banner,
            "owner": g.owner_id == me.id,
            "permissions": perms.to_string(),
            "features": props["features"],
        }));
    }
    Ok(Json(Value::Array(out)))
}

async fn leave_guild(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Response> {
    let gid = parse_id("guild_id", &guild_id)?;
    let g = crate::db::guild(&state.db, gid).await?.ok_or_else(ApiError::unknown_guild)?;
    if g.owner_id == me.id {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50055, "Invalid Guild"));
    }
    super::guilds::remove_member(&state, gid, &me).await?;
    Ok(no_content())
}

/// A private channel with its recipients (other than the viewer).
pub fn private_channel_json(ch: &ChannelRow, recipients: &[i64], users: &HashMap<i64, UserRow>, viewer: i64) -> Value {
    let mut v = ch.json(false);
    let others: Vec<i64> = recipients.iter().copied().filter(|r| *r != viewer).collect();
    v["recipients"] = Value::Array(others.iter().filter_map(|id| users.get(id).map(|u| u.public_json())).collect());
    v
}

async fn my_channels(AxState(state): AxState<State>, Auth(me): Auth) -> ApiResult<Json<Value>> {
    Ok(Json(Value::Array(private_channels_json(&state, me.id).await?)))
}

pub async fn private_channels_json(state: &State, user_id: i64) -> ApiResult<Vec<Value>> {
    let chans = crate::db::private_channels(&state.db, user_id).await?;
    let mut out = Vec::with_capacity(chans.len());
    for ch in chans {
        let rec = crate::db::recipients(&state.db, ch.id).await?;
        let users = crate::db::users(&state.db, &rec).await?;
        out.push(private_channel_json(&ch, &rec, &users, user_id));
    }
    Ok(out)
}

#[derive(Deserialize)]
struct CreateDm {
    #[serde(default, with = "crate::models::opt_id")]
    recipient_id: Option<i64>,
    #[serde(default)]
    recipients: Option<Vec<String>>,
    /// Asks for an end-to-end encrypted group DM (see docs/e2ee.md).
    #[serde(default)]
    microcord_e2ee: Option<Value>,
}

async fn create_dm(AxState(state): AxState<State>, Auth(me): Auth, Json(body): Json<CreateDm>) -> ApiResult<Json<Value>> {
    let targets: Vec<i64> = match (body.recipient_id, &body.recipients) {
        (Some(r), _) => vec![r],
        (None, Some(list)) => list.iter().map(|s| parse_id("recipients", s)).collect::<Result<_, _>>()?,
        (None, None) => vec![],
    };
    // Listing yourself among the recipients makes a group even with one other person.
    let force_group = body.recipients.is_some() && targets.contains(&me.id);
    let suite = match &body.microcord_e2ee {
        Some(v) if !v.is_null() => Some(crate::e2ee::requested_suite(&state, v)?),
        _ => None,
    };
    Ok(Json(create_private_as(&state, &me, targets, force_group, suite).await?))
}

#[derive(Deserialize)]
struct GroupShell {
    #[serde(with = "crate::models::id")]
    recipient_id: i64,
}

/// POST /users/@me/channels/group-dm-shell: a group DM with one other person.
async fn group_dm_shell(AxState(state): AxState<State>, Auth(me): Auth, Json(b): Json<GroupShell>) -> ApiResult<Json<Value>> {
    Ok(Json(create_private(&state, &me, vec![b.recipient_id], true).await?))
}

pub async fn create_private(state: &State, me: &UserRow, targets: Vec<i64>, force_group: bool) -> ApiResult<Value> {
    create_private_as(state, me, targets, force_group, None).await
}

/// `suite` set: an end-to-end encrypted group DM. These are always new group
/// DMs (even with one other person), never reused, and every member needs at
/// least one encryption device.
pub async fn create_private_as(state: &State, me: &UserRow, mut targets: Vec<i64>, force_group: bool, suite: Option<i32>) -> ApiResult<Value> {
    targets.retain(|t| *t != me.id);
    targets.sort_unstable();
    targets.dedup();
    if targets.len() > 9 {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 30011, "Maximum number of group DM recipients reached (10)"));
    }
    let users = crate::db::users(&state.db, &targets).await?;
    if users.len() != targets.len() {
        return Err(ApiError::unknown_user());
    }

    if suite.is_some() {
        let mut everyone = targets.clone();
        everyone.push(me.id);
        crate::e2ee::require_devices(state, "recipients", &everyone).await?;
    }
    let is_group = force_group || targets.len() != 1 || suite.is_some();
    if !is_group {
        // Reuse an existing DM between the two users.
        let existing: Option<i64> = sqlx::query_scalar(
            "SELECT c.id FROM channels c
             JOIN channel_recipients a ON a.channel_id = c.id AND a.user_id = $1
             JOIN channel_recipients b ON b.channel_id = c.id AND b.user_id = $2
             WHERE c.type = 1 LIMIT 1",
        )
        .bind(me.id)
        .bind(targets[0])
        .fetch_optional(&state.db)
        .await?;
        if let Some(cid) = existing {
            let ch = crate::db::channel(&state.db, cid).await?.ok_or_else(ApiError::unknown_channel)?;
            let rec = vec![me.id, targets[0]];
            return Ok(private_channel_json(&ch, &rec, &users, me.id));
        }
    }

    let id = state.next_id();
    let kind = if is_group { channel_type::GROUP_DM } else { channel_type::DM };
    let mut tx = state.db.begin().await?;
    let ch = sqlx::query_as::<_, ChannelRow>(&format!(
        "INSERT INTO channels (id, type, owner_id, e2ee_ciphersuite) VALUES ($1, $2, $3, $4) RETURNING {CHANNEL_COLUMNS}"
    ))
    .bind(id)
    .bind(kind)
    .bind(if is_group { Some(me.id) } else { None })
    .bind(suite)
    .fetch_one(&mut *tx)
    .await?;
    let mut all = targets.clone();
    all.push(me.id);
    for u in &all {
        sqlx::query("INSERT INTO channel_recipients (channel_id, user_id) VALUES ($1, $2)")
            .bind(id)
            .bind(u)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;

    let mut all_users = users;
    all_users.insert(me.id, me.clone());
    for u in &all {
        state.dispatch_user(*u, "CHANNEL_CREATE", private_channel_json(&ch, &all, &all_users, *u));
    }
    Ok(private_channel_json(&ch, &all, &all_users, me.id))
}

fn default_settings(user: &UserRow) -> Value {
    json!({
        "locale": user.locale,
        "theme": "dark",
        "status": "online",
        "custom_status": null,
        "show_current_game": true,
        "inline_attachment_media": true,
        "inline_embed_media": true,
        "render_embeds": true,
        "render_reactions": true,
        "animate_emoji": true,
        "animate_stickers": 0,
        "enable_tts_command": true,
        "message_display_compact": false,
        "convert_emoticons": true,
        "explicit_content_filter": 1,
        "default_guilds_restricted": false,
        "restricted_guilds": [],
        "developer_mode": false,
        "guild_positions": [],
        "guild_folders": [],
        "friend_source_flags": {"all": true},
        "detect_platform_accounts": false,
        "afk_timeout": 600,
        "timezone_offset": 0,
        "disable_games_tab": true,
        "contact_sync_upsell_shown": false,
        "gif_auto_play": true,
        "native_phone_integration_enabled": false,
        "allow_accessibility_detection": false,
        "view_nsfw_guilds": true,
        "passwordless": false,
        "stream_notifications_enabled": true,
        "friend_discovery_flags": 0,
    })
}

pub async fn settings_json(state: &State, user: &UserRow) -> ApiResult<Value> {
    let stored: Value = sqlx::query_scalar("SELECT settings FROM users WHERE id = $1").bind(user.id).fetch_one(&state.db).await?;
    let mut v = default_settings(user);
    if let Some(o) = stored.as_object() {
        for (k, val) in o {
            if !k.starts_with("proto_") {
                v[k] = val.clone();
            }
        }
    }
    Ok(v)
}

async fn get_settings(AxState(state): AxState<State>, Auth(me): Auth) -> ApiResult<Json<Value>> {
    Ok(Json(settings_json(&state, &me).await?))
}

async fn patch_settings(AxState(state): AxState<State>, Auth(me): Auth, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    let Some(obj) = body.as_object() else {
        return Err(ApiError::field("", "DICT_TYPE_CONVERT", "Only dictionaries may be used in a DictType"));
    };
    let mut patch = serde_json::Map::new();
    for (k, v) in obj {
        if !k.starts_with("proto_") {
            patch.insert(k.clone(), v.clone());
        }
    }
    sqlx::query("UPDATE users SET settings = settings || $2 WHERE id = $1")
        .bind(me.id)
        .bind(sqlx::types::Json(Value::Object(patch.clone())))
        .execute(&state.db)
        .await?;
    state.dispatch_user(me.id, "USER_SETTINGS_UPDATE", Value::Object(patch));
    Ok(Json(settings_json(&state, &me).await?))
}

/// Stored protobuf settings (base64), per settings type (1 = preloaded, 2 = frecency, 3 = test).
pub async fn settings_proto(state: &State, user_id: i64, kind: u8) -> ApiResult<String> {
    let v: Option<String> = sqlx::query_scalar("SELECT settings->>$2 FROM users WHERE id = $1")
        .bind(user_id)
        .bind(format!("proto_{kind}"))
        .fetch_one(&state.db)
        .await?;
    Ok(v.unwrap_or_default())
}

fn parse_proto_kind(s: &str) -> ApiResult<u8> {
    match s.parse::<u8>() {
        Ok(k @ 1..=3) => Ok(k),
        _ => Err(ApiError::field("type", "BASE_TYPE_CHOICES", "Value must be one of (1, 2, 3).")),
    }
}

async fn get_settings_proto(AxState(state): AxState<State>, Auth(me): Auth, Path(kind): Path<String>) -> ApiResult<Json<Value>> {
    let k = parse_proto_kind(&kind)?;
    Ok(Json(json!({ "settings": settings_proto(&state, me.id, k).await? })))
}

#[derive(Deserialize)]
struct ProtoBody {
    settings: String,
}

async fn patch_settings_proto(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path(kind): Path<String>,
    Json(body): Json<ProtoBody>,
) -> ApiResult<Json<Value>> {
    use base64::Engine;
    let k = parse_proto_kind(&kind)?;
    if base64::engine::general_purpose::STANDARD.decode(&body.settings).is_err() {
        return Err(ApiError::field("settings", "BASE_TYPE_INVALID", "Settings must be base64 encoded protobuf."));
    }
    // The client sends the whole message after merging, so we store it as is.
    sqlx::query("UPDATE users SET settings = jsonb_set(settings, ARRAY[$2], to_jsonb($3::text)), settings_version = settings_version + 1 WHERE id = $1")
        .bind(me.id)
        .bind(format!("proto_{k}"))
        .bind(&body.settings)
        .execute(&state.db)
        .await?;
    state.dispatch_user(
        me.id,
        "USER_SETTINGS_PROTO_UPDATE",
        json!({"settings": {"type": k, "proto": body.settings}, "partial": false}),
    );
    Ok(Json(json!({ "settings": body.settings })))
}


