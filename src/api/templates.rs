//! Guild templates, and building a guild from a blueprint.
//!
//! A blueprint is the `serialized_source_guild` shape Discord uses: guild settings plus
//! roles and channels whose ids are small placeholders (the @everyone role is the first
//! role; channel `parent_id` and overwrite ids point at those placeholders). POST /guilds
//! takes the same shape in its `roles` and `channels` fields, so both paths share it.

use std::collections::HashMap;

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::guilds::guild_access;
use super::users::double_option;
use super::Auth;
use crate::error::{ApiError, ApiResult};
use crate::models::*;
use crate::permissions as perm;
use crate::state::State;

/// The code Discord's own "Create My Own" flow uses; it always resolves to the blank layout.
pub const BLANK_CODE: &str = "2TffvPucqHkN";

pub fn routes() -> Router<State> {
    Router::new()
        .route("/guilds/templates/{code}", get(get_template).post(use_template))
        .route("/guilds/{guild_id}/templates", get(list_templates).post(create_template))
        .route(
            "/guilds/{guild_id}/templates/{code}",
            axum::routing::put(sync_template).patch(patch_template).delete(delete_template),
        )
}

fn unknown_template() -> ApiError {
    ApiError::coded(StatusCode::NOT_FOUND, 10057, "Unknown Guild Template")
}

fn channel_bp(id: i64, kind: i16, name: &str, parent: Option<i64>) -> Value {
    json!({
        "id": id, "type": kind, "name": name, "position": 0, "topic": null,
        "bitrate": 64000, "user_limit": 0, "nsfw": false, "rate_limit_per_user": 0,
        "parent_id": parent, "default_auto_archive_duration": null, "permission_overwrites": [],
        "available_tags": null, "template": "", "default_reaction_emoji": null,
        "default_thread_rate_limit_per_user": null, "default_sort_order": null,
        "default_forum_layout": null, "icon_emoji": null, "theme_color": null
    })
}

/// The blank server every new guild starts from unless told otherwise.
pub fn blank_blueprint() -> Value {
    json!({
        "name": "Blank Server", "description": null, "region": "us-west",
        "verification_level": 0, "default_message_notifications": 0, "explicit_content_filter": 0,
        "preferred_locale": "en-US", "afk_channel_id": null, "afk_timeout": 300,
        "system_channel_id": 2, "system_channel_flags": 0,
        "roles": [{
            "id": 0, "name": "@everyone", "permissions": perm::DEFAULT_EVERYONE.to_string(),
            "color": 0, "hoist": false, "mentionable": false, "icon": null, "unicode_emoji": null
        }],
        "channels": [
            channel_bp(1, channel_type::GUILD_CATEGORY, "Text Channels", None),
            channel_bp(2, channel_type::GUILD_TEXT, "general", Some(1)),
            channel_bp(3, channel_type::GUILD_CATEGORY, "Voice Channels", None),
            channel_bp(4, channel_type::GUILD_VOICE, "General", Some(3)),
        ]
    })
}

/// A placeholder or snowflake id as Discord sends it: a number or a numeric string.
fn placeholder(v: &Value) -> Option<String> {
    match v {
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        _ => None,
    }
}

fn int(v: &Value, key: &str) -> Option<i64> {
    match &v[key] {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

fn perms_of(v: &Value) -> Option<i64> {
    match &v["permissions"] {
        Value::String(s) => s.parse::<u64>().ok().map(|p| p as i64),
        Value::Number(n) => n.as_u64().map(|p| p as i64),
        _ => None,
    }
}

const CREATABLE: &[i16] = &[0, 2, 4, 5, 13, 15, 16];

/// Creates a guild owned by `owner_id` from a blueprint and sends GUILD_CREATE.
/// Returns the new guild's id.
pub async fn build_guild(state: &State, owner_id: i64, name: &str, icon: Option<&str>, bp: &Value) -> ApiResult<i64> {
    let gid = state.next_id();
    let empty = Vec::new();
    let roles_in = bp["roles"].as_array().unwrap_or(&empty);
    let channels_in = bp["channels"].as_array().unwrap_or(&empty);
    if roles_in.len() as i64 > state.cfg.limits.roles_per_guild {
        return Err(ApiError::field("roles", "BASE_TYPE_MAX_LENGTH", format!("Must be {} or fewer in length.", state.cfg.limits.roles_per_guild)));
    }
    if channels_in.len() > 500 {
        return Err(ApiError::field("channels", "BASE_TYPE_MAX_LENGTH", "Must be 500 or fewer in length."));
    }

    // Placeholder id -> real id. The first role is @everyone, whose id is the guild's.
    let mut role_ids: HashMap<String, i64> = HashMap::new();
    for (i, r) in roles_in.iter().enumerate() {
        let real = if i == 0 { gid } else { state.next_id() };
        if let Some(p) = placeholder(&r["id"]) {
            role_ids.insert(p, real);
        }
    }
    let mut chan_ids: HashMap<String, i64> = HashMap::new();
    let mut planned = Vec::new();
    for (i, c) in channels_in.iter().enumerate() {
        let kind = int(c, "type").unwrap_or(0) as i16;
        if !CREATABLE.contains(&kind) {
            return Err(ApiError::field(&format!("channels.{i}.type"), "BASE_TYPE_CHOICES", "Value must be one of (0, 2, 4, 5, 13, 15, 16)."));
        }
        let cname = c["name"].as_str().unwrap_or("").trim().to_string();
        if cname.is_empty() || cname.chars().count() > 100 {
            return Err(ApiError::field(&format!("channels.{i}.name"), "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 100 in length."));
        }
        let real = state.next_id();
        if let Some(p) = placeholder(&c["id"]) {
            chan_ids.insert(p, real);
        }
        planned.push((real, kind, cname, c));
    }

    let map_channel = |key: &str| -> Option<i64> {
        placeholder(&bp[key]).and_then(|p| chan_ids.get(&p).copied())
    };
    let system_channel = map_channel("system_channel_id");
    let afk_channel = map_channel("afk_channel_id");

    let mut tx = state.db.begin().await?;
    let icon = crate::storage::store_image(state, "icon", &format!("icons/{gid}"), icon).await?;
    sqlx::query(
        "INSERT INTO guilds (id, name, owner_id, description, system_channel_id, icon, afk_channel_id, afk_timeout, \
         verification_level, default_message_notifications, explicit_content_filter, preferred_locale, system_channel_flags) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
    )
    .bind(gid)
    .bind(name)
    .bind(owner_id)
    .bind(bp["description"].as_str())
    .bind(system_channel)
    .bind(icon)
    .bind(afk_channel)
    .bind(int(bp, "afk_timeout").unwrap_or(300) as i32)
    .bind(int(bp, "verification_level").unwrap_or(0).clamp(0, 4) as i16)
    .bind(int(bp, "default_message_notifications").unwrap_or(0).clamp(0, 1) as i16)
    .bind(int(bp, "explicit_content_filter").unwrap_or(0).clamp(0, 2) as i16)
    .bind(bp["preferred_locale"].as_str().unwrap_or("en-US"))
    .bind(int(bp, "system_channel_flags").unwrap_or(0) as i32)
    .execute(&mut *tx)
    .await?;

    if roles_in.is_empty() {
        sqlx::query("INSERT INTO roles (id, guild_id, name, permissions, position) VALUES ($1,$1,'@everyone',$2,0)")
            .bind(gid)
            .bind(perm::DEFAULT_EVERYONE as i64)
            .execute(&mut *tx)
            .await?;
    }
    let count = roles_in.len() as i32;
    for (i, r) in roles_in.iter().enumerate() {
        let id = if i == 0 { gid } else { placeholder(&r["id"]).and_then(|p| role_ids.get(&p).copied()).unwrap_or_else(|| state.next_id()) };
        // Discord lists template roles top-down after @everyone; positions count up from the bottom.
        let position = if i == 0 { 0 } else { count - i as i32 };
        let rname = if i == 0 { "@everyone".to_string() } else { r["name"].as_str().unwrap_or("new role").chars().take(100).collect() };
        let permissions = perms_of(r).unwrap_or(if i == 0 { perm::DEFAULT_EVERYONE as i64 } else { 0 });
        sqlx::query(
            "INSERT INTO roles (id, guild_id, name, color, hoist, mentionable, permissions, position, unicode_emoji) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
        )
        .bind(id)
        .bind(gid)
        .bind(rname)
        .bind(int(r, "color").unwrap_or(0) as i32)
        .bind(r["hoist"].as_bool().unwrap_or(false))
        .bind(r["mentionable"].as_bool().unwrap_or(false))
        .bind(permissions)
        .bind(position)
        .bind(r["unicode_emoji"].as_str())
        .execute(&mut *tx)
        .await?;
    }

    for (real, kind, cname, c) in &planned {
        let parent = placeholder(&c["parent_id"]).and_then(|p| chan_ids.get(&p).copied());
        let mut overwrites = Vec::new();
        for o in c["permission_overwrites"].as_array().unwrap_or(&empty) {
            let Some(p) = placeholder(&o["id"]) else { continue };
            // Templates only carry role overwrites; a raw snowflake passes through for members.
            let (id, t) = match role_ids.get(&p) {
                Some(id) => (*id, 0),
                None => match (p.parse::<i64>(), int(o, "type")) {
                    (Ok(id), Some(1)) => (id, 1),
                    _ => continue,
                },
            };
            let allow = o["allow"].as_str().map(str::to_string).unwrap_or_else(|| o["allow"].to_string());
            let deny = o["deny"].as_str().map(str::to_string).unwrap_or_else(|| o["deny"].to_string());
            overwrites.push(json!({"id": id.to_string(), "type": t, "allow": allow.trim_matches('"'), "deny": deny.trim_matches('"')}));
        }
        let voice = channel_type::is_voice(*kind);
        let name = if *kind == channel_type::GUILD_CATEGORY || voice { cname.clone() } else { cname.to_lowercase().replace(' ', "-") };
        let tags = match &c["available_tags"] {
            Value::Array(a) if matches!(*kind, 15 | 16) => Value::Array(
                a.iter()
                    .take(20)
                    .map(|t| json!({"id": state.next_id().to_string(), "name": t["name"], "moderated": t["moderated"].as_bool().unwrap_or(false), "emoji_id": t["emoji_id"], "emoji_name": t["emoji_name"]}))
                    .collect(),
            ),
            _ => json!([]),
        };
        sqlx::query(
            "INSERT INTO channels (id, type, guild_id, name, position, parent_id, topic, nsfw, rate_limit_per_user, bitrate, user_limit, \
             permission_overwrites, available_tags, default_auto_archive_duration, default_thread_rate_limit_per_user, default_reaction_emoji, \
             default_sort_order, default_forum_layout) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)",
        )
        .bind(real)
        .bind(kind)
        .bind(gid)
        .bind(name)
        .bind(int(c, "position").unwrap_or(0) as i32)
        .bind(parent)
        .bind(c["topic"].as_str())
        .bind(c["nsfw"].as_bool().unwrap_or(false))
        .bind(int(c, "rate_limit_per_user").unwrap_or(0).clamp(0, 21600) as i32)
        .bind(if voice { Some(int(c, "bitrate").unwrap_or(64000).clamp(8000, 384000) as i32) } else { None })
        .bind(if voice { Some(int(c, "user_limit").unwrap_or(0).clamp(0, 99) as i32) } else { None })
        .bind(Value::Array(overwrites))
        .bind(tags)
        .bind(int(c, "default_auto_archive_duration").map(|v| v as i32))
        .bind(int(c, "default_thread_rate_limit_per_user").unwrap_or(0) as i32)
        .bind(match &c["default_reaction_emoji"] {
            Value::Object(_) => Some(c["default_reaction_emoji"].clone()),
            _ => None,
        })
        .bind(int(c, "default_sort_order").map(|v| v as i16))
        .bind(int(c, "default_forum_layout").unwrap_or(0) as i16)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query("INSERT INTO members (guild_id, user_id) VALUES ($1,$2)").bind(gid).bind(owner_id).execute(&mut *tx).await?;
    tx.commit().await?;

    let g = crate::db::guild(&state.db, gid).await?.ok_or_else(ApiError::unknown_guild)?;
    super::guilds::send_guild_create(state, &g, owner_id).await?;
    Ok(gid)
}

/// Snapshots a guild into the blueprint shape, with placeholder ids.
pub async fn serialize(state: &State, gid: i64) -> ApiResult<Value> {
    let g = crate::db::guild(&state.db, gid).await?.ok_or_else(ApiError::unknown_guild)?;
    let mut roles = crate::db::roles(&state.db, gid).await?;
    roles.retain(|r| !r.managed);
    // @everyone first, then the rest top-down, as Discord lists them.
    roles.sort_by(|a, b| (a.id != gid).cmp(&(b.id != gid)).then(b.position.cmp(&a.position)).then(a.id.cmp(&b.id)));
    let role_map: HashMap<i64, usize> = roles.iter().enumerate().map(|(i, r)| (r.id, i)).collect();
    let mut channels = crate::db::channels(&state.db, gid).await?;
    // Categories first so children can point at them.
    channels.sort_by_key(|c| (c.kind != channel_type::GUILD_CATEGORY, c.position, c.id));
    let chan_map: HashMap<i64, usize> = channels.iter().enumerate().map(|(i, c)| (c.id, i + 1)).collect();

    let roles_json: Vec<Value> = roles
        .iter()
        .map(|r| {
            json!({
                "id": role_map[&r.id], "name": r.name, "permissions": (r.permissions as u64).to_string(),
                "color": r.color, "hoist": r.hoist, "mentionable": r.mentionable,
                "icon": null, "unicode_emoji": r.unicode_emoji
            })
        })
        .collect();
    let channels_json: Vec<Value> = channels
        .iter()
        .map(|c| {
            let overwrites: Vec<Value> = c
                .permission_overwrites
                .0
                .iter()
                .filter(|o| o.kind == 0)
                .filter_map(|o| {
                    let idx = role_map.get(&o.id)?;
                    Some(json!({"id": idx, "type": 0, "allow": o.allow.to_string(), "deny": o.deny.to_string()}))
                })
                .collect();
            let mut v = channel_bp(chan_map[&c.id] as i64, c.kind, c.name.as_deref().unwrap_or(""), c.parent_id.and_then(|p| chan_map.get(&p)).map(|p| *p as i64));
            v["position"] = json!(c.position);
            v["topic"] = json!(c.topic);
            v["nsfw"] = json!(c.nsfw);
            v["rate_limit_per_user"] = json!(c.rate_limit_per_user);
            v["bitrate"] = json!(c.bitrate.unwrap_or(64000));
            v["user_limit"] = json!(c.user_limit.unwrap_or(0));
            v["permission_overwrites"] = json!(overwrites);
            if matches!(c.kind, 15 | 16) {
                v["available_tags"] = c.available_tags.0.clone();
                v["default_reaction_emoji"] = c.default_reaction_emoji.as_ref().map(|e| e.0.clone()).unwrap_or(Value::Null);
                v["default_sort_order"] = json!(c.default_sort_order);
                v["default_forum_layout"] = json!(c.default_forum_layout);
                v["default_thread_rate_limit_per_user"] = json!(c.default_thread_rate_limit_per_user);
            }
            v["default_auto_archive_duration"] = json!(c.default_auto_archive_duration);
            v
        })
        .collect();
    let ch = |id: Option<i64>| id.and_then(|i| chan_map.get(&i)).map(|i| json!(i)).unwrap_or(Value::Null);
    Ok(json!({
        "name": g.name, "description": g.description, "region": "us-west",
        "verification_level": g.verification_level, "default_message_notifications": g.default_message_notifications,
        "explicit_content_filter": g.explicit_content_filter, "preferred_locale": g.preferred_locale,
        "afk_channel_id": ch(g.afk_channel_id), "afk_timeout": g.afk_timeout,
        "system_channel_id": ch(g.system_channel_id), "system_channel_flags": g.system_channel_flags,
        "roles": roles_json, "channels": channels_json
    }))
}

#[derive(sqlx::FromRow)]
struct TemplateRow {
    code: String,
    guild_id: i64,
    name: String,
    description: Option<String>,
    usage_count: i32,
    creator_id: i64,
    serialized: sqlx::types::Json<Value>,
    created_at: chrono::DateTime<chrono::Utc>,
    updated_at: chrono::DateTime<chrono::Utc>,
}

async fn template_json(state: &State, t: &TemplateRow, with_dirty: bool) -> ApiResult<Value> {
    let creator = crate::db::user(&state.db, t.creator_id).await?.map(|u| u.public_json()).unwrap_or(Value::Null);
    let dirty = if with_dirty {
        let now = serialize(state, t.guild_id).await?;
        if now != t.serialized.0 { json!(true) } else { Value::Null }
    } else {
        Value::Null
    };
    Ok(json!({
        "code": t.code, "name": t.name, "description": t.description, "usage_count": t.usage_count,
        "creator_id": t.creator_id.to_string(), "creator": creator,
        "created_at": t.created_at.to_rfc3339(), "updated_at": t.updated_at.to_rfc3339(),
        "source_guild_id": t.guild_id.to_string(), "serialized_source_guild": t.serialized.0, "is_dirty": dirty
    }))
}

fn blank_template_json() -> Value {
    json!({
        "code": BLANK_CODE, "name": "Blank Server", "description": null, "usage_count": 0,
        "creator_id": "0", "creator": null,
        "created_at": "2020-04-17T20:59:35+00:00", "updated_at": "2020-04-17T20:59:35+00:00",
        "source_guild_id": "0", "serialized_source_guild": blank_blueprint(), "is_dirty": null
    })
}

async fn find(state: &State, code: &str) -> ApiResult<Option<TemplateRow>> {
    Ok(sqlx::query_as::<_, TemplateRow>("SELECT * FROM guild_templates WHERE code = $1").bind(code).fetch_optional(&state.db).await?)
}

async fn get_template(AxState(state): AxState<State>, Path(code): Path<String>) -> ApiResult<Json<Value>> {
    if code == BLANK_CODE {
        return Ok(Json(blank_template_json()));
    }
    let t = find(&state, &code).await?.ok_or_else(unknown_template)?;
    Ok(Json(template_json(&state, &t, false).await?))
}

#[derive(Deserialize)]
struct UseTemplate {
    name: String,
    #[serde(default)]
    icon: Option<String>,
}

async fn use_template(AxState(state): AxState<State>, Auth(me): Auth, Path(code): Path<String>, Json(body): Json<UseTemplate>) -> ApiResult<Json<Value>> {
    let bp = if code == BLANK_CODE {
        blank_blueprint()
    } else {
        let t = find(&state, &code).await?.ok_or_else(unknown_template)?;
        sqlx::query("UPDATE guild_templates SET usage_count = usage_count + 1 WHERE code = $1").bind(&code).execute(&state.db).await?;
        t.serialized.0
    };
    let gid = create_checked(&state, me.id, &body.name, body.icon.as_deref(), &bp).await?;
    let g = crate::db::guild(&state.db, gid).await?.ok_or_else(ApiError::unknown_guild)?;
    let roles = crate::db::roles(&state.db, gid).await?;
    Ok(Json(g.rest_json(&roles, &state.cfg.features.guild_features)))
}

/// Name and guild-count checks shared by POST /guilds and template use.
pub async fn create_checked(state: &State, owner_id: i64, name: &str, icon: Option<&str>, bp: &Value) -> ApiResult<i64> {
    let cfg = &state.cfg;
    let name = name.trim();
    let len = name.chars().count();
    if len < 2 || len > cfg.limits.guild_name_max {
        return Err(ApiError::field("name", "BASE_TYPE_BAD_LENGTH", format!("Must be between 2 and {} in length.", cfg.limits.guild_name_max)));
    }
    if crate::db::guild_count_for_user(&state.db, owner_id).await? >= cfg.limits.guilds_per_user {
        return Err(ApiError::max_guilds(cfg.limits.guilds_per_user));
    }
    build_guild(state, owner_id, name, icon, bp).await
}

async fn manager(state: &State, guild_id: &str, user_id: i64) -> ApiResult<i64> {
    let (g, ctx) = guild_access(state, guild_id, user_id).await?;
    if !ctx.has(perm::MANAGE_GUILD) {
        return Err(ApiError::missing_permissions());
    }
    Ok(g.id)
}

async fn list_templates(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let gid = manager(&state, &guild_id, me.id).await?;
    let rows = sqlx::query_as::<_, TemplateRow>("SELECT * FROM guild_templates WHERE guild_id = $1").bind(gid).fetch_all(&state.db).await?;
    let mut out = Vec::new();
    for t in &rows {
        out.push(template_json(&state, t, true).await?);
    }
    Ok(Json(Value::Array(out)))
}

fn check_meta(name: Option<&str>, description: Option<&str>) -> ApiResult<()> {
    if let Some(n) = name {
        let l = n.trim().chars().count();
        if !(1..=100).contains(&l) {
            return Err(ApiError::field("name", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 100 in length."));
        }
    }
    if description.map(|d| d.chars().count() > 120).unwrap_or(false) {
        return Err(ApiError::field("description", "BASE_TYPE_MAX_LENGTH", "Must be 120 or fewer in length."));
    }
    Ok(())
}

#[derive(Deserialize)]
struct CreateTemplate {
    name: String,
    #[serde(default)]
    description: Option<String>,
}

fn template_code() -> String {
    use rand::Rng;
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rng = rand::thread_rng();
    (0..12).map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char).collect()
}

async fn create_template(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, Json(body): Json<CreateTemplate>) -> ApiResult<Json<Value>> {
    let gid = manager(&state, &guild_id, me.id).await?;
    check_meta(Some(&body.name), body.description.as_deref())?;
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM guild_templates WHERE guild_id = $1)").bind(gid).fetch_one(&state.db).await?;
    if exists {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 30031, "A server template for this guild already exists"));
    }
    let snapshot = serialize(&state, gid).await?;
    let t = sqlx::query_as::<_, TemplateRow>(
        "INSERT INTO guild_templates (code, guild_id, name, description, creator_id, serialized) VALUES ($1,$2,$3,$4,$5,$6) RETURNING *",
    )
    .bind(template_code())
    .bind(gid)
    .bind(body.name.trim())
    .bind(&body.description)
    .bind(me.id)
    .bind(sqlx::types::Json(&snapshot))
    .fetch_one(&state.db)
    .await?;
    Ok(Json(template_json(&state, &t, true).await?))
}

async fn owned(state: &State, gid: i64, code: &str) -> ApiResult<TemplateRow> {
    match find(state, code).await? {
        Some(t) if t.guild_id == gid => Ok(t),
        _ => Err(unknown_template()),
    }
}

async fn sync_template(AxState(state): AxState<State>, Auth(me): Auth, Path((guild_id, code)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let gid = manager(&state, &guild_id, me.id).await?;
    owned(&state, gid, &code).await?;
    let snapshot = serialize(&state, gid).await?;
    let t = sqlx::query_as::<_, TemplateRow>("UPDATE guild_templates SET serialized = $2, updated_at = now() WHERE code = $1 RETURNING *")
        .bind(&code)
        .bind(sqlx::types::Json(&snapshot))
        .fetch_one(&state.db)
        .await?;
    Ok(Json(template_json(&state, &t, true).await?))
}

#[derive(Deserialize)]
struct PatchTemplate {
    name: Option<String>,
    #[serde(default, with = "double_option")]
    description: Option<Option<String>>,
}

async fn patch_template(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((guild_id, code)): Path<(String, String)>,
    Json(body): Json<PatchTemplate>,
) -> ApiResult<Json<Value>> {
    let gid = manager(&state, &guild_id, me.id).await?;
    let mut t = owned(&state, gid, &code).await?;
    check_meta(body.name.as_deref(), body.description.as_ref().and_then(|d| d.as_deref()))?;
    if let Some(n) = body.name {
        t.name = n.trim().to_string();
    }
    if let Some(d) = body.description {
        t.description = d;
    }
    sqlx::query("UPDATE guild_templates SET name = $2, description = $3 WHERE code = $1")
        .bind(&code)
        .bind(&t.name)
        .bind(&t.description)
        .execute(&state.db)
        .await?;
    Ok(Json(template_json(&state, &t, true).await?))
}

async fn delete_template(AxState(state): AxState<State>, Auth(me): Auth, Path((guild_id, code)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let gid = manager(&state, &guild_id, me.id).await?;
    let t = owned(&state, gid, &code).await?;
    let v = template_json(&state, &t, false).await?;
    sqlx::query("DELETE FROM guild_templates WHERE code = $1").bind(&code).execute(&state.db).await?;
    Ok(Json(v))
}

#[cfg(test)]
mod tests {
    #[test]
    fn blank_blueprint_matches_discord_layout() {
        let bp = super::blank_blueprint();
        assert_eq!(bp["roles"][0]["name"], "@everyone");
        assert_eq!(bp["channels"].as_array().unwrap().len(), 4);
        assert_eq!(bp["system_channel_id"], 2);
    }
}
