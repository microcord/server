//! Server discovery: discoverable guild listings and search, discovery categories, a
//! guild's discovery settings and requirements, its public landing page, and the guild
//! profile (tag, badge, traits, visibility). Search is a plain database match on name,
//! description and keywords; Discord's Algolia index isn't involved. The category list is
//! dcb's own, numbered like Discord's where the ids are known.

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, put};
use axum::{Json, Router};
use serde_json::{json, Value};

use super::guilds::guild_access;
use super::{no_content, parse_id, Auth};
use crate::error::{ApiError, ApiResult};
use crate::models::GuildRow;
use crate::permissions as perm;
use crate::state::State;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/discoverable-guilds", get(list))
        .route("/discoverable-guilds/search", get(search))
        .route("/discovery/categories", get(categories))
        .route("/discovery/search", get(search_published))
        .route("/discovery/valid-term", get(valid_term))
        .route("/discovery/{guild_id}", get(slug))
        .route("/guilds/{guild_id}/discovery-requirements", get(requirements))
        .route("/guilds/{guild_id}/discovery-metadata", get(get_metadata).patch(modify_metadata))
        .route("/guilds/{guild_id}/discovery-categories/{category_id}", put(add_category).delete(remove_category))
        .route("/guilds/{guild_id}/profile", get(get_profile).patch(modify_profile))
}

/// (id, name, can be a primary category)
const CATEGORIES: &[(i64, &str, bool)] = &[
    (0, "General", true),
    (1, "Gaming", true),
    (2, "Music", true),
    (3, "Entertainment", true),
    (4, "Creative Arts", true),
    (5, "Science & Tech", true),
    (6, "Education", true),
    (7, "Sports", true),
    (8, "Fashion & Beauty", true),
    (9, "Relationships & Identity", true),
    (10, "Travel & Food", true),
    (11, "Fitness & Health", true),
    (12, "Finance", true),
    (13, "Other", true),
    (14, "General Chatting", true),
    (15, "Esports", false),
    (16, "Anime & Manga", false),
    (17, "Movies & TV", false),
    (18, "Books", false),
    (19, "Art", false),
    (20, "Writing", false),
    (21, "Crafts, DIY, & Making", false),
    (22, "Programming", false),
    (23, "Podcasts", false),
    (24, "Tabletop Games", false),
    (25, "Memes", false),
    (26, "News & Current Events", false),
    (27, "Cryptocurrency", false),
    (28, "Investing", false),
    (29, "Studying & Teaching", false),
    (30, "LFG", false),
    (31, "Theorycraft", false),
    (32, "Events", false),
    (33, "Fan Community", false),
    (34, "Language", false),
    (35, "Linux", false),
    (36, "Classical", false),
    (37, "Hip-Hop & Rap", false),
    (38, "Film Making", false),
    (39, "Graphic Design", false),
    (40, "Cooking", false),
    (41, "Photography", false),
    (42, "Roleplay", false),
    (43, "Emoji", false),
    (44, "Content Creator", false),
    (45, "Social", false),
    (46, "Lifestyle", false),
    (47, "Community", false),
    (48, "Clubs & Societies", false),
    (49, "Hobbies", true),
];

fn category_json(id: i64) -> Option<Value> {
    CATEGORIES.iter().find(|c| c.0 == id).map(|(id, name, p)| json!({"id": id, "name": name, "is_primary": p}))
}

const DISCOVERABLE: &str = "DISCOVERABLE";

/// Stored discovery metadata and profile for a guild, with defaults filled in.
async fn stored(state: &State, gid: i64) -> ApiResult<(Value, Value)> {
    let row: Option<(Value, Value)> = sqlx::query_as("SELECT metadata, profile FROM guild_discovery WHERE guild_id = $1").bind(gid).fetch_optional(&state.db).await?;
    let (mut m, p) = row.unwrap_or((json!({}), json!({})));
    let defaults = json!({
        "primary_category_id": 0, "keywords": null, "emoji_discoverability_enabled": true,
        "partner_actioned_timestamp": null, "partner_application_timestamp": null, "is_published": false,
        "reasons_to_join": [], "social_links": null, "about": null, "category_ids": [],
    });
    for (k, v) in defaults.as_object().into_iter().flatten() {
        if m.get(k).is_none() {
            m[k] = v.clone();
        }
    }
    Ok((m, p))
}

async fn save(state: &State, gid: i64, col: &str, v: &Value) -> ApiResult<()> {
    let sql = format!("INSERT INTO guild_discovery (guild_id, {col}) VALUES ($1, $2) ON CONFLICT (guild_id) DO UPDATE SET {col} = EXCLUDED.{col}");
    sqlx::query(&sql).bind(gid).bind(v).execute(&state.db).await?;
    Ok(())
}

async fn counts(state: &State, gid: i64) -> ApiResult<(i64, i64)> {
    let ids = crate::db::member_ids(&state.db, gid).await?;
    let online = ids.iter().filter(|u| state.gateway.presences.is_online(**u)).count() as i64;
    Ok((ids.len() as i64, online))
}

/// The discoverable guild object. `page` adds the landing page fields.
async fn discoverable_json(state: &State, g: &GuildRow, page: bool, with_categories: bool) -> ApiResult<Value> {
    let (m, _) = stored(state, g.id).await?;
    let (members, online) = counts(state, g.id).await?;
    let mut v = json!({
        "id": g.id.to_string(), "name": g.name, "icon": g.icon, "description": g.description, "banner": g.banner,
        "splash": g.splash, "discovery_splash": g.discovery_splash, "features": g.features, "vanity_url_code": g.vanity_url_code,
        "preferred_locale": g.preferred_locale, "premium_subscription_count": 0,
        "approximate_member_count": members, "approximate_presence_count": online,
        "auto_removed": false, "primary_category_id": m["primary_category_id"], "keywords": m["keywords"], "is_published": m["is_published"],
    });
    if page {
        for k in ["reasons_to_join", "social_links", "about", "category_ids"] {
            v[k] = m[k].clone();
        }
        v["created_at"] = json!(g.created_at.to_rfc3339());
    }
    if with_categories {
        v["primary_category"] = m["primary_category_id"].as_i64().and_then(category_json).unwrap_or(Value::Null);
        v["categories"] = json!(m["category_ids"].as_array().into_iter().flatten().filter_map(|c| c.as_i64().and_then(category_json)).collect::<Vec<_>>());
    }
    Ok(v)
}

async fn discoverable_guilds(state: &State) -> ApiResult<Vec<GuildRow>> {
    let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM guilds WHERE $1 = ANY(features) ORDER BY id").bind(DISCOVERABLE).fetch_all(&state.db).await?;
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        if let Some(g) = crate::db::guild(&state.db, id).await? {
            out.push(g);
        }
    }
    Ok(out)
}

type Pairs = Query<Vec<(String, String)>>;

fn param<'a>(q: &'a [(String, String)], k: &str) -> Option<&'a str> {
    q.iter().find(|(key, _)| key == k).map(|(_, v)| v.as_str())
}

fn ids(q: &[(String, String)], k: &str) -> ApiResult<Vec<i64>> {
    let k2 = format!("{k}[]");
    q.iter()
        .filter(|(key, _)| *key == k || *key == k2)
        .flat_map(|(_, v)| v.split(',').map(str::to_string).collect::<Vec<_>>())
        .filter(|s| !s.is_empty())
        .map(|s| parse_id(k, &s))
        .collect()
}

fn num(q: &[(String, String)], k: &str, default: i64, max: i64) -> ApiResult<i64> {
    match param(q, k) {
        None => Ok(default),
        Some(s) => s.parse::<i64>().ok().filter(|n| (0..=max).contains(n)).ok_or_else(|| ApiError::field(k, "NUMBER_TYPE_MAX", format!("int value should be between 0 and {max}."))),
    }
}

async fn page(state: &State, gs: Vec<GuildRow>, limit: i64, offset: i64, with_categories: bool) -> ApiResult<Json<Value>> {
    let total = gs.len();
    let mut out = vec![];
    for g in gs.iter().skip(offset as usize).take(limit as usize) {
        out.push(discoverable_json(state, g, false, with_categories).await?);
    }
    Ok(Json(json!({"guilds": out, "total": total, "limit": limit, "offset": offset})))
}

async fn list(AxState(state): AxState<State>, _: Auth, Query(q): Pairs) -> ApiResult<Json<Value>> {
    let guild_ids = ids(&q, "guild_ids")?;
    let app_ids = ids(&q, "application_ids")?;
    if guild_ids.len() > 48 || app_ids.len() > 48 {
        return Err(ApiError::field("guild_ids", "BASE_TYPE_MAX_LENGTH", "Must be 48 or fewer in length."));
    }
    let cats = ids(&q, "categories")?;
    let mut gs = discoverable_guilds(&state).await?;
    let (limit, offset) = if !guild_ids.is_empty() {
        gs.retain(|g| guild_ids.contains(&g.id));
        (48, 0)
    } else if !app_ids.is_empty() {
        let mut keep = vec![];
        for g in gs {
            let (_, p) = stored(&state, g.id).await?;
            let games = p["game_application_ids"].as_array().cloned().unwrap_or_default();
            if games.iter().any(|a| a.as_str().and_then(|s| s.parse().ok()).is_some_and(|a: i64| app_ids.contains(&a))) {
                keep.push(g);
            }
        }
        gs = keep;
        (48, 0)
    } else {
        if !cats.is_empty() {
            let mut keep = vec![];
            for g in gs {
                let (m, _) = stored(&state, g.id).await?;
                let mine: Vec<i64> = std::iter::once(m["primary_category_id"].as_i64()).chain(m["category_ids"].as_array().into_iter().flatten().map(|c| c.as_i64())).flatten().collect();
                if cats.iter().any(|c| mine.contains(c)) {
                    keep.push(g);
                }
            }
            gs = keep;
        }
        (num(&q, "limit", 30, 48)?, num(&q, "offset", 0, i64::MAX)?)
    };
    page(&state, gs, limit, offset, false).await
}

/// Discoverable guilds matching a text query (and category), most members first.
async fn matching(state: &State, query: &str, category: Option<i64>, published_only: bool) -> ApiResult<Vec<GuildRow>> {
    let needle = query.trim().to_lowercase();
    let mut scored = vec![];
    for g in discoverable_guilds(state).await? {
        let (m, _) = stored(state, g.id).await?;
        if published_only && m["is_published"] != json!(true) {
            continue;
        }
        if let Some(c) = category {
            let in_cat = m["primary_category_id"].as_i64() == Some(c) || m["category_ids"].as_array().is_some_and(|l| l.iter().any(|x| x.as_i64() == Some(c)));
            if !in_cat {
                continue;
            }
        }
        let hay = format!(
            "{} {} {}",
            g.name.to_lowercase(),
            g.description.clone().unwrap_or_default().to_lowercase(),
            m["keywords"].as_array().into_iter().flatten().filter_map(|k| k.as_str()).collect::<Vec<_>>().join(" ").to_lowercase()
        );
        if needle.is_empty() || needle.split_whitespace().all(|w| hay.contains(w)) {
            let n = crate::db::member_count(&state.db, g.id).await?;
            scored.push((n, g));
        }
    }
    scored.sort_by(|a, b| b.0.cmp(&a.0));
    Ok(scored.into_iter().map(|(_, g)| g).collect())
}

async fn search(AxState(state): AxState<State>, _: Auth, Query(q): Pairs) -> ApiResult<Json<Value>> {
    let query = param(&q, "query").unwrap_or("");
    if query.chars().count() > 100 {
        return Err(ApiError::field("query", "BASE_TYPE_MAX_LENGTH", "Must be 100 or fewer in length."));
    }
    let category = match param(&q, "category_id") {
        Some(c) => Some(c.parse::<i64>().map_err(|_| ApiError::field("category_id", "NUMBER_TYPE_COERCE", "Value is not int."))?),
        None => None,
    };
    let gs = matching(&state, query, category, false).await?;
    page(&state, gs, num(&q, "limit", 24, 48)?, num(&q, "offset", 0, 2999)?, true).await
}

async fn search_published(AxState(state): AxState<State>, Query(q): Pairs) -> ApiResult<Json<Value>> {
    let limit = num(&q, "limit", 48, 48)?.max(1);
    let gs = matching(&state, param(&q, "query").unwrap_or(""), None, true).await?;
    page(&state, gs, limit, num(&q, "offset", 0, 2999)?, true).await
}

async fn categories(Query(q): Pairs) -> Json<Value> {
    let primary_only = matches!(param(&q, "primary_only"), Some("true" | "True" | "1"));
    Json(json!(CATEGORIES.iter().filter(|c| !primary_only || c.2).filter_map(|c| category_json(c.0)).collect::<Vec<_>>()))
}

/// Words a discovery search term or listing can't use. dcb ships an empty list beyond
/// the obvious; operators can extend this later.
fn banned_terms(text: &str) -> Vec<String> {
    const BANNED: [&str; 3] = ["nsfw", "porn", "hentai"];
    let lower = text.to_lowercase();
    BANNED.iter().filter(|w| lower.contains(*w)).map(|w| w.to_string()).collect()
}

async fn valid_term(_: Auth, Query(q): Pairs) -> Json<Value> {
    let term = param(&q, "term").unwrap_or("");
    Json(json!({"valid": !term.trim().is_empty() && term.chars().count() <= 100 && banned_terms(term).is_empty()}))
}

async fn slug(AxState(state): AxState<State>, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let gid = parse_id("guild_id", &guild_id)?;
    let g = crate::db::guild(&state.db, gid).await?.ok_or_else(ApiError::unknown_guild)?;
    let (m, _) = stored(&state, gid).await?;
    if !g.features.iter().any(|f| f == DISCOVERABLE) || m["is_published"] != json!(true) {
        return Err(ApiError::unknown_guild());
    }
    let slug = g.vanity_url_code.clone().unwrap_or_else(|| gid.to_string());
    Ok(Json(json!({"slug": slug, "guild": discoverable_json(&state, &g, true, false).await?})))
}

async fn managed(state: &State, guild_id: &str, me: i64) -> ApiResult<GuildRow> {
    let (g, ctx) = guild_access(state, guild_id, me).await?;
    if !ctx.has(perm::MANAGE_GUILD) {
        return Err(ApiError::missing_permissions());
    }
    Ok(g)
}

async fn requirements(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let g = managed(&state, &guild_id, me.id).await?;
    let mut nsfw = json!({});
    let name_bad = banned_terms(&g.name);
    if !name_bad.is_empty() {
        nsfw["name"] = json!(g.name);
        nsfw["name_banned_keywords"] = json!(name_bad);
    }
    let desc = g.description.clone().unwrap_or_default();
    let desc_bad = banned_terms(&desc);
    if !desc_bad.is_empty() {
        nsfw["description"] = json!(desc);
        nsfw["description_banned_keywords"] = json!(desc_bad);
    }
    let mut bad_channels = serde_json::Map::new();
    for ch in crate::db::channels(&state.db, g.id).await? {
        let words = banned_terms(ch.name.as_deref().unwrap_or(""));
        if !words.is_empty() && !ch.nsfw {
            bad_channels.insert(ch.id.to_string(), json!(words));
        }
    }
    if !bad_channels.is_empty() {
        nsfw["channels"] = json!(bad_channels.keys().collect::<Vec<_>>());
        nsfw["channel_banned_keywords"] = Value::Object(bad_channels);
    }
    let clean = nsfw.as_object().is_some_and(|o| o.is_empty());
    let rules = g.rules_channel_id.is_some();
    let protected = g.mfa_level == 1;
    let sufficient = clean && rules;
    Ok(Json(json!({
        "guild_id": g.id.to_string(), "safe_environment": true, "healthy": true, "health_score_pending": false,
        "size": true, "nsfw_properties": nsfw, "protected": protected,
        "sufficient": sufficient, "sufficient_without_grace_period": sufficient,
        "valid_rules_channel": rules, "retention_healthy": true, "engagement_healthy": true,
        "age": true, "minimum_age": 0, "minimum_size": 0, "grace_period_end_date": null,
        "health_score": {"avg_nonnew_communicators": null, "avg_nonnew_participators": null, "num_intentful_joiners": null, "perc_ret_w1_intentful": null},
    })))
}

fn metadata_json(gid: i64, m: &Value) -> Value {
    let mut v = m.clone();
    v["guild_id"] = json!(gid.to_string());
    v
}

async fn get_metadata(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let g = managed(&state, &guild_id, me.id).await?;
    let (m, _) = stored(&state, g.id).await?;
    Ok(Json(metadata_json(g.id, &m)))
}

fn bad(field: &str, msg: &str) -> ApiError {
    ApiError::field(field, "BASE_TYPE_BAD_LENGTH", msg)
}

fn string_list(v: &Value, field: &str, max_items: usize, max_len: usize) -> ApiResult<Value> {
    if v.is_null() {
        return Ok(Value::Null);
    }
    let list = v.as_array().ok_or_else(|| ApiError::field(field, "BASE_TYPE_BAD_TYPE", "Must be an array."))?;
    if list.len() > max_items {
        return Err(bad(field, &format!("Must be {max_items} or fewer in length.")));
    }
    for s in list {
        let n = s.as_str().map(|s| s.chars().count()).unwrap_or(0);
        if n == 0 || n > max_len {
            return Err(bad(field, &format!("Each entry must be between 1 and {max_len} in length.")));
        }
    }
    Ok(v.clone())
}

async fn modify_metadata(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let g = managed(&state, &guild_id, me.id).await?;
    let (mut m, _) = stored(&state, g.id).await?;
    let get = |k: &str| b.get(k);
    if let Some(v) = get("primary_category_id") {
        let id = if v.is_null() { 0 } else { v.as_i64().unwrap_or(-1) };
        if !CATEGORIES.iter().any(|c| c.0 == id && c.2) {
            return Err(ApiError::field("primary_category_id", "DISCOVERY_CATEGORY_INVALID", "Invalid primary category"));
        }
        m["primary_category_id"] = json!(id);
    }
    if let Some(v) = get("keywords") {
        m["keywords"] = string_list(v, "keywords", 10, 30)?;
        if let Some(k) = v.as_array().into_iter().flatten().filter_map(|k| k.as_str()).find(|k| !banned_terms(k).is_empty()) {
            return Err(ApiError::field("keywords", "DISCOVERY_SEARCH_TERM_INVALID", format!("\"{k}\" is not allowed")));
        }
    }
    if let Some(v) = get("emoji_discoverability_enabled") {
        m["emoji_discoverability_enabled"] = json!(v.as_bool().unwrap_or(true));
    }
    if let Some(v) = get("is_published") {
        m["is_published"] = json!(v.as_bool().unwrap_or(false));
    }
    if let Some(v) = get("reasons_to_join") {
        let list = v.as_array().cloned().unwrap_or_default();
        if list.len() > 4 {
            return Err(bad("reasons_to_join", "Must be 4 or fewer in length."));
        }
        let mut out = vec![];
        for (i, r) in list.iter().enumerate() {
            let reason = r.get("reason").and_then(|x| x.as_str()).unwrap_or("");
            if reason.is_empty() || reason.chars().count() > 120 {
                return Err(bad(&format!("reasons_to_join.{i}.reason"), "Must be between 1 and 120 in length."));
            }
            let emoji_id = match r.get("emoji_id").and_then(|x| x.as_str()) {
                Some(s) => json!(parse_id(&format!("reasons_to_join.{i}.emoji_id"), s)?.to_string()),
                None => Value::Null,
            };
            out.push(json!({"reason": reason, "emoji_id": emoji_id, "emoji_name": r.get("emoji_name").cloned().unwrap_or(Value::Null)}));
        }
        m["reasons_to_join"] = json!(out);
    }
    if let Some(v) = get("social_links") {
        m["social_links"] = string_list(v, "social_links", 9, 256)?;
        if v.as_array().into_iter().flatten().any(|l| !l.as_str().unwrap_or("").starts_with("https://")) {
            return Err(ApiError::field("social_links", "URL_TYPE_INVALID_URL", "Not a well formed URL."));
        }
    }
    if let Some(v) = get("about") {
        let s = v.as_str();
        if s.is_some_and(|s| s.chars().count() > 2400) {
            return Err(bad("about", "Must be 2400 or fewer in length."));
        }
        m["about"] = json!(s);
    }
    save(&state, g.id, "metadata", &m).await?;
    Ok(Json(metadata_json(g.id, &m)))
}

async fn set_category(state: &State, me: i64, guild_id: &str, category: &str, add: bool) -> ApiResult<Response> {
    let g = managed(state, guild_id, me).await?;
    let id: i64 = category.parse().ok().filter(|c| CATEGORIES.iter().any(|x| x.0 == *c)).ok_or_else(|| ApiError::coded(StatusCode::NOT_FOUND, 10051, "Unknown Discovery Category"))?;
    let (mut m, _) = stored(state, g.id).await?;
    let mut list: Vec<i64> = m["category_ids"].as_array().into_iter().flatten().filter_map(|c| c.as_i64()).collect();
    if add {
        if !list.contains(&id) {
            if list.len() >= 5 {
                return Err(ApiError::coded(StatusCode::BAD_REQUEST, 30030, "Maximum number of guild discovery subcategories reached (5)"));
            }
            list.push(id);
        }
    } else {
        list.retain(|c| *c != id);
    }
    m["category_ids"] = json!(list);
    save(state, g.id, "metadata", &m).await?;
    Ok(no_content())
}

async fn add_category(AxState(state): AxState<State>, Auth(me): Auth, Path((guild_id, category)): Path<(String, String)>) -> ApiResult<Response> {
    set_category(&state, me.id, &guild_id, &category, true).await
}

async fn remove_category(AxState(state): AxState<State>, Auth(me): Auth, Path((guild_id, category)): Path<(String, String)>) -> ApiResult<Response> {
    set_category(&state, me.id, &guild_id, &category, false).await
}

// ---- guild profile ----

const PROFILE_FEATURES: [&str; 6] = ["MEMBER_VERIFICATION_GATE_ENABLED", "COMMUNITY", "MEMBER_VERIFICATION_MANUAL_APPROVAL", "DISCOVERABLE", "PARTNERED", "VERIFIED"];

async fn profile_json(state: &State, g: &GuildRow) -> ApiResult<Value> {
    let (_, p) = stored(state, g.id).await?;
    let (members, online) = counts(state, g.id).await?;
    let d = |k: &str, dflt: Value| p.get(k).cloned().unwrap_or(dflt);
    Ok(json!({
        "id": g.id.to_string(), "name": g.name, "icon_hash": g.icon, "member_count": members, "online_count": online,
        "description": g.description.clone().unwrap_or_default(),
        "brand_color_primary": d("brand_color_primary", Value::Null), "banner_hash": null,
        "game_application_ids": d("game_application_ids", json!([])), "game_activity": {},
        "tag": d("tag", Value::Null), "badge": d("badge", json!(0)),
        "badge_color_primary": d("badge_color_primary", json!("#ffffff")), "badge_color_secondary": d("badge_color_secondary", json!("#ffffff")),
        "badge_hash": null, "traits": d("traits", json!([])),
        "features": g.features.iter().filter(|f| PROFILE_FEATURES.contains(&f.as_str())).collect::<Vec<_>>(),
        "visibility": d("visibility", json!(2)), "custom_banner_hash": g.discovery_splash,
        "premium_subscription_count": 0, "premium_tier": g.premium_tier,
    }))
}

async fn get_profile(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let gid = parse_id("guild_id", &guild_id)?;
    let g = crate::db::guild(&state.db, gid).await?.ok_or_else(ApiError::unknown_guild)?;
    let (_, p) = stored(&state, gid).await?;
    let public = matches!(p["visibility"].as_i64(), Some(1 | 3)) || g.features.iter().any(|f| f == DISCOVERABLE);
    if !public && crate::db::member(&state.db, gid, me.id).await?.is_none() {
        return Err(ApiError::unknown_guild());
    }
    Ok(Json(profile_json(&state, &g).await?))
}

fn color(v: &Value, field: &str) -> ApiResult<Value> {
    if v.is_null() {
        return Ok(Value::Null);
    }
    let s = v.as_str().unwrap_or("");
    if s.len() == 7 && s.starts_with('#') && s[1..].chars().all(|c| c.is_ascii_hexdigit()) {
        Ok(json!(s.to_lowercase()))
    } else {
        Err(ApiError::field(field, "COLOR_TYPE_INVALID", "Must be a hexadecimal color string like #5865f2."))
    }
}

async fn modify_profile(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let g = managed(&state, &guild_id, me.id).await?;
    let (_, mut p) = stored(&state, g.id).await?;
    let get = |k: &str| b.get(k);
    let tags_enabled = g.features.iter().chain(state.cfg.features.guild_features.iter()).any(|f| f == "GUILD_TAGS");
    let mut guild_changed = false;
    if let Some(v) = get("name") {
        let n = v.as_str().unwrap_or("").trim();
        if !(2..=100).contains(&n.chars().count()) {
            return Err(bad("name", "Must be between 2 and 100 in length."));
        }
        sqlx::query("UPDATE guilds SET name = $2 WHERE id = $1").bind(g.id).bind(n).execute(&state.db).await?;
        guild_changed = true;
    }
    if let Some(v) = get("description") {
        let s = v.as_str();
        if s.is_some_and(|s| s.chars().count() > 300) {
            return Err(bad("description", "Must be 300 or fewer in length."));
        }
        sqlx::query("UPDATE guilds SET description = $2 WHERE id = $1").bind(g.id).bind(s).execute(&state.db).await?;
        guild_changed = true;
    }
    if let Some(v) = get("icon") {
        let hash = crate::storage::store_image(&state, "icon", &format!("icons/{}", g.id), v.as_str()).await?;
        sqlx::query("UPDATE guilds SET icon = $2 WHERE id = $1").bind(g.id).bind(hash).execute(&state.db).await?;
        guild_changed = true;
    }
    if let Some(v) = get("custom_banner") {
        let hash = crate::storage::store_image(&state, "custom_banner", &format!("discovery-splashes/{}", g.id), v.as_str()).await?;
        sqlx::query("UPDATE guilds SET discovery_splash = $2 WHERE id = $1").bind(g.id).bind(hash).execute(&state.db).await?;
        guild_changed = true;
    }
    if let Some(v) = get("brand_color_primary") {
        p["brand_color_primary"] = color(v, "brand_color_primary")?;
    }
    if let Some(v) = get("game_application_ids") {
        let list = v.as_array().cloned().unwrap_or_default();
        if list.len() > 20 {
            return Err(bad("game_application_ids", "Must be 20 or fewer in length."));
        }
        let ids = list.iter().map(|x| parse_id("game_application_ids", x.as_str().unwrap_or("")).map(|i| i.to_string())).collect::<ApiResult<Vec<_>>>()?;
        p["game_application_ids"] = json!(ids);
    }
    for k in ["tag", "badge", "badge_color_primary", "badge_color_secondary"] {
        let Some(v) = get(k) else { continue };
        if !tags_enabled {
            return Err(ApiError::coded(StatusCode::FORBIDDEN, 50101, "This guild can't use guild tags"));
        }
        p[k] = match k {
            "tag" => {
                let s = v.as_str();
                if s.is_some_and(|s| !(2..=4).contains(&s.chars().count()) || !s.chars().all(char::is_alphanumeric)) {
                    return Err(bad("tag", "Must be between 2 and 4 letters or numbers."));
                }
                json!(s)
            }
            "badge" => {
                let n = v.as_i64().unwrap_or(-1);
                if !((0..=9).contains(&n) || (21..=40).contains(&n)) {
                    return Err(ApiError::field("badge", "BASE_TYPE_CHOICES", "Invalid badge"));
                }
                json!(n)
            }
            _ => color(v, k)?,
        };
    }
    if let Some(v) = get("traits") {
        let list = v.as_array().cloned().unwrap_or_default();
        if list.len() > 5 {
            return Err(bad("traits", "Must be 5 or fewer in length."));
        }
        let mut out = vec![];
        for (i, t) in list.iter().enumerate() {
            let label = t.get("label").and_then(|l| l.as_str()).unwrap_or("");
            if label.is_empty() || label.chars().count() > 24 {
                return Err(bad(&format!("traits.{i}.label"), "Must be between 1 and 24 in length."));
            }
            if t.get("emoji_id").is_some_and(|e| !e.is_null()) {
                return Err(ApiError::field(&format!("traits.{i}.emoji_id"), "BASE_TYPE_BAD_TYPE", "Custom emoji aren't supported for traits."));
            }
            out.push(json!({"emoji_id": null, "emoji_name": t.get("emoji_name").cloned().unwrap_or(Value::Null), "emoji_animated": false, "label": label, "position": i}));
        }
        p["traits"] = json!(out);
    }
    if let Some(v) = get("visibility") {
        let n = v.as_i64().unwrap_or(0);
        if !(1..=3).contains(&n) {
            return Err(ApiError::field("visibility", "BASE_TYPE_CHOICES", "Value must be one of (1, 2, 3)."));
        }
        p["visibility"] = json!(n);
    }
    save(&state, g.id, "profile", &p).await?;
    if guild_changed {
        crate::db::bump_guild_version(&state.db, g.id).await?;
        let payload = super::guilds::guild_update_payload(&state, g.id).await?;
        state.dispatch_guild(g.id, "GUILD_UPDATE", payload);
    }
    let g = crate::db::guild(&state.db, g.id).await?.ok_or_else(ApiError::unknown_guild)?;
    Ok(Json(profile_json(&state, &g).await?))
}
