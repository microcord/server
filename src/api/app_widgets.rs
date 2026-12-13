//! Application widgets: the widget configs an application's developers design for
//! profiles, users' external identities (and the profile data a game's bot sets on
//! them), the game widgets users put on their own profile, and the guild widget image.

use axum::extract::{Path, Query, State as AxState};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post, put};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Map, Value};

use super::applications::{managed_app, unknown_application};
use super::{no_content, parse_id, Auth};
use crate::error::{ApiError, ApiResult};
use crate::state::State;

pub fn routes() -> Router<State> {
    let cfg = "/applications/{application_id}/widget-configs";
    Router::new()
        .route("/application-identities", post(bulk_identities))
        .route("/applications/{application_id}/users/{user_id}/identities/{external_user_id}/profile", get(get_profile).patch(patch_profile))
        .route(cfg, get(list_configs).post(create_config))
        .route(&format!("{cfg}/{{widget_config_id}}"), patch(patch_config).delete(delete_config))
        .route(&format!("{cfg}/{{widget_config_id}}/publish"), post(publish))
        .route(&format!("{cfg}/{{widget_config_id}}/unpublish"), post(unpublish))
        .route("/users/@me/application-identities/{application_id}/{external_user_id}/config", patch(identity_config))
        .route("/users/@me/widgets", put(put_widgets))
        .route("/users/@me/widgets/suggested-games", get(suggested_games))
        .route("/users/{user_id}/application-identities", get(user_identities))
        .route("/widget-configs/developer", get(developer_configs))
        .route("/widget-configs/featured", get(featured_configs))
        .route("/widget-configs/layout-definitions", get(layout_definitions))
        .route("/guilds/{guild_id}/widget.png", get(widget_png))
}

// ---- widget configs ---------------------------------------------------------------------

use crate::config::{AppWidgetsConfig, WIDGET_PRESENTATION_TYPES as PRESENTATIONS, WIDGET_SURFACES as SURFACES};

const VALUE_TYPES: &[&str] = &["data", "custom_string", "application_asset", "application_localized_string"];

#[derive(sqlx::FromRow)]
struct ConfigRow {
    id: i64,
    application_id: i64,
    display_name: String,
    surfaces: Value,
    status: String,
    published_at: Option<DateTime<Utc>>,
    updated_at: DateTime<Utc>,
}

const CONFIG_COLUMNS: &str = "id, application_id, display_name, surfaces, status, published_at, updated_at";

fn ts(t: &DateTime<Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Micros, false)
}

impl ConfigRow {
    /// The widget config object, with `resolved_assets` taken from `assets` (the keyed
    /// application assets of this config's application, at least).
    fn json(&self, assets: &[AssetRow]) -> Value {
        let refs = asset_refs(&self.surfaces);
        let resolved: Vec<Value> = assets
            .iter()
            .filter(|a| a.application_id == self.application_id && (refs.contains(&a.name) || refs.contains(&a.id.to_string())))
            .map(AssetRow::json)
            .collect();
        json!({
            "application_id": self.application_id.to_string(),
            "config_id": self.id.to_string(),
            "display_name": self.display_name,
            "surfaces": self.surfaces,
            "status": self.status,
            "resolved_assets": resolved,
            "published_at": self.published_at.as_ref().map(ts),
            "updated_at": ts(&self.updated_at),
        })
    }
}

/// A keyed application asset (`/applications/{id}/assets`), as `resolved_assets` lists it.
#[derive(sqlx::FromRow)]
struct AssetRow {
    id: i64,
    application_id: i64,
    name: String,
    visibility: String,
    metadata: Value,
    updated_at: DateTime<Utc>,
}

impl AssetRow {
    fn json(&self) -> Value {
        json!({
            "asset_id": self.id.to_string(),
            "asset_type": "image",
            "key": self.name,
            "metadata": self.metadata,
            "updated_at": self.updated_at.to_rfc3339(),
            "visibility": self.visibility,
        })
    }
}

/// The values of every `application_asset` field in a config's surfaces, fallbacks
/// included: each names an asset by key (or id).
fn asset_refs(surfaces: &Value) -> std::collections::HashSet<String> {
    fn walk(f: &Value, out: &mut std::collections::HashSet<String>) {
        if f["value_type"] == "application_asset" {
            if let Some(v) = f["value"].as_str() {
                out.insert(v.to_string());
            }
        }
        if f["fallback"].is_object() {
            walk(&f["fallback"], out);
        }
    }
    let mut out = std::collections::HashSet::new();
    for s in surfaces.as_object().into_iter().flat_map(|m| m.values()) {
        for c in s["components"].as_object().into_iter().flat_map(|m| m.values()) {
            for f in c["fields"].as_object().into_iter().flat_map(|m| m.values()) {
                walk(f, &mut out);
            }
        }
    }
    out
}

/// The keyed assets of these configs' applications, for `resolved_assets`.
async fn assets_for(state: &State, rows: &[ConfigRow]) -> ApiResult<Vec<AssetRow>> {
    let mut apps: Vec<i64> = rows.iter().filter(|r| !asset_refs(&r.surfaces).is_empty()).map(|r| r.application_id).collect();
    apps.sort_unstable();
    apps.dedup();
    if apps.is_empty() {
        return Ok(vec![]);
    }
    Ok(sqlx::query_as(
        "SELECT id, application_id, name, visibility, metadata, updated_at FROM application_assets WHERE kind = 1 AND application_id = ANY($1) ORDER BY name",
    )
    .bind(&apps)
    .fetch_all(&state.db)
    .await?)
}

/// Config objects for `rows`, with their assets resolved.
async fn configs_json(state: &State, rows: &[ConfigRow]) -> ApiResult<Vec<Value>> {
    let assets = assets_for(state, rows).await?;
    Ok(rows.iter().map(|r| r.json(&assets)).collect())
}

async fn config_json(state: &State, row: ConfigRow) -> ApiResult<Json<Value>> {
    let assets = assets_for(state, std::slice::from_ref(&row)).await?;
    Ok(Json(row.json(&assets)))
}

fn unknown_config() -> ApiError {
    ApiError::coded(StatusCode::NOT_FOUND, 10002, "Unknown Widget Config")
}

fn check_display_name(v: &Value) -> ApiResult<String> {
    let s = v.as_str().ok_or_else(|| ApiError::field("display_name", "BASE_TYPE_REQUIRED", "This field is required"))?.trim().to_string();
    let n = s.chars().count();
    if !(1..=100).contains(&n) {
        return Err(ApiError::field("display_name", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 100 in length."));
    }
    Ok(s)
}

fn check_field(path: &str, f: &Value, depth: u8) -> ApiResult<()> {
    let o = f.as_object().ok_or_else(|| ApiError::field(path, "MODEL_TYPE_CONVERT", "Only dictionaries may be used in a ModelType"))?;
    let vt = o.get("value_type").and_then(Value::as_str).unwrap_or("");
    if !VALUE_TYPES.contains(&vt) {
        return Err(ApiError::field(&format!("{path}.value_type"), "BASE_TYPE_CHOICES", format!("Value must be one of {VALUE_TYPES:?}.")));
    }
    let pt = o.get("presentation_type").and_then(Value::as_str).unwrap_or("");
    if !PRESENTATIONS.contains(&pt) {
        return Err(ApiError::field(&format!("{path}.presentation_type"), "BASE_TYPE_CHOICES", format!("Value must be one of {PRESENTATIONS:?}.")));
    }
    match o.get("value") {
        Some(Value::String(s)) if s.chars().count() <= 1024 => {}
        _ => return Err(ApiError::field(&format!("{path}.value"), "BASE_TYPE_REQUIRED", "This field is required")),
    }
    match o.get("fallback") {
        None | Some(Value::Null) => Ok(()),
        Some(_) if depth >= 2 => Err(ApiError::field(&format!("{path}.fallback"), "BASE_TYPE_INVALID", "Fallbacks nest too deeply.")),
        Some(fb) => check_field(&format!("{path}.fallback"), fb, depth + 1),
    }
}

/// Validates the surfaces map: known surface types, each with a known layout and
/// well-formed component fields.
fn check_surfaces(cfg: &AppWidgetsConfig, v: &Value) -> ApiResult<Value> {
    let m = v.as_object().ok_or_else(|| ApiError::field("surfaces", "DICT_TYPE_CONVERT", "Only dictionaries may be used in a DictType"))?;
    for (k, s) in m {
        if !SURFACES.contains(&k.as_str()) {
            return Err(ApiError::field(&format!("surfaces.{k}"), "BASE_TYPE_CHOICES", format!("Value must be one of {SURFACES:?}.")));
        }
        let so = s.as_object().ok_or_else(|| ApiError::field(&format!("surfaces.{k}"), "MODEL_TYPE_CONVERT", "Only dictionaries may be used in a ModelType"))?;
        let layout = so.get("layout").and_then(Value::as_str).unwrap_or("");
        if !cfg.layout(layout).is_some_and(|l| l.surface == *k) {
            return Err(ApiError::field(&format!("surfaces.{k}.layout"), "BASE_TYPE_CHOICES", "Not a layout for this surface."));
        }
        let comps = match so.get("components") {
            None | Some(Value::Null) => continue,
            Some(c) => c.as_object().ok_or_else(|| ApiError::field(&format!("surfaces.{k}.components"), "DICT_TYPE_CONVERT", "Only dictionaries may be used in a DictType"))?,
        };
        for (ck, c) in comps {
            let fields = c.get("fields").and_then(Value::as_object).ok_or_else(|| ApiError::field(&format!("surfaces.{k}.components.{ck}.fields"), "BASE_TYPE_REQUIRED", "This field is required"))?;
            for (fk, f) in fields {
                check_field(&format!("surfaces.{k}.components.{ck}.fields.{fk}"), f, 0)?;
            }
        }
    }
    Ok(v.clone())
}

async fn config_of(state: &State, app_id: i64, config_id: &str) -> ApiResult<ConfigRow> {
    let id = parse_id("widget_config_id", config_id)?;
    sqlx::query_as::<_, ConfigRow>(&format!("SELECT {CONFIG_COLUMNS} FROM app_widget_configs WHERE id = $1 AND application_id = $2"))
        .bind(id)
        .bind(app_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(unknown_config)
}

async fn list_configs(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = managed_app(&state, &me, &application_id).await?;
    let rows = sqlx::query_as::<_, ConfigRow>(&format!("SELECT {CONFIG_COLUMNS} FROM app_widget_configs WHERE application_id = $1 ORDER BY id"))
        .bind(a.id)
        .fetch_all(&state.db)
        .await?;
    Ok(Json(json!(configs_json(&state, &rows).await?)))
}

async fn create_config(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let a = managed_app(&state, &me, &application_id).await?;
    let name = check_display_name(&b["display_name"])?;
    let surfaces = match b.get("surfaces") {
        None | Some(Value::Null) => json!({}),
        Some(s) => check_surfaces(&state.cfg.app_widgets, s)?,
    };
    let max = state.cfg.app_widgets.max_configs_per_application;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM app_widget_configs WHERE application_id = $1").bind(a.id).fetch_one(&state.db).await?;
    if count >= max {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 30001, format!("Maximum number of widget configs reached ({max})")));
    }
    let row = sqlx::query_as::<_, ConfigRow>(&format!(
        "INSERT INTO app_widget_configs (id, application_id, display_name, surfaces) VALUES ($1,$2,$3,$4) RETURNING {CONFIG_COLUMNS}"
    ))
    .bind(state.next_id())
    .bind(a.id)
    .bind(name)
    .bind(surfaces)
    .fetch_one(&state.db)
    .await?;
    config_json(&state, row).await
}

async fn patch_config(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((application_id, config_id)): Path<(String, String)>,
    Json(b): Json<Value>,
) -> ApiResult<Json<Value>> {
    let a = managed_app(&state, &me, &application_id).await?;
    let cur = config_of(&state, a.id, &config_id).await?;
    let name = match b.get("display_name") {
        None | Some(Value::Null) => cur.display_name,
        Some(v) => check_display_name(v)?,
    };
    let surfaces = match b.get("surfaces") {
        None | Some(Value::Null) => cur.surfaces,
        Some(s) => check_surfaces(&state.cfg.app_widgets, s)?,
    };
    let row = sqlx::query_as::<_, ConfigRow>(&format!(
        "UPDATE app_widget_configs SET display_name = $2, surfaces = $3, updated_at = now() WHERE id = $1 RETURNING {CONFIG_COLUMNS}"
    ))
    .bind(cur.id)
    .bind(name)
    .bind(surfaces)
    .fetch_one(&state.db)
    .await?;
    config_json(&state, row).await
}

async fn delete_config(AxState(state): AxState<State>, Auth(me): Auth, Path((application_id, config_id)): Path<(String, String)>) -> ApiResult<Response> {
    let a = managed_app(&state, &me, &application_id).await?;
    let cur = config_of(&state, a.id, &config_id).await?;
    sqlx::query("DELETE FROM app_widget_configs WHERE id = $1").bind(cur.id).execute(&state.db).await?;
    Ok(no_content())
}

async fn set_status(state: &State, me: &crate::models::UserRow, application_id: &str, config_id: &str, published: bool) -> ApiResult<Json<Value>> {
    let a = managed_app(state, me, application_id).await?;
    let cur = config_of(state, a.id, config_id).await?;
    let sql = if published {
        "UPDATE app_widget_configs SET status = 'published', published_at = now(), updated_at = now() WHERE id = $1"
    } else {
        "UPDATE app_widget_configs SET status = 'draft', published_at = NULL, updated_at = now() WHERE id = $1"
    };
    let row = sqlx::query_as::<_, ConfigRow>(&format!("{sql} RETURNING {CONFIG_COLUMNS}")).bind(cur.id).fetch_one(&state.db).await?;
    config_json(state, row).await
}

async fn publish(AxState(state): AxState<State>, Auth(me): Auth, Path((application_id, config_id)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    set_status(&state, &me, &application_id, &config_id, true).await
}

async fn unpublish(AxState(state): AxState<State>, Auth(me): Auth, Path((application_id, config_id)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    set_status(&state, &me, &application_id, &config_id, false).await
}

async fn by_app(state: &State, rows: &[ConfigRow]) -> ApiResult<(Vec<Value>, Map<String, Value>)> {
    let mut ids = vec![];
    let mut m = Map::new();
    for (r, v) in rows.iter().zip(configs_json(state, rows).await?) {
        let k = r.application_id.to_string();
        if !m.contains_key(&k) {
            ids.push(json!(k));
        }
        if let Some(a) = m.entry(k).or_insert_with(|| json!([])).as_array_mut() {
            a.push(v);
        }
    }
    Ok((ids, m))
}

async fn developer_configs(AxState(state): AxState<State>, Auth(me): Auth) -> ApiResult<Json<Value>> {
    let rows = sqlx::query_as::<_, ConfigRow>(&format!(
        "SELECT {CONFIG_COLUMNS} FROM app_widget_configs WHERE application_id IN (SELECT id FROM applications WHERE owner_id = $1 OR bot_user_id = $1) ORDER BY application_id, id"
    ))
    .bind(me.id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(json!({"configs": by_app(&state, &rows).await?.1})))
}

async fn featured_configs(AxState(state): AxState<State>, Auth(_me): Auth) -> ApiResult<Json<Value>> {
    let rows = sqlx::query_as::<_, ConfigRow>(&format!(
        "SELECT {CONFIG_COLUMNS} FROM app_widget_configs WHERE status = 'published' ORDER BY published_at DESC, id LIMIT 100"
    ))
    .fetch_all(&state.db)
    .await?;
    let (ids, configs) = by_app(&state, &rows).await?;
    // The web client stores `applications` (it reads its length) and keys `configs` by app.
    let mut applications = vec![];
    for id in &ids {
        if let Some(a) = id.as_str().and_then(|s| s.parse::<i64>().ok()) {
            if let Some(app) = super::applications::app(&state, a).await? {
                applications.push(app.partial_json(None));
            }
        }
    }
    Ok(Json(json!({"application_ids": ids, "applications": applications, "configs": configs})))
}

/// The layout definitions (`app_widgets.layout_definitions`), keyed by layout key.
async fn layout_definitions(AxState(state): AxState<State>, Auth(_me): Auth) -> Json<Value> {
    let mut m = Map::new();
    for l in &state.cfg.app_widgets.layout_definitions {
        let mut cm = Map::new();
        for c in &l.components {
            let mut fm = Map::new();
            for f in &c.fields {
                fm.insert(f.key.clone(), json!({"display_name": f.display_name, "required": f.required, "allowed_presentation_types": f.allowed_presentation_types}));
            }
            cm.insert(c.key.clone(), json!({"display_name": c.display_name, "required": c.required, "fields": fm}));
        }
        m.insert(l.key.clone(), json!({"surface": l.surface, "components": cm, "key": l.key, "display_name": l.display_name}));
    }
    Json(Value::Object(m))
}

// ---- application identities ---------------------------------------------------------------

#[derive(sqlx::FromRow)]
struct IdentityRow {
    application_id: i64,
    external_user_id: String,
    username: Option<String>,
    metadata: Option<Value>,
    data: Option<Value>,
    data_trusted: bool,
    connection_visible: bool,
}

const IDENTITY_COLUMNS: &str = "application_id, external_user_id, username, metadata, data, data_trusted, connection_visible";

fn metadata_str(m: &Option<Value>) -> Value {
    match m {
        Some(Value::Null) | None => Value::Null,
        Some(v) => json!(v.to_string()),
    }
}

impl IdentityRow {
    /// The user application profile object a bot gets back.
    fn profile_json(&self) -> Value {
        json!({
            "username": self.username,
            "metadata": metadata_str(&self.metadata),
            "data": self.data,
            "data_trusted": self.data_trusted,
            "external_id": {
                "provider_type": "DISCORD_BOT",
                "provider_issued_user_id": self.external_user_id,
                "provider_id": null,
                "preferred_global_name": self.username,
            },
            "avatar_hash": null,
        })
    }

    /// The partial profile shown on the user's own identity list.
    fn partial_json(&self) -> Value {
        json!({
            "username": self.username,
            "metadata": metadata_str(&self.metadata),
            "data": self.data.clone().unwrap_or_else(|| json!({})),
            "data_trusted": self.data_trusted,
            "connection_visible": self.connection_visible,
        })
    }
}

fn only_bots() -> ApiError {
    ApiError::coded(StatusCode::FORBIDDEN, 20002, "Only bots can use this endpoint")
}

/// The application, when `me` is its bot.
pub(crate) async fn as_app_bot(state: &State, me: &crate::models::UserRow, application_id: &str) -> ApiResult<i64> {
    if !me.bot {
        return Err(only_bots());
    }
    let a = managed_app(state, me, application_id).await?;
    if a.bot_user_id != Some(me.id) {
        return Err(unknown_application());
    }
    Ok(a.id)
}

fn check_external_id(s: &str) -> ApiResult<()> {
    if s.is_empty() || s.chars().count() > 256 {
        return Err(ApiError::field("external_user_id", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 256 in length."));
    }
    Ok(())
}

async fn get_profile(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((application_id, user_id, external_user_id)): Path<(String, String, String)>,
) -> ApiResult<Json<Value>> {
    let app_id = as_app_bot(&state, &me, &application_id).await?;
    let uid = parse_id("user_id", &user_id)?;
    let row = sqlx::query_as::<_, IdentityRow>(&format!(
        "SELECT {IDENTITY_COLUMNS} FROM app_identities WHERE application_id = $1 AND user_id = $2 AND external_user_id = $3"
    ))
    .bind(app_id)
    .bind(uid)
    .bind(&external_user_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(ApiError::unknown_user)?;
    Ok(Json(row.profile_json()))
}

fn check_metadata(v: &Value) -> ApiResult<Option<Value>> {
    match v {
        Value::Null => Ok(None),
        Value::Object(m) => {
            if m.len() > 25 {
                return Err(ApiError::field("metadata", "BASE_TYPE_MAX_LENGTH", "Must be 25 or fewer in length."));
            }
            for (k, val) in m {
                let long = |s: &str| s.chars().count() > 1024;
                let bad = long(k) || match val {
                    Value::String(s) => long(s),
                    Value::Number(_) | Value::Bool(_) | Value::Null => false,
                    _ => true,
                };
                if bad {
                    return Err(ApiError::field(&format!("metadata.{k}"), "BASE_TYPE_BAD_LENGTH", "Keys and values must be strings of 1024 or fewer characters."));
                }
            }
            Ok(Some(v.clone()))
        }
        _ => Err(ApiError::field("metadata", "DICT_TYPE_CONVERT", "Only dictionaries may be used in a DictType")),
    }
}

fn check_profile_data(v: &Value) -> ApiResult<Option<Value>> {
    match v {
        Value::Null => Ok(None),
        Value::Object(m) => {
            if let Some(p) = m.get("primary").filter(|p| !p.is_null()) {
                if !p.is_object() {
                    return Err(ApiError::field("data.primary", "MODEL_TYPE_CONVERT", "Only dictionaries may be used in a ModelType"));
                }
            }
            if let Some(d) = m.get("dynamic").filter(|d| !d.is_null()) {
                let arr = d.as_array().ok_or_else(|| ApiError::field("data.dynamic", "LIST_TYPE_CONVERT", "Only iterables may be used in a ListType"))?;
                for (i, e) in arr.iter().enumerate() {
                    let ok = e["name"].is_string()
                        && match e["type"].as_i64() {
                            Some(1) => e["value"].is_string(),
                            Some(2) => e["value"].is_number(),
                            Some(3) => e["value"].is_object(),
                            _ => false,
                        };
                    if !ok {
                        return Err(ApiError::field(&format!("data.dynamic.{i}"), "BASE_TYPE_INVALID", "Invalid dynamic data."));
                    }
                }
            }
            Ok(Some(v.clone()))
        }
        _ => Err(ApiError::field("data", "MODEL_TYPE_CONVERT", "Only dictionaries may be used in a ModelType")),
    }
}

/// Identities one application may put on one user, and the size of a profile's data.
const MAX_IDENTITIES_PER_USER: i64 = 10;
const MAX_PROFILE_DATA_BYTES: usize = 16 * 1024;

async fn patch_profile(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((application_id, user_id, external_user_id)): Path<(String, String, String)>,
    Json(b): Json<Value>,
) -> ApiResult<Json<Value>> {
    let app_id = as_app_bot(&state, &me, &application_id).await?;
    let uid = parse_id("user_id", &user_id)?;
    check_external_id(&external_user_id)?;
    crate::db::user(&state.db, uid).await?.filter(|u| !u.deleted).ok_or_else(ApiError::unknown_user)?;
    // Only for people who use the app: an identity shows on their public profile.
    let uses_app = super::applications::user_uses_app(&state, app_id, uid).await?;
    if !uses_app {
        return Err(ApiError::unknown_user());
    }
    let cur = sqlx::query_as::<_, IdentityRow>(&format!(
        "SELECT {IDENTITY_COLUMNS} FROM app_identities WHERE application_id = $1 AND user_id = $2 AND external_user_id = $3"
    ))
    .bind(app_id)
    .bind(uid)
    .bind(&external_user_id)
    .fetch_optional(&state.db)
    .await?;
    if cur.is_none() {
        let held: i64 = sqlx::query_scalar("SELECT count(*) FROM app_identities WHERE application_id = $1 AND user_id = $2")
            .bind(app_id)
            .bind(uid)
            .fetch_one(&state.db)
            .await?;
        if held >= MAX_IDENTITIES_PER_USER {
            return Err(ApiError::coded(StatusCode::BAD_REQUEST, 30000, format!("Maximum number of identities per user reached ({MAX_IDENTITIES_PER_USER})")));
        }
    }
    let (mut username, mut metadata, mut data) = match &cur {
        Some(c) => (c.username.clone(), c.metadata.clone(), c.data.clone()),
        None => (None, None, None),
    };
    if let Some(u) = b.get("username") {
        username = match u {
            Value::Null => None,
            Value::String(s) if s.chars().count() <= 1024 => Some(s.clone()),
            _ => return Err(ApiError::field("username", "BASE_TYPE_MAX_LENGTH", "Must be 1024 or fewer in length.")),
        };
    }
    if let Some(m) = b.get("metadata") {
        metadata = check_metadata(m)?;
    }
    if let Some(d) = b.get("data") {
        if d.to_string().len() > MAX_PROFILE_DATA_BYTES {
            return Err(ApiError::field("data", "BASE_TYPE_MAX_LENGTH", format!("Must be {MAX_PROFILE_DATA_BYTES} or fewer bytes.")));
        }
        data = check_profile_data(d)?;
    }
    let row = sqlx::query_as::<_, IdentityRow>(&format!(
        "INSERT INTO app_identities (application_id, user_id, external_user_id, username, metadata, data, data_trusted)
         VALUES ($1,$2,$3,$4,$5,$6,TRUE)
         ON CONFLICT (application_id, user_id, external_user_id)
         DO UPDATE SET username = $4, metadata = $5, data = $6, data_trusted = TRUE, updated_at = now()
         RETURNING {IDENTITY_COLUMNS}"
    ))
    .bind(app_id)
    .bind(uid)
    .bind(&external_user_id)
    .bind(username)
    .bind(metadata)
    .bind(data)
    .fetch_one(&state.db)
    .await?;
    Ok(Json(row.profile_json()))
}

/// Only the application itself (its owner's or client-credentials token) can list its
/// users' identities; a player's token for the game can't look other players up.
async fn bulk_identities(AxState(state): AxState<State>, headers: HeaderMap, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let tok = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .map(str::trim)
        .ok_or(ApiError::Unauthorized)?;
    let grant = super::oauth2::lookup(&state, tok).await?.ok_or(ApiError::Unauthorized)?;
    let owner: Option<i64> = sqlx::query_scalar("SELECT owner_id FROM applications WHERE id = $1").bind(grant.application_id).fetch_optional(&state.db).await?;
    if grant.user.as_ref().map(|u| u.id) != owner {
        return Err(ApiError::missing_access());
    }
    let ids = b["user_ids"].as_array().ok_or_else(|| ApiError::field("user_ids", "BASE_TYPE_REQUIRED", "This field is required"))?;
    if ids.is_empty() || ids.len() > 100 {
        return Err(ApiError::field("user_ids", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 100 in length."));
    }
    let uids: Vec<i64> = ids
        .iter()
        .filter_map(|v| match v {
            Value::String(s) => s.parse().ok(),
            Value::Number(n) => n.as_i64(),
            _ => None,
        })
        .collect();
    let rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT user_id, external_user_id FROM app_identities WHERE application_id = $1 AND user_id = ANY($2) ORDER BY user_id, external_user_id",
    )
    .bind(grant.application_id)
    .bind(&uids)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(json!(rows.iter().map(|(u, e)| json!({"user_id": u.to_string(), "external_user_id": e})).collect::<Vec<_>>())))
}

#[derive(Deserialize)]
struct IdentitiesQuery {
    with_profiles: Option<String>,
}

async fn user_identities(AxState(state): AxState<State>, Auth(me): Auth, Path(user_id): Path<String>, Query(q): Query<IdentitiesQuery>) -> ApiResult<Json<Value>> {
    let uid = if user_id == "@me" { me.id } else { parse_id("user_id", &user_id)? };
    crate::db::user(&state.db, uid).await?.filter(|u| !u.deleted).ok_or_else(ApiError::unknown_user)?;
    let with_profiles = matches!(q.with_profiles.as_deref(), Some("true" | "True" | "1"));
    let rows = sqlx::query_as::<_, IdentityRow>(&format!(
        "SELECT {IDENTITY_COLUMNS} FROM app_identities WHERE user_id = $1 AND (connection_visible OR user_id = $2) ORDER BY application_id, external_user_id LIMIT 200"
    ))
    .bind(uid)
    .bind(me.id)
    .fetch_all(&state.db)
    .await?;
    let identities: Vec<Value> = rows
        .iter()
        .map(|r| {
            let mut v = json!({"application_id": r.application_id.to_string(), "provider_issued_user_id": r.external_user_id});
            if with_profiles {
                v["profile"] = r.partial_json();
                v["profiles"] = json!([r.partial_json()]);
            }
            v
        })
        .collect();
    Ok(Json(json!({"identities": identities})))
}

async fn identity_config(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((application_id, external_user_id)): Path<(String, String)>,
    Json(b): Json<Value>,
) -> ApiResult<Response> {
    let app_id = parse_id("application_id", &application_id)?;
    let visible = match b.get("connection_visible") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(v)) => Some(*v),
        Some(Value::String(s)) if matches!(s.as_str(), "true" | "True" | "1") => Some(true),
        Some(Value::String(s)) if matches!(s.as_str(), "false" | "False" | "0") => Some(false),
        Some(_) => return Err(ApiError::field("connection_visible", "BOOLEAN_TYPE_CONVERT", "Must be either true or false.")),
    };
    let found: Option<i64> = sqlx::query_scalar(
        "UPDATE app_identities SET connection_visible = coalesce($4, connection_visible), updated_at = now()
         WHERE application_id = $1 AND user_id = $2 AND external_user_id = $3 RETURNING application_id",
    )
    .bind(app_id)
    .bind(me.id)
    .bind(&external_user_id)
    .bind(visible)
    .fetch_optional(&state.db)
    .await?;
    if found.is_none() {
        return Err(unknown_application());
    }
    Ok(no_content())
}

// ---- profile game widgets ------------------------------------------------------------------

const WIDGET_TYPES: &[(&str, usize)] = &[("favorite_games", 1), ("played_games", 20), ("current_games", 5), ("want_to_play_games", 20), ("application", 0)];
const SKILL_TAGS: &[&str] = &["noob", "learning_the_ropes", "casual", "getting_good", "intermediate", "expert", "better_than_you"];
const OTHER_TAGS: &[&str] = &[
    "obsessed", "love_it", "kind_of_love_it", "kind_of_hate_it", "rage_quitting", "like_it", "frustrated", "too_easy",
    "looking_for_group", "open_to_play", "looking_for_tips", "open_to_teach", "looking_to_discuss",
];

fn snowflake_str(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => s.parse::<i64>().ok().filter(|n| *n >= 0).map(|n| n.to_string()),
        Value::Number(n) => n.as_i64().filter(|n| *n >= 0).map(|n| n.to_string()),
        _ => None,
    }
}

/// Validates one widget's data and returns it in canonical form.
fn check_widget_data(i: usize, d: &Value, max_comment: usize) -> ApiResult<Value> {
    let p = format!("widgets.{i}.data");
    let kind = d["type"].as_str().unwrap_or("");
    let max = WIDGET_TYPES
        .iter()
        .find(|(t, _)| *t == kind)
        .map(|(_, m)| *m)
        .ok_or_else(|| ApiError::field(&format!("{p}.type"), "BASE_TYPE_CHOICES", "Value must be one of the widget types."))?;
    if kind == "application" {
        let app = snowflake_str(&d["application_id"]).ok_or_else(|| ApiError::field(&format!("{p}.application_id"), "BASE_TYPE_REQUIRED", "This field is required"))?;
        return Ok(json!({"type": kind, "application_id": app}));
    }
    let games = match &d["games"] {
        Value::Null => vec![],
        Value::Array(a) => a.clone(),
        _ => return Err(ApiError::field(&format!("{p}.games"), "LIST_TYPE_CONVERT", "Only iterables may be used in a ListType")),
    };
    if games.len() > max {
        return Err(ApiError::field(&format!("{p}.games"), "BASE_TYPE_MAX_LENGTH", format!("Must be {max} or fewer in length.")));
    }
    let mut out = vec![];
    let mut seen = std::collections::HashSet::new();
    for (j, g) in games.iter().enumerate() {
        let gp = format!("{p}.games.{j}");
        let id = snowflake_str(&g["game_id"]).ok_or_else(|| ApiError::field(&format!("{gp}.game_id"), "BASE_TYPE_REQUIRED", "This field is required"))?;
        if !seen.insert(id.clone()) {
            return Err(ApiError::field(&format!("{gp}.game_id"), "BASE_TYPE_INVALID", "Duplicate game."));
        }
        let mut go = json!({"game_id": id});
        match &g["comment"] {
            Value::Null => {}
            Value::String(s) if s.chars().count() <= max_comment => go["comment"] = json!(s),
            _ => return Err(ApiError::field(&format!("{gp}.comment"), "BASE_TYPE_MAX_LENGTH", format!("Must be {max_comment} or fewer in length."))),
        }
        if let Some(tags) = g["tags"].as_array() {
            let mut skill = 0;
            let mut ts = vec![];
            for t in tags {
                let t = t.as_str().unwrap_or("");
                if SKILL_TAGS.contains(&t) {
                    skill += 1;
                } else if !OTHER_TAGS.contains(&t) {
                    return Err(ApiError::field(&format!("{gp}.tags"), "BASE_TYPE_CHOICES", "Value must be one of the game widget tags."));
                }
                if !ts.contains(&t) {
                    ts.push(t);
                }
            }
            if skill > 1 {
                return Err(ApiError::field(&format!("{gp}.tags"), "BASE_TYPE_INVALID", "Only one skill tag is allowed."));
            }
            go["tags"] = json!(ts);
        }
        out.push(go);
    }
    Ok(json!({"type": kind, "games": out}))
}

async fn put_widgets(AxState(state): AxState<State>, Auth(me): Auth, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let list = b["widgets"].as_array().ok_or_else(|| ApiError::field("widgets", "BASE_TYPE_REQUIRED", "This field is required"))?;
    let old: Vec<Value> = sqlx::query_scalar::<_, Value>("SELECT widgets FROM user_profile_widgets WHERE user_id = $1")
        .bind(me.id)
        .fetch_optional(&state.db)
        .await?
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default();
    let now = ts(&Utc::now());
    let mut out: Vec<Value> = vec![];
    for (i, w) in list.iter().enumerate() {
        let data = check_widget_data(i, &w["data"], state.cfg.app_widgets.max_game_comment_length)?;
        let kind = data["type"].clone();
        if kind != "application" && out.iter().any(|o| o["data"]["type"] == kind) {
            return Err(ApiError::field(&format!("widgets.{i}.data.type"), "BASE_TYPE_INVALID", "Only one widget of each type is allowed."));
        }
        // Keep a widget's id (and its timestamp, if unchanged) when the client sends it back.
        let prev = snowflake_str(&w["id"]).and_then(|id| old.iter().find(|o| o["id"] == json!(id)).cloned());
        let (id, updated_at) = match prev {
            Some(p) if p["data"] == data => (p["id"].clone(), p["updated_at"].clone()),
            Some(p) => (p["id"].clone(), json!(now)),
            None => (json!(state.next_id().to_string()), json!(now)),
        };
        out.push(json!({"id": id, "updated_at": updated_at, "data": data}));
    }
    let max = state.cfg.app_widgets.max_profile_widgets;
    if out.len() > max {
        return Err(ApiError::field("widgets", "BASE_TYPE_MAX_LENGTH", format!("Must be {max} or fewer in length.")));
    }
    sqlx::query("INSERT INTO user_profile_widgets (user_id, widgets) VALUES ($1, $2) ON CONFLICT (user_id) DO UPDATE SET widgets = $2")
        .bind(me.id)
        .bind(json!(out))
        .execute(&state.db)
        .await?;
    Ok(Json(json!(out)))
}

/// The game widgets on a user's profile, for the user profile's `widgets`.
pub async fn profile_widgets(state: &State, user_id: i64) -> ApiResult<Value> {
    let w: Option<Value> = sqlx::query_scalar("SELECT widgets FROM user_profile_widgets WHERE user_id = $1").bind(user_id).fetch_optional(&state.db).await?;
    Ok(w.filter(Value::is_array).unwrap_or_else(|| json!([])))
}

async fn suggested_games(AxState(state): AxState<State>, Auth(me): Auth) -> ApiResult<Json<Value>> {
    // Games the user has an identity with that aren't already on a widget.
    let apps: Vec<i64> = sqlx::query_scalar("SELECT DISTINCT application_id FROM app_identities WHERE user_id = $1 ORDER BY application_id LIMIT 20")
        .bind(me.id)
        .fetch_all(&state.db)
        .await?;
    let widgets: Value = sqlx::query_scalar("SELECT widgets FROM user_profile_widgets WHERE user_id = $1").bind(me.id).fetch_optional(&state.db).await?.unwrap_or(json!([]));
    let on_profile = widgets.to_string();
    let suggested: Vec<String> = apps.iter().map(i64::to_string).filter(|id| !on_profile.contains(&format!("\"{id}\""))).collect();
    Ok(Json(json!({"suggested_games": suggested, "suggested_wishlist_games": []})))
}

// ---- guild widget image --------------------------------------------------------------------

#[derive(Deserialize)]
struct PngQuery {
    style: Option<String>,
}

fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let mut crc = flate2::Crc::new();
    crc.update(kind);
    crc.update(data);
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    out.extend_from_slice(&crc.sum().to_be_bytes());
}

/// An RGB PNG of `w`x`h` filled by `px(x, y)`.
fn png(w: u32, h: u32, px: impl Fn(u32, u32) -> [u8; 3]) -> Vec<u8> {
    use std::io::Write;
    let mut raw = Vec::with_capacity(((w * 3 + 1) * h) as usize);
    for y in 0..h {
        raw.push(0);
        for x in 0..w {
            raw.extend_from_slice(&px(x, y));
        }
    }
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    let _ = z.write_all(&raw);
    let idat = z.finish().unwrap_or_default();
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    png_chunk(&mut out, b"IHDR", &ihdr);
    png_chunk(&mut out, b"IDAT", &idat);
    png_chunk(&mut out, b"IEND", &[]);
    out
}

/// A plain banner in Discord's colours, sized like the style asked for.
fn banner(style: &str) -> Vec<u8> {
    const BLURPLE: [u8; 3] = [0x58, 0x65, 0xF2];
    const DARK: [u8; 3] = [0x2B, 0x2D, 0x31];
    const LIGHT: [u8; 3] = [0xFF, 0xFF, 0xFF];
    match style {
        "banner1" | "banner2" | "banner3" => png(320, 76, |x, y| if (style == "banner2" && y >= 56) || x < 76 { BLURPLE } else if y >= 52 && style != "banner2" { [0x40, 0x44, 0x4B] } else { DARK }),
        "banner4" => png(320, 120, |_, y| if y < 80 { BLURPLE } else { LIGHT }),
        _ => png(148, 20, |x, _| if x < 60 { BLURPLE } else { DARK }),
    }
}

async fn widget_png(AxState(state): AxState<State>, Path(guild_id): Path<String>, Query(q): Query<PngQuery>) -> ApiResult<Response> {
    let gid = parse_id("guild_id", &guild_id)?;
    crate::db::guild(&state.db, gid).await?.ok_or_else(ApiError::unknown_guild)?;
    let w = super::guild_pages::doc(&state, gid, "widget").await?;
    if !w.as_ref().and_then(|w| w["enabled"].as_bool()).unwrap_or(false) {
        return Err(ApiError::coded(StatusCode::FORBIDDEN, 50004, "Widget Disabled"));
    }
    let body = banner(q.style.as_deref().unwrap_or("shield"));
    Ok(([(header::CONTENT_TYPE, "image/png"), (header::CACHE_CONTROL, "public, max-age=300")], body).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banners_are_pngs() {
        for s in ["shield", "banner1", "banner2", "banner3", "banner4"] {
            let b = banner(s);
            assert_eq!(&b[..8], b"\x89PNG\r\n\x1a\n");
            assert_eq!(&b[12..16], b"IHDR");
        }
    }

    #[test]
    fn widget_tags() {
        let ok = json!({"type": "favorite_games", "games": [{"game_id": "1", "tags": ["expert", "open_to_teach"]}]});
        assert!(check_widget_data(0, &ok, 100).is_ok());
        let two_skills = json!({"type": "favorite_games", "games": [{"game_id": "1", "tags": ["expert", "noob"]}]});
        assert!(check_widget_data(0, &two_skills, 100).is_err());
        let too_many = json!({"type": "favorite_games", "games": [{"game_id": "1"}, {"game_id": "2"}]});
        assert!(check_widget_data(0, &too_many, 100).is_err());
    }
}
