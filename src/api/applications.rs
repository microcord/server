//! Developer applications, their bots, OAuth2 installs and application commands.
//!
//! Every application gets a bot user when it is made, like Discord does today. An app
//! is "installed" in a guild (its bot joins and/or its commands show up there) or for a
//! user (its global user-install commands follow them everywhere).

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};

use super::guilds::guild_access;
use super::{no_content, parse_id, Auth};
use crate::bus::Target;
use crate::error::{ApiError, ApiResult, FormErrors};
use crate::models::UserRow;
use crate::permissions as perm;
use crate::state::State;

pub const INSTALL_GUILD: i16 = 0;
pub const INSTALL_USER: i16 = 1;

pub fn routes() -> Router<State> {
    let app = "/applications/{application_id}";
    Router::new()
        .route("/applications", get(list_mine).post(create))
        .route("/applications/public", get(public_many))
        .route("/applications/@me", get(get_me).patch(patch_me))
        .route("/oauth2/applications/@me", get(get_me))
        .route(app, get(get_one).patch(patch_one))
        .route(&format!("{app}/delete"), post(delete_app))
        .route(&format!("{app}/transfer"), post(transfer))
        .route(&format!("{app}/public"), get(public_one))
        .route(&format!("{app}/rpc"), get(public_one))
        .route(&format!("{app}/bot"), post(create_bot).patch(patch_bot))
        .route(&format!("{app}/bot/reset"), post(reset_bot))
        .route(&format!("{app}/reset"), post(reset_secret))
        .route(&format!("{app}/can-delete"), get(can_delete))
        .route(&format!("{app}/commands"), get(list_global).post(create_global).put(overwrite_global))
        .route(&format!("{app}/commands/{{command_id}}"), get(get_global).patch(patch_global).delete(delete_global))
        .route(&format!("{app}/guilds/{{guild_id}}/commands"), get(list_guild).post(create_guild_cmd).put(overwrite_guild))
        .route(&format!("{app}/guilds/{{guild_id}}/commands/permissions"), get(list_permissions))
        .route(&format!("{app}/guilds/{{guild_id}}/commands/{{command_id}}"), get(get_guild_cmd).patch(patch_guild_cmd).delete(delete_guild_cmd))
        .route(&format!("{app}/guilds/{{guild_id}}/commands/{{command_id}}/permissions"), get(get_permissions).put(put_permissions))
        .route(&format!("{app}/application-command-index"), get(app_index))
        .route("/guilds/{guild_id}/application-command-index", get(guild_index))
        .route("/guilds/{guild_id}/application-commands/{application_id}", get(guild_app_commands))
        .route("/channels/{channel_id}/application-command-index", get(channel_index))
        .route("/users/@me/application-command-index", get(user_index))
        .route("/guilds/{guild_id}/applications", get(guild_applications))
        .route("/guilds/{guild_id}/integrations", get(guild_integrations))
        .route("/guilds/{guild_id}/integrations/{integration_id}", axum::routing::delete(delete_integration))
        .route("/oauth2/authorize", get(authorize_preview).post(authorize))
        .route("/oauth2/tokens", get(list_authorizations))
        .route("/oauth2/tokens/{token_id}", get(get_authorization).delete(revoke_authorization))
}

// ---- rows ---------------------------------------------------------------------------

#[derive(sqlx::FromRow, Clone)]
pub struct AppRow {
    pub id: i64,
    pub owner_id: i64,
    pub name: String,
    pub description: String,
    pub icon: Option<String>,
    pub bot_user_id: Option<i64>,
    pub bot_public: bool,
    pub bot_require_code_grant: bool,
    pub flags: i64,
    pub interactions_endpoint_url: Option<String>,
    pub verify_key: String,
    pub signing_key: Vec<u8>,
    pub secret: String,
    pub settings: sqlx::types::Json<Value>,
    pub created_at: DateTime<Utc>,
    pub team_id: Option<i64>,
}

pub(crate) const APP_COLUMNS: &str = "id, owner_id, name, description, icon, bot_user_id, bot_public, bot_require_code_grant, flags, interactions_endpoint_url, verify_key, signing_key, secret, settings, created_at, team_id";

impl AppRow {
    fn setting(&self, k: &str) -> Value {
        self.settings.0.get(k).cloned().unwrap_or(Value::Null)
    }

    /// Installation contexts the app offers (keys of integration_types_config).
    pub fn integration_types(&self) -> Vec<i64> {
        match self.settings.0.get("integration_types_config").and_then(|c| c.as_object()) {
            Some(m) if !m.is_empty() => m.keys().filter_map(|k| k.parse().ok()).collect(),
            _ => vec![0],
        }
    }

    /// The partial application object (invites, interactions, index).
    pub fn partial_json(&self, bot: Option<&UserRow>) -> Value {
        let mut v = json!({
            "id": self.id.to_string(),
            "name": self.name,
            "description": self.description,
            "icon": self.icon,
            "cover_image": self.setting("cover_image"),
            "type": self.setting("type"),
            "flags": self.flags,
            "summary": "",
            "verify_key": self.verify_key,
            "hook": true,
            "bot_public": self.bot_public,
            "bot_require_code_grant": self.bot_require_code_grant,
            "integration_public": self.bot_public,
            "integration_require_code_grant": self.bot_require_code_grant,
            "terms_of_service_url": self.setting("terms_of_service_url"),
            "privacy_policy_url": self.setting("privacy_policy_url"),
            "tags": self.settings.0.get("tags").cloned().unwrap_or_else(|| json!([])),
            "install_params": self.setting("install_params"),
            "custom_install_url": self.setting("custom_install_url"),
            "integration_types_config": self.settings.0.get("integration_types_config").cloned().unwrap_or_else(|| json!({"0": {}})),
            "is_verified": false,
            "is_monetized": false,
            "is_discoverable": false,
            "storefront_available": false,
        });
        if let Some(b) = bot {
            v["bot"] = b.public_json();
        }
        v
    }

    /// The full object its owner (or its bot) sees.
    pub fn full_json(&self, owner: Option<&UserRow>, bot: Option<&UserRow>) -> Value {
        let mut v = self.partial_json(bot);
        let o = v.as_object_mut().unwrap();
        o.insert("owner".into(), owner.map(|u| u.public_json()).unwrap_or_else(|| crate::models::deleted_user_json(self.owner_id)));
        o.insert("team".into(), Value::Null);
        o.insert("flags_new".into(), json!(self.flags.to_string()));
        o.insert("redirect_uris".into(), self.settings.0.get("redirect_uris").cloned().unwrap_or_else(|| json!([])));
        o.insert("rpc_origins".into(), self.settings.0.get("rpc_origins").cloned().unwrap_or_else(|| json!([])));
        o.insert("interactions_endpoint_url".into(), json!(self.interactions_endpoint_url));
        o.insert("interactions_version".into(), json!(1));
        o.insert("interactions_event_types".into(), json!([]));
        o.insert("role_connections_verification_url".into(), self.setting("role_connections_verification_url"));
        o.insert("explicit_content_filter".into(), json!(0));
        o.insert("internal_guild_restriction".into(), json!(1));
        o.insert("verification_state".into(), json!(1));
        o.insert("store_application_state".into(), json!(1));
        o.insert("rpc_application_state".into(), json!(0));
        o.insert("creator_monetization_state".into(), json!(1));
        o.insert("discoverability_state".into(), json!(1));
        o.insert("discovery_eligibility_flags".into(), json!(0));
        o.insert("monetization_state".into(), json!(1));
        o.insert("approved_consoles".into(), json!([]));
        o.insert("pricing_localization_strategy".into(), json!("NONE"));
        o.insert("approximate_guild_count".into(), json!(self.settings.0.get("guild_count").cloned().unwrap_or(json!(0))));
        o.insert("approximate_user_install_count".into(), json!(0));
        o.insert("approximate_user_authorization_count".into(), json!(0));
        o.insert("bot_disabled".into(), json!(false));
        o.insert("bot_quarantined".into(), json!(false));
        v
    }

    /// The command index's application entry.
    fn index_json(&self, bot: Option<&UserRow>) -> Value {
        let mut v = json!({
            "id": self.id.to_string(),
            "name": self.name,
            "description": self.description,
            "icon": self.icon,
            "flags": self.flags.to_string(),
            "bot_id": self.bot_user_id.map(|b| b.to_string()),
        });
        if let Some(b) = bot {
            v["bot"] = b.public_json();
        }
        v
    }
}

pub fn unknown_application() -> ApiError {
    ApiError::coded(StatusCode::NOT_FOUND, 10002, "Unknown Application")
}

fn unknown_command() -> ApiError {
    ApiError::coded(StatusCode::NOT_FOUND, 10063, "Unknown application command")
}

pub async fn app(state: &State, id: i64) -> ApiResult<Option<AppRow>> {
    Ok(sqlx::query_as::<_, AppRow>(&format!("SELECT {APP_COLUMNS} FROM applications WHERE id = $1")).bind(id).fetch_optional(&state.db).await?)
}

pub async fn app_by_bot(state: &State, bot_id: i64) -> ApiResult<Option<AppRow>> {
    Ok(sqlx::query_as::<_, AppRow>(&format!("SELECT {APP_COLUMNS} FROM applications WHERE bot_user_id = $1")).bind(bot_id).fetch_optional(&state.db).await?)
}

async fn bot_of(state: &State, a: &AppRow) -> ApiResult<Option<UserRow>> {
    Ok(match a.bot_user_id {
        Some(b) => crate::db::user(&state.db, b).await?,
        None => None,
    })
}

/// The application, if `me` owns it or is its bot.
pub(crate) async fn managed_app(state: &State, me: &UserRow, application_id: &str) -> ApiResult<AppRow> {
    let a = if application_id == "@me" {
        app_by_bot(state, me.id).await?
    } else {
        app(state, parse_id("application_id", application_id)?).await?
    }
    .ok_or_else(unknown_application)?;
    if a.owner_id != me.id && a.bot_user_id != Some(me.id) {
        match super::teams::role_in_team_of(state, a.team_id, me.id).await? {
            None => return Err(unknown_application()),
            Some(r) if r < super::teams::Role::Developer => return Err(ApiError::missing_access()),
            Some(_) => {}
        }
    }
    Ok(a)
}

/// Like [`managed_app`], also letting read-only team members look.
pub(crate) async fn viewable_app(state: &State, me: &UserRow, application_id: &str) -> ApiResult<AppRow> {
    let a = if application_id == "@me" {
        app_by_bot(state, me.id).await?
    } else {
        app(state, parse_id("application_id", application_id)?).await?
    }
    .ok_or_else(unknown_application)?;
    if a.owner_id != me.id && a.bot_user_id != Some(me.id) && super::teams::role_in_team_of(state, a.team_id, me.id).await?.is_none() {
        return Err(unknown_application());
    }
    Ok(a)
}

/// Whether `me` may change the app: its owner, its bot, or a team developer or better.
pub(crate) async fn can_edit(state: &State, me: &UserRow, a: &AppRow) -> ApiResult<bool> {
    if a.owner_id == me.id || a.bot_user_id == Some(me.id) {
        return Ok(true);
    }
    Ok(super::teams::role_in_team_of(state, a.team_id, me.id).await?.is_some_and(|r| r >= super::teams::Role::Developer))
}

/// The application, if `me` may change it.
pub(crate) async fn editable_app(state: &State, me: &UserRow, application_id: &str) -> ApiResult<AppRow> {
    let a = managed_app(state, me, application_id).await?;
    if !can_edit(state, me, &a).await? {
        return Err(ApiError::missing_access());
    }
    Ok(a)
}

/// Apps a team owns, as full objects.
pub async fn team_apps_json(state: &State, team_id: i64) -> ApiResult<Vec<Value>> {
    let rows = sqlx::query_as::<_, AppRow>(&format!("SELECT {APP_COLUMNS} FROM applications WHERE team_id = $1 ORDER BY id")).bind(team_id).fetch_all(&state.db).await?;
    let mut out = vec![];
    for a in &rows {
        out.push(full_for(state, a).await?);
    }
    Ok(out)
}

// ---- applications -------------------------------------------------------------------

fn new_secret() -> String {
    use rand::Rng;
    let mut b = [0u8; 24];
    rand::thread_rng().fill(&mut b[..]);
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// Makes the application's bot user and returns it.
async fn make_bot(state: &State, app_id: i64, name: &str) -> ApiResult<i64> {
    use rand::Rng;
    let username: String = name.chars().filter(|c| !c.is_control()).take(32).collect();
    let username = if username.chars().count() < 2 { format!("{username}bot") } else { username };
    // Bots keep Discord's discriminators, so names may repeat.
    for _ in 0..20 {
        let disc: i16 = rand::thread_rng().gen_range(1..=9999);
        let r = sqlx::query("INSERT INTO users (id, username, discriminator, bot, verified) VALUES ($1, $2, $3, true, true)")
            .bind(app_id)
            .bind(&username)
            .bind(disc)
            .execute(&state.db)
            .await;
        match r {
            Ok(_) => return Ok(app_id),
            Err(sqlx::Error::Database(e)) if e.is_unique_violation() => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(ApiError::field("name", "USERNAME_TOO_MANY_USERS", "This name is used by too many users"))
}

fn bot_token(state: &State, bot_id: i64) -> String {
    crate::auth::create_token(&state.cfg.security.token_secret, bot_id, Utc::now().timestamp_millis())
}

async fn rotate_bot_token(state: &State, bot_id: i64) -> ApiResult<String> {
    let n = Utc::now();
    let cutoff = crate::auth::cutoff(n);
    sqlx::query("UPDATE users SET tokens_valid_after = $2 WHERE id = $1").bind(bot_id).bind(cutoff).execute(&state.db).await?;
    Ok(bot_token(state, bot_id))
}

#[derive(Deserialize)]
struct CreateApp {
    name: String,
    #[serde(default)]
    description: Option<String>,
}

fn check_name(name: &str) -> ApiResult<()> {
    let n = name.trim().chars().count();
    if !(2..=32).contains(&n) {
        return Err(ApiError::field("name", "BASE_TYPE_BAD_LENGTH", "Must be between 2 and 32 in length."));
    }
    Ok(())
}

async fn create(AxState(state): AxState<State>, Auth(me): Auth, Json(b): Json<CreateApp>) -> ApiResult<(StatusCode, Json<Value>)> {
    if !state.cfg.applications.enabled || me.bot {
        return Err(ApiError::missing_access());
    }
    check_name(&b.name)?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM applications WHERE owner_id = $1").bind(me.id).fetch_one(&state.db).await?;
    if count >= state.cfg.applications.max_per_user {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 30023, format!("Maximum number of applications reached ({})", state.cfg.applications.max_per_user)));
    }
    let id = state.next_id();
    let key = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
    let verify_key: String = key.verifying_key().to_bytes().iter().map(|b| format!("{b:02x}")).collect();
    make_bot(&state, id, b.name.trim()).await?;
    let a = sqlx::query_as::<_, AppRow>(&format!(
        "INSERT INTO applications (id, owner_id, name, description, bot_user_id, verify_key, signing_key, secret) VALUES ($1,$2,$3,$4,$1,$5,$6,$7) RETURNING {APP_COLUMNS}"
    ))
    .bind(id)
    .bind(me.id)
    .bind(b.name.trim())
    .bind(b.description.unwrap_or_default())
    .bind(&verify_key)
    .bind(key.to_bytes().to_vec())
    .bind(new_secret())
    .fetch_one(&state.db)
    .await?;
    let bot = bot_of(&state, &a).await?;
    Ok((StatusCode::CREATED, Json(a.full_json(Some(&me), bot.as_ref()))))
}

#[derive(Deserialize)]
pub(crate) struct ListQuery {
    #[serde(default, deserialize_with = "crate::qbool::opt")]
    with_team_applications: Option<bool>,
}

/// The user's own apps and, when asked, those of teams they are an accepted member of.
pub(crate) async fn my_apps(state: &State, me: &UserRow, with_teams: bool) -> ApiResult<Vec<AppRow>> {
    Ok(sqlx::query_as::<_, AppRow>(&format!(
        "SELECT {APP_COLUMNS} FROM applications WHERE (owner_id = $1 AND team_id IS NULL)
         OR ($2 AND team_id IN (SELECT id FROM teams WHERE owner_user_id = $1 UNION SELECT team_id FROM team_members WHERE user_id = $1 AND membership_state = 2))
         ORDER BY id"
    ))
    .bind(me.id)
    .bind(with_teams)
    .fetch_all(&state.db)
    .await?)
}

async fn list_mine(AxState(state): AxState<State>, Auth(me): Auth, Query(q): Query<ListQuery>) -> ApiResult<Json<Value>> {
    let rows = my_apps(&state, &me, q.with_team_applications.unwrap_or(false)).await?;
    let mut out = vec![];
    for a in &rows {
        out.push(full_for(&state, a).await?);
    }
    Ok(Json(Value::Array(out)))
}

pub(crate) async fn full_for(state: &State, a: &AppRow) -> ApiResult<Value> {
    let owner = crate::db::user(&state.db, a.owner_id).await?;
    let bot = bot_of(state, a).await?;
    let mut v = a.full_json(owner.as_ref(), bot.as_ref());
    if let Some(t) = match a.team_id {
        Some(t) => super::teams::team(state, t).await?,
        None => None,
    } {
        v["team"] = super::teams::team_json(state, &t).await?;
        // Team-owned apps show a stand-in owner named after the team.
        v["owner"] = json!({"id": t.id.to_string(), "username": format!("team{}", t.id), "discriminator": "0000", "global_name": null, "avatar": t.icon, "flags": 1024, "public_flags": 1024});
    }
    Ok(v)
}

async fn get_one(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = viewable_app(&state, &me, &application_id).await?;
    Ok(Json(full_for(&state, &a).await?))
}

/// Bots get their own application; a user account gets a stand-in, so self-bot
/// libraries that ask for "their" application at login keep working.
async fn get_me(AxState(state): AxState<State>, Auth(me): Auth) -> ApiResult<Json<Value>> {
    if let Some(a) = app_by_bot(&state, me.id).await? {
        return Ok(Json(full_for(&state, &a).await?));
    }
    let user = me.public_json();
    Ok(Json(json!({
        "id": me.id.to_string(), "name": me.username, "icon": null, "description": "", "summary": "", "type": null,
        "bot_public": false, "bot_require_code_grant": false, "verify_key": "", "flags": 0, "owner": user, "bot": user,
        "team": null, "rpc_origins": [], "install_params": null, "approximate_guild_count": 0,
    })))
}

const SETTING_KEYS: &[&str] = &[
    "redirect_uris",
    "rpc_origins",
    "tags",
    "terms_of_service_url",
    "privacy_policy_url",
    "role_connections_verification_url",
    "custom_install_url",
    "install_params",
    "integration_types_config",
    "type",
    "cover_image",
];

async fn apply_patch(state: &State, a: &AppRow, b: &Value, is_bot: bool) -> ApiResult<AppRow> {
    let mut errs = FormErrors::default();
    let mut name = a.name.clone();
    if let Some(n) = b.get("name").and_then(|v| v.as_str()) {
        if is_bot {
            errs.add("name", "BASE_TYPE_INVALID", "Bots can't rename their application");
        } else if check_name(n).is_err() {
            errs.add("name", "BASE_TYPE_BAD_LENGTH", "Must be between 2 and 32 in length.");
        }
        name = n.trim().to_string();
    }
    let description = match b.get("description") {
        Some(Value::String(d)) if d.chars().count() > 400 => {
            errs.add("description", "BASE_TYPE_MAX_LENGTH", "Must be 400 or fewer in length.");
            a.description.clone()
        }
        Some(Value::String(d)) => d.clone(),
        Some(Value::Null) => String::new(),
        _ => a.description.clone(),
    };
    let icon = match b.get("icon") {
        Some(Value::Null) => None,
        Some(Value::String(s)) => crate::storage::store_image(state, "icon", &format!("app-icons/{}", a.id), Some(s)).await?,
        _ => a.icon.clone(),
    };
    let mut settings = a.settings.0.clone();
    for k in SETTING_KEYS {
        if let Some(v) = b.get(*k) {
            settings[*k] = v.clone();
        }
    }
    if let Some(t) = settings.get("tags").and_then(|t| t.as_array()) {
        if t.len() > 5 || t.iter().any(|x| x.as_str().is_none_or(|s| s.chars().count() > 20)) {
            errs.add("tags", "BASE_TYPE_MAX_LENGTH", "At most 5 tags of 20 characters.");
        }
    }
    let bot_public = b.get("bot_public").or_else(|| b.get("integration_public")).and_then(|v| v.as_bool()).unwrap_or(a.bot_public);
    let grant = b.get("bot_require_code_grant").or_else(|| b.get("integration_require_code_grant")).and_then(|v| v.as_bool()).unwrap_or(a.bot_require_code_grant);
    // Only the gateway-intent flags may be toggled.
    const INTENT_FLAGS: i64 = (1 << 13) | (1 << 15) | (1 << 19) | (1 << 12) | (1 << 14) | (1 << 18);
    let flags = match b.get("flags").and_then(|v| v.as_i64()) {
        Some(f) => (a.flags & !INTENT_FLAGS) | (f & INTENT_FLAGS),
        None => a.flags,
    };
    let mut endpoint = a.interactions_endpoint_url.clone();
    if let Some(e) = b.get("interactions_endpoint_url") {
        endpoint = e.as_str().filter(|s| !s.is_empty()).map(str::to_string);
        if let Some(url) = &endpoint {
            if endpoint != a.interactions_endpoint_url {
                if let Err(msg) = super::interactions::verify_endpoint(state, a, url).await {
                    errs.add("interactions_endpoint_url", "APPLICATION_INTERACTIONS_ENDPOINT_URL_INVALID", msg);
                }
            }
        }
    }
    errs.into_result()?;
    Ok(sqlx::query_as::<_, AppRow>(&format!(
        "UPDATE applications SET name = $2, description = $3, icon = $4, settings = $5, bot_public = $6, bot_require_code_grant = $7, flags = $8, interactions_endpoint_url = $9
         WHERE id = $1 RETURNING {APP_COLUMNS}"
    ))
    .bind(a.id)
    .bind(name)
    .bind(description)
    .bind(icon)
    .bind(sqlx::types::Json(settings))
    .bind(bot_public)
    .bind(grant)
    .bind(flags)
    .bind(endpoint)
    .fetch_one(&state.db)
    .await?)
}

async fn patch_one(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let a = managed_app(&state, &me, &application_id).await?;
    let a = apply_patch(&state, &a, &b, me.bot).await?;
    Ok(Json(full_for(&state, &a).await?))
}

async fn patch_me(AxState(state): AxState<State>, Auth(me): Auth, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let a = app_by_bot(&state, me.id).await?.ok_or_else(unknown_application)?;
    let a = apply_patch(&state, &a, &b, true).await?;
    Ok(Json(full_for(&state, &a).await?))
}

async fn owned(state: &State, me: &UserRow, application_id: &str) -> ApiResult<AppRow> {
    let a = managed_app(state, me, application_id).await?;
    if a.bot_user_id == Some(me.id) || !can_edit(state, me, &a).await? {
        return Err(ApiError::missing_access());
    }
    Ok(a)
}

/// Destructive actions (delete, transfer): the app's owner, or the owning team's owner.
async fn owned_strict(state: &State, me: &UserRow, application_id: &str) -> ApiResult<AppRow> {
    let a = managed_app(state, me, application_id).await?;
    if a.owner_id != me.id || a.bot_user_id == Some(me.id) {
        return Err(ApiError::missing_access());
    }
    Ok(a)
}

#[derive(Deserialize)]
struct TransferBody {
    team_id: String,
}

async fn transfer(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>, headers: axum::http::HeaderMap, Json(b): Json<TransferBody>) -> ApiResult<Json<Value>> {
    let a = owned_strict(&state, &me, &application_id).await?;
    super::mfa::require_mfa(&state, &me, &headers).await?;
    if a.team_id.is_some() {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50001, "Team-owned applications can't be transferred"));
    }
    let t = super::teams::team(&state, parse_id("team_id", &b.team_id)?).await?.ok_or_else(|| ApiError::coded(StatusCode::NOT_FOUND, 10030, "Unknown Team"))?;
    if super::teams::role_of(&state, &t, me.id).await?.is_none_or(|r| r < super::teams::Role::Admin) {
        return Err(ApiError::missing_access());
    }
    let a = sqlx::query_as::<_, AppRow>(&format!("UPDATE applications SET team_id = $2, owner_id = $3 WHERE id = $1 RETURNING {APP_COLUMNS}"))
        .bind(a.id)
        .bind(t.id)
        .bind(t.owner_user_id)
        .fetch_one(&state.db)
        .await?;
    Ok(Json(full_for(&state, &a).await?))
}

async fn delete_app(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>, headers: axum::http::HeaderMap) -> ApiResult<Response> {
    let a = owned_strict(&state, &me, &application_id).await?;
    super::mfa::require_mfa(&state, &me, &headers).await?;
    if let Some(bot) = bot_of(&state, &a).await? {
        let guilds: Vec<i64> = sqlx::query_scalar("SELECT guild_id FROM members WHERE user_id = $1").bind(bot.id).fetch_all(&state.db).await?;
        for g in guilds {
            let _ = super::guilds::remove_member(&state, g, &bot).await;
        }
        sqlx::query("UPDATE users SET deleted = true, tokens_valid_after = now() + interval '1 second' WHERE id = $1").bind(bot.id).execute(&state.db).await?;
        state.dispatch(Target::User(bot.id), "__LOGOUT", json!({}));
    }
    sqlx::query("DELETE FROM applications WHERE id = $1").bind(a.id).execute(&state.db).await?;
    Ok(no_content())
}

async fn can_delete(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>) -> ApiResult<Json<Value>> {
    owned(&state, &me, &application_id).await?;
    Ok(Json(json!({"can_delete": true, "reasons": []})))
}

async fn create_bot(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>, headers: axum::http::HeaderMap) -> ApiResult<Json<Value>> {
    let a = owned(&state, &me, &application_id).await?;
    let bot_id = match a.bot_user_id {
        // An existing bot gets a new token: that's a reset, with reset's check.
        Some(b) => {
            super::mfa::require_mfa(&state, &me, &headers).await?;
            state.dispatch(Target::User(b), "__LOGOUT", json!({}));
            b
        }
        None => {
            let b = make_bot(&state, a.id, &a.name).await?;
            sqlx::query("UPDATE applications SET bot_user_id = $2 WHERE id = $1").bind(a.id).bind(b).execute(&state.db).await?;
            b
        }
    };
    Ok(Json(json!({"token": rotate_bot_token(&state, bot_id).await?})))
}

async fn reset_bot(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>, headers: axum::http::HeaderMap) -> ApiResult<Json<Value>> {
    let a = owned(&state, &me, &application_id).await?;
    super::mfa::require_mfa(&state, &me, &headers).await?;
    let bot = a.bot_user_id.ok_or_else(unknown_application)?;
    let token = rotate_bot_token(&state, bot).await?;
    // Sessions on the old token go away.
    state.dispatch(Target::User(bot), "__LOGOUT", json!({}));
    Ok(Json(json!({"token": token})))
}

async fn reset_secret(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>, headers: axum::http::HeaderMap) -> ApiResult<Json<Value>> {
    let a = owned(&state, &me, &application_id).await?;
    super::mfa::require_mfa(&state, &me, &headers).await?;
    let s = new_secret();
    sqlx::query("UPDATE applications SET secret = $2 WHERE id = $1").bind(a.id).bind(&s).execute(&state.db).await?;
    Ok(Json(json!({"secret": s})))
}

#[derive(Deserialize)]
struct PatchBot {
    username: Option<String>,
    #[serde(default, with = "super::users::double_option")]
    avatar: Option<Option<String>>,
    #[serde(default, with = "super::users::double_option")]
    banner: Option<Option<String>>,
}

async fn patch_bot(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>, Json(b): Json<PatchBot>) -> ApiResult<Json<Value>> {
    let a = owned(&state, &me, &application_id).await?;
    let bot = bot_of(&state, &a).await?.ok_or_else(unknown_application)?;
    if let Some(u) = &b.username {
        let n = u.trim().chars().count();
        if !(2..=32).contains(&n) {
            return Err(ApiError::field("username", "BASE_TYPE_BAD_LENGTH", "Must be between 2 and 32 in length."));
        }
        sqlx::query("UPDATE users SET username = $2 WHERE id = $1").bind(bot.id).bind(u.trim()).execute(&state.db).await.map_err(|e| match e {
            sqlx::Error::Database(d) if d.is_unique_violation() => ApiError::field("username", "USERNAME_ALREADY_TAKEN", "Username is unavailable. Try adding numbers, letters, underscores _ , or periods."),
            e => e.into(),
        })?;
    }
    for (field, val) in [("avatar", &b.avatar), ("banner", &b.banner)] {
        if let Some(v) = val {
            let hash = crate::storage::store_image(&state, field, &format!("{field}s/{}", bot.id), v.as_deref()).await?;
            sqlx::query(&format!("UPDATE users SET {field} = $2 WHERE id = $1")).bind(bot.id).bind(hash).execute(&state.db).await?;
        }
    }
    let bot = crate::db::user(&state.db, bot.id).await?.ok_or_else(ApiError::unknown_user)?;
    state.dispatch(Target::User(bot.id), "USER_UPDATE", bot.private_json(0));
    Ok(Json(bot.public_json()))
}

async fn public_one(AxState(state): AxState<State>, Auth(_me): Auth, Path(application_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = app(&state, parse_id("application_id", &application_id)?).await?.ok_or_else(unknown_application)?;
    let bot = bot_of(&state, &a).await?;
    Ok(Json(a.partial_json(bot.as_ref())))
}

async fn public_many(AxState(state): AxState<State>, Auth(_me): Auth, axum::extract::RawQuery(raw): axum::extract::RawQuery) -> ApiResult<Json<Value>> {
    // application_ids may repeat or be comma-separated.
    let mut ids = vec![];
    for pair in raw.unwrap_or_default().split('&') {
        if let Some(v) = pair.strip_prefix("application_ids=") {
            ids.extend(v.split("%2C").flat_map(|x| x.split(',')).filter_map(|x| x.parse::<i64>().ok()));
        }
    }
    ids.truncate(100);
    let rows = sqlx::query_as::<_, AppRow>(&format!("SELECT {APP_COLUMNS} FROM applications WHERE id = ANY($1)")).bind(&ids).fetch_all(&state.db).await?;
    let bots: Vec<i64> = rows.iter().filter_map(|a| a.bot_user_id).collect();
    let users = crate::db::users(&state.db, &bots).await?;
    Ok(Json(Value::Array(rows.iter().map(|a| a.partial_json(a.bot_user_id.and_then(|b| users.get(&b)))).collect())))
}

async fn guild_applications(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    let rows = installed_in_guild(&state, g.id).await?;
    let bots: Vec<i64> = rows.iter().filter_map(|a| a.bot_user_id).collect();
    let users = crate::db::users(&state.db, &bots).await?;
    Ok(Json(Value::Array(rows.iter().map(|a| a.partial_json(a.bot_user_id.and_then(|b| users.get(&b)))).collect())))
}

/// Installed apps, shown as integrations in Server Settings.
async fn guild_integrations(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    if !ctx.has(perm::MANAGE_GUILD) {
        return Err(ApiError::missing_permissions());
    }
    let rows: Vec<(i64, i64, Vec<String>)> =
        sqlx::query_as("SELECT application_id, installer_id, scopes FROM application_installs WHERE kind = 0 AND target_id = $1 ORDER BY created_at").bind(g.id).fetch_all(&state.db).await?;
    let mut out = vec![];
    for (aid, installer, scopes) in rows {
        let Some(a) = app(&state, aid).await? else { continue };
        out.push(integration_json(&state, &a, installer, &scopes).await?);
    }
    Ok(Json(Value::Array(out)))
}

/// An installed app as an integration object.
pub(crate) async fn integration_json(state: &State, a: &AppRow, installer: i64, scopes: &[String]) -> ApiResult<Value> {
    let bot = bot_of(state, a).await?;
    let user = crate::db::user(&state.db, installer).await?;
    Ok(json!({
        "id": a.id.to_string(), "name": a.name, "type": "discord", "enabled": true,
        "account": {"id": a.bot_user_id.unwrap_or(a.id).to_string(), "name": a.name},
        "application": a.partial_json(bot.as_ref()),
        "scopes": scopes,
        "user": user.map(|u| u.public_json()),
    }))
}

fn integration_deleted(state: &State, gid: i64, app_id: i64) {
    state.dispatch_guild(gid, "INTEGRATION_DELETE", json!({"id": app_id.to_string(), "guild_id": gid.to_string(), "application_id": app_id.to_string()}));
}

async fn delete_integration(AxState(state): AxState<State>, Auth(me): Auth, Path((guild_id, integration_id)): Path<(String, String)>) -> ApiResult<Response> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    if !ctx.has(perm::MANAGE_GUILD) {
        return Err(ApiError::missing_permissions());
    }
    let aid = parse_id("integration_id", &integration_id)?;
    if !is_installed(&state, aid, INSTALL_GUILD, g.id).await? {
        return Err(ApiError::coded(StatusCode::NOT_FOUND, 10005, "Unknown Integration"));
    }
    let a = app(&state, aid).await?.ok_or_else(unknown_application)?;
    match bot_of(&state, &a).await? {
        Some(bot) if crate::db::member(&state.db, g.id, bot.id).await?.is_some() => super::guilds::remove_member(&state, g.id, &bot).await?,
        _ => {
            sqlx::query("DELETE FROM application_installs WHERE application_id = $1 AND kind = 0 AND target_id = $2").bind(a.id).bind(g.id).execute(&state.db).await?;
            integration_deleted(&state, g.id, a.id);
            state.dispatch_guild(g.id, "GUILD_INTEGRATIONS_UPDATE", json!({"guild_id": g.id.to_string()}));
            index_changed(&state, Some(g.id));
        }
    }
    sqlx::query("DELETE FROM application_command_permissions WHERE guild_id = $1 AND application_id = $2").bind(g.id).bind(a.id).execute(&state.db).await?;
    sqlx::query("DELETE FROM application_commands WHERE guild_id = $1 AND application_id = $2").bind(g.id).bind(a.id).execute(&state.db).await?;
    super::audit::log(&state, g.id, me.id, 82, Some(a.id), None, json!([])).await;
    Ok(no_content())
}

pub async fn installed_in_guild(state: &State, gid: i64) -> ApiResult<Vec<AppRow>> {
    Ok(sqlx::query_as::<_, AppRow>(&format!(
        "SELECT {APP_COLUMNS} FROM applications WHERE id IN (SELECT application_id FROM application_installs WHERE kind = 0 AND target_id = $1) ORDER BY id"
    ))
    .bind(gid)
    .fetch_all(&state.db)
    .await?)
}

async fn installed_for_user(state: &State, uid: i64) -> ApiResult<Vec<AppRow>> {
    Ok(sqlx::query_as::<_, AppRow>(&format!(
        "SELECT {APP_COLUMNS} FROM applications WHERE id IN (SELECT application_id FROM application_installs WHERE kind = 1 AND target_id = $1) ORDER BY id"
    ))
    .bind(uid)
    .fetch_all(&state.db)
    .await?)
}

pub async fn is_installed(state: &State, app_id: i64, kind: i16, target: i64) -> ApiResult<bool> {
    Ok(sqlx::query_scalar::<_, i64>("SELECT 1::bigint FROM application_installs WHERE application_id = $1 AND kind = $2 AND target_id = $3")
        .bind(app_id)
        .bind(kind)
        .bind(target)
        .fetch_optional(&state.db)
        .await?
        .is_some())
}

/// Called when a bot leaves or is kicked: its app is no longer installed there.
pub async fn on_bot_removed(state: &State, gid: i64, bot_id: i64) -> ApiResult<()> {
    if let Some(a) = app_by_bot(state, bot_id).await? {
        sqlx::query("DELETE FROM application_installs WHERE application_id = $1 AND kind = 0 AND target_id = $2").bind(a.id).bind(gid).execute(&state.db).await?;
        let roles: Vec<i64> = sqlx::query_scalar("DELETE FROM roles WHERE guild_id = $1 AND managed AND tags->>'bot_id' = $2 RETURNING id")
            .bind(gid)
            .bind(bot_id.to_string())
            .fetch_all(&state.db)
            .await?;
        for r in roles {
            state.dispatch_guild(gid, "GUILD_ROLE_DELETE", json!({"guild_id": gid.to_string(), "role_id": r.to_string()}));
        }
        integration_deleted(state, gid, a.id);
        state.dispatch_guild(gid, "GUILD_INTEGRATIONS_UPDATE", json!({"guild_id": gid.to_string()}));
        index_changed(state, Some(gid));
    }
    Ok(())
}

// ---- OAuth2 installs ----------------------------------------------------------------

#[derive(Deserialize, Default)]
struct AuthorizeQuery {
    client_id: Option<String>,
    scope: Option<String>,
    permissions: Option<String>,
    redirect_uri: Option<String>,
    response_type: Option<String>,
    state: Option<String>,
    integration_type: Option<i16>,
    guild_id: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    /// OpenID Connect: echoed in the ID token so the app can tell its own sign-in from a replayed one.
    nonce: Option<String>,
}

fn scopes_of(a: &AppRow, q: &AuthorizeQuery, integration_type: i16) -> Vec<String> {
    match q.scope.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(s) => s.split([' ', '+']).filter(|x| !x.is_empty()).map(str::to_string).collect(),
        None => a.settings.0["integration_types_config"][integration_type.to_string()]["oauth2_install_params"]["scopes"]
            .as_array()
            .map(|v| v.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
            .unwrap_or_else(|| vec!["bot".into(), "applications.commands".into()]),
    }
}

async fn authorize_preview(AxState(state): AxState<State>, Auth(me): Auth, Query(q): Query<AuthorizeQuery>) -> ApiResult<Json<Value>> {
    let a = app(&state, parse_id("client_id", q.client_id.as_deref().unwrap_or(""))?).await?.ok_or_else(unknown_application)?;
    let it = q.integration_type.unwrap_or(INSTALL_GUILD);
    let scopes = scopes_of(&a, &q, it);
    let bot = bot_of(&state, &a).await?;
    let authorized = if it == INSTALL_USER { is_installed(&state, a.id, INSTALL_USER, me.id).await? } else { false };
    let mut v = json!({
        "application": a.partial_json(bot.as_ref()),
        "user": me.public_json(),
        "authorized": authorized,
        "integration_type": it,
        "scopes": scopes,
    });
    if q.response_type.is_some() {
        v["redirect_uri"] = json!(q.redirect_uri.clone().or_else(|| a.settings.0["redirect_uris"][0].as_str().map(str::to_string)));
    }
    if scopes.iter().any(|s| s == "bot") {
        v["bot"] = bot.as_ref().map(|b| b.public_json()).unwrap_or(Value::Null);
    }
    if it == INSTALL_GUILD && scopes.iter().any(|s| s == "bot" || s == "applications.commands") {
        let gids: Vec<i64> = sqlx::query_scalar("SELECT guild_id FROM members WHERE user_id = $1").bind(me.id).fetch_all(&state.db).await?;
        let mut guilds = vec![];
        for gid in gids {
            let Some(g) = crate::db::guild(&state.db, gid).await? else { continue };
            let Some(ctx) = crate::db::perm_context(&state.db, gid, me.id).await? else { continue };
            let p = ctx.base();
            if p & (perm::MANAGE_GUILD | perm::ADMINISTRATOR) == 0 {
                continue;
            }
            guilds.push(json!({"id": gid.to_string(), "name": g.name, "icon": g.icon, "mfa_level": g.mfa_level, "permissions": p.to_string()}));
        }
        v["guilds"] = Value::Array(guilds);
    }
    Ok(Json(v))
}

#[derive(Deserialize, Default)]
struct AuthorizeBody {
    #[serde(default)]
    authorize: bool,
    integration_type: Option<i16>,
    permissions: Option<Value>,
    guild_id: Option<String>,
}

fn redirect_to(base: Option<&str>, params: &[(&str, String)]) -> String {
    let mut u = url::Url::parse(base.unwrap_or("https://discord.com/oauth2/authorized")).unwrap_or_else(|_| url::Url::parse("https://discord.com/oauth2/authorized").unwrap());
    for (k, v) in params {
        u.query_pairs_mut().append_pair(k, v);
    }
    u.to_string()
}

async fn authorize(AxState(state): AxState<State>, Auth(me): Auth, Query(q): Query<AuthorizeQuery>, Json(b): Json<AuthorizeBody>) -> ApiResult<Json<Value>> {
    if me.bot {
        return Err(ApiError::missing_access());
    }
    let a = app(&state, parse_id("client_id", q.client_id.as_deref().unwrap_or(""))?).await?.ok_or_else(unknown_application)?;
    let it = b.integration_type.or(q.integration_type).unwrap_or(INSTALL_GUILD);
    let scopes = scopes_of(&a, &q, it);
    let redirect_uris: Vec<String> = a.settings.0["redirect_uris"].as_array().map(|v| v.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default();
    let redirect = match &q.redirect_uri {
        Some(r) if !redirect_uris.contains(r) => return Err(ApiError::field("redirect_uri", "BASE_TYPE_INVALID", "Invalid \"redirect_uri\" in request.")),
        Some(r) => Some(r.clone()),
        None if q.response_type.is_some() => redirect_uris.first().cloned(),
        None => None,
    };
    let mut extra = vec![];
    if let Some(s) = &q.state {
        extra.push(("state", s.clone()));
    }
    if !b.authorize {
        extra.push(("error", "access_denied".into()));
        extra.push(("error_description", "The resource owner or authorization server denied the request".into()));
        let url = redirect_to(redirect.as_deref(), &extra);
        return Ok(Json(json!({"location": url, "url": url})));
    }
    let wants_bot = scopes.iter().any(|s| s == "bot");
    let wants_commands = scopes.iter().any(|s| s == "applications.commands");
    if it == INSTALL_USER {
        if !a.integration_types().contains(&1) {
            return Err(ApiError::field("integration_type", "BASE_TYPE_INVALID", "This application does not support user installs."));
        }
        sqlx::query(
            "INSERT INTO application_installs (application_id, kind, target_id, installer_id, scopes) VALUES ($1, 1, $2, $2, $3)
             ON CONFLICT (application_id, kind, target_id) DO UPDATE SET scopes = $3",
        )
        .bind(a.id)
        .bind(me.id)
        .bind(&scopes)
        .execute(&state.db)
        .await?;
        state.dispatch(Target::User(me.id), "USER_APPLICATION_UPDATE", json!({"application_id": a.id.to_string()}));
    } else if wants_bot || wants_commands {
        let gid = parse_id("guild_id", b.guild_id.as_deref().or(q.guild_id.as_deref()).unwrap_or(""))?;
        let (g, ctx) = guild_access(&state, &gid.to_string(), me.id).await?;
        if !ctx.has(perm::MANAGE_GUILD) {
            return Err(ApiError::missing_permissions());
        }
        if !a.bot_public && a.owner_id != me.id {
            return Err(ApiError::coded(StatusCode::FORBIDDEN, 50001, "Bot is private"));
        }
        if wants_bot {
            let bot = bot_of(&state, &a).await?.ok_or_else(unknown_application)?;
            let p: u64 = match &b.permissions {
                Some(Value::String(s)) => s.parse().unwrap_or(0),
                Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
                _ => q.permissions.as_deref().and_then(|s| s.parse().ok()).unwrap_or(0),
            };
            if p & !ctx.base() != 0 {
                return Err(ApiError::missing_permissions());
            }
            if sqlx::query_scalar::<_, i64>("SELECT 1::bigint FROM bans WHERE guild_id = $1 AND user_id = $2").bind(g.id).bind(bot.id).fetch_optional(&state.db).await?.is_some() {
                return Err(ApiError::coded(StatusCode::FORBIDDEN, 40007, "The user is banned from this guild."));
            }
            let added = super::guilds::add_member(&state, g.id, &bot).await?;
            if added && p != 0 {
                let rid = state.next_id();
                let role = sqlx::query_as::<_, crate::models::RoleRow>(
                    "INSERT INTO roles (id, guild_id, name, permissions, managed, position, tags) VALUES ($1,$2,$3,$4,true,1,$5) RETURNING *",
                )
                .bind(rid)
                .bind(g.id)
                .bind(&bot.username)
                .bind(p as i64)
                .bind(sqlx::types::Json(json!({"bot_id": bot.id.to_string()})))
                .fetch_one(&state.db)
                .await?;
                sqlx::query("UPDATE roles SET position = position + 1 WHERE guild_id = $1 AND id <> $1 AND id <> $2").bind(g.id).bind(rid).execute(&state.db).await?;
                sqlx::query("UPDATE members SET roles = array_append(roles, $3) WHERE guild_id = $1 AND user_id = $2").bind(g.id).bind(bot.id).bind(rid).execute(&state.db).await?;
                state.dispatch_guild(g.id, "GUILD_ROLE_CREATE", json!({"guild_id": g.id.to_string(), "role": role.json()}));
                super::members::member_update_dispatch(&state, g.id, bot.id).await?;
            }
            super::audit::log(&state, g.id, me.id, 28, Some(bot.id), None, json!([])).await;
        }
        sqlx::query(
            "INSERT INTO application_installs (application_id, kind, target_id, installer_id, scopes) VALUES ($1, 0, $2, $3, $4)
             ON CONFLICT (application_id, kind, target_id) DO UPDATE SET scopes = $4",
        )
        .bind(a.id)
        .bind(g.id)
        .bind(me.id)
        .bind(&scopes)
        .execute(&state.db)
        .await?;
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM application_installs WHERE application_id = $1 AND kind = 0").bind(a.id).fetch_one(&state.db).await?;
        sqlx::query("UPDATE applications SET settings = jsonb_set(settings, '{guild_count}', to_jsonb($2::bigint)) WHERE id = $1").bind(a.id).bind(count).execute(&state.db).await?;
        let mut integ = integration_json(&state, &a, me.id, &scopes).await?;
        integ["guild_id"] = json!(g.id.to_string());
        state.dispatch_guild(g.id, "INTEGRATION_CREATE", integ);
        state.dispatch_guild(g.id, "GUILD_INTEGRATIONS_UPDATE", json!({"guild_id": g.id.to_string()}));
        index_changed(&state, Some(g.id));
        extra.push(("guild_id", g.id.to_string()));
        extra.push(("permissions", b.permissions.as_ref().map(|p| p.as_str().map(str::to_string).unwrap_or_else(|| p.to_string())).unwrap_or_else(|| "0".into())));
    }
    if q.response_type.as_deref() == Some("code") {
        let method = q.code_challenge_method.as_deref().unwrap_or("plain");
        if q.code_challenge.is_some() && !matches!(method, "S256" | "plain") {
            return Err(ApiError::field("code_challenge_method", "BASE_TYPE_CHOICES", "Value must be one of S256, plain."));
        }
        let pkce = q.code_challenge.as_deref().map(|c| (c, method));
        if q.nonce.as_ref().is_some_and(|n| n.len() > 256) {
            return Err(ApiError::field("nonce", "BASE_TYPE_MAX_LENGTH", "Must be 256 or fewer in length."));
        }
        let code = super::oauth2::issue_code(&state, &a, me.id, &scopes, redirect.as_deref(), pkce, q.nonce.as_deref()).await?;
        extra.insert(0, ("code", code));
    }
    let url = redirect_to(redirect.as_deref(), &extra);
    Ok(Json(json!({"location": url, "url": url})))
}

/// Authorized apps: user installs and grants.
async fn list_authorizations(AxState(state): AxState<State>, Auth(me): Auth) -> ApiResult<Json<Value>> {
    let rows: Vec<(i64, Vec<String>)> = sqlx::query_as("SELECT application_id, scopes FROM application_installs WHERE kind = 1 AND target_id = $1 ORDER BY created_at")
        .bind(me.id)
        .fetch_all(&state.db)
        .await?;
    let mut out = vec![];
    for (aid, scopes) in rows {
        let Some(a) = app(&state, aid).await? else { continue };
        let bot = bot_of(&state, &a).await?;
        out.push(json!({"id": aid.to_string(), "scopes": scopes, "application": a.partial_json(bot.as_ref()), "integration_type": 1}));
    }
    out.extend(super::oauth2::grants_json(&state, me.id).await?);
    Ok(Json(Value::Array(out)))
}

async fn get_authorization(state: AxState<State>, auth: Auth, Path(token_id): Path<String>) -> ApiResult<Json<Value>> {
    let Json(all) = list_authorizations(state, auth).await?;
    all.as_array().and_then(|a| a.iter().find(|x| x["id"] == token_id).cloned()).map(Json).ok_or_else(unknown_application)
}

async fn revoke_authorization(AxState(state): AxState<State>, Auth(me): Auth, Path(token_id): Path<String>) -> ApiResult<Response> {
    let id = parse_id("token_id", &token_id)?;
    sqlx::query("DELETE FROM application_installs WHERE application_id = $1 AND kind = 1 AND target_id = $2").bind(id).bind(me.id).execute(&state.db).await?;
    super::oauth2::revoke_grants(&state, me.id, id).await?;
    state.dispatch(Target::User(me.id), "USER_APPLICATION_REMOVE", json!({"application_id": id.to_string()}));
    Ok(no_content())
}

// ---- commands -----------------------------------------------------------------------

#[derive(sqlx::FromRow, Clone)]
pub struct CommandRow {
    pub id: i64,
    pub application_id: i64,
    pub guild_id: Option<i64>,
    #[sqlx(rename = "type")]
    pub kind: i16,
    pub name: String,
    pub data: sqlx::types::Json<Value>,
    pub version: i64,
}

const CMD_COLUMNS: &str = "id, application_id, guild_id, type, name, data, version";

impl CommandRow {
    pub fn json(&self, localizations: bool) -> Value {
        let mut v = json!({
            "id": self.id.to_string(),
            "application_id": self.application_id.to_string(),
            "version": self.version.to_string(),
            "type": self.kind,
            "name": self.name,
        });
        if let Some(g) = self.guild_id {
            v["guild_id"] = json!(g.to_string());
        }
        if let Value::Object(d) = &self.data.0 {
            for (k, x) in d {
                if !localizations && k.ends_with("_localizations") {
                    continue;
                }
                v[k.as_str()] = x.clone();
            }
        }
        if v.get("description").is_none() {
            v["description"] = json!("");
        }
        if v.get("default_member_permissions").is_none() {
            v["default_member_permissions"] = Value::Null;
        }
        if v.get("nsfw").is_none() {
            v["nsfw"] = json!(false);
        }
        v
    }

    fn contexts(&self) -> Option<Vec<i64>> {
        self.data.0.get("contexts").and_then(|c| c.as_array()).map(|a| a.iter().filter_map(|x| x.as_i64()).collect())
    }

    fn integration_types(&self, app: &AppRow) -> Vec<i64> {
        self.data.0.get("integration_types").and_then(|c| c.as_array()).map(|a| a.iter().filter_map(|x| x.as_i64()).collect()).unwrap_or_else(|| app.integration_types())
    }

    pub fn default_member_permissions(&self) -> Option<u64> {
        match self.data.0.get("default_member_permissions") {
            Some(Value::String(s)) => s.parse().ok(),
            Some(Value::Number(n)) => n.as_u64(),
            _ => None,
        }
    }
}

fn valid_name(name: &str, chat_input: bool) -> bool {
    let n = name.chars().count();
    if !(1..=32).contains(&n) {
        return false;
    }
    if !chat_input {
        return true;
    }
    name.chars().all(|c| c == '-' || c == '_' || c.is_alphanumeric()) && name.chars().all(|c| !c.is_uppercase())
}

fn check_options(errs: &mut FormErrors, path: &str, opts: &Value, depth: u8) {
    let Some(arr) = opts.as_array() else {
        errs.add(path, "BASE_TYPE_ARRAY", "Must be an array.");
        return;
    };
    if arr.len() > 25 {
        errs.add(path, "BASE_TYPE_MAX_LENGTH", "Must be 25 or fewer in length.");
    }
    let mut seen_optional = false;
    let mut names = vec![];
    for (i, o) in arr.iter().enumerate() {
        let p = format!("{path}.{i}");
        let t = o["type"].as_i64().unwrap_or(0);
        if !(1..=11).contains(&t) {
            errs.add(&format!("{p}.type"), "BASE_TYPE_CHOICES", "Value must be one of {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}.");
        }
        let name = o["name"].as_str().unwrap_or("");
        if !valid_name(name, true) {
            errs.add(&format!("{p}.name"), "APPLICATION_COMMAND_INVALID_NAME", "Command name is invalid");
        }
        if names.contains(&name) {
            errs.add(&format!("{p}.name"), "APPLICATION_COMMAND_OPTIONS_NAME_ALREADY_EXISTS", "Option name already exists");
        }
        names.push(name);
        let d = o["description"].as_str().unwrap_or("");
        if !(1..=100).contains(&d.chars().count()) {
            errs.add(&format!("{p}.description"), "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 100 in length.");
        }
        if t <= 2 {
            if depth >= 2 || (t == 2 && depth >= 1) {
                errs.add(&format!("{p}.type"), "APPLICATION_COMMAND_OPTION_TYPE_INVALID", "Subcommands can't nest this deep");
            }
            if let Some(sub) = o.get("options").filter(|v| !v.is_null()) {
                check_options(errs, &format!("{p}.options"), sub, depth + 1);
            }
            continue;
        }
        let required = o["required"].as_bool().unwrap_or(false);
        if required && seen_optional {
            errs.add(&format!("{p}.required"), "APPLICATION_COMMAND_OPTIONS_REQUIRED_INVALID", "Required options must be placed before non-required options");
        }
        seen_optional |= !required;
        if let Some(c) = o.get("choices").and_then(|c| c.as_array()) {
            if c.len() > 25 {
                errs.add(&format!("{p}.choices"), "BASE_TYPE_MAX_LENGTH", "Must be 25 or fewer in length.");
            }
            if o["autocomplete"].as_bool() == Some(true) && !c.is_empty() {
                errs.add(&format!("{p}.autocomplete"), "APPLICATION_COMMAND_AUTOCOMPLETE_INVALID", "Autocomplete cannot be set with choices");
            }
        }
    }
}

/// Checks a command body and returns (type, name, stored data).
fn parse_command(b: &Value) -> ApiResult<(i16, String, Value)> {
    let mut errs = FormErrors::default();
    let kind = b["type"].as_i64().unwrap_or(1);
    if !(1..=4).contains(&kind) {
        errs.add("type", "BASE_TYPE_CHOICES", "Value must be one of {1, 2, 3, 4}.");
    }
    let name = b["name"].as_str().unwrap_or("").to_string();
    if !valid_name(&name, kind == 1) {
        errs.add("name", "APPLICATION_COMMAND_INVALID_NAME", "Command name is invalid");
    }
    let desc = b["description"].as_str().unwrap_or("");
    if kind == 1 && !(1..=100).contains(&desc.chars().count()) {
        errs.add("description", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 100 in length.");
    }
    if kind != 1 && !desc.is_empty() {
        errs.add("description", "APPLICATION_COMMAND_CONTEXT_MENU_DESCRIPTION_INVALID", "Context menu commands cannot have description");
    }
    if let Some(o) = b.get("options").filter(|v| !v.is_null()) {
        if kind != 1 {
            errs.add("options", "APPLICATION_COMMAND_OPTIONS_INVALID", "Only slash commands may have options");
        } else {
            check_options(&mut errs, "options", o, 0);
        }
    }
    if let Some(p) = b.get("default_member_permissions").filter(|v| !v.is_null()) {
        let ok = match p {
            Value::String(s) => s.parse::<u64>().is_ok(),
            Value::Number(n) => n.as_u64().is_some(),
            _ => false,
        };
        if !ok {
            errs.add("default_member_permissions", "BASE_TYPE_INVALID", "Invalid permissions");
        }
    }
    errs.into_result()?;
    let mut data = json!({"description": desc});
    for k in ["name_localizations", "description_localizations", "options", "contexts", "integration_types", "nsfw", "handler", "dm_permission"] {
        if let Some(v) = b.get(k).filter(|v| !v.is_null()) {
            data[k] = v.clone();
        }
    }
    data["default_member_permissions"] = match b.get("default_member_permissions") {
        Some(Value::Number(n)) => json!(n.to_string()),
        Some(v) => v.clone(),
        None => Value::Null,
    };
    // dm_permission: false is the old spelling of contexts without DMs.
    if b["dm_permission"] == json!(false) && b.get("contexts").is_none_or(|c| c.is_null()) {
        data["contexts"] = json!([0]);
    }
    Ok((kind as i16, name, data))
}

fn index_changed(state: &State, gid: Option<i64>) {
    if let Some(g) = gid {
        state.dispatch_guild(g, "GUILD_APPLICATION_COMMAND_INDEX_UPDATE", json!({"guild_id": g.to_string()}));
    }
}

/// After a global command changes, every guild the app is in gets a fresh index.
async fn global_changed(state: &State, app_id: i64) -> ApiResult<()> {
    let gids: Vec<i64> = sqlx::query_scalar("SELECT target_id FROM application_installs WHERE application_id = $1 AND kind = 0").bind(app_id).fetch_all(&state.db).await?;
    for g in gids {
        index_changed(state, Some(g));
    }
    Ok(())
}

async fn commands_of(state: &State, app_id: i64, gid: Option<i64>) -> ApiResult<Vec<CommandRow>> {
    Ok(sqlx::query_as::<_, CommandRow>(&format!("SELECT {CMD_COLUMNS} FROM application_commands WHERE application_id = $1 AND guild_id IS NOT DISTINCT FROM $2 ORDER BY id"))
        .bind(app_id)
        .bind(gid)
        .fetch_all(&state.db)
        .await?)
}

/// A command by name, preferring the guild's own over the global one.
pub async fn command_by_name(state: &State, app: i64, guild_id: Option<i64>, name: &str) -> ApiResult<Option<CommandRow>> {
    Ok(sqlx::query_as::<_, CommandRow>(&format!(
        "SELECT {CMD_COLUMNS} FROM application_commands WHERE application_id = $1 AND name = $3 AND (guild_id IS NULL OR guild_id = $2) ORDER BY guild_id NULLS LAST LIMIT 1"
    ))
    .bind(app)
    .bind(guild_id)
    .bind(name)
    .fetch_optional(&state.db)
    .await?)
}

pub async fn command(state: &State, id: i64) -> ApiResult<Option<CommandRow>> {
    Ok(sqlx::query_as::<_, CommandRow>(&format!("SELECT {CMD_COLUMNS} FROM application_commands WHERE id = $1")).bind(id).fetch_optional(&state.db).await?)
}

fn max_for(kind: i16) -> usize {
    if kind == 1 { 100 } else { 15 }
}

/// Creates or replaces (same name and type) one command. Returns (row, created).
async fn upsert(state: &State, app_id: i64, gid: Option<i64>, b: &Value) -> ApiResult<(CommandRow, bool)> {
    let (kind, name, data) = parse_command(b)?;
    let existing = commands_of(state, app_id, gid).await?;
    if let Some(old) = existing.iter().find(|c| c.kind == kind && c.name == name) {
        let r = sqlx::query_as::<_, CommandRow>(&format!("UPDATE application_commands SET data = $2, version = $3 WHERE id = $1 RETURNING {CMD_COLUMNS}"))
            .bind(old.id)
            .bind(sqlx::types::Json(data))
            .bind(state.next_id())
            .fetch_one(&state.db)
            .await?;
        return Ok((r, false));
    }
    if existing.iter().filter(|c| c.kind == kind).count() >= max_for(kind) {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 30032, format!("Maximum number of application commands reached ({})", max_for(kind))));
    }
    let id = state.next_id();
    let r = sqlx::query_as::<_, CommandRow>(&format!(
        "INSERT INTO application_commands (id, application_id, guild_id, type, name, data, version) VALUES ($1,$2,$3,$4,$5,$6,$1) RETURNING {CMD_COLUMNS}"
    ))
    .bind(id)
    .bind(app_id)
    .bind(gid)
    .bind(kind)
    .bind(&name)
    .bind(sqlx::types::Json(data))
    .fetch_one(&state.db)
    .await?;
    Ok((r, true))
}

async fn overwrite(state: &State, app_id: i64, gid: Option<i64>, list: &[Value]) -> ApiResult<Vec<CommandRow>> {
    let mut parsed = vec![];
    let mut errs = FormErrors::default();
    for (i, b) in list.iter().enumerate() {
        match parse_command(b) {
            Ok(p) => parsed.push(p),
            Err(ApiError::Form(f)) => {
                for (k, v) in f.to_value().as_object().cloned().unwrap_or_default() {
                    let _ = (k, v);
                }
                errs.add(&i.to_string(), "BASE_TYPE_INVALID", "Invalid command");
            }
            Err(e) => return Err(e),
        }
    }
    errs.into_result()?;
    for kind in 1..=4i16 {
        if parsed.iter().filter(|p| p.0 == kind).count() > max_for(kind) {
            return Err(ApiError::coded(StatusCode::BAD_REQUEST, 30032, format!("Maximum number of application commands reached ({})", max_for(kind))));
        }
    }
    let existing = commands_of(state, app_id, gid).await?;
    let mut tx = state.db.begin().await?;
    let mut keep = vec![];
    for (kind, name, data) in parsed {
        if let Some(old) = existing.iter().find(|c| c.kind == kind && c.name == name) {
            sqlx::query("UPDATE application_commands SET data = $2, version = CASE WHEN data = $2 THEN version ELSE $3 END WHERE id = $1")
                .bind(old.id)
                .bind(sqlx::types::Json(&data))
                .bind(state.next_id())
                .execute(&mut *tx)
                .await?;
            keep.push(old.id);
        } else {
            let id = state.next_id();
            sqlx::query("INSERT INTO application_commands (id, application_id, guild_id, type, name, data, version) VALUES ($1,$2,$3,$4,$5,$6,$1)")
                .bind(id)
                .bind(app_id)
                .bind(gid)
                .bind(kind)
                .bind(&name)
                .bind(sqlx::types::Json(&data))
                .execute(&mut *tx)
                .await?;
            keep.push(id);
        }
    }
    sqlx::query("DELETE FROM application_commands WHERE application_id = $1 AND guild_id IS NOT DISTINCT FROM $2 AND NOT (id = ANY($3))")
        .bind(app_id)
        .bind(gid)
        .bind(&keep)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    commands_of(state, app_id, gid).await
}

#[derive(Deserialize, Default)]
struct CmdQuery {
    #[serde(default, deserialize_with = "crate::qbool::opt")]
    with_localizations: Option<bool>,
}

/// The app's guild commands need the app in that guild.
async fn guild_for_commands(state: &State, a: &AppRow, guild_id: &str) -> ApiResult<i64> {
    let gid = parse_id("guild_id", guild_id)?;
    if crate::db::guild(&state.db, gid).await?.is_none() {
        return Err(ApiError::unknown_guild());
    }
    if !is_installed(state, a.id, INSTALL_GUILD, gid).await? {
        return Err(ApiError::missing_access());
    }
    Ok(gid)
}

async fn list_global(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>, Query(q): Query<CmdQuery>) -> ApiResult<Json<Value>> {
    let a = managed_app(&state, &me, &application_id).await?;
    let l = q.with_localizations.unwrap_or(false);
    Ok(Json(Value::Array(commands_of(&state, a.id, None).await?.iter().map(|c| c.json(l)).collect())))
}

async fn create_global(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>, Json(b): Json<Value>) -> ApiResult<(StatusCode, Json<Value>)> {
    let a = managed_app(&state, &me, &application_id).await?;
    let (c, created) = upsert(&state, a.id, None, &b).await?;
    global_changed(&state, a.id).await?;
    Ok((if created { StatusCode::CREATED } else { StatusCode::OK }, Json(c.json(true))))
}

async fn overwrite_global(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>, Json(b): Json<Vec<Value>>) -> ApiResult<Json<Value>> {
    let a = managed_app(&state, &me, &application_id).await?;
    let rows = overwrite(&state, a.id, None, &b).await?;
    global_changed(&state, a.id).await?;
    Ok(Json(Value::Array(rows.iter().map(|c| c.json(true)).collect())))
}

async fn own_command(state: &State, a: &AppRow, gid: Option<i64>, command_id: &str) -> ApiResult<CommandRow> {
    command(state, parse_id("command_id", command_id)?).await?.filter(|c| c.application_id == a.id && c.guild_id == gid).ok_or_else(unknown_command)
}

async fn get_global(AxState(state): AxState<State>, Auth(me): Auth, Path((application_id, command_id)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let a = managed_app(&state, &me, &application_id).await?;
    Ok(Json(own_command(&state, &a, None, &command_id).await?.json(true)))
}

async fn patch_command(state: &State, c: &CommandRow, b: &Value) -> ApiResult<CommandRow> {
    let mut merged = c.json(true);
    if let (Some(m), Some(p)) = (merged.as_object_mut(), b.as_object()) {
        for (k, v) in p {
            if k != "type" {
                m.insert(k.clone(), v.clone());
            }
        }
    }
    let (kind, name, data) = parse_command(&merged)?;
    let clash = commands_of(state, c.application_id, c.guild_id).await?.into_iter().any(|o| o.id != c.id && o.kind == kind && o.name == name);
    if clash {
        return Err(ApiError::field("name", "APPLICATION_COMMAND_ALREADY_EXISTS", "Application command with that name already exists"));
    }
    Ok(sqlx::query_as::<_, CommandRow>(&format!("UPDATE application_commands SET name = $2, data = $3, version = $4 WHERE id = $1 RETURNING {CMD_COLUMNS}"))
        .bind(c.id)
        .bind(name)
        .bind(sqlx::types::Json(data))
        .bind(state.next_id())
        .fetch_one(&state.db)
        .await?)
}

async fn patch_global(AxState(state): AxState<State>, Auth(me): Auth, Path((application_id, command_id)): Path<(String, String)>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let a = managed_app(&state, &me, &application_id).await?;
    let c = own_command(&state, &a, None, &command_id).await?;
    let c = patch_command(&state, &c, &b).await?;
    global_changed(&state, a.id).await?;
    Ok(Json(c.json(true)))
}

async fn delete_global(AxState(state): AxState<State>, Auth(me): Auth, Path((application_id, command_id)): Path<(String, String)>) -> ApiResult<Response> {
    let a = managed_app(&state, &me, &application_id).await?;
    let c = own_command(&state, &a, None, &command_id).await?;
    sqlx::query("DELETE FROM application_commands WHERE id = $1").bind(c.id).execute(&state.db).await?;
    sqlx::query("DELETE FROM application_command_permissions WHERE command_id = $1").bind(c.id).execute(&state.db).await?;
    global_changed(&state, a.id).await?;
    Ok(no_content())
}

async fn list_guild(AxState(state): AxState<State>, Auth(me): Auth, Path((application_id, guild_id)): Path<(String, String)>, Query(q): Query<CmdQuery>) -> ApiResult<Json<Value>> {
    let a = managed_app(&state, &me, &application_id).await?;
    let gid = guild_for_commands(&state, &a, &guild_id).await?;
    let l = q.with_localizations.unwrap_or(false);
    Ok(Json(Value::Array(commands_of(&state, a.id, Some(gid)).await?.iter().map(|c| c.json(l)).collect())))
}

async fn create_guild_cmd(AxState(state): AxState<State>, Auth(me): Auth, Path((application_id, guild_id)): Path<(String, String)>, Json(b): Json<Value>) -> ApiResult<(StatusCode, Json<Value>)> {
    let a = managed_app(&state, &me, &application_id).await?;
    let gid = guild_for_commands(&state, &a, &guild_id).await?;
    let (c, created) = upsert(&state, a.id, Some(gid), &b).await?;
    index_changed(&state, Some(gid));
    Ok((if created { StatusCode::CREATED } else { StatusCode::OK }, Json(c.json(true))))
}

async fn overwrite_guild(AxState(state): AxState<State>, Auth(me): Auth, Path((application_id, guild_id)): Path<(String, String)>, Json(b): Json<Vec<Value>>) -> ApiResult<Json<Value>> {
    let a = managed_app(&state, &me, &application_id).await?;
    let gid = guild_for_commands(&state, &a, &guild_id).await?;
    let rows = overwrite(&state, a.id, Some(gid), &b).await?;
    index_changed(&state, Some(gid));
    Ok(Json(Value::Array(rows.iter().map(|c| c.json(true)).collect())))
}

async fn get_guild_cmd(AxState(state): AxState<State>, Auth(me): Auth, Path((application_id, guild_id, command_id)): Path<(String, String, String)>) -> ApiResult<Json<Value>> {
    let a = managed_app(&state, &me, &application_id).await?;
    let gid = guild_for_commands(&state, &a, &guild_id).await?;
    Ok(Json(own_command(&state, &a, Some(gid), &command_id).await?.json(true)))
}

async fn patch_guild_cmd(AxState(state): AxState<State>, Auth(me): Auth, Path((application_id, guild_id, command_id)): Path<(String, String, String)>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let a = managed_app(&state, &me, &application_id).await?;
    let gid = guild_for_commands(&state, &a, &guild_id).await?;
    let c = own_command(&state, &a, Some(gid), &command_id).await?;
    let c = patch_command(&state, &c, &b).await?;
    index_changed(&state, Some(gid));
    Ok(Json(c.json(true)))
}

async fn delete_guild_cmd(AxState(state): AxState<State>, Auth(me): Auth, Path((application_id, guild_id, command_id)): Path<(String, String, String)>) -> ApiResult<Response> {
    let a = managed_app(&state, &me, &application_id).await?;
    let gid = guild_for_commands(&state, &a, &guild_id).await?;
    let c = own_command(&state, &a, Some(gid), &command_id).await?;
    sqlx::query("DELETE FROM application_commands WHERE id = $1").bind(c.id).execute(&state.db).await?;
    sqlx::query("DELETE FROM application_command_permissions WHERE command_id = $1").bind(c.id).execute(&state.db).await?;
    index_changed(&state, Some(gid));
    Ok(no_content())
}

// ---- command permissions ------------------------------------------------------------

fn perms_json(app_id: i64, gid: i64, command_id: i64, p: &Value) -> Value {
    json!({"id": command_id.to_string(), "application_id": app_id.to_string(), "guild_id": gid.to_string(), "permissions": p})
}

/// Who may read and edit command permissions: the app itself, or members who can manage the guild.
async fn perms_access(state: &State, me: &UserRow, application_id: &str, guild_id: &str, edit: bool) -> ApiResult<(AppRow, i64)> {
    let a = app(state, parse_id("application_id", application_id)?).await?.ok_or_else(unknown_application)?;
    let gid = parse_id("guild_id", guild_id)?;
    if a.bot_user_id == Some(me.id) {
        if edit {
            // Bots can't edit their own command permissions; that takes a user's OAuth2 grant.
            return Err(ApiError::coded(StatusCode::UNAUTHORIZED, 50001, "Missing Access"));
        }
        return Ok((a, gid));
    }
    let (_, ctx) = guild_access(state, &gid.to_string(), me.id).await?;
    if !ctx.has(perm::MANAGE_GUILD) || (edit && !ctx.has(perm::MANAGE_ROLES)) {
        return Err(ApiError::missing_permissions());
    }
    Ok((a, gid))
}

async fn list_permissions(AxState(state): AxState<State>, Auth(me): Auth, Path((application_id, guild_id)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let (a, gid) = perms_access(&state, &me, &application_id, &guild_id, false).await?;
    let rows: Vec<(i64, sqlx::types::Json<Value>)> =
        sqlx::query_as("SELECT command_id, permissions FROM application_command_permissions WHERE guild_id = $1 AND application_id = $2").bind(gid).bind(a.id).fetch_all(&state.db).await?;
    Ok(Json(Value::Array(rows.iter().map(|(c, p)| perms_json(a.id, gid, *c, &p.0)).collect())))
}

async fn get_permissions(AxState(state): AxState<State>, Auth(me): Auth, Path((application_id, guild_id, command_id)): Path<(String, String, String)>) -> ApiResult<Json<Value>> {
    let (a, gid) = perms_access(&state, &me, &application_id, &guild_id, false).await?;
    let cid = parse_id("command_id", &command_id)?;
    let p: Option<sqlx::types::Json<Value>> =
        sqlx::query_scalar("SELECT permissions FROM application_command_permissions WHERE guild_id = $1 AND command_id = $2").bind(gid).bind(cid).fetch_optional(&state.db).await?;
    let p = p.ok_or_else(|| ApiError::coded(StatusCode::NOT_FOUND, 10066, "Unknown application command permissions"))?;
    Ok(Json(perms_json(a.id, gid, cid, &p.0)))
}

#[derive(Deserialize)]
struct PutPerms {
    permissions: Vec<Value>,
}

async fn put_permissions(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((application_id, guild_id, command_id)): Path<(String, String, String)>,
    Json(b): Json<PutPerms>,
) -> ApiResult<Json<Value>> {
    let (a, gid) = perms_access(&state, &me, &application_id, &guild_id, true).await?;
    let cid = parse_id("command_id", &command_id)?;
    if cid != a.id {
        command(&state, cid).await?.filter(|c| c.application_id == a.id && c.guild_id.is_none_or(|g| g == gid)).ok_or_else(unknown_command)?;
    }
    if b.permissions.len() > 100 {
        return Err(ApiError::field("permissions", "BASE_TYPE_MAX_LENGTH", "Must be 100 or fewer in length."));
    }
    let mut clean = vec![];
    for (i, p) in b.permissions.iter().enumerate() {
        let id = p["id"].as_str().and_then(|s| s.parse::<i64>().ok());
        let t = p["type"].as_i64().unwrap_or(0);
        let allow = p["permission"].as_bool();
        match (id, allow) {
            (Some(id), Some(allow)) if (1..=3).contains(&t) => clean.push(json!({"id": id.to_string(), "type": t, "permission": allow})),
            _ => return Err(ApiError::field(&format!("permissions.{i}"), "BASE_TYPE_INVALID", "Invalid permission overwrite")),
        }
    }
    let p = Value::Array(clean);
    if p.as_array().is_some_and(|a| a.is_empty()) {
        sqlx::query("DELETE FROM application_command_permissions WHERE guild_id = $1 AND command_id = $2").bind(gid).bind(cid).execute(&state.db).await?;
    } else {
        sqlx::query(
            "INSERT INTO application_command_permissions (guild_id, application_id, command_id, permissions) VALUES ($1,$2,$3,$4)
             ON CONFLICT (guild_id, command_id) DO UPDATE SET permissions = $4",
        )
        .bind(gid)
        .bind(a.id)
        .bind(cid)
        .bind(sqlx::types::Json(&p))
        .execute(&state.db)
        .await?;
    }
    let v = perms_json(a.id, gid, cid, &p);
    state.dispatch_guild(gid, "APPLICATION_COMMAND_PERMISSIONS_UPDATE", v.clone());
    index_changed(&state, Some(gid));
    Ok(Json(v))
}

// ---- who may run what ---------------------------------------------------------------

/// Overwrite verdict for one entity list: Some(allowed) when an entry applies.
fn verdict(list: &[Value], user: i64, roles: &[i64], channel: Option<i64>, gid: i64) -> (Option<bool>, Option<bool>) {
    let find = |t: i64, id: i64| list.iter().find(|p| p["type"] == t && p["id"].as_str().and_then(|s| s.parse::<i64>().ok()) == Some(id)).and_then(|p| p["permission"].as_bool());
    let member = find(2, user).or_else(|| {
        let rs: Vec<bool> = roles.iter().filter_map(|r| find(1, *r)).collect();
        if rs.contains(&true) {
            Some(true)
        } else if !rs.is_empty() {
            Some(false)
        } else {
            find(1, gid)
        }
    });
    let chan = channel.and_then(|c| find(3, c).or_else(|| find(3, gid - 1)));
    (member, chan)
}

pub struct Runner<'a> {
    pub user_id: i64,
    pub guild_id: Option<i64>,
    /// Member roles; empty outside guilds.
    pub roles: &'a [i64],
    /// Base guild permissions of the user (with ADMINISTRATOR folded in as ALL).
    pub perms: u64,
    pub is_owner: bool,
    /// The channel (or thread parent) for channel overwrites.
    pub channel_id: Option<i64>,
    /// Context: 0 guild, 1 bot DM, 2 other private channel.
    pub context: i64,
}

/// Whether the user may see and run `c` here, given how the app reached them.
pub async fn can_run(state: &State, a: &AppRow, c: &CommandRow, r: &Runner<'_>, via_guild: bool, via_user: bool) -> ApiResult<bool> {
    if let Some(ctx) = c.contexts() {
        if !ctx.contains(&r.context) {
            return Ok(false);
        }
    }
    let types = c.integration_types(a);
    let reach = (via_guild && (c.guild_id.is_some() || types.contains(&0))) || (via_user && c.guild_id.is_none() && types.contains(&1));
    if !reach {
        return Ok(false);
    }
    let Some(gid) = r.guild_id else { return Ok(true) };
    // A user-installed app ignores the guild's overwrites.
    if !via_guild {
        return Ok(true);
    }
    if r.is_owner || r.perms & perm::ADMINISTRATOR != 0 {
        return Ok(true);
    }
    let rows: Vec<(i64, sqlx::types::Json<Value>)> = sqlx::query_as("SELECT command_id, permissions FROM application_command_permissions WHERE guild_id = $1 AND command_id = ANY($2)")
        .bind(gid)
        .bind(vec![c.id, a.id])
        .fetch_all(&state.db)
        .await?;
    let get = |id: i64| rows.iter().find(|(c, _)| *c == id).and_then(|(_, p)| p.0.as_array().cloned()).unwrap_or_default();
    let (cm, cc) = verdict(&get(c.id), r.user_id, r.roles, r.channel_id, gid);
    let (am, ac) = verdict(&get(a.id), r.user_id, r.roles, r.channel_id, gid);
    if cc.or(ac) == Some(false) {
        return Ok(false);
    }
    if let Some(m) = cm.or(am) {
        return Ok(m);
    }
    Ok(match c.default_member_permissions() {
        Some(p) => p != 0 && r.perms & p == p,
        None => true,
    })
}

async fn build_index(state: &State, apps: Vec<(AppRow, bool, bool)>, gid: Option<i64>, r: &Runner<'_>, with_bot: bool) -> ApiResult<Value> {
    let bots: Vec<i64> = apps.iter().filter_map(|(a, _, _)| a.bot_user_id).collect();
    let users = crate::db::users(&state.db, &bots).await?;
    let mut out_apps = vec![];
    let mut out_cmds = vec![];
    let mut version = 0i64;
    for (a, via_guild, via_user) in apps {
        let mut rows = commands_of(state, a.id, None).await?;
        if let (Some(g), true) = (gid, via_guild) {
            rows.extend(commands_of(state, a.id, Some(g)).await?);
        }
        let mut any = false;
        for c in rows {
            if can_run(state, &a, &c, r, via_guild, via_user).await? {
                version = version.max(c.version);
                out_cmds.push(c.json(false));
                any = true;
            }
        }
        if any || via_guild {
            out_apps.push(a.index_json(if with_bot { a.bot_user_id.and_then(|b| users.get(&b)) } else { None }));
        }
    }
    Ok(json!({"applications": out_apps, "application_commands": out_cmds, "version": version.to_string()}))
}

/// Apps reachable in a guild: installed there, or installed by the user.
async fn guild_apps(state: &State, gid: i64, uid: i64) -> ApiResult<Vec<(AppRow, bool, bool)>> {
    let mut out: Vec<(AppRow, bool, bool)> = installed_in_guild(state, gid).await?.into_iter().map(|a| (a, true, false)).collect();
    for a in installed_for_user(state, uid).await? {
        match out.iter_mut().find(|(x, _, _)| x.id == a.id) {
            Some(e) => e.2 = true,
            None => out.push((a, false, true)),
        }
    }
    Ok(out)
}

pub async fn guild_runner_parts(state: &State, gid: i64, uid: i64) -> ApiResult<(Vec<i64>, u64, bool)> {
    let ctx = crate::db::perm_context(&state.db, gid, uid).await?.ok_or_else(ApiError::unknown_guild)?;
    let p = ctx.base();
    Ok((ctx.member_roles.clone(), p, ctx.owner_id == uid))
}

async fn guild_index(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Json<Value>> {
    let (g, _) = guild_access(&state, &guild_id, me.id).await?;
    let (roles, perms, is_owner) = guild_runner_parts(&state, g.id, me.id).await?;
    let r = Runner { user_id: me.id, guild_id: Some(g.id), roles: &roles, perms, is_owner, channel_id: None, context: 0 };
    let apps = guild_apps(&state, g.id, me.id).await?;
    Ok(Json(build_index(&state, apps, Some(g.id), &r, true).await?))
}

/// One app's commands in a guild with their permission overrides, which the
/// guild's Integrations page shows. Members who can't manage the guild see the
/// commands without the overrides.
async fn guild_app_commands(AxState(state): AxState<State>, Auth(me): Auth, Path((guild_id, application_id)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    let app_id = parse_id("application_id", &application_id)?;
    let (roles, perms, is_owner) = guild_runner_parts(&state, g.id, me.id).await?;
    let r = Runner { user_id: me.id, guild_id: Some(g.id), roles: &roles, perms, is_owner, channel_id: None, context: 0 };
    let apps: Vec<_> = guild_apps(&state, g.id, me.id).await?.into_iter().filter(|(a, _, _)| a.id == app_id).collect();
    if apps.is_empty() {
        return Err(ApiError::coded(StatusCode::NOT_FOUND, 10002, "Unknown Application"));
    }
    let index = build_index(&state, apps, Some(g.id), &r, true).await?;
    let permissions = if ctx.has(crate::permissions::MANAGE_GUILD) {
        let rows: Vec<(i64, sqlx::types::Json<Value>)> =
            sqlx::query_as("SELECT command_id, permissions FROM application_command_permissions WHERE guild_id = $1 AND application_id = $2").bind(g.id).bind(app_id).fetch_all(&state.db).await?;
        rows.iter().map(|(c, p)| perms_json(app_id, g.id, *c, &p.0)).collect()
    } else {
        vec![]
    };
    Ok(Json(json!({"application_commands": index["application_commands"], "permissions": permissions})))
}

async fn channel_index(AxState(state): AxState<State>, Auth(me): Auth, Path(channel_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = super::channels::channel_access(&state, &channel_id, me.id).await?;
    if let Some(gid) = a.ch.guild_id {
        let (roles, perms, is_owner) = guild_runner_parts(&state, gid, me.id).await?;
        let cid = if crate::models::channel_type::is_thread(a.ch.kind) { a.ch.parent_id } else { Some(a.ch.id) };
        let r = Runner { user_id: me.id, guild_id: Some(gid), roles: &roles, perms, is_owner, channel_id: cid, context: 0 };
        let apps = guild_apps(&state, gid, me.id).await?;
        return Ok(Json(build_index(&state, apps, Some(gid), &r, true).await?));
    }
    // A DM with a bot reaches that bot's app; user installs reach every private channel.
    let mut apps: Vec<(AppRow, bool, bool)> = installed_for_user(&state, me.id).await?.into_iter().map(|a| (a, false, true)).collect();
    let mut context = 2;
    if a.ch.kind == crate::models::channel_type::DM {
        for rid in a.recipients.iter().filter(|r| **r != me.id) {
            if let Some(app) = app_by_bot(&state, *rid).await? {
                context = 1;
                match apps.iter_mut().find(|(x, _, _)| x.id == app.id) {
                    Some(e) => e.1 = true,
                    None => apps.push((app, true, false)),
                }
            }
        }
    }
    let r = Runner { user_id: me.id, guild_id: None, roles: &[], perms: 0, is_owner: false, channel_id: None, context };
    Ok(Json(build_index(&state, apps, None, &r, true).await?))
}

async fn user_index(AxState(state): AxState<State>, Auth(me): Auth) -> ApiResult<Json<Value>> {
    let apps: Vec<(AppRow, bool, bool)> = installed_for_user(&state, me.id).await?.into_iter().map(|a| (a, false, true)).collect();
    let r = Runner { user_id: me.id, guild_id: None, roles: &[], perms: 0, is_owner: false, channel_id: None, context: 2 };
    Ok(Json(build_index(&state, apps, None, &r, true).await?))
}

async fn app_index(AxState(state): AxState<State>, Auth(_me): Auth, Path(application_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = app(&state, parse_id("application_id", &application_id)?).await?.ok_or_else(unknown_application)?;
    let bot = bot_of(&state, &a).await?;
    let cmds = commands_of(&state, a.id, None).await?;
    let version = cmds.iter().map(|c| c.version).max().unwrap_or(0);
    Ok(Json(json!({
        "applications": [a.index_json(bot.as_ref())],
        "application_commands": cmds.iter().map(|c| c.json(false)).collect::<Vec<_>>(),
        "version": version.to_string(),
    })))
}

/// For READY: the bot's own application.
pub async fn ready_application(state: &State, bot_id: i64) -> Option<Value> {
    let a = app_by_bot(state, bot_id).await.ok()??;
    Some(json!({"id": a.id.to_string(), "flags": a.flags}))
}

/// Whether the user uses the app: authorized it, installed it to their account, or
/// has a provisional account through it.
pub(crate) async fn user_uses_app(state: &State, app_id: i64, uid: i64) -> ApiResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM oauth2_grants WHERE application_id = $1 AND user_id = $2)
             OR EXISTS (SELECT 1 FROM application_installs WHERE application_id = $1 AND kind = 1 AND target_id = $2)
             OR EXISTS (SELECT 1 FROM provisional_accounts WHERE application_id = $1 AND user_id = $2)",
    )
    .bind(app_id)
    .bind(uid)
    .fetch_one(&state.db)
    .await?)
}

/// Whether the app is in the guild: installed there, or its bot is a member.
pub(crate) async fn app_in_guild(state: &State, app: &AppRow, guild_id: i64) -> ApiResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM application_installs WHERE application_id = $1 AND kind = 0 AND target_id = $2)
             OR EXISTS (SELECT 1 FROM members WHERE guild_id = $2 AND user_id = $3)",
    )
    .bind(app.id)
    .bind(guild_id)
    .bind(app.bot_user_id.unwrap_or(-1))
    .fetch_one(&state.db)
    .await?)
}
