//! The admin panel: a small web page at `/admin` on the api port, and the JSON calls
//! behind it at `/admin/api/...`. Not part of Discord's API.
//!
//! Only admin accounts get in: users with `users.admin` set (by `dcb admin grant`) or
//! named in `admin.users`. A login sets an HttpOnly, SameSite=Strict cookie that is
//! only good for the panel (never a Discord token), and every call that changes
//! something must also carry the session's CSRF token in `X-CSRF-Token` and, when the
//! browser sends one, an `Origin` that is this server. Every change is written to
//! `admin_audit_log`.

use axum::extract::{FromRequestParts, Path, Query, State as AxState};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::no_content;
use crate::error::{ApiError, ApiResult};
use crate::models::{UserRow, USER_COLUMNS};
use crate::state::State;

const PAGE: &str = include_str!("../../assets/admin/index.html");
const SCRIPT: &str = include_str!("../../assets/admin/admin.js");
const STYLE: &str = include_str!("../../assets/admin/admin.css");

pub const MODES: [&str; 3] = ["open", "invite", "closed"];

/// The settings row for the registration mode. Deployments that share a database keep
/// apart by `bus.channel` (as the postgres bus requires), so the key carries it.
fn registration_key(cfg: &crate::config::Config) -> String {
    if cfg.bus.channel == "dcb_events" {
        "registration_mode".into()
    } else {
        format!("registration_mode:{}", cfg.bus.channel)
    }
}

pub fn routes() -> Router<State> {
    Router::new()
        .route("/", get(page))
        .route("/admin.js", get(script))
        .route("/admin.css", get(style))
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/me", get(me))
        .route("/api/stats", get(stats))
        .route("/api/registration", get(get_registration).put(set_registration))
        .route("/api/users", get(list_users))
        .route("/api/users/{id}", get(get_user).delete(delete_user))
        .route("/api/users/{id}/{action}", post(user_action))
        .route("/api/guilds", get(list_guilds))
        .route("/api/guilds/{id}", axum::routing::delete(delete_guild))
        .route("/api/audit", get(audit))
        .route("/api/{*rest}", get(api_not_found).post(api_not_found).put(api_not_found).delete(api_not_found))
        .fallback(page_fallback)
}

// ---- Runtime settings ------------------------------------------------------------

/// The registration mode in force: the one an admin set in the panel, else the config's.
/// Read from the database each time, so every process sees a change at once.
pub async fn registration_mode(state: &State) -> String {
    registration_setting(state).await.0
}

/// (mode, whether it comes from the panel rather than the config file)
async fn registration_setting(state: &State) -> (String, bool) {
    match sqlx::query_scalar::<_, Value>("SELECT value FROM instance_settings WHERE key = $1").bind(registration_key(&state.cfg)).fetch_optional(&state.db).await {
        Ok(Some(Value::String(m))) if MODES.contains(&m.as_str()) => (m, true),
        Ok(_) => (state.cfg.registration.mode.clone(), false),
        Err(e) => {
            tracing::warn!("reading the registration setting failed, using the config's: {e}");
            (state.cfg.registration.mode.clone(), false)
        }
    }
}

/// Sets (or with `None`, clears) the registration mode. Used by the panel and the CLI.
pub async fn store_registration_mode(cfg: &crate::config::Config, db: &sqlx::PgPool, mode: Option<&str>, by: Option<i64>) -> sqlx::Result<()> {
    let key = registration_key(cfg);
    match mode {
        Some(m) => {
            sqlx::query(
                "INSERT INTO instance_settings (key, value, updated_by) VALUES ($1, $2, $3)
                 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_by = EXCLUDED.updated_by, updated_at = now()",
            )
            .bind(&key)
            .bind(Value::String(m.to_string()))
            .bind(by)
            .execute(db)
            .await?;
        }
        None => {
            sqlx::query("DELETE FROM instance_settings WHERE key = $1").bind(&key).execute(db).await?;
        }
    }
    Ok(())
}

// ---- Who is an admin ---------------------------------------------------------------

/// Whether a user is an admin: marked in the database, or named in `admin.users`.
pub fn is_admin(cfg: &crate::config::Config, user: &UserRow, flag: bool) -> bool {
    if user.bot || user.deleted {
        return false;
    }
    flag || cfg.admin.users.iter().any(|n| {
        let n = n.trim();
        n == user.id.to_string() || (user.discriminator == 0 && n.eq_ignore_ascii_case(&user.username))
    })
}

async fn admin_flag(state: &State, user_id: i64) -> sqlx::Result<bool> {
    Ok(sqlx::query_scalar::<_, bool>("SELECT admin FROM users WHERE id = $1").bind(user_id).fetch_optional(&state.db).await?.unwrap_or(false))
}

// ---- Sessions ------------------------------------------------------------------------

fn cookie_name(state: &State) -> &'static str {
    if secure(state) {
        "__Host-dcb_admin"
    } else {
        "dcb_admin"
    }
}

fn secure(state: &State) -> bool {
    state.cfg.api.public_url.starts_with("https://")
}

fn random_hex(bytes: usize) -> String {
    (0..bytes).map(|_| format!("{:02x}", rand::random::<u8>())).collect()
}

fn sha256_hex(s: &str) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// Compares two strings in time that doesn't depend on where they differ.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn read_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

fn denied() -> ApiError {
    ApiError::coded(StatusCode::UNAUTHORIZED, 0, "Log in to the admin panel first.")
}

fn forbidden(msg: &str) -> ApiError {
    ApiError::coded(StatusCode::FORBIDDEN, 50013, msg)
}

/// A logged-in admin. Calls that change something are checked for CSRF here too.
pub struct Admin {
    pub user: UserRow,
    pub csrf: String,
    pub ip: String,
}

impl FromRequestParts<State> for Admin {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &State) -> Result<Self, Self::Rejection> {
        let token = read_cookie(&parts.headers, cookie_name(state)).ok_or_else(denied)?;
        let row: Option<(i64, String, chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
            "SELECT user_id, csrf, created_at, last_used FROM admin_sessions WHERE id_hash = $1 AND expires_at > now()",
        )
        .bind(sha256_hex(token))
        .fetch_optional(&state.db)
        .await?;
        let (user_id, csrf, created, last_used) = row.ok_or_else(denied)?;
        let user = crate::db::user(&state.db, user_id).await?.ok_or_else(denied)?;
        // A password change or "log out everywhere" ends panel logins too.
        if user.disabled || user.deleted || created < user.tokens_valid_after || !is_admin(&state.cfg, &user, admin_flag(state, user_id).await?) {
            return Err(denied());
        }
        if parts.method != Method::GET && parts.method != Method::HEAD {
            let sent = parts.headers.get("x-csrf-token").and_then(|v| v.to_str().ok()).unwrap_or("");
            if !same(sent, &csrf) || !origin_ok(state, &parts.headers) {
                return Err(forbidden("Bad or missing CSRF token. Reload the admin panel."));
            }
        }
        if last_used < chrono::Utc::now() - chrono::Duration::minutes(1) {
            sqlx::query("UPDATE admin_sessions SET last_used = now() WHERE id_hash = $1").bind(sha256_hex(token)).execute(&state.db).await?;
        }
        let ip = state.client_ip(&parts.headers, &parts.extensions);
        Ok(Admin { user, csrf, ip })
    }
}

/// A browser's `Origin`, when it sends one, must be this server: the request's own
/// host or the configured public URL.
fn origin_ok(state: &State, headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else { return true };
    let host_of = |u: &str| u.split_once("://").map(|(_, r)| r.split('/').next().unwrap_or("").to_ascii_lowercase());
    let Some(o) = host_of(origin) else { return false };
    let own = headers.get(header::HOST).and_then(|v| v.to_str().ok()).map(|h| h.to_ascii_lowercase());
    own.as_deref() == Some(o.as_str()) || host_of(&state.cfg.api.public_url).as_deref() == Some(o.as_str())
}

/// Writes one line to the admin audit log. A failure is logged, not returned.
pub async fn log(state: &State, admin: Option<&Admin>, action: &str, target_type: &str, target_id: Option<i64>, detail: Value) {
    let r = sqlx::query("INSERT INTO admin_audit_log (admin_id, action, target_type, target_id, detail, ip) VALUES ($1,$2,$3,$4,$5,$6)")
        .bind(admin.map(|a| a.user.id))
        .bind(action)
        .bind(target_type)
        .bind(target_id)
        .bind(&detail)
        .bind(admin.map(|a| a.ip.as_str()).unwrap_or(""))
        .execute(&state.db)
        .await;
    if let Err(e) = r {
        tracing::warn!("writing the admin audit log failed: {e}");
    }
    tracing::info!(target: "dcb::admin", admin = admin.map(|a| a.user.id), action, target_type, target_id, %detail, "admin action");
}

// ---- The page --------------------------------------------------------------------------

fn locked_down(mut res: Response) -> Response {
    let h = res.headers_mut();
    for (k, v) in [
        ("content-security-policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"),
        ("x-frame-options", "DENY"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("cache-control", "no-store"),
    ] {
        h.insert(k, HeaderValue::from_static(v));
    }
    res
}

pub async fn page() -> Response {
    locked_down(([(header::CONTENT_TYPE, "text/html; charset=utf-8")], PAGE).into_response())
}

async fn script() -> Response {
    locked_down(([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], SCRIPT).into_response())
}

async fn style() -> Response {
    locked_down(([(header::CONTENT_TYPE, "text/css; charset=utf-8")], STYLE).into_response())
}

/// `/admin/anything-else` is the page too, so a bookmark to a tab still works.
async fn page_fallback(method: Method) -> Response {
    if method == Method::GET {
        page().await
    } else {
        ApiError::NotFound.into_response()
    }
}

async fn api_not_found() -> ApiError {
    ApiError::NotFound
}

// ---- Login -------------------------------------------------------------------------------

#[derive(Deserialize)]
struct LoginBody {
    login: String,
    password: String,
    /// An authenticator or backup code, for accounts with two-factor.
    code: Option<String>,
}

fn bad_login() -> ApiError {
    ApiError::field("login", "INVALID_LOGIN", "Login or password is invalid.")
}

async fn login(AxState(state): AxState<State>, headers: HeaderMap, ext: axum::http::Extensions, Json(b): Json<LoginBody>) -> ApiResult<Response> {
    if !origin_ok(&state, &headers) {
        return Err(forbidden("This login form must be used on the server's own page."));
    }
    let ip = state.client_ip(&headers, &ext);
    if state.cfg.rate_limits.enabled {
        let window = std::time::Duration::from_secs(600);
        state.ratelimit.enforce("admin_login_ip", &ip, state.cfg.rate_limits.auth_per_minute, window).await?;
        state.ratelimit.enforce("login_account", &b.login.trim().to_lowercase(), state.cfg.rate_limits.login_per_account, window).await?;
    }
    let Some((user, hash)) = crate::db::user_for_login(&state.db, b.login.trim(), None).await? else {
        let _ = crate::auth::verify_password(b.password, "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()).await;
        return Err(bad_login());
    };
    let Some(hash) = hash else { return Err(bad_login()) };
    if !crate::auth::verify_password(b.password, hash).await {
        return Err(bad_login());
    }
    if user.disabled || !is_admin(&state.cfg, &user, admin_flag(&state, user.id).await?) {
        tracing::warn!(target: "dcb::admin", user = user.id, %ip, "admin panel login refused: not an admin");
        return Err(ApiError::field("login", "NOT_ADMIN", "This account isn't an admin on this server."));
    }
    if user.mfa_enabled {
        match b.code.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
            None => return Err(ApiError::field("code", "MFA_REQUIRED", "Enter a code from your authenticator app, or a backup code.")),
            Some(code) => super::mfa::check_factor(&state, user.id, "totp", code, "")
                .await
                .map_err(|_| ApiError::field("code", "INVALID_CODE", "That code isn't right."))?,
        }
    }
    let token = random_hex(32);
    let csrf = random_hex(32);
    let hours = state.cfg.admin.session_hours.max(1);
    sqlx::query("DELETE FROM admin_sessions WHERE expires_at < now()").execute(&state.db).await?;
    sqlx::query("INSERT INTO admin_sessions (id_hash, user_id, csrf, ip, expires_at) VALUES ($1,$2,$3,$4, now() + make_interval(hours => $5::int))")
        .bind(sha256_hex(&token))
        .bind(user.id)
        .bind(&csrf)
        .bind(&ip)
        .bind(hours as i32)
        .execute(&state.db)
        .await?;
    let admin = Admin { user, csrf: csrf.clone(), ip };
    log(&state, Some(&admin), "login", "user", Some(admin.user.id), json!({})).await;
    let cookie = format!(
        "{}={token}; Max-Age={}; Path=/; HttpOnly; SameSite=Strict{}",
        cookie_name(&state),
        hours as u64 * 3600,
        if secure(&state) { "; Secure" } else { "" }
    );
    let mut res = Json(json!({"csrf": csrf, "user": user_json(&admin.user, true)})).into_response();
    if let Ok(v) = cookie.parse() {
        res.headers_mut().insert(header::SET_COOKIE, v);
    }
    Ok(locked_down(res))
}

async fn logout(AxState(state): AxState<State>, admin: Admin, headers: HeaderMap) -> ApiResult<Response> {
    if let Some(token) = read_cookie(&headers, cookie_name(&state)) {
        sqlx::query("DELETE FROM admin_sessions WHERE id_hash = $1").bind(sha256_hex(token)).execute(&state.db).await?;
    }
    log(&state, Some(&admin), "logout", "user", Some(admin.user.id), json!({})).await;
    let mut res = no_content();
    let clear = format!("{}=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict{}", cookie_name(&state), if secure(&state) { "; Secure" } else { "" });
    if let Ok(v) = clear.parse() {
        res.headers_mut().insert(header::SET_COOKIE, v);
    }
    Ok(res)
}

async fn me(AxState(state): AxState<State>, admin: Admin) -> Json<Value> {
    Json(json!({
        "csrf": admin.csrf,
        "user": user_json(&admin.user, true),
        "instance": state.cfg.instance.name,
    }))
}

// ---- Stats ---------------------------------------------------------------------------------

async fn stats(AxState(state): AxState<State>, _admin: Admin) -> ApiResult<Json<Value>> {
    let db = &state.db;
    let (users, bots, disabled, banned, admins, new_day, new_week): (i64, i64, i64, i64, i64, i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE NOT bot),
                count(*) FILTER (WHERE bot),
                count(*) FILTER (WHERE disabled AND NOT self_disabled AND NOT bot),
                count(*) FILTER (WHERE ban_reason IS NOT NULL),
                count(*) FILTER (WHERE admin),
                count(*) FILTER (WHERE NOT bot AND created_at > now() - interval '1 day'),
                count(*) FILTER (WHERE NOT bot AND created_at > now() - interval '7 days')
         FROM users WHERE NOT deleted",
    )
    .fetch_one(db)
    .await?;
    let guilds: i64 = sqlx::query_scalar("SELECT count(*) FROM guilds").fetch_one(db).await?;
    let channels: i64 = sqlx::query_scalar("SELECT count(*) FROM channels").fetch_one(db).await?;
    // An exact count of messages reads the whole table; the planner's estimate is enough here.
    let messages: f64 = sqlx::query_scalar("SELECT greatest(reltuples, 0)::float8 FROM pg_class WHERE oid = 'messages'::regclass").fetch_one(db).await?;
    let db_bytes: i64 = sqlx::query_scalar("SELECT pg_database_size(current_database())").fetch_one(db).await?;
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_sessions WHERE NOT revoked AND last_used > now() - interval '1 day'").fetch_one(db).await?;
    let (mode, from_panel) = registration_setting(&state).await;
    Ok(Json(json!({
        "users": users,
        "bots": bots,
        "disabled_users": disabled,
        "banned_users": banned,
        "admins": admins,
        "new_users_day": new_day,
        "new_users_week": new_week,
        "guilds": guilds,
        "channels": channels,
        "messages_estimate": messages as i64,
        "database_bytes": db_bytes,
        "active_sessions_day": sessions,
        // Counted by this process only; other gateway nodes have their own.
        "gateway_connections": state.gateway.connections.load(std::sync::atomic::Ordering::Relaxed),
        "gateway_sessions": state.gateway.sessions.len(),
        "version": env!("CARGO_PKG_VERSION"),
        "registration": {"mode": mode, "from_panel": from_panel, "config_mode": state.cfg.registration.mode},
    })))
}

// ---- Registration ----------------------------------------------------------------------------

async fn get_registration(AxState(state): AxState<State>, _admin: Admin) -> Json<Value> {
    let (mode, from_panel) = registration_setting(&state).await;
    Json(json!({"mode": mode, "from_panel": from_panel, "config_mode": state.cfg.registration.mode}))
}

#[derive(Deserialize)]
struct RegistrationBody {
    /// "open", "invite" or "closed"; null goes back to the config file's setting.
    mode: Option<String>,
}

async fn set_registration(AxState(state): AxState<State>, admin: Admin, Json(b): Json<RegistrationBody>) -> ApiResult<Json<Value>> {
    if let Some(m) = &b.mode {
        if !MODES.contains(&m.as_str()) {
            return Err(ApiError::field("mode", "BASE_TYPE_CHOICES", "Value must be one of ('open', 'invite', 'closed')."));
        }
    }
    let before = registration_mode(&state).await;
    store_registration_mode(&state.cfg, &state.db, b.mode.as_deref(), Some(admin.user.id)).await?;
    let (mode, from_panel) = registration_setting(&state).await;
    log(&state, Some(&admin), "registration.set", "instance", None, json!({"from": before, "to": mode, "from_panel": from_panel})).await;
    Ok(Json(json!({"mode": mode, "from_panel": from_panel, "config_mode": state.cfg.registration.mode})))
}

// ---- Users -------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct ListQuery {
    q: Option<String>,
    filter: Option<String>,
    offset: Option<i64>,
    limit: Option<i64>,
}

fn page_of(q: &ListQuery) -> (i64, i64) {
    (q.offset.unwrap_or(0).max(0), q.limit.unwrap_or(50).clamp(1, 200))
}

fn like_pattern(q: &str) -> String {
    let escaped = q.trim().replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_");
    format!("%{escaped}%")
}

fn user_json(u: &UserRow, admin: bool) -> Value {
    json!({
        "id": u.id.to_string(),
        "username": u.username,
        "discriminator": u.discriminator_str(),
        "global_name": u.global_name,
        "avatar": u.avatar,
        "email": u.email,
        "phone": u.phone,
        "verified": u.verified,
        "mfa_enabled": u.mfa_enabled,
        "bot": u.bot,
        "disabled": u.disabled,
        "self_disabled": u.self_disabled,
        "deleted": u.deleted,
        "deletion_scheduled_at": u.deletion_scheduled_at,
        "admin": admin,
        "created_at": crate::snowflake::to_datetime(u.id),
    })
}

async fn list_users(AxState(state): AxState<State>, _admin: Admin, Query(q): Query<ListQuery>) -> ApiResult<Json<Value>> {
    let (offset, limit) = page_of(&q);
    let search = q.q.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let id = search.and_then(|s| s.parse::<i64>().ok());
    let filter = match q.filter.as_deref().unwrap_or("all") {
        "admins" => "admin",
        "disabled" => "disabled AND NOT self_disabled",
        "banned" => "ban_reason IS NOT NULL",
        "bots" => "bot",
        "people" => "NOT bot",
        "deleted" => "deleted",
        _ => "TRUE",
    };
    let deleted_too = q.filter.as_deref() == Some("deleted");
    let sql = format!(
        "SELECT {USER_COLUMNS}, admin, ban_reason, created_at,
            (SELECT count(*) FROM members m WHERE m.user_id = users.id) AS guild_count,
            count(*) OVER () AS total
         FROM users
         WHERE ({filter}) AND ($4 OR NOT deleted)
           AND ($1::text IS NULL OR username ILIKE $1 OR global_name ILIKE $1 OR email ILIKE $1 OR phone ILIKE $1 OR id = $2)
         ORDER BY id DESC OFFSET $3 LIMIT {limit}"
    );
    let rows = sqlx::query(&sql)
        .bind(search.map(like_pattern))
        .bind(id)
        .bind(offset)
        .bind(deleted_too)
        .fetch_all(&state.db)
        .await?;
    use sqlx::{FromRow, Row};
    let mut total = 0i64;
    let mut out = Vec::with_capacity(rows.len());
    for r in &rows {
        let u = UserRow::from_row(r)?;
        let flag: bool = r.try_get("admin")?;
        total = r.try_get("total")?;
        let mut v = user_json(&u, is_admin(&state.cfg, &u, flag));
        v["admin_in_db"] = json!(flag);
        v["ban_reason"] = json!(r.try_get::<Option<String>, _>("ban_reason")?);
        v["guild_count"] = json!(r.try_get::<i64, _>("guild_count")?);
        v["created_at"] = json!(r.try_get::<chrono::DateTime<chrono::Utc>, _>("created_at")?);
        out.push(v);
    }
    Ok(Json(json!({"users": out, "total": total, "offset": offset, "limit": limit})))
}

async fn load_user(state: &State, id: &str) -> ApiResult<(UserRow, bool, Option<String>)> {
    let id = super::parse_id("id", id)?;
    let u = crate::db::user(&state.db, id).await?.ok_or_else(ApiError::unknown_user)?;
    let (flag, reason): (bool, Option<String>) = sqlx::query_as("SELECT admin, ban_reason FROM users WHERE id = $1").bind(id).fetch_one(&state.db).await?;
    Ok((u, flag, reason))
}

async fn get_user(AxState(state): AxState<State>, _admin: Admin, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    let (u, flag, reason) = load_user(&state, &id).await?;
    let mut v = user_json(&u, is_admin(&state.cfg, &u, flag));
    v["admin_in_db"] = json!(flag);
    v["ban_reason"] = json!(reason);
    let guilds: Vec<(i64, String, bool)> = sqlx::query_as(
        "SELECT g.id, g.name, g.owner_id = $1 FROM members m JOIN guilds g ON g.id = m.guild_id WHERE m.user_id = $1 ORDER BY g.id LIMIT 200",
    )
    .bind(u.id)
    .fetch_all(&state.db)
    .await?;
    v["guilds"] = guilds.into_iter().map(|(id, name, owner)| json!({"id": id.to_string(), "name": name, "owner": owner})).collect();
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_sessions WHERE user_id = $1 AND NOT revoked").bind(u.id).fetch_one(&state.db).await?;
    v["sessions"] = json!(sessions);
    Ok(Json(v))
}

/// Logs a user out everywhere: tokens, recorded sessions, open gateway connections and panel logins.
async fn kick(state: &State, user_id: i64) -> ApiResult<()> {
    // One second ahead, so tokens issued this very second stop working too.
    sqlx::query("UPDATE users SET tokens_valid_after = now() + interval '1 second' WHERE id = $1").bind(user_id).execute(&state.db).await?;
    sqlx::query("UPDATE auth_sessions SET revoked = true WHERE user_id = $1 AND NOT revoked").bind(user_id).execute(&state.db).await?;
    sqlx::query("DELETE FROM admin_sessions WHERE user_id = $1").bind(user_id).execute(&state.db).await?;
    state.dispatch_user(user_id, "__LOGOUT", json!({}));
    Ok(())
}

#[derive(Deserialize, Default)]
struct ActionBody {
    reason: Option<String>,
}

async fn user_action(
    AxState(state): AxState<State>,
    admin: Admin,
    Path((id, action)): Path<(String, String)>,
    body: Option<Json<ActionBody>>,
) -> ApiResult<Json<Value>> {
    let (u, flag, _) = load_user(&state, &id).await?;
    let reason = body.and_then(|Json(b)| b.reason).map(|r| r.trim().chars().take(500).collect::<String>()).filter(|r| !r.is_empty());
    if u.deleted {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 0, "This account has been deleted."));
    }
    let own = u.id == admin.user.id;
    match action.as_str() {
        "disable" | "ban" => {
            if own {
                return Err(forbidden("You can't disable or ban your own account here."));
            }
            sqlx::query("UPDATE users SET disabled = true, self_disabled = false, deletion_scheduled_at = NULL, ban_reason = CASE WHEN $2 THEN $3 ELSE ban_reason END WHERE id = $1")
                .bind(u.id)
                .bind(action == "ban")
                .bind(reason.clone().unwrap_or_else(|| "Banned by an admin".into()))
                .execute(&state.db)
                .await?;
            kick(&state, u.id).await?;
        }
        "enable" | "unban" => {
            sqlx::query("UPDATE users SET disabled = false, self_disabled = false, deletion_scheduled_at = NULL, ban_reason = NULL WHERE id = $1")
                .bind(u.id)
                .execute(&state.db)
                .await?;
        }
        "logout" => kick(&state, u.id).await?,
        "grant-admin" => {
            if u.bot {
                return Err(ApiError::coded(StatusCode::BAD_REQUEST, 0, "Bots can't be admins."));
            }
            sqlx::query("UPDATE users SET admin = true WHERE id = $1").bind(u.id).execute(&state.db).await?;
        }
        "revoke-admin" => {
            if own {
                return Err(forbidden("You can't remove your own admin rights here."));
            }
            sqlx::query("UPDATE users SET admin = false WHERE id = $1").bind(u.id).execute(&state.db).await?;
            sqlx::query("DELETE FROM admin_sessions WHERE user_id = $1").bind(u.id).execute(&state.db).await?;
        }
        "verify-email" => {
            sqlx::query("UPDATE users SET verified = true WHERE id = $1").bind(u.id).execute(&state.db).await?;
        }
        _ => return Err(ApiError::NotFound),
    }
    log(&state, Some(&admin), &format!("user.{action}"), "user", Some(u.id), json!({"username": u.username, "reason": reason, "was_admin": flag})).await;
    let (u, flag, reason) = load_user(&state, &id).await?;
    let mut v = user_json(&u, is_admin(&state.cfg, &u, flag));
    v["admin_in_db"] = json!(flag);
    v["ban_reason"] = json!(reason);
    Ok(Json(v))
}

async fn delete_user(AxState(state): AxState<State>, admin: Admin, Path(id): Path<String>) -> ApiResult<Response> {
    let (u, _, _) = load_user(&state, &id).await?;
    if u.id == admin.user.id {
        return Err(forbidden("You can't delete your own account here."));
    }
    if u.deleted {
        return Ok(no_content());
    }
    // Servers they own go too: nobody could manage them afterwards.
    let owned: Vec<(i64, String)> = sqlx::query_as("SELECT id, name FROM guilds WHERE owner_id = $1").bind(u.id).fetch_all(&state.db).await?;
    for (gid, _) in &owned {
        super::guilds::erase_guild(&state, *gid).await?;
    }
    kick(&state, u.id).await?;
    if u.bot {
        sqlx::query("UPDATE users SET disabled = true WHERE id = $1").bind(u.id).execute(&state.db).await?;
    }
    super::mfa::erase_user(&state, u.id).await?;
    let names: Vec<&str> = owned.iter().map(|(_, n)| n.as_str()).collect();
    log(&state, Some(&admin), "user.delete", "user", Some(u.id), json!({"username": u.username, "deleted_guilds": names})).await;
    Ok(no_content())
}

// ---- Guilds ----------------------------------------------------------------------------------------

async fn list_guilds(AxState(state): AxState<State>, _admin: Admin, Query(q): Query<ListQuery>) -> ApiResult<Json<Value>> {
    let (offset, limit) = page_of(&q);
    let search = q.q.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let id = search.and_then(|s| s.parse::<i64>().ok());
    let rows: Vec<(i64, String, Option<String>, i64, Option<String>, i64, i64, i64)> = sqlx::query_as(&format!(
        "SELECT g.id, g.name, g.icon, g.owner_id, u.username,
            (SELECT count(*) FROM members m WHERE m.guild_id = g.id),
            (SELECT count(*) FROM channels c WHERE c.guild_id = g.id),
            count(*) OVER ()
         FROM guilds g LEFT JOIN users u ON u.id = g.owner_id
         WHERE ($1::text IS NULL OR g.name ILIKE $1 OR g.id = $2 OR g.owner_id = $2)
         ORDER BY g.id DESC OFFSET $3 LIMIT {limit}"
    ))
    .bind(search.map(like_pattern))
    .bind(id)
    .bind(offset)
    .fetch_all(&state.db)
    .await?;
    let total = rows.first().map(|r| r.7).unwrap_or(0);
    let guilds: Vec<Value> = rows
        .into_iter()
        .map(|(id, name, icon, owner, owner_name, members, channels, _)| {
            json!({
                "id": id.to_string(), "name": name, "icon": icon,
                "owner_id": owner.to_string(), "owner_username": owner_name,
                "member_count": members, "channel_count": channels,
                "created_at": crate::snowflake::to_datetime(id),
            })
        })
        .collect();
    Ok(Json(json!({"guilds": guilds, "total": total, "offset": offset, "limit": limit})))
}

async fn delete_guild(AxState(state): AxState<State>, admin: Admin, Path(id): Path<String>) -> ApiResult<Response> {
    let gid = super::parse_id("id", &id)?;
    let name: Option<String> = sqlx::query_scalar("SELECT name FROM guilds WHERE id = $1").bind(gid).fetch_optional(&state.db).await?;
    let name = name.ok_or_else(ApiError::unknown_guild)?;
    super::guilds::erase_guild(&state, gid).await?;
    log(&state, Some(&admin), "guild.delete", "guild", Some(gid), json!({"name": name})).await;
    Ok(no_content())
}

// ---- Audit log -------------------------------------------------------------------------------------

async fn audit(AxState(state): AxState<State>, _admin: Admin, Query(q): Query<ListQuery>) -> ApiResult<Json<Value>> {
    let (offset, limit) = page_of(&q);
    let rows: Vec<(i64, chrono::DateTime<chrono::Utc>, Option<i64>, Option<String>, String, String, Option<i64>, Value, String)> = sqlx::query_as(&format!(
        "SELECT a.id, a.at, a.admin_id, u.username, a.action, a.target_type, a.target_id, a.detail, a.ip
         FROM admin_audit_log a LEFT JOIN users u ON u.id = a.admin_id
         ORDER BY a.id DESC OFFSET $1 LIMIT {limit}"
    ))
    .bind(offset)
    .fetch_all(&state.db)
    .await?;
    let entries: Vec<Value> = rows
        .into_iter()
        .map(|(id, at, admin_id, admin_name, action, tt, tid, detail, ip)| {
            json!({
                "id": id, "at": at, "admin_id": admin_id.map(|i| i.to_string()), "admin_username": admin_name,
                "action": action, "target_type": tt, "target_id": tid.map(|i| i.to_string()), "detail": detail, "ip": ip,
            })
        })
        .collect();
    Ok(Json(json!({"entries": entries, "offset": offset, "limit": limit})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_compare() {
        assert!(same("abc", "abc"));
        assert!(!same("abc", "abd"));
        assert!(!same("abc", "abcd"));
        assert!(!same("", "a"));
    }

    #[test]
    fn cookies_are_read_by_exact_name() {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, "x_dcb_admin=no; dcb_admin=yes; other=1".parse().unwrap());
        assert_eq!(read_cookie(&h, "dcb_admin"), Some("yes"));
        assert_eq!(read_cookie(&h, "missing"), None);
    }

    #[test]
    fn like_patterns_escape_wildcards() {
        assert_eq!(like_pattern(" a_b%c "), "%a\\_b\\%c%");
    }
}
