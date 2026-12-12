//! Registration and login.

use axum::extract::State as AxState;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};

use super::{no_content, Auth};
use crate::error::{ApiError, ApiResult, FormErrors};
use crate::state::State;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/auth/register", post(register))
        .route("/auth/login", post(login))
        .route("/auth/logout", post(logout))
        .route("/auth/location-metadata", get(location_metadata))
        .route("/auth/fingerprint", post(fingerprint))
        .route("/experiments", get(experiments))
        .route("/auth/sessions", get(sessions))
        .route("/auth/sessions/logout", post(logout_sessions))
        .route("/auth/password/validate", post(validate_password))
        .route("/auth/verify/resend", post(no_content_handler))
        .route("/auth/conditional/start", post(conditional_start))
}

async fn no_content_handler() -> Response {
    no_content()
}

#[derive(Deserialize)]
pub struct RegisterBody {
    pub username: Option<String>,
    pub global_name: Option<String>,
    pub password: Option<String>,
    pub email: Option<String>,
    pub date_of_birth: Option<String>,
    pub invite: Option<String>,
    #[serde(default)]
    pub consent: Option<bool>,
}

/// Rules for the new (pomelo) usernames: lowercase letters, digits, `_` and `.`.
pub fn validate_username(name: &str, min: usize, max: usize, errs: &mut FormErrors, field: &str) {
    let len = name.chars().count();
    if len < min || len > max {
        errs.add(field, "BASE_TYPE_BAD_LENGTH", format!("Must be between {min} and {max} in length."));
        return;
    }
    let ok_chars = name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '.');
    if !ok_chars || name.contains("..") {
        errs.add(
            field,
            "USERNAME_INVALID_CHARACTERS",
            "Username can only contain lowercase letters, numbers, underscores and periods, without two periods in a row.",
        );
    }
}

async fn register(AxState(state): AxState<State>, Json(body): Json<RegisterBody>) -> ApiResult<Json<Value>> {
    let cfg = &state.cfg;
    if cfg.registration.mode == "closed" {
        return Err(ApiError::coded(axum::http::StatusCode::FORBIDDEN, 50001, "Registration is disabled on this instance."));
    }
    let mut errs = FormErrors::default();

    let username = body
        .username
        .clone()
        .or_else(|| body.global_name.as_ref().map(|g| suggest_username(g)))
        .unwrap_or_default();
    if username.is_empty() {
        errs.add("username", "BASE_TYPE_REQUIRED", "This field is required");
    } else {
        validate_username(&username, cfg.limits.username_min, cfg.limits.username_max, &mut errs, "username");
    }
    let password = body.password.clone().unwrap_or_default();
    if password.is_empty() {
        errs.add("password", "BASE_TYPE_REQUIRED", "This field is required");
    } else if password.chars().count() < cfg.security.min_password_length {
        errs.add(
            "password",
            "PASSWORD_TOO_SHORT",
            format!("Must be at least {} characters long.", cfg.security.min_password_length),
        );
    }
    if let Some(email) = &body.email {
        if !email.contains('@') || email.len() > 320 {
            errs.add("email", "EMAIL_TYPE_INVALID_EMAIL", "Not a well formed email address.");
        } else if crate::db::email_taken(&state.db, email).await? {
            errs.add("email", "EMAIL_ALREADY_REGISTERED", "Email is already registered.");
        }
    }
    if let Some(g) = &body.global_name {
        if g.chars().count() > 32 {
            errs.add("global_name", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 32 in length.");
        }
    }
    let dob = match &body.date_of_birth {
        Some(d) => match chrono::NaiveDate::parse_from_str(d, "%Y-%m-%d") {
            Ok(date) => {
                let age = Utc::now().date_naive().years_since(date).unwrap_or(0);
                if age < cfg.registration.minimum_age {
                    errs.add("date_of_birth", "DATE_OF_BIRTH_UNDERAGE", "You need to be older to use this instance.");
                }
                Some(date)
            }
            Err(_) => {
                errs.add("date_of_birth", "DATE_TYPE_PARSE", "Could not parse date.");
                None
            }
        },
        None => {
            if cfg.registration.require_date_of_birth {
                errs.add("date_of_birth", "BASE_TYPE_REQUIRED", "This field is required");
            }
            None
        }
    };
    let invite = match &body.invite {
        Some(code) => {
            let inv = crate::db::invite(&state.db, code).await?;
            match inv {
                Some(i) if !i.expired() => Some(i),
                _ => {
                    errs.add("invite", "INVITE_INVALID", "The invite is invalid or has expired.");
                    None
                }
            }
        }
        None => {
            if cfg.registration.mode == "invite" {
                errs.add("invite", "BASE_TYPE_REQUIRED", "An invite is required to register on this instance.");
            }
            None
        }
    };
    if !username.is_empty() && crate::db::username_taken(&state.db, &username).await? {
        errs.add("username", "USERNAME_ALREADY_TAKEN", "Username is unavailable. Try adding numbers, letters, underscores _ , or periods.");
    }
    errs.into_result()?;

    let id = state.next_id();
    let hash = crate::auth::hash_password(password).await?;
    let res = sqlx::query(
        "INSERT INTO users (id, username, global_name, email, password_hash, date_of_birth, premium_type) VALUES ($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(id)
    .bind(&username)
    .bind(&body.global_name)
    .bind(&body.email)
    .bind(&hash)
    .bind(dob)
    .bind(cfg.features.premium_type as i16)
    .execute(&state.db)
    .await;
    if let Err(sqlx::Error::Database(e)) = &res {
        if e.is_unique_violation() {
            match e.constraint() {
                Some("users_username_unique") => return Err(ApiError::field("username", "USERNAME_ALREADY_TAKEN", "Username is unavailable.")),
                Some("users_email_unique") => return Err(ApiError::field("email", "EMAIL_ALREADY_REGISTERED", "Email is already registered.")),
                _ => {}
            }
        }
    }
    res?;

    if let Some(inv) = invite {
        // Best effort: a broken invite should not fail registration.
        if let Err(e) = super::invites::join_with_invite(&state, id, &inv).await {
            tracing::warn!("joining with registration invite failed: {e:?}");
        }
    }

    let token = crate::auth::create_token(&cfg.security.token_secret, id, Utc::now().timestamp());
    Ok(Json(json!({ "token": token, "show_verification_form": false })))
}

fn suggest_username(global: &str) -> String {
    let s: String = global
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_' || *c == '.')
        .collect();
    let s = if s.len() < 2 { format!("user{s}") } else { s };
    s.chars().take(26).collect::<String>() + &format!("{:04}", rand::random::<u16>() % 10000)
}

#[derive(Deserialize)]
struct LoginBody {
    login: String,
    password: String,
    #[serde(default)]
    undelete: bool,
}

async fn login(AxState(state): AxState<State>, Json(body): Json<LoginBody>) -> ApiResult<Json<Value>> {
    let invalid = || {
        let mut f = FormErrors::default();
        f.add("login", "INVALID_LOGIN", "Login or password is invalid.");
        f.add("password", "INVALID_LOGIN", "Login or password is invalid.");
        ApiError::Form(f)
    };
    let Some((user, hash)) = crate::db::user_for_login(&state.db, body.login.trim()).await? else {
        // Spend comparable time to avoid telling which logins exist.
        let _ = crate::auth::verify_password(body.password, "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()).await;
        return Err(invalid());
    };
    let Some(hash) = hash else { return Err(invalid()) };
    if !crate::auth::verify_password(body.password, hash).await {
        return Err(invalid());
    }
    if user.disabled {
        if !user.self_disabled {
            return Err(ApiError::field("login", "ACCOUNT_DISABLED", "This account is disabled."));
        }
        // The client offers to restore it, then logs in again with `undelete`.
        if !body.undelete {
            return Err(match user.deletion_scheduled_at {
                Some(_) => ApiError::coded(axum::http::StatusCode::BAD_REQUEST, 20011, "This account is scheduled for deletion."),
                None => ApiError::coded(axum::http::StatusCode::BAD_REQUEST, 20013, "This account is disabled."),
            });
        }
    }
    if user.mfa_enabled {
        return Ok(Json(super::mfa::login_challenge(&state, &user, body.undelete && user.self_disabled).await?));
    }
    finish_login(&state, &user, body.undelete && user.self_disabled).await
}

/// Issues the token once every check has passed, restoring a self-disabled account if asked.
pub async fn finish_login(state: &State, user: &crate::models::UserRow, undelete: bool) -> ApiResult<Json<Value>> {
    let now = Utc::now();
    if user.disabled {
        if !(undelete && user.self_disabled) {
            return Err(ApiError::coded(axum::http::StatusCode::BAD_REQUEST, 20013, "This account is disabled."));
        }
        let cutoff = chrono::DateTime::from_timestamp(now.timestamp(), 0).unwrap_or(now);
        sqlx::query("UPDATE users SET disabled = false, self_disabled = false, deletion_scheduled_at = NULL, tokens_valid_after = $2 WHERE id = $1")
            .bind(user.id)
            .bind(cutoff)
            .execute(&state.db)
            .await?;
    }
    let token = crate::auth::create_token(&state.cfg.security.token_secret, user.id, now.timestamp());
    Ok(Json(json!({
        "user_id": user.id.to_string(),
        "token": token,
        "user_settings": {"locale": user.locale, "theme": "dark"},
    })))
}

/// POST /auth/logout: ends the session of the token used.
async fn logout(AxState(state): AxState<State>, auth: Option<Auth>, headers: axum::http::HeaderMap) -> ApiResult<Response> {
    if let (Some(Auth(me)), Some(tok)) = (auth, headers.get("authorization").and_then(|v| v.to_str().ok())) {
        if !me.bot {
            revoke_sessions(&state, me.id, &[crate::auth::session_hash(tok)]).await?;
        }
    }
    Ok(no_content())
}

/// Marks sessions logged out and drops gateway connections that used them.
async fn revoke_sessions(state: &State, user_id: i64, hashes: &[String]) -> ApiResult<()> {
    let done: Vec<String> = sqlx::query_scalar("UPDATE auth_sessions SET revoked = true WHERE user_id = $1 AND id_hash = ANY($2) RETURNING id_hash")
        .bind(user_id)
        .bind(hashes)
        .fetch_all(&state.db)
        .await?;
    if !done.is_empty() {
        state.dispatch_user(user_id, crate::gateway::AUTH_SESSIONS_REVOKED, json!({"hashes": done}));
    }
    Ok(())
}

async fn location_metadata(AxState(state): AxState<State>) -> Json<Value> {
    Json(json!({
        "consent_required": false,
        "country_code": state.cfg.instance.country_code,
        "promotional_email_opt_in": {"required": false, "pre_checked": false},
    }))
}

fn random_fingerprint(state: &State) -> String {
    use base64::Engine;
    let r: [u8; 20] = rand::random();
    format!("{}.{}", state.next_id(), base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r))
}

async fn fingerprint(AxState(state): AxState<State>) -> Json<Value> {
    Json(json!({ "fingerprint": random_fingerprint(&state) }))
}

async fn experiments(AxState(state): AxState<State>, auth: Option<Auth>) -> Json<Value> {
    let mut v = json!({ "assignments": [], "guild_experiments": [] });
    if auth.is_none() {
        v["fingerprint"] = json!(random_fingerprint(&state));
    }
    Json(v)
}

/// GET /auth/sessions: the 50 most recently used sessions still logged in.
async fn sessions(AxState(state): AxState<State>, Auth(me): Auth) -> ApiResult<Json<Value>> {
    let rows: Vec<(String, chrono::DateTime<Utc>, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT id_hash, last_used, os, platform FROM auth_sessions WHERE user_id = $1 AND NOT revoked ORDER BY last_used DESC LIMIT 50",
    )
    .bind(me.id)
    .fetch_all(&state.db)
    .await?;
    let list: Vec<Value> = rows
        .into_iter()
        .map(|(h, t, os, platform)| json!({"id_hash": h, "approx_last_used_time": crate::models::ts(&t), "client_info": {"os": os, "platform": platform, "location": null}}))
        .collect();
    Ok(Json(json!({ "user_sessions": list })))
}

#[derive(Deserialize)]
struct LogoutSessions {
    session_id_hashes: Vec<String>,
}

/// POST /auth/sessions/logout: log out other devices.
async fn logout_sessions(AxState(state): AxState<State>, Auth(me): Auth, headers: axum::http::HeaderMap, Json(b): Json<LogoutSessions>) -> ApiResult<Response> {
    if b.session_id_hashes.is_empty() || b.session_id_hashes.len() > 64 {
        return Err(ApiError::field("session_id_hashes", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 64 in length."));
    }
    super::mfa::require_mfa(&state, &me, &headers).await?;
    revoke_sessions(&state, me.id, &b.session_id_hashes).await?;
    Ok(no_content())
}

#[derive(Deserialize)]
struct PasswordCheck {
    password: String,
}

/// Rough strength score, 0 (weak) to 4 (strong), from length and character variety.
fn password_strength(p: &str) -> u8 {
    let n = p.chars().count();
    let classes = [p.chars().any(|c| c.is_lowercase()), p.chars().any(|c| c.is_uppercase()), p.chars().any(|c| c.is_ascii_digit()), p.chars().any(|c| !c.is_alphanumeric())]
        .iter()
        .filter(|x| **x)
        .count();
    let distinct = p.chars().collect::<std::collections::HashSet<_>>().len();
    let mut score: u8 = match n {
        0..=7 => 0,
        8..=9 => 1,
        10..=13 => 2,
        _ => 3,
    };
    if classes >= 3 && n >= 10 {
        score += 1;
    }
    if distinct <= 3 {
        score = 0;
    }
    score.min(4)
}

/// POST /auth/password/validate
async fn validate_password(AxState(state): AxState<State>, Json(b): Json<PasswordCheck>) -> Json<Value> {
    let n = b.password.chars().count();
    let strength = password_strength(&b.password);
    let valid = n >= state.cfg.security.min_password_length && n <= 72 && strength >= 1;
    Json(json!({"valid": valid, "password_strength": strength}))
}

async fn conditional_start() -> Json<Value> {
    Json(json!({ "ticket": null }))
}

impl axum::extract::OptionalFromRequestParts<State> for Auth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &State,
    ) -> Result<Option<Self>, Self::Rejection> {
        match parts.headers.get("authorization").and_then(|v| v.to_str().ok()) {
            None => Ok(None),
            Some(h) => Ok(super::authenticate(state, h).await?.map(Auth)),
        }
    }
}

