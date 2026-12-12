//! Mail-backed account flows: email verification, password reset, one-time
//! login and changing a verified email address.

use axum::extract::State as AxState;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{post, put};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::{no_content, Auth};
use crate::error::{ApiError, ApiResult};
use crate::models::UserRow;
use crate::state::State;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/auth/forgot", post(forgot))
        .route("/auth/reset", post(reset))
        .route("/auth/one-time-login", post(one_time_login))
        .route("/auth/verify", post(verify))
        .route("/auth/verify/resend", post(resend))
        .route("/users/@me/email", put(email_challenge))
        .route("/users/@me/email/verify-code", post(email_code))
}

pub const VERIFY: &str = "verify";
pub const RESET: &str = "reset";
pub const ONE_TIME_LOGIN: &str = "one_time_login";
pub const EMAIL_CHANGE: &str = "email_change";

/// Least time between two mails of one kind to one account.
const RESEND_GAP_SECS: i64 = 60;

fn hash(secret: &str) -> String {
    Sha256::digest(secret.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn web_url(state: &State) -> String {
    let m = &state.cfg.mail;
    let base = if m.web_url.is_empty() { &state.cfg.api.public_url } else { &m.web_url };
    base.trim_end_matches('/').to_string()
}

fn instance(state: &State) -> &str {
    &state.cfg.instance.name
}

/// Makes a single-use secret for `user_id`, replacing older ones of the same kind.
pub async fn issue(state: &State, user_id: i64, kind: &str, email: Option<&str>, ttl_secs: i64) -> ApiResult<String> {
    let secret = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>());
    let mut tx = state.db.begin().await?;
    sqlx::query("DELETE FROM email_tokens WHERE user_id = $1 AND kind = $2").bind(user_id).bind(kind).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO email_tokens (token_hash, user_id, kind, email, expires_at) VALUES ($1, $2, $3, $4, $5)")
        .bind(hash(&secret))
        .bind(user_id)
        .bind(kind)
        .bind(email)
        .bind(Utc::now() + Duration::seconds(ttl_secs))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(secret)
}

/// Looks a secret up without using it: `(user_id, email)` while it is still valid.
pub async fn peek(state: &State, secret: &str, kind: &str) -> ApiResult<Option<(i64, Option<String>)>> {
    Ok(sqlx::query_as("SELECT user_id, email FROM email_tokens WHERE token_hash = $1 AND kind = $2 AND expires_at > now()")
        .bind(hash(secret))
        .bind(kind)
        .fetch_optional(&state.db)
        .await?)
}

/// Uses a secret up: `(user_id, email)` if it was still valid. Only one caller can win.
pub async fn take(state: &State, secret: &str, kind: &str) -> ApiResult<Option<(i64, Option<String>)>> {
    Ok(sqlx::query_as("DELETE FROM email_tokens WHERE token_hash = $1 AND kind = $2 AND expires_at > now() RETURNING user_id, email")
        .bind(hash(secret))
        .bind(kind)
        .fetch_optional(&state.db)
        .await?)
}

/// Whether a mail of this kind went to the account within the last minute.
async fn sent_recently(state: &State, user_id: i64, kind: &str) -> ApiResult<bool> {
    Ok(sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM email_tokens WHERE user_id = $1 AND kind = $2 AND created_at > now() - make_interval(secs => $3))")
        .bind(user_id)
        .bind(kind)
        .bind(RESEND_GAP_SECS as f64)
        .fetch_one(&state.db)
        .await?)
}

/// Mails a verification link for the account's current address.
pub async fn send_verification(state: &State, user_id: i64, email: &str) -> ApiResult<()> {
    let token = issue(state, user_id, VERIFY, Some(email), state.cfg.mail.verify_ttl_secs).await?;
    let link = format!("{}/verify#token={token}", web_url(state));
    state.mail.send(
        email,
        &format!("Verify your email address for {}", instance(state)),
        format!("Open this link to verify your email address:\n\n{link}\n\nIf you didn't ask for this, you can ignore this message.\n"),
    );
    Ok(())
}

async fn user_by_email(state: &State, email: &str) -> ApiResult<Option<UserRow>> {
    let id: Option<i64> = sqlx::query_scalar("SELECT id FROM users WHERE lower(email) = lower($1) AND NOT deleted AND NOT bot")
        .bind(email)
        .fetch_optional(&state.db)
        .await?;
    match id {
        Some(id) => Ok(crate::db::user(&state.db, id).await?),
        None => Ok(None),
    }
}

fn bad_token(message: &str) -> ApiError {
    ApiError::field("token", "INVALID_TOKEN", message.to_string())
}

#[derive(Deserialize)]
struct Forgot {
    login: String,
}

/// POST /auth/forgot. The answer is the same whether or not the address has an
/// account, so it can't be used to find out who is registered.
async fn forgot(AxState(state): AxState<State>, Json(b): Json<Forgot>) -> ApiResult<Json<Value>> {
    let login = b.login.trim();
    if !login.contains('@') {
        return super::recovery::forgot_phone(&state, login).await;
    }
    let cfg = &state.cfg.mail;
    if let Some(user) = user_by_email(&state, login).await? {
        if !sent_recently(&state, user.id, RESET).await? {
            let email = user.email.clone().unwrap_or_default();
            let token = issue(&state, user.id, RESET, Some(&email), cfg.reset_ttl_secs).await?;
            let base = web_url(&state);
            let mut body = format!("Someone asked to reset the password for {} on {}. Open this link to choose a new password:\n\n{base}/reset#token={token}\n", user.username, instance(&state));
            if cfg.one_time_login && !user.mfa_enabled {
                let ticket = issue(&state, user.id, ONE_TIME_LOGIN, Some(&email), cfg.reset_ttl_secs).await?;
                body.push_str(&format!("\nOr sign in once without changing it:\n\n{base}/login?login_ticket={ticket}\n"));
            }
            body.push_str("\nIf you didn't ask for this, you can ignore this message.\n");
            state.mail.send(&email, &format!("Reset your {} password", instance(&state)), body);
        }
    }
    let method = if cfg.one_time_login { "one_time_login" } else { "password_reset" };
    Ok(Json(json!({ "method": method })))
}

#[derive(Deserialize)]
struct Reset {
    token: String,
    password: String,
    method: Option<String>,
    ticket: Option<String>,
    code: Option<String>,
}

/// POST /auth/reset: sets a new password from a reset link, asking for the second factor first when the account has one.
async fn reset(AxState(state): AxState<State>, Json(b): Json<Reset>) -> ApiResult<Json<Value>> {
    let len = b.password.chars().count();
    let min = state.cfg.security.min_password_length.max(8);
    if len < min || len > 72 {
        return Err(ApiError::field("password", "BASE_TYPE_BAD_LENGTH", format!("Must be between {min} and 72 in length.")));
    }
    let Some((user_id, email)) = peek(&state, &b.token, RESET).await? else {
        // Not a mailed link: a token from verifying a phone number.
        return super::recovery::reset_phone(&state, &b.token, b.password, b.method.as_deref(), b.ticket.as_deref(), b.code.as_deref()).await;
    };
    let user = crate::db::user(&state.db, user_id).await?.ok_or_else(|| bad_token("Invalid password reset token"))?;
    if !same_address(&user.email, &email) {
        // The address changed after the link went out.
        return Err(bad_token("Invalid password reset token"));
    }
    if user.mfa_enabled {
        match (&b.ticket, &b.code) {
            (Some(ticket), Some(code)) => {
                let kind = b.method.as_deref().unwrap_or("totp");
                let checked = super::mfa::check_reset_factor(&state, ticket, kind, code).await?;
                if checked != user_id {
                    return Err(ApiError::coded(StatusCode::BAD_REQUEST, 60008, "Invalid two-factor auth ticket"));
                }
            }
            _ => return Ok(Json(super::mfa::reset_challenge(&state, &user).await?)),
        }
    }
    if take(&state, &b.token, RESET).await?.is_none() {
        return Err(bad_token("Invalid password reset token"));
    }
    let hash = crate::auth::hash_password(b.password).await?;
    let now = Utc::now();
    let cutoff = crate::auth::cutoff(now);
    let mut tx = state.db.begin().await?;
    sqlx::query("UPDATE users SET password_hash = $2, tokens_valid_after = $3 WHERE id = $1").bind(user_id).bind(hash).bind(cutoff).execute(&mut *tx).await?;
    // The link proved the mailbox is theirs.
    sqlx::query("UPDATE users SET verified = true WHERE id = $1 AND email IS NOT DISTINCT FROM $2").bind(user_id).bind(&email).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM email_tokens WHERE user_id = $1 AND kind IN ('reset', 'one_time_login')").bind(user_id).execute(&mut *tx).await?;
    tx.commit().await?;
    super::auth::revoke_other_sessions(&state, user_id, None).await?;
    super::oauth2::revoke_all_grants(&state, user_id).await?;
    let user = crate::db::user(&state.db, user_id).await?.ok_or_else(|| bad_token("Invalid password reset token"))?;
    super::auth::finish_login(&state, &user, false).await
}

#[derive(Deserialize)]
struct OneTimeLogin {
    ticket: String,
}

/// Whether a mailed link still goes to the account's current address.
fn same_address(current: &Option<String>, mailed: &Option<String>) -> bool {
    match (current, mailed) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => false,
    }
}

/// Drops the mailed links that sign in or reset the password, when the address or
/// password they were sent for changes.
pub async fn drop_sign_in_links(tx: &mut sqlx::PgConnection, user_id: i64) -> ApiResult<()> {
    sqlx::query("DELETE FROM email_tokens WHERE user_id = $1 AND kind IN ('reset', 'one_time_login', 'verify')").bind(user_id).execute(tx).await?;
    Ok(())
}

/// POST /auth/one-time-login: signs in once with the link from a password reset mail.
async fn one_time_login(AxState(state): AxState<State>, Json(b): Json<OneTimeLogin>) -> ApiResult<Json<Value>> {
    let invalid = || ApiError::field("ticket", "INVALID_TOKEN", "Invalid one-time login token");
    let (user_id, email) = take(&state, &b.ticket, ONE_TIME_LOGIN).await?.ok_or_else(invalid)?;
    let user = crate::db::user(&state.db, user_id).await?.ok_or_else(invalid)?;
    // Two-factor may have been turned on, or the address changed, after the mail went out.
    if user.mfa_enabled || !same_address(&user.email, &email) {
        return Err(invalid());
    }
    super::auth::finish_login(&state, &user, false).await
}

#[derive(Deserialize)]
struct Verify {
    token: String,
}

/// POST /auth/verify: marks the address from a verification link as verified.
async fn verify(AxState(state): AxState<State>, auth: Option<Auth>, Json(b): Json<Verify>) -> ApiResult<Json<Value>> {
    let invalid = || bad_token("Invalid email verification token");
    let (user_id, email) = take(&state, &b.token, VERIFY).await?.ok_or_else(invalid)?;
    let updated = sqlx::query("UPDATE users SET verified = true WHERE id = $1 AND lower(email) = lower($2)")
        .bind(user_id)
        .bind(email.as_deref().unwrap_or_default())
        .execute(&state.db)
        .await?
        .rows_affected();
    if updated == 0 {
        // The address changed after the link was sent.
        return Err(invalid());
    }
    let user = crate::db::user(&state.db, user_id).await?.ok_or_else(invalid)?;
    state.dispatch_user(user_id, "USER_UPDATE", user.private_json(state.cfg.features.premium_type));
    let signed_in_as_them = auth.is_some_and(|Auth(me)| me.id == user_id);
    let token = if !user.mfa_enabled || signed_in_as_them {
        Some(crate::auth::create_token(&state.cfg.security.token_secret, user_id, Utc::now().timestamp_millis()))
    } else {
        None
    };
    Ok(Json(json!({ "user_id": user_id.to_string(), "token": token })))
}

/// POST /auth/verify/resend
async fn resend(AxState(state): AxState<State>, Auth(me): Auth) -> ApiResult<Response> {
    let email = match (&me.email, me.verified) {
        (Some(e), false) => e.clone(),
        _ => return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50035, "This account has no unverified email address")),
    };
    if sent_recently(&state, me.id, VERIFY).await? {
        return Err(ApiError::coded(StatusCode::TOO_MANY_REQUESTS, 0, "A verification email was sent less than a minute ago"));
    }
    send_verification(&state, me.id, &email).await?;
    Ok(no_content())
}

fn code_hash(user_id: i64, code: &str) -> String {
    hash(&format!("{user_id}:{code}"))
}

/// PUT /users/@me/email: mails a code to the current, verified address before it can be changed.
async fn email_challenge(AxState(state): AxState<State>, Auth(me): Auth, headers: HeaderMap) -> ApiResult<Response> {
    let email = match (&me.email, me.verified) {
        (Some(e), true) => e.clone(),
        _ => return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50035, "This account has no verified email address to confirm the change with")),
    };
    super::mfa::require_mfa(&state, &me, &headers).await?;
    let recent: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM email_change_codes WHERE user_id = $1 AND created_at > now() - make_interval(secs => $2))")
        .bind(me.id)
        .bind(RESEND_GAP_SECS as f64)
        .fetch_one(&state.db)
        .await?;
    if recent {
        return Err(ApiError::coded(StatusCode::TOO_MANY_REQUESTS, 0, "A code was sent less than a minute ago"));
    }
    let code = format!("{:06}", rand::random::<u32>() % 1_000_000);
    sqlx::query(
        "INSERT INTO email_change_codes (user_id, code_hash, expires_at) VALUES ($1, $2, $3)
         ON CONFLICT (user_id) DO UPDATE SET code_hash = EXCLUDED.code_hash, attempts = 0, created_at = now(), expires_at = EXCLUDED.expires_at",
    )
    .bind(me.id)
    .bind(code_hash(me.id, &code))
    .bind(Utc::now() + Duration::seconds(state.cfg.mail.code_ttl_secs))
    .execute(&state.db)
    .await?;
    state.mail.send(
        &email,
        &format!("Your {} email change code", instance(&state)),
        format!("Your code to change the email address on your account is:\n\n{code}\n\nIf you didn't ask for this, someone may know your password.\n"),
    );
    Ok(no_content())
}

#[derive(Deserialize)]
struct EmailCode {
    code: String,
}

/// POST /users/@me/email/verify-code: trades the mailed code for the `email_token` that PATCH /users/@me needs.
async fn email_code(AxState(state): AxState<State>, Auth(me): Auth, Json(b): Json<EmailCode>) -> ApiResult<Json<Value>> {
    let bad = || ApiError::field("code", "INVALID_CODE", "Invalid verification code");
    // The try is counted as the code is read, so parallel guesses share the limit.
    let row: Option<String> = sqlx::query_scalar(
        "UPDATE email_change_codes SET attempts = attempts + 1 WHERE user_id = $1 AND expires_at > now() AND attempts < $2 RETURNING code_hash",
    )
    .bind(me.id)
    .bind(state.cfg.mail.code_attempts)
    .fetch_optional(&state.db)
    .await?;
    let Some(stored) = row else {
        sqlx::query("DELETE FROM email_change_codes WHERE user_id = $1").bind(me.id).execute(&state.db).await?;
        return Err(bad());
    };
    if !crate::auth::ct_eq(code_hash(me.id, b.code.trim()).as_bytes(), stored.as_bytes()) {
        return Err(bad());
    }
    let deleted = sqlx::query("DELETE FROM email_change_codes WHERE user_id = $1 AND code_hash = $2").bind(me.id).bind(&stored).execute(&state.db).await?.rows_affected();
    if deleted == 0 {
        return Err(bad());
    }
    let token = issue(&state, me.id, EMAIL_CHANGE, me.email.as_deref(), state.cfg.mail.code_ttl_secs).await?;
    Ok(Json(json!({ "token": token })))
}
