//! Two-factor login and reprompts, backup codes, and disabling or deleting your own account.
//!
//! TOTP, WebAuthn security keys (ES256) and backup codes are supported, and SMS codes
//! as a backup method when a text provider is set up (see `[sms]`). Viewing backup codes
//! needs the password for the nonce, plus the `key` mailed to a verified address when
//! mail really goes out (see `[mail]`); with log-only mail the key isn't asked for.

use axum::extract::{Path, State as AxState};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};

use super::{no_content, parse_id, Auth};
use crate::error::{ApiError, ApiResult};
use crate::mfa;
use crate::models::UserRow;
use crate::state::State;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/auth/mfa/sms/send", post(sms_send))
        .route("/auth/mfa/{kind}", post(login_verify))
        .route("/mfa/finish", post(finish))
        .route("/users/@me/mfa/totp/enable", post(totp_enable))
        .route("/users/@me/mfa/totp/disable", post(totp_disable))
        .route("/users/@me/mfa/sms/enable", post(sms_enable))
        .route("/users/@me/mfa/sms/disable", post(sms_disable))
        .route("/users/@me/mfa/webauthn/credentials", get(list_keys).post(create_key))
        .route("/users/@me/mfa/webauthn/credentials/{id}", patch(rename_key).delete(delete_key))
        .route("/auth/verify/view-backup-codes-challenge", post(backup_challenge))
        .route("/users/@me/mfa/codes-verification", post(backup_codes))
        .route("/users/@me/mfa/codes", post(legacy_backup_codes))
        .route("/users/@me/disable", post(disable_account))
        .route("/users/@me/delete", post(delete_account))
}

const LOGIN_TTL: i64 = 300;
const ELEVATED_TTL: i64 = 300;
const MAX_ATTEMPTS: i32 = 5;

fn now() -> i64 {
    Utc::now().timestamp()
}

fn secret(state: &State) -> &str {
    &state.cfg.security.token_secret
}

fn bad_code() -> ApiError {
    ApiError::coded(StatusCode::BAD_REQUEST, 60008, "Invalid two-factor code")
}

fn bad_ticket() -> ApiError {
    ApiError::coded(StatusCode::BAD_REQUEST, 60006, "Invalid two-factor auth ticket")
}

fn sms_unavailable() -> ApiError {
    ApiError::coded(StatusCode::BAD_REQUEST, 70003, "SMS two-factor isn't available on this instance.")
}

/// The phone to text two-factor codes to, when SMS two-factor is on for this user.
async fn sms_phone(state: &State, user_id: i64) -> ApiResult<Option<String>> {
    if !state.cfg.sms.allow_mfa || !crate::sms::enabled(&state.cfg.sms) {
        return Ok(None);
    }
    let row: Option<(Option<String>, bool)> = sqlx::query_as("SELECT phone, sms_mfa FROM users WHERE id = $1").bind(user_id).fetch_optional(&state.db).await?;
    Ok(row.and_then(|(p, on)| p.filter(|_| on)))
}

#[derive(Deserialize)]
struct SmsSend {
    ticket: String,
}

/// POST /auth/mfa/sms/send: texts a code for a login or a reprompt ticket.
async fn sms_send(AxState(state): AxState<State>, Json(body): Json<SmsSend>) -> ApiResult<Json<Value>> {
    let t = ["login", "login-undelete", "reprompt", "password-reset"]
        .iter()
        .find_map(|p| mfa::read_ticket(secret(&state), &body.ticket, p, now()))
        .ok_or_else(bad_ticket)?;
    let phone = sms_phone(&state, t.user_id).await?.ok_or_else(sms_unavailable)?;
    crate::sms::send_code(&state, &phone, "mfa", Some(t.user_id)).await?;
    Ok(Json(json!({"phone": crate::sms::masked(&phone)})))
}

#[derive(Deserialize)]
struct SmsToggle {
    password: Option<String>,
}

/// POST /users/@me/mfa/sms/enable: SMS codes as a backup for an account that
/// already has TOTP or a security key, and a verified phone.
async fn sms_enable(AxState(state): AxState<State>, Auth(me): Auth, Json(body): Json<SmsToggle>) -> ApiResult<Response> {
    if !state.cfg.sms.allow_mfa || !crate::sms::enabled(&state.cfg.sms) {
        return Err(sms_unavailable());
    }
    if !me.mfa_enabled {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 60002, "Two-factor is disabled"));
    }
    if me.phone.is_none() {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 70006, "Add a phone number to your account first"));
    }
    if !password_ok(&state, me.id, body.password).await? {
        return Err(wrong_password());
    }
    sqlx::query("UPDATE users SET sms_mfa = TRUE WHERE id = $1").bind(me.id).execute(&state.db).await?;
    refresh_types(&state, me.id).await?;
    Ok(no_content())
}

async fn sms_disable(AxState(state): AxState<State>, Auth(me): Auth, Json(body): Json<SmsToggle>) -> ApiResult<Response> {
    if !password_ok(&state, me.id, body.password).await? {
        return Err(wrong_password());
    }
    sqlx::query("UPDATE users SET sms_mfa = FALSE WHERE id = $1").bind(me.id).execute(&state.db).await?;
    refresh_types(&state, me.id).await?;
    Ok(no_content())
}

pub async fn password_ok(state: &State, user_id: i64, password: Option<String>) -> ApiResult<bool> {
    let hash: Option<String> = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1").bind(user_id).fetch_one(&state.db).await?;
    Ok(match (password, hash) {
        (Some(p), Some(h)) => crate::auth::verify_password(p, h).await,
        // Accounts without a password (made by an operator) have nothing to check.
        (_, None) => true,
        (None, Some(_)) => false,
    })
}

pub(crate) fn wrong_password() -> ApiError {
    ApiError::field("password", "PASSWORD_DOES_NOT_MATCH", "Password does not match.")
}

/// Moves `tokens_valid_after` to now and returns a fresh token.
async fn rotate_tokens(state: &State, user_id: i64) -> ApiResult<String> {
    let n = Utc::now();
    let cutoff = crate::auth::cutoff(n);
    sqlx::query("UPDATE users SET tokens_valid_after = $2 WHERE id = $1").bind(user_id).bind(cutoff).execute(&state.db).await?;
    Ok(crate::auth::create_token(secret(state), user_id, n.timestamp_millis()))
}

/// Counts an attempt on a ticket; refuses used or over-tried ones.
async fn attempt(state: &State, ticket: &str, expires: i64) -> ApiResult<()> {
    let (attempts, consumed): (i32, bool) = sqlx::query_as(
        "INSERT INTO mfa_ticket_uses (hash, attempts, expires_at) VALUES ($1, 1, to_timestamp($2))
         ON CONFLICT (hash) DO UPDATE SET attempts = mfa_ticket_uses.attempts + 1
         RETURNING attempts, consumed",
    )
    .bind(mfa::ticket_hash(ticket))
    .bind(expires as f64)
    .fetch_one(&state.db)
    .await?;
    if consumed || attempts > MAX_ATTEMPTS {
        return Err(bad_ticket());
    }
    Ok(())
}

async fn consume(state: &State, ticket: &str, expires: i64) -> ApiResult<()> {
    let r = sqlx::query(
        "INSERT INTO mfa_ticket_uses (hash, consumed, expires_at) VALUES ($1, true, to_timestamp($2))
         ON CONFLICT (hash) DO UPDATE SET consumed = true WHERE NOT mfa_ticket_uses.consumed",
    )
    .bind(mfa::ticket_hash(ticket))
    .bind(expires as f64)
    .execute(&state.db)
    .await?;
    if r.rows_affected() == 0 {
        return Err(bad_ticket());
    }
    Ok(())
}

/// Drops records of tickets that can no longer be used anyway.
pub async fn sweep(state: &State) -> sqlx::Result<u64> {
    Ok(sqlx::query("DELETE FROM mfa_ticket_uses WHERE expires_at < now()").execute(&state.db).await?.rows_affected())
}

async fn key_ids(state: &State, user_id: i64) -> ApiResult<Vec<String>> {
    Ok(sqlx::query_scalar("SELECT cred_id FROM webauthn_credentials WHERE user_id = $1 ORDER BY id").bind(user_id).fetch_all(&state.db).await?)
}

async fn webauthn_request(state: &State, user_id: i64, ticket: &str) -> ApiResult<Option<String>> {
    let ids = key_ids(state, user_id).await?;
    if ids.is_empty() {
        return Ok(None);
    }
    Ok(Some(mfa::request_options(&state.cfg.webauthn_rp_id(), &mfa::challenge_for(secret(state), ticket), &ids)))
}

fn has_totp(user: &UserRow) -> bool {
    user.authenticator_types.contains(&2)
}

/// The body `/auth/login` answers with when the account has two-factor on.
pub async fn login_challenge(state: &State, user: &UserRow, undelete: bool) -> ApiResult<Value> {
    let purpose = if undelete { "login-undelete" } else { "login" };
    challenge(state, user, purpose).await
}

/// A two-factor challenge whose ticket is good for `purpose` only.
pub(crate) async fn challenge(state: &State, user: &UserRow, purpose: &str) -> ApiResult<Value> {
    let ticket = mfa::make_ticket(secret(state), user.id, purpose, LOGIN_TTL, now());
    Ok(json!({
        "user_id": user.id.to_string(),
        "mfa": true,
        "sms": sms_phone(state, user.id).await?.is_some(),
        "totp": has_totp(user),
        "backup": true,
        "webauthn": webauthn_request(state, user.id, &ticket).await?,
        "ticket": ticket,
        "login_instance_id": uuid_like(),
    }))
}

/// The two-factor challenge a password reset returns for an account with two-factor.
pub async fn reset_challenge(state: &State, user: &UserRow) -> ApiResult<Value> {
    let ticket = mfa::make_ticket(secret(state), user.id, "password-reset", LOGIN_TTL, now());
    Ok(json!({
        "user_id": user.id.to_string(),
        "mfa": true,
        "sms": false,
        "totp": has_totp(user),
        "backup": true,
        "webauthn": webauthn_request(state, user.id, &ticket).await?,
        "ticket": ticket,
    }))
}

/// Checks the factor sent back with a password reset's ticket and returns the user it is for.
pub async fn check_reset_factor(state: &State, ticket: &str, kind: &str, code: &str) -> ApiResult<i64> {
    let t = mfa::read_ticket(secret(state), ticket, "password-reset", now()).ok_or_else(bad_ticket)?;
    attempt(state, ticket, t.expires).await?;
    check_factor(state, t.user_id, kind, code, ticket).await?;
    consume(state, ticket, t.expires).await?;
    Ok(t.user_id)
}

fn uuid_like() -> String {
    let b: [u8; 16] = rand::random();
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

/// Guesses at a user's second factor, across all tickets: a fresh ticket per
/// request would otherwise give unlimited tries at a six-digit code.
const FACTOR_TRIES_PER_HOUR: u32 = 20;

/// Checks one factor for a user. `ticket` binds WebAuthn challenges.
pub(crate) async fn check_factor(state: &State, user_id: i64, kind: &str, data: &str, ticket: &str) -> ApiResult<()> {
    state.ratelimit.enforce("mfa_factor", &user_id.to_string(), FACTOR_TRIES_PER_HOUR, std::time::Duration::from_secs(3600)).await?;
    match kind {
        "totp" => {
            if check_totp(state, user_id, data).await? {
                return Ok(());
            }
            // Discord lets the TOTP box take a backup code too.
            if check_backup(state, user_id, data).await? {
                return Ok(());
            }
            Err(bad_code())
        }
        "backup" => check_backup(state, user_id, data).await?.then_some(()).ok_or_else(bad_code),
        "webauthn" => check_key(state, user_id, data, ticket).await,
        // Accounts without two-factor confirm sensitive changes with their password.
        "password" => {
            let has_mfa: bool = sqlx::query_scalar("SELECT mfa_enabled FROM users WHERE id = $1").bind(user_id).fetch_one(&state.db).await?;
            let hash: Option<String> = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1").bind(user_id).fetch_one(&state.db).await?;
            let ok = match hash {
                Some(h) if !has_mfa => crate::auth::verify_password(data.to_string(), h).await,
                _ => false,
            };
            ok.then_some(()).ok_or_else(wrong_password)
        }
        "sms" => {
            let phone = sms_phone(state, user_id).await?.ok_or_else(sms_unavailable)?;
            crate::sms::check_code(state, &phone, "mfa", Some(user_id), data).await.map(|_| ()).map_err(|_| bad_code())
        }
        _ => Err(ApiError::field("mfa_type", "BASE_TYPE_CHOICES", "Value must be one of ('totp', 'sms', 'backup', 'webauthn').")),
    }
}

async fn check_totp(state: &State, user_id: i64, code: &str) -> ApiResult<bool> {
    let row: Option<(Option<String>, i64)> =
        sqlx::query_as("SELECT totp_secret, totp_last_step FROM users WHERE id = $1").bind(user_id).fetch_optional(&state.db).await?;
    let Some((Some(sec), last)) = row else { return Ok(false) };
    let Some(key) = mfa::base32_decode(&sec) else { return Ok(false) };
    let Some(step) = mfa::totp_check(&key, code, now()) else { return Ok(false) };
    // Each code works once.
    let r = sqlx::query("UPDATE users SET totp_last_step = $2 WHERE id = $1 AND totp_last_step < $2")
        .bind(user_id)
        .bind(step as i64)
        .execute(&state.db)
        .await?;
    Ok(r.rows_affected() == 1 && (step as i64) > last)
}

async fn check_backup(state: &State, user_id: i64, code: &str) -> ApiResult<bool> {
    let r = sqlx::query("UPDATE mfa_backup_codes SET consumed = true WHERE user_id = $1 AND code = $2 AND NOT consumed")
        .bind(user_id)
        .bind(mfa::normalize_backup(code))
        .execute(&state.db)
        .await?;
    Ok(r.rows_affected() == 1)
}

async fn check_key(state: &State, user_id: i64, assertion: &str, ticket: &str) -> ApiResult<()> {
    let id = mfa::assertion_id(assertion).ok_or_else(bad_code)?;
    let row: Option<(i64, Vec<u8>, i64)> =
        sqlx::query_as("SELECT id, public_key, sign_count FROM webauthn_credentials WHERE user_id = $1 AND cred_id = $2")
            .bind(user_id)
            .bind(&id)
            .fetch_optional(&state.db)
            .await?;
    let Some((key_id, pk, count)) = row else { return Err(bad_code()) };
    let challenge = mfa::challenge_for(secret(state), ticket);
    let new_count = mfa::verify_assertion(assertion, &pk, count as u32, &challenge, &state.cfg.webauthn_rp_id(), &state.cfg.security.webauthn_origins)
        .map_err(|e| {
            tracing::debug!("security key check failed: {e:?}");
            bad_code()
        })?;
    sqlx::query("UPDATE webauthn_credentials SET sign_count = $2, last_used = now() WHERE id = $1")
        .bind(key_id)
        .bind(new_count as i64)
        .execute(&state.db)
        .await?;
    Ok(())
}

/// Checks a code against a ticket made by [`challenge`] for `purpose`, uses the ticket up
/// and returns the user it was made for.
pub(crate) async fn redeem(state: &State, ticket: &str, purpose: &str, kind: &str, code: &str) -> ApiResult<i64> {
    let t = mfa::read_ticket(secret(state), ticket, purpose, now()).ok_or_else(bad_ticket)?;
    attempt(state, ticket, t.expires).await?;
    check_factor(state, t.user_id, kind, code, ticket).await?;
    consume(state, ticket, t.expires).await?;
    Ok(t.user_id)
}

#[derive(Deserialize)]
struct LoginVerify {
    ticket: String,
    code: String,
}

async fn login_verify(AxState(state): AxState<State>, Path(kind): Path<String>, Json(body): Json<LoginVerify>) -> ApiResult<Json<Value>> {
    let t = mfa::read_ticket(secret(&state), &body.ticket, "login", now())
        .or_else(|| mfa::read_ticket(secret(&state), &body.ticket, "login-undelete", now()))
        .ok_or_else(bad_ticket)?;
    attempt(&state, &body.ticket, t.expires).await?;
    check_factor(&state, t.user_id, &kind, &body.code, &body.ticket).await?;
    consume(&state, &body.ticket, t.expires).await?;
    let user = crate::db::user(&state.db, t.user_id).await?.ok_or_else(bad_ticket)?;
    super::auth::finish_login(&state, &user, t.purpose == "login-undelete").await
}

/// Sends 60003 unless the request carries a fresh two-factor check.
/// Accounts without two-factor pass; their routes check the password instead.
pub async fn require_mfa(state: &State, user: &UserRow, headers: &HeaderMap) -> ApiResult<()> {
    if !user.mfa_enabled {
        return Ok(());
    }
    reprompt(state, user, headers).await
}

/// Like `require_mfa`, but an account without two-factor confirms with its
/// password (Discord's "password" reprompt) instead of passing straight through.
/// For changes that would lock the owner out if a stolen token made them.
pub async fn require_mfa_or_password(state: &State, user: &UserRow, headers: &HeaderMap) -> ApiResult<()> {
    reprompt(state, user, headers).await
}

async fn reprompt(state: &State, user: &UserRow, headers: &HeaderMap) -> ApiResult<()> {
    let header = headers.get("x-discord-mfa-authorization").and_then(|v| v.to_str().ok()).map(str::to_string);
    let cookie = headers.get_all("cookie").iter().filter_map(|v| v.to_str().ok()).flat_map(|c| c.split(';')).find_map(|kv| {
        let (k, v) = kv.trim().split_once('=')?;
        (k == "__Secure-recent_mfa" || k == "recent_mfa").then(|| v.to_string())
    });
    for token in [header, cookie].into_iter().flatten() {
        if mfa::read_ticket(secret(state), &token, "elevated", now()).is_some_and(|t| t.user_id == user.id) {
            return Ok(());
        }
    }
    let ticket = mfa::make_ticket(secret(state), user.id, "reprompt", LOGIN_TTL, now());
    let mut methods = Vec::new();
    if !user.mfa_enabled {
        return Err(ApiError::MfaRequired { ticket, methods: json!([{"type": "password"}]) });
    }
    if let Some(challenge) = webauthn_request(state, user.id, &ticket).await? {
        methods.push(json!({"type": "webauthn", "challenge": challenge}));
    }
    if has_totp(user) {
        methods.push(json!({"type": "totp", "backup_codes_allowed": true}));
    }
    if sms_phone(state, user.id).await?.is_some() {
        methods.push(json!({"type": "sms"}));
    }
    methods.push(json!({"type": "backup"}));
    Err(ApiError::MfaRequired { ticket, methods: Value::Array(methods) })
}

#[derive(Deserialize)]
struct Finish {
    ticket: String,
    mfa_type: String,
    data: String,
}

async fn finish(AxState(state): AxState<State>, Auth(me): Auth, Json(body): Json<Finish>) -> ApiResult<Response> {
    let t = mfa::read_ticket(secret(&state), &body.ticket, "reprompt", now()).filter(|t| t.user_id == me.id).ok_or_else(bad_ticket)?;
    attempt(&state, &body.ticket, t.expires).await?;
    check_factor(&state, me.id, &body.mfa_type, &body.data, &body.ticket).await?;
    consume(&state, &body.ticket, t.expires).await?;
    let token = mfa::make_ticket(secret(&state), me.id, "elevated", ELEVATED_TTL, now());
    let secure = state.cfg.api.public_url.starts_with("https://");
    let cookie = if secure {
        format!("__Secure-recent_mfa={token}; Max-Age={ELEVATED_TTL}; Path=/; Secure; HttpOnly; SameSite=Strict")
    } else {
        format!("recent_mfa={token}; Max-Age={ELEVATED_TTL}; Path=/; HttpOnly; SameSite=Strict")
    };
    let mut res = Json(json!({ "token": token })).into_response();
    if let Ok(v) = cookie.parse() {
        res.headers_mut().insert("set-cookie", v);
    }
    Ok(res)
}

/// Recomputes `authenticator_types` and `mfa_enabled` and tells the user's clients.
pub(crate) async fn refresh_types(state: &State, user_id: i64) -> ApiResult<UserRow> {
    sqlx::query(
        "UPDATE users SET
            sms_mfa = sms_mfa AND phone IS NOT NULL
                AND (totp_secret IS NOT NULL OR EXISTS (SELECT 1 FROM webauthn_credentials WHERE user_id = $1)),
            authenticator_types = ARRAY(SELECT 1::smallint WHERE EXISTS (SELECT 1 FROM webauthn_credentials WHERE user_id = $1))
                || ARRAY(SELECT 2::smallint WHERE totp_secret IS NOT NULL)
                || ARRAY(SELECT 3::smallint WHERE sms_mfa AND phone IS NOT NULL
                    AND (totp_secret IS NOT NULL OR EXISTS (SELECT 1 FROM webauthn_credentials WHERE user_id = $1))),
            mfa_enabled = totp_secret IS NOT NULL OR EXISTS (SELECT 1 FROM webauthn_credentials WHERE user_id = $1)
         WHERE id = $1",
    )
    .bind(user_id)
    .execute(&state.db)
    .await?;
    let user = crate::db::user(&state.db, user_id).await?.ok_or(ApiError::Unauthorized)?;
    if !user.mfa_enabled {
        sqlx::query("DELETE FROM mfa_backup_codes WHERE user_id = $1").bind(user_id).execute(&state.db).await?;
    }
    state.dispatch_user(user_id, "USER_UPDATE", user.private_json(state.cfg.features.premium_type));
    Ok(user)
}

async fn backup_list(state: &State, user_id: i64) -> ApiResult<Value> {
    let rows: Vec<(String, bool)> =
        sqlx::query_as("SELECT code, consumed FROM mfa_backup_codes WHERE user_id = $1 ORDER BY code").bind(user_id).fetch_all(&state.db).await?;
    Ok(Value::Array(rows.into_iter().map(|(code, consumed)| json!({"user_id": user_id.to_string(), "code": code, "consumed": consumed})).collect()))
}

async fn new_backup_codes(state: &State, user_id: i64, replace: bool) -> ApiResult<()> {
    let mut tx = state.db.begin().await?;
    if replace {
        sqlx::query("DELETE FROM mfa_backup_codes WHERE user_id = $1").bind(user_id).execute(&mut *tx).await?;
    } else {
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM mfa_backup_codes WHERE user_id = $1").bind(user_id).fetch_one(&mut *tx).await?;
        if n > 0 {
            return Ok(());
        }
    }
    for c in mfa::new_backup_codes() {
        sqlx::query("INSERT INTO mfa_backup_codes (user_id, code) VALUES ($1, $2) ON CONFLICT DO NOTHING").bind(user_id).bind(c).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(())
}

#[derive(Deserialize)]
struct TotpEnable {
    password: Option<String>,
    secret: Option<String>,
    code: Option<String>,
}

async fn totp_enable(AxState(state): AxState<State>, Auth(me): Auth, Json(body): Json<TotpEnable>) -> ApiResult<Json<Value>> {
    if has_totp(&me) {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 60001, "Two-factor is already enabled"));
    }
    if !password_ok(&state, me.id, body.password).await? {
        return Err(wrong_password());
    }
    let (Some(sec), Some(code)) = (body.secret, body.code) else {
        // The password was right: the client goes on to show the secret.
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 60005, "Invalid two-factor secret"));
    };
    let key = mfa::base32_decode(&sec).filter(|k| k.len() >= 10).ok_or_else(|| ApiError::coded(StatusCode::BAD_REQUEST, 60005, "Invalid two-factor secret"))?;
    let step = mfa::totp_check(&key, &code, now()).ok_or_else(bad_code)?;
    let clean: String = sec.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_uppercase();
    sqlx::query("UPDATE users SET totp_secret = $2, totp_last_step = $3 WHERE id = $1").bind(me.id).bind(clean).bind(step as i64).execute(&state.db).await?;
    new_backup_codes(&state, me.id, false).await?;
    refresh_types(&state, me.id).await?;
    let token = rotate_tokens(&state, me.id).await?;
    Ok(Json(json!({"token": token, "backup_codes": backup_list(&state, me.id).await?})))
}

async fn totp_disable(AxState(state): AxState<State>, Auth(me): Auth, headers: HeaderMap) -> ApiResult<Json<Value>> {
    if !has_totp(&me) {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 60002, "Two-factor is disabled"));
    }
    require_mfa(&state, &me, &headers).await?;
    sqlx::query("UPDATE users SET totp_secret = NULL WHERE id = $1").bind(me.id).execute(&state.db).await?;
    refresh_types(&state, me.id).await?;
    Ok(Json(json!({"token": rotate_tokens(&state, me.id).await?})))
}

fn key_json(id: i64, name: &str, last_used: Option<chrono::DateTime<Utc>>, cred_id: &str) -> Value {
    json!({"id": id.to_string(), "type": 1, "name": name, "last_used": last_used.map(|t| t.to_rfc3339()), "cred_id": cred_id})
}

async fn list_keys(AxState(state): AxState<State>, Auth(me): Auth) -> ApiResult<Json<Value>> {
    let rows: Vec<(i64, String, Option<chrono::DateTime<Utc>>, String)> =
        sqlx::query_as("SELECT id, name, last_used, cred_id FROM webauthn_credentials WHERE user_id = $1 ORDER BY id").bind(me.id).fetch_all(&state.db).await?;
    Ok(Json(Value::Array(rows.iter().map(|(id, n, l, c)| key_json(*id, n, *l, c)).collect())))
}

#[derive(Deserialize, Default)]
struct CreateKey {
    name: Option<String>,
    ticket: Option<String>,
    credential: Option<String>,
}

fn check_name(name: &str) -> ApiResult<()> {
    let n = name.trim().chars().count();
    if !(1..=32).contains(&n) {
        return Err(ApiError::field("name", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 32 in length."));
    }
    Ok(())
}

async fn create_key(AxState(state): AxState<State>, Auth(me): Auth, headers: HeaderMap, body: Option<Json<CreateKey>>) -> ApiResult<Json<Value>> {
    let body = body.map(|b| b.0).unwrap_or_default();
    let rp_id = state.cfg.webauthn_rp_id();
    let (Some(name), Some(ticket), Some(credential)) = (body.name, body.ticket, body.credential) else {
        // Step one: a ticket and the options for navigator.credentials.create().
        // A first key turns two-factor on, so it takes the password too.
        require_mfa_or_password(&state, &me, &headers).await?;
        let ticket = mfa::make_ticket(secret(&state), me.id, "webauthn-register", 600, now());
        let display = me.global_name.clone().unwrap_or_else(|| me.username.clone());
        let options = mfa::creation_options(&rp_id, &state.cfg.instance.name, me.id, &me.username, &display, &mfa::challenge_for(secret(&state), &ticket), &key_ids(&state, me.id).await?);
        return Ok(Json(json!({"ticket": ticket, "challenge": options})));
    };
    // Step two is bound to a ticket that only step one hands out.
    check_name(&name)?;
    let t = mfa::read_ticket(secret(&state), &ticket, "webauthn-register", now()).filter(|t| t.user_id == me.id).ok_or_else(bad_ticket)?;
    attempt(&state, &ticket, t.expires).await?;
    let cred = mfa::verify_registration(&credential, &mfa::challenge_for(secret(&state), &ticket), &rp_id, &state.cfg.security.webauthn_origins).map_err(|e| {
        tracing::debug!("security key registration failed: {e:?}");
        ApiError::field("credential", "WEBAUTHN_INVALID", "The security key's response is invalid.")
    })?;
    consume(&state, &ticket, t.expires).await?;
    let id = state.next_id();
    let r = sqlx::query("INSERT INTO webauthn_credentials (id, user_id, name, cred_id, public_key, sign_count) VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (cred_id) DO NOTHING")
        .bind(id)
        .bind(me.id)
        .bind(name.trim())
        .bind(&cred.cred_id)
        .bind(&cred.public_key)
        .bind(cred.sign_count as i64)
        .execute(&state.db)
        .await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::field("credential", "WEBAUTHN_DUPLICATE", "This security key is already registered."));
    }
    new_backup_codes(&state, me.id, false).await?;
    refresh_types(&state, me.id).await?;
    state.dispatch_user(me.id, "AUTHENTICATOR_CREATE", key_json(id, name.trim(), None, &cred.cred_id));
    Ok(Json(json!({"id": id.to_string(), "type": 1, "name": name.trim(), "backup_codes": backup_list(&state, me.id).await?})))
}

#[derive(Deserialize)]
struct RenameKey {
    name: String,
}

async fn rename_key(AxState(state): AxState<State>, Auth(me): Auth, headers: HeaderMap, Path(id): Path<String>, Json(body): Json<RenameKey>) -> ApiResult<Json<Value>> {
    let id = parse_id("authenticator_id", &id)?;
    check_name(&body.name)?;
    require_mfa(&state, &me, &headers).await?;
    let row: Option<(Option<chrono::DateTime<Utc>>, String)> =
        sqlx::query_as("UPDATE webauthn_credentials SET name = $3 WHERE id = $1 AND user_id = $2 RETURNING last_used, cred_id")
            .bind(id)
            .bind(me.id)
            .bind(body.name.trim())
            .fetch_optional(&state.db)
            .await?;
    let (last, cred_id) = row.ok_or_else(|| ApiError::coded(StatusCode::NOT_FOUND, 10071, "Unknown authenticator"))?;
    let v = key_json(id, body.name.trim(), last, &cred_id);
    state.dispatch_user(me.id, "AUTHENTICATOR_UPDATE", v.clone());
    Ok(Json(v))
}

async fn delete_key(AxState(state): AxState<State>, Auth(me): Auth, headers: HeaderMap, Path(id): Path<String>) -> ApiResult<Response> {
    let id = parse_id("authenticator_id", &id)?;
    require_mfa(&state, &me, &headers).await?;
    let r = sqlx::query("DELETE FROM webauthn_credentials WHERE id = $1 AND user_id = $2").bind(id).bind(me.id).execute(&state.db).await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::coded(StatusCode::NOT_FOUND, 10071, "Unknown authenticator"));
    }
    refresh_types(&state, me.id).await?;
    state.dispatch_user(me.id, "AUTHENTICATOR_DELETE", json!({"id": id.to_string(), "type": 1}));
    Ok(no_content())
}

#[derive(Deserialize)]
struct PasswordBody {
    password: Option<String>,
}

async fn backup_challenge(AxState(state): AxState<State>, Auth(me): Auth, Json(body): Json<PasswordBody>) -> ApiResult<Json<Value>> {
    if !password_ok(&state, me.id, body.password).await? {
        return Err(wrong_password());
    }
    let expires_in = 1800;
    let out = json!({
        "nonce": mfa::make_ticket(secret(&state), me.id, "backup-view", expires_in, now()),
        "regenerate_nonce": mfa::make_ticket(secret(&state), me.id, "backup-regen", expires_in, now()),
    });
    if let Some(email) = backup_key_mailbox(&state, &me) {
        let key = backup_key(&state, me.id, now() + expires_in);
        state.mail.send(
            &email,
            &format!("Your {} backup codes verification key", state.cfg.instance.name),
            format!("Your key to view your two-factor backup codes is:\n\n{key}\n\nIf you didn't ask for this, someone may know your password.\n"),
        );
    }
    Ok(Json(out))
}

/// Where the backup codes key goes: a verified address, and only when mail really leaves the server.
fn backup_key_mailbox(state: &State, me: &UserRow) -> Option<String> {
    (state.mail.delivers() && me.verified).then(|| me.email.clone()).flatten()
}

/// The mailed key for one challenge. Both nonces of a challenge share their expiry, so one key fits both.
fn backup_key(state: &State, user_id: i64, expires: i64) -> String {
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret(state).as_bytes()).expect("any key length");
    mac.update(format!("backup-key:{user_id}:{expires}").as_bytes());
    mac.finalize().into_bytes().iter().take(5).map(|b| format!("{b:02x}")).collect::<String>()[..8].to_string()
}

#[derive(Deserialize)]
struct CodesBody {
    nonce: String,
    key: Option<String>,
    #[serde(default)]
    regenerate: bool,
}

async fn backup_codes(AxState(state): AxState<State>, Auth(me): Auth, Json(body): Json<CodesBody>) -> ApiResult<Json<Value>> {
    if !me.mfa_enabled {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 60002, "Two-factor is disabled"));
    }
    let purpose = if body.regenerate { "backup-regen" } else { "backup-view" };
    let t = mfa::read_ticket(secret(&state), &body.nonce, purpose, now())
        .filter(|t| t.user_id == me.id)
        .ok_or_else(|| ApiError::coded(StatusCode::BAD_REQUEST, 60011, "Invalid key"))?;
    // A nonce gets one try, so the mailed key can't be guessed.
    consume(&state, &body.nonce, t.expires).await?;
    if backup_key_mailbox(&state, &me).is_some() && body.key.as_deref().map(str::trim) != Some(backup_key(&state, me.id, t.expires).as_str()) {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 60011, "Invalid key"));
    }
    if body.regenerate {
        new_backup_codes(&state, me.id, true).await?;
    }
    Ok(Json(json!({"backup_codes": backup_list(&state, me.id).await?})))
}

#[derive(Deserialize)]
struct LegacyCodesBody {
    password: Option<String>,
    #[serde(default)]
    regenerate: bool,
}

/// The older backup-codes call that takes only the password. Where the server
/// mails a key for viewing codes, that key is required, so this call is refused
/// there and the client has to use the challenge flow.
async fn legacy_backup_codes(AxState(state): AxState<State>, Auth(me): Auth, Json(body): Json<LegacyCodesBody>) -> ApiResult<Json<Value>> {
    if !me.mfa_enabled {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 60002, "Two-factor is disabled"));
    }
    if !password_ok(&state, me.id, body.password).await? {
        return Err(wrong_password());
    }
    if backup_key_mailbox(&state, &me).is_some() {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 60011, "Invalid key"));
    }
    if body.regenerate {
        new_backup_codes(&state, me.id, true).await?;
    }
    Ok(Json(json!({"backup_codes": backup_list(&state, me.id).await?})))
}

async fn disable_account(AxState(state): AxState<State>, Auth(me): Auth, headers: HeaderMap, Json(body): Json<PasswordBody>) -> ApiResult<Response> {
    close_account(&state, &me, &headers, body.password, false).await
}

async fn delete_account(AxState(state): AxState<State>, Auth(me): Auth, headers: HeaderMap, Json(body): Json<PasswordBody>) -> ApiResult<Response> {
    close_account(&state, &me, &headers, body.password, true).await
}

async fn close_account(state: &State, me: &UserRow, headers: &HeaderMap, password: Option<String>, delete: bool) -> ApiResult<Response> {
    if !password_ok(state, me.id, password).await? {
        return Err(wrong_password());
    }
    require_mfa(state, me, headers).await?;
    if delete {
        let owned: i64 = sqlx::query_scalar("SELECT count(*) FROM guilds WHERE owner_id = $1").bind(me.id).fetch_one(&state.db).await?;
        if owned > 0 {
            return Err(ApiError::coded(StatusCode::BAD_REQUEST, 40011, "You must transfer ownership of any owned guilds before deleting your account"));
        }
    }
    let days = state.cfg.security.account_deletion_days as i64;
    // One second ahead, so tokens issued this very second stop working too.
    sqlx::query(
        "UPDATE users SET disabled = true, self_disabled = true, tokens_valid_after = now() + interval '1 second',
            deletion_scheduled_at = CASE WHEN $2 THEN now() + make_interval(days => $3::int) ELSE NULL END
         WHERE id = $1",
    )
    .bind(me.id)
    .bind(delete)
    .bind(days as i32)
    .execute(&state.db)
    .await?;
    // Closes the user's gateway connections.
    state.dispatch_user(me.id, "__LOGOUT", json!({}));
    Ok(no_content())
}

/// Erases accounts whose deletion grace period has run out. Their messages stay, shown as
/// "Deleted User"; profile, memberships, friends and two-factor data go.
pub async fn purge_deleted(state: &State) -> ApiResult<u64> {
    let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM users WHERE deletion_scheduled_at < now() AND NOT deleted").fetch_all(&state.db).await?;
    for id in &ids {
        erase_user(state, *id).await?;
    }
    Ok(ids.len() as u64)
}

/// Erases one account now, as `purge_deleted` does when the grace period ends.
/// Also used by the admin panel.
pub async fn erase_user(state: &State, id: i64) -> ApiResult<()> {
    let Some(user) = crate::db::user(&state.db, id).await? else { return Ok(()) };
    for gid in crate::db::guild_ids_for_user(&state.db, id).await? {
        let _ = super::guilds::remove_member(state, gid, &user).await;
    }
    let others: Vec<(i64, i16)> = sqlx::query_as("DELETE FROM relationships WHERE target_id = $1 RETURNING user_id, type").bind(id).fetch_all(&state.db).await?;
    for (other, kind) in others {
        state.dispatch_user(other, "RELATIONSHIP_REMOVE", json!({"id": id.to_string(), "type": kind}));
    }
    let mut tx = state.db.begin().await?;
    for q in [
        "DELETE FROM relationships WHERE user_id = $1",
        "DELETE FROM user_notes WHERE user_id = $1 OR target_id = $1",
        "DELETE FROM webauthn_credentials WHERE user_id = $1",
        "DELETE FROM mfa_backup_codes WHERE user_id = $1",
        "DELETE FROM admin_sessions WHERE user_id = $1",
        "UPDATE users SET deleted = true, disabled = true, username = 'deleted_user_' || to_hex(id), global_name = NULL,
            avatar = NULL, banner = NULL, bio = '', pronouns = '', accent_color = NULL, settings = '{}'::jsonb, settings_proto = '', email = NULL, phone = NULL,
            password_hash = NULL, totp_secret = NULL, authenticator_types = '{}', mfa_enabled = false,
            deletion_scheduled_at = NULL, admin = false
         WHERE id = $1",
    ] {
        sqlx::query(q).bind(id).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(())
}
