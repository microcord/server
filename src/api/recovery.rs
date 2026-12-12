//! Password recovery and sign-up by phone number. Codes go out as texts (see
//! `[sms]` in the config). /auth/forgot and /auth/reset belong to the mail side
//! (super::email), which hands phone numbers and phone tokens to this module.

use axum::extract::State as AxState;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::post;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::mfa::{challenge, redeem};
use super::no_content;
use crate::error::{ApiError, ApiResult};
use crate::sms;
use crate::state::State;

/// Purpose of the two-factor ticket a phone reset hands out.
const TICKET: &str = "phone-reset";

pub fn routes() -> Router<State> {
    Router::new()
        .route("/auth/register/phone", post(register_phone))
}

/// POST /auth/forgot with a phone number (called from the mail side, which owns
/// the route). The code goes out by text and the answer is 70007, as on Discord;
/// the same answer comes whether or not an account has that number, so the route
/// can't be used to look numbers up.
pub(crate) async fn forgot_phone(state: &State, login: &str) -> ApiResult<Json<Value>> {
    let phone = sms::normalize(login.trim()).ok_or_else(sms::invalid_phone)?;
    if !sms::enabled(&state.cfg.sms) {
        return Err(sms::unavailable());
    }
    let owner: Option<i64> = sqlx::query_scalar("SELECT id FROM users WHERE phone = $1 AND NOT deleted").bind(&phone).fetch_optional(&state.db).await?;
    if let Some(uid) = owner {
        // Sent in the background, and its errors (limits, unsupported numbers, the
        // provider failing) logged, not answered: either would tell a stranger the
        // number has an account.
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(e) = sms::send_code(&state, &phone, "reset", Some(uid)).await {
                tracing::debug!(target: "dcb::sms", "reset text not sent: {e:?}");
            }
        });
    }
    Err(ApiError::coded(StatusCode::BAD_REQUEST, 70007, "Phone verification is required"))
}

fn bad_token() -> ApiError {
    ApiError::coded(StatusCode::BAD_REQUEST, 0, "Invalid password reset token")
}

/// POST /auth/reset with a phone token from /phone-verifications/verify (called
/// from the mail side once the token isn't a mailed one; it has checked the
/// password's length). Asks for a second factor first when the account has
/// two-factor on, then ends every other session.
pub(crate) async fn reset_phone(state: &State, token: &str, password: String, method: Option<&str>, ticket: Option<&str>, code: Option<&str>) -> ApiResult<Json<Value>> {
    let user_id = if let Some(ticket) = ticket {
        let kind = method.unwrap_or("totp");
        // The reset itself came from the phone, so a text to that phone isn't a second factor.
        if kind == "sms" {
            return Err(ApiError::field("method", "BASE_TYPE_CHOICES", "Value must be one of ('totp', 'backup', 'webauthn')."));
        }
        redeem(state, ticket, TICKET, kind, code.unwrap_or_default()).await?
    } else {
        let (phone, purpose, uid) = sms::take_token(state, token).await?.ok_or_else(bad_token)?;
        if purpose != "reset" {
            return Err(bad_token());
        }
        // The number has to still be on the account the code was sent for.
        let uid = uid.ok_or_else(bad_token)?;
        let user = crate::db::user(&state.db, uid).await?.filter(|u| u.phone.as_deref() == Some(phone.as_str()) && !u.deleted).ok_or_else(bad_token)?;
        if user.mfa_enabled {
            let mut c = challenge(state, &user, TICKET).await?;
            c["sms"] = json!(false);
            return Ok(Json(c));
        }
        uid
    };
    let hash = crate::auth::hash_password(password).await?;
    let now = chrono::Utc::now();
    let cutoff = crate::auth::cutoff(now);
    sqlx::query("UPDATE users SET password_hash = $2, tokens_valid_after = $3 WHERE id = $1").bind(user_id).bind(hash).bind(cutoff).execute(&state.db).await?;
    super::auth::revoke_other_sessions(state, user_id, None).await?;
    super::oauth2::revoke_all_grants(state, user_id).await?;
    let user = crate::db::user(&state.db, user_id).await?.ok_or_else(bad_token)?;
    super::auth::finish_login(state, &user, false).await
}

#[derive(Deserialize)]
struct RegisterPhone {
    phone: Option<String>,
}

/// POST /auth/register/phone: texts a code; /phone-verifications/verify turns it
/// into the `phone_token` that POST /auth/register takes.
async fn register_phone(AxState(state): AxState<State>, Json(b): Json<RegisterPhone>) -> ApiResult<Response> {
    if state.cfg.registration.mode == "closed" {
        return Err(ApiError::coded(StatusCode::FORBIDDEN, 50001, "Registration is disabled on this instance."));
    }
    if !sms::enabled(&state.cfg.sms) {
        return Err(sms::unavailable());
    }
    let phone = b.phone.as_deref().and_then(sms::normalize).ok_or_else(sms::invalid_phone)?;
    sms::send_code(&state, &phone, "register", None).await?;
    Ok(no_content())
}
