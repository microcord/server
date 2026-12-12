//! Phone numbers: adding, reverifying and removing one, with codes sent by text
//! (see `[sms]` in the config and crate::sms).

use axum::extract::State as AxState;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::post;
use axum::{Json, Router};
use serde::Deserialize;

use super::mfa::{password_ok, refresh_types, require_mfa, wrong_password};
use super::{no_content, Auth};
use crate::error::{ApiError, ApiResult};
use crate::sms;
use crate::state::State;

/// Purposes whose codes POST /phone-verifications/verify can turn into a token.
const TOKEN_PURPOSES: [&str; 3] = ["verify", "reset", "register"];

pub fn routes() -> Router<State> {
    Router::new()
        .route("/phone-verifications/verify", post(verify))
        .route("/phone-verifications/resend", post(resend))
        .route("/users/@me/phone", post(add).delete(remove))
        .route("/users/@me/phone/reverify", post(reverify))
}

fn phone_of(raw: &Option<String>) -> ApiResult<String> {
    raw.as_deref().and_then(sms::normalize).ok_or_else(sms::invalid_phone)
}

/// The purpose of the newest code still waiting for this phone.
async fn pending_purpose(state: &State, phone: &str) -> ApiResult<Option<(String, Option<i64>)>> {
    Ok(sqlx::query_as(
        "SELECT purpose, user_id FROM sms_codes WHERE phone = $1 AND purpose = ANY($2) AND NOT used AND expires_at > now() ORDER BY id DESC LIMIT 1",
    )
    .bind(phone)
    .bind(&TOKEN_PURPOSES[..])
    .fetch_optional(&state.db)
    .await?)
}

#[derive(Deserialize)]
struct VerifyBody {
    phone: Option<String>,
    code: Option<String>,
}

/// POST /phone-verifications/verify: trades a texted code for a phone token.
async fn verify(AxState(state): AxState<State>, Json(b): Json<VerifyBody>) -> ApiResult<Json<serde_json::Value>> {
    if !sms::enabled(&state.cfg.sms) {
        return Err(sms::unavailable());
    }
    let phone = phone_of(&b.phone)?;
    let code = b.code.unwrap_or_default();
    let Some((purpose, uid)) = pending_purpose(&state, &phone).await? else {
        return Err(ApiError::field("code", "INVALID_CODE", "Invalid verification code."));
    };
    let id = sms::check_code(&state, &phone, &purpose, uid, &code).await?;
    let token = sms::issue_token(&state, id).await?;
    Ok(Json(serde_json::json!({"token": token})))
}

#[derive(Deserialize)]
struct ResendBody {
    phone: Option<String>,
}

/// POST /phone-verifications/resend: texts a new code for whatever flow is waiting.
/// Answers 204 either way so it can't be used to look up numbers.
async fn resend(AxState(state): AxState<State>, Json(b): Json<ResendBody>) -> ApiResult<Response> {
    if !sms::enabled(&state.cfg.sms) {
        return Err(sms::unavailable());
    }
    let phone = phone_of(&b.phone)?;
    if let Some((purpose, uid)) = pending_purpose(&state, &phone).await? {
        sms::send_code(&state, &phone, &purpose, uid).await?;
    }
    Ok(no_content())
}

#[derive(Deserialize)]
struct AddBody {
    phone: Option<String>,
    phone_token: Option<String>,
    password: Option<String>,
    #[allow(dead_code)]
    change_phone_reason: Option<String>,
}

/// POST /users/@me/phone: with `phone`, texts a code; with `phone_token` and
/// `password`, puts the verified number on the account.
async fn add(AxState(state): AxState<State>, Auth(me): Auth, headers: HeaderMap, Json(b): Json<AddBody>) -> ApiResult<Response> {
    set_phone(&state, &me, b, false, &headers).await
}

/// POST /users/@me/phone/reverify: the same, for the number already on the account.
async fn reverify(AxState(state): AxState<State>, Auth(me): Auth, headers: HeaderMap, Json(b): Json<AddBody>) -> ApiResult<Response> {
    set_phone(&state, &me, b, true, &headers).await
}

async fn set_phone(state: &State, me: &crate::models::UserRow, b: AddBody, reverify: bool, headers: &HeaderMap) -> ApiResult<Response> {
    if !sms::enabled(&state.cfg.sms) {
        return Err(sms::unavailable());
    }
    let same_number = |phone: &str| -> ApiResult<()> {
        if reverify && me.phone.as_deref() != Some(phone) {
            return Err(ApiError::field("phone", "PHONE_NUMBER_MISMATCH", "This isn't the phone number on your account."));
        }
        Ok(())
    };
    if b.phone.is_some() && b.phone_token.is_none() {
        let phone = phone_of(&b.phone)?;
        same_number(&phone)?;
        sms::send_code(state, &phone, "verify", Some(me.id)).await?;
        return Ok(no_content());
    }
    let token = b.phone_token.ok_or_else(|| ApiError::field("phone_token", "BASE_TYPE_REQUIRED", "This field is required"))?;
    if !password_ok(state, me.id, b.password).await? {
        return Err(wrong_password());
    }
    // A new number can receive two-factor codes, so it takes the second factor, as
    // removing one does. Checked before the token is spent.
    if !reverify {
        require_mfa(state, me, headers).await?;
    }
    let (phone, purpose, _) = sms::take_token(state, &token).await?.ok_or_else(|| ApiError::field("phone_token", "TOKEN_INVALID", "Invalid phone verification token."))?;
    if purpose != "verify" {
        return Err(ApiError::field("phone_token", "TOKEN_INVALID", "Invalid phone verification token."));
    }
    same_number(&phone)?;
    // SMS two-factor starts off for a new number.
    let changed = me.phone.as_deref() != Some(phone.as_str());
    // A number belongs to one account; it moves to whoever verified it last.
    let others: Vec<i64> = sqlx::query_scalar("UPDATE users SET phone = NULL, sms_mfa = FALSE WHERE phone = $1 AND id <> $2 RETURNING id")
        .bind(&phone)
        .bind(me.id)
        .fetch_all(&state.db)
        .await?;
    for uid in others {
        refresh_types(state, uid).await?;
    }
    sqlx::query("UPDATE users SET phone = $2, sms_mfa = sms_mfa AND NOT $3 WHERE id = $1").bind(me.id).bind(&phone).bind(changed).execute(&state.db).await?;
    refresh_types(state, me.id).await?;
    Ok(no_content())
}

#[derive(Deserialize)]
struct RemoveBody {
    password: Option<String>,
}

/// DELETE /users/@me/phone: also turns SMS two-factor off.
async fn remove(AxState(state): AxState<State>, Auth(me): Auth, headers: HeaderMap, body: Option<Json<RemoveBody>>) -> ApiResult<Response> {
    require_mfa(&state, &me, &headers).await?;
    let password = body.and_then(|Json(b)| b.password);
    if !password_ok(&state, me.id, password).await? {
        return Err(wrong_password());
    }
    if me.phone.is_none() {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 70006, "There is no phone number on this account"));
    }
    sqlx::query("UPDATE users SET phone = NULL, sms_mfa = FALSE WHERE id = $1").bind(me.id).execute(&state.db).await?;
    refresh_types(&state, me.id).await?;
    Ok(no_content())
}
