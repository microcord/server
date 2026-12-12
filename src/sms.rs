//! Text messages: sending (log, Twilio-compatible API or a webhook) and the
//! one-time codes used for phone verification and SMS two-factor.

use std::sync::OnceLock;
use std::time::Duration;

use axum::http::StatusCode;
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::config::SmsConfig;
use crate::error::{ApiError, ApiResult};
use crate::state::State;

const MAX_ATTEMPTS: i32 = 5;

fn client() -> &'static reqwest::Client {
    static C: OnceLock<reqwest::Client> = OnceLock::new();
    C.get_or_init(|| reqwest::Client::builder().timeout(Duration::from_secs(15)).build().expect("sms http client"))
}

/// Whether phone numbers can be used at all.
pub fn enabled(cfg: &SmsConfig) -> bool {
    cfg.provider != "disabled"
}

pub fn unavailable() -> ApiError {
    ApiError::coded(StatusCode::BAD_REQUEST, 70003, "Phone numbers are not available on this server")
}

/// E.164: a plus sign and 8 to 15 digits. Spaces, dashes and brackets are dropped.
pub fn normalize(phone: &str) -> Option<String> {
    let cleaned: String = phone.chars().filter(|c| !matches!(c, ' ' | '-' | '(' | ')' | '.')).collect();
    let digits = cleaned.strip_prefix('+')?;
    (digits.len() >= 8 && digits.len() <= 15 && digits.chars().all(|c| c.is_ascii_digit()) && !digits.starts_with('0')).then(|| format!("+{digits}"))
}

pub fn invalid_phone() -> ApiError {
    ApiError::field("phone", "PHONE_NUMBER_INVALID", "Invalid phone number.")
}

/// "+15555550123" -> "*******0123"
pub fn masked(phone: &str) -> String {
    let n = phone.chars().count();
    let tail: String = phone.chars().skip(n.saturating_sub(4)).collect();
    format!("{}{}", "*".repeat(n.saturating_sub(4)), tail)
}

/// Sends one text with the configured provider.
pub async fn deliver(cfg: &SmsConfig, to: &str, body: &str) -> Result<(), String> {
    match cfg.provider.as_str() {
        "log" => {
            tracing::info!(target: "dcb::sms", to = %masked(to), "text message (log provider, not sent): {body}");
            Ok(())
        }
        "twilio" => {
            let url = format!("{}/2010-04-01/Accounts/{}/Messages.json", cfg.twilio_base_url.trim_end_matches('/'), cfg.twilio_account_sid);
            let from_key = if cfg.from.starts_with("MG") { "MessagingServiceSid" } else { "From" };
            let res = client()
                .post(url)
                .basic_auth(&cfg.twilio_account_sid, Some(&cfg.twilio_auth_token))
                .form(&[("To", to), (from_key, cfg.from.as_str()), ("Body", body)])
                .send()
                .await
                .map_err(|e| e.to_string())?;
            if res.status().is_success() {
                Ok(())
            } else {
                Err(format!("provider answered {}", res.status()))
            }
        }
        "webhook" => {
            let mut req = client().post(&cfg.webhook_url).json(&serde_json::json!({"to": to, "body": body, "from": cfg.from}));
            if !cfg.webhook_token.is_empty() {
                req = req.bearer_auth(&cfg.webhook_token);
            }
            let res = req.send().await.map_err(|e| e.to_string())?;
            if res.status().is_success() {
                Ok(())
            } else {
                Err(format!("webhook answered {}", res.status()))
            }
        }
        "disabled" => Err("text messages are disabled".into()),
        other => Err(format!("unknown sms provider {other:?}")),
    }
}

fn digest(state: &State, kind: &str, a: &str, b: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(state.cfg.security.token_secret.as_bytes()).expect("hmac key");
    mac.update(kind.as_bytes());
    mac.update(&[0]);
    mac.update(a.as_bytes());
    mac.update(&[0]);
    mac.update(b.as_bytes());
    mac.finalize().into_bytes().iter().map(|x| format!("{x:02x}")).collect()
}

/// Makes a six-digit code for `phone` and texts it. `purpose` keeps codes for
/// different flows apart ("verify", "mfa", "reset").
pub async fn send_code(state: &State, phone: &str, purpose: &str, user_id: Option<i64>) -> ApiResult<()> {
    let cfg = &state.cfg.sms;
    if !enabled(cfg) {
        return Err(unavailable());
    }
    if !cfg.allowed_prefixes.is_empty() && !cfg.allowed_prefixes.iter().any(|p| phone.starts_with(p.as_str())) {
        return Err(ApiError::field("phone", "PHONE_NUMBER_UNSUPPORTED", "Phone numbers from this country can't be used here."));
    }
    let too_many = || ApiError::coded(StatusCode::TOO_MANY_REQUESTS, 70004, "Too many codes were sent to this phone number. Try again later.");
    let (recent, total): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE phone = $1), count(*) FROM sms_codes WHERE created_at > now() - interval '1 hour'",
    )
    .bind(phone)
    .fetch_one(&state.db)
    .await?;
    if recent >= cfg.max_per_number_per_hour {
        return Err(too_many());
    }
    if cfg.max_per_hour > 0 && total >= cfg.max_per_hour {
        tracing::warn!(target: "dcb::sms", "hourly text message cap of {} reached", cfg.max_per_hour);
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 70005, "The text message couldn't be sent. Try again later."));
    }
    if let Some(uid) = user_id {
        let window = std::time::Duration::from_secs(3600);
        if state.ratelimit.check("sms_user", &uid.to_string(), cfg.max_per_user_per_hour, window).await.is_err() {
            return Err(too_many());
        }
    }
    let code = format!("{:06}", rand::random::<u32>() % 1_000_000);
    sqlx::query("INSERT INTO sms_codes (phone, purpose, user_id, code_hash, expires_at) VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5))")
        .bind(phone)
        .bind(purpose)
        .bind(user_id)
        .bind(digest(state, purpose, phone, &code))
        .bind(cfg.code_ttl_secs as f64)
        .execute(&state.db)
        .await?;
    let body = format!("Your {} code is {code}. Don't share it with anyone.", state.cfg.instance.name);
    if let Err(e) = deliver(cfg, phone, &body).await {
        tracing::warn!(target: "dcb::sms", "couldn't send a text: {e}");
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 70005, "The text message couldn't be sent. Try again later."));
    }
    Ok(())
}

/// Checks a code against the newest unused one for this phone and purpose (and
/// user, when given). Each code allows a few tries. Returns the code's row id.
pub async fn check_code(state: &State, phone: &str, purpose: &str, user_id: Option<i64>, code: &str) -> ApiResult<i64> {
    let bad = || ApiError::field("code", "INVALID_CODE", "Invalid verification code.");
    // Counting the try in the same statement that picks the code means parallel
    // guesses can't all slip in under the limit.
    let row: Option<(i64, String)> = sqlx::query_as(
        "UPDATE sms_codes SET attempts = attempts + 1
          WHERE id = (SELECT id FROM sms_codes
                       WHERE phone = $1 AND purpose = $2 AND ($3::bigint IS NULL OR user_id = $3) AND NOT used AND expires_at > now()
                       ORDER BY id DESC LIMIT 1)
            AND attempts < $4
          RETURNING id, code_hash",
    )
    .bind(phone)
    .bind(purpose)
    .bind(user_id)
    .bind(MAX_ATTEMPTS)
    .fetch_optional(&state.db)
    .await?;
    let Some((id, hash)) = row else { return Err(bad()) };
    let code: String = code.chars().filter(|c| c.is_ascii_digit()).collect();
    if !crate::auth::ct_eq(digest(state, purpose, phone, &code).as_bytes(), hash.as_bytes()) {
        return Err(bad());
    }
    let won = sqlx::query("UPDATE sms_codes SET used = TRUE WHERE id = $1 AND NOT used").bind(id).execute(&state.db).await?;
    if won.rows_affected() == 0 {
        return Err(bad());
    }
    Ok(id)
}

/// A token that proves the phone of code row `id` was verified, for the next step.
pub async fn issue_token(state: &State, id: i64) -> ApiResult<String> {
    let raw: [u8; 24] = rand::random();
    let token: String = raw.iter().map(|x| format!("{x:02x}")).collect();
    sqlx::query("UPDATE sms_codes SET token_hash = $2, expires_at = greatest(expires_at, now() + interval '10 minutes') WHERE id = $1")
        .bind(id)
        .bind(digest(state, "token", &token, ""))
        .execute(&state.db)
        .await?;
    Ok(token)
}

/// Uses up a phone token and returns (phone, purpose, user the code was sent for).
pub async fn take_token(state: &State, token: &str) -> ApiResult<Option<(String, String, Option<i64>)>> {
    Ok(sqlx::query_as("UPDATE sms_codes SET token_hash = NULL WHERE token_hash = $1 AND expires_at > now() RETURNING phone, purpose, user_id")
        .bind(digest(state, "token", token.trim(), ""))
        .fetch_optional(&state.db)
        .await?)
}

/// Removes old codes.
pub async fn sweep(state: &State) -> sqlx::Result<u64> {
    Ok(sqlx::query("DELETE FROM sms_codes WHERE created_at < now() - interval '1 day'").execute(&state.db).await?.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phone_numbers() {
        assert_eq!(normalize("+1 (555) 555-0123").as_deref(), Some("+15555550123"));
        assert_eq!(normalize("5555550123"), None);
        assert_eq!(normalize("+0123456789"), None);
        assert_eq!(normalize("+12"), None);
        assert_eq!(masked("+15555550123"), "********0123");
    }
}
