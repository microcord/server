//! Voice extras: persistent DAVE public keys (upload and verify) and custom
//! call sounds.

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{post, put};
use axum::{Json, Router};
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};

use super::{no_content, parse_id, Auth};
use crate::bus::Target;
use crate::error::{ApiError, ApiResult};
use crate::state::State;

/// Keys kept per user; the oldest go first.
const MAX_KEYS: i64 = 32;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/voice/public-keys", put(upload_key))
        .route("/voice/{user_id}/match-public-key", post(match_key))
        .route("/channels/{channel_id}/custom-call-sounds", post(custom_call_sound))
}

/// Decodes CDN data: a `data:...;base64,` URI or bare base64.
fn cdn_data(field: &str, raw: &str) -> ApiResult<Vec<u8>> {
    let b64 = match raw.strip_prefix("data:") {
        Some(rest) => rest.split_once(";base64,").map(|(_, d)| d).ok_or_else(|| bad(field))?,
        None => raw,
    };
    base64::engine::general_purpose::STANDARD.decode(b64.trim()).map_err(|_| bad(field))
}

fn bad(field: &str) -> ApiError {
    ApiError::field(field, "BASE_TYPE_BAD_DATA", "Invalid data.")
}

/// QUIC variable-length integer prefix used by MLS `opaque<V>` vectors.
fn varint_prefixed(out: &mut Vec<u8>, data: &[u8]) {
    let n = data.len() as u64;
    if n < 1 << 6 {
        out.push(n as u8);
    } else if n < 1 << 14 {
        out.extend_from_slice(&((n as u16) | 0x4000).to_be_bytes());
    } else {
        out.extend_from_slice(&((n as u32) | 0x8000_0000).to_be_bytes());
    }
    out.extend_from_slice(data);
}

/// Verifies an MLS SignWithLabel("DiscordSelfSignature", session_id ":" key) ECDSA P-256 signature.
fn verify_self_signature(key: &p256::ecdsa::VerifyingKey, session_id: &str, public_key: &[u8], sig: &p256::ecdsa::Signature) -> bool {
    use p256::ecdsa::signature::Verifier;
    let mut content = session_id.as_bytes().to_vec();
    content.push(b':');
    content.extend_from_slice(public_key);
    let mut msg = Vec::new();
    varint_prefixed(&mut msg, b"MLS 1.0 DiscordSelfSignature");
    varint_prefixed(&mut msg, &content);
    key.verify(&msg, sig).is_ok()
}

#[derive(Deserialize)]
struct UploadKey {
    key_version: i32,
    public_key: String,
    signature: String,
}

fn parse_key(raw: &str) -> ApiResult<(Vec<u8>, p256::ecdsa::VerifyingKey)> {
    let bytes = cdn_data("public_key", raw)?;
    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&bytes).map_err(|_| bad("public_key"))?;
    Ok((bytes, key))
}

fn check_version(v: i32) -> ApiResult<()> {
    if v != 1 {
        return Err(ApiError::field("key_version", "BASE_TYPE_CHOICES", "Value must be one of {1}."));
    }
    Ok(())
}

async fn upload_key(AxState(state): AxState<State>, Auth(me): Auth, Json(b): Json<UploadKey>) -> ApiResult<Response> {
    check_version(b.key_version)?;
    let (bytes, key) = parse_key(&b.public_key)?;
    let sig_bytes = cdn_data("signature", &b.signature)?;
    let sig = p256::ecdsa::Signature::from_der(&sig_bytes)
        .or_else(|_| p256::ecdsa::Signature::from_slice(&sig_bytes))
        .map_err(|_| bad("signature"))?;
    // The signed content names one of the user's gateway sessions. Sessions on other
    // nodes aren't visible here, so with none on this node only the key itself is checked.
    let sessions: Vec<String> =
        state.gateway.sessions.iter().filter(|s| s.user_id == me.id).map(|s| s.id.clone()).collect();
    if !sessions.is_empty() && !sessions.iter().any(|sid| verify_self_signature(&key, sid, &bytes, &sig)) {
        return Err(ApiError::field("signature", "INVALID_SIGNATURE", "Signature does not match."));
    }
    sqlx::query(
        "INSERT INTO voice_public_keys (user_id, key_version, public_key) VALUES ($1, $2, $3) \
         ON CONFLICT (user_id, public_key) DO UPDATE SET created_at = now(), key_version = EXCLUDED.key_version",
    )
    .bind(me.id)
    .bind(b.key_version as i16)
    .bind(&bytes)
    .execute(&state.db)
    .await?;
    sqlx::query(
        "DELETE FROM voice_public_keys WHERE user_id = $1 AND public_key NOT IN \
         (SELECT public_key FROM voice_public_keys WHERE user_id = $1 ORDER BY created_at DESC LIMIT $2)",
    )
    .bind(me.id)
    .bind(MAX_KEYS)
    .execute(&state.db)
    .await?;
    Ok(no_content())
}

#[derive(Deserialize)]
struct MatchKey {
    key_version: i32,
    public_key: String,
}

async fn match_key(AxState(state): AxState<State>, Auth(_me): Auth, Path(user_id): Path<String>, Json(b): Json<MatchKey>) -> ApiResult<Json<Value>> {
    let uid = parse_id("user_id", &user_id)?;
    crate::db::user(&state.db, uid).await?.ok_or_else(ApiError::unknown_user)?;
    check_version(b.key_version)?;
    let bytes = cdn_data("public_key", &b.public_key)?;
    let is_match: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM voice_public_keys WHERE user_id = $1 AND key_version = $2 AND public_key = $3)",
    )
    .bind(uid)
    .bind(b.key_version as i16)
    .bind(&bytes)
    .fetch_one(&state.db)
    .await?;
    Ok(Json(json!({"is_match": is_match})))
}

#[derive(Deserialize, Default)]
struct CallSound {
    animation_type: Option<i32>,
    animation_id: Option<i32>,
}

async fn custom_call_sound(AxState(state): AxState<State>, Auth(me): Auth, Path(cid): Path<String>, Json(b): Json<CallSound>) -> ApiResult<Response> {
    let kind = b.animation_type.unwrap_or(1);
    let id = b.animation_id.unwrap_or(0);
    if !(0..=1).contains(&kind) {
        return Err(ApiError::field("animation_type", "BASE_TYPE_CHOICES", "Value must be one of {0, 1}."));
    }
    if id < 0 || id > if kind == 1 { 0 } else { 20 } {
        return Err(ApiError::field("animation_id", "BASE_TYPE_BAD_INT", "Invalid animation."));
    }
    let a = super::channels::channel_access(&state, &cid, me.id).await?;
    let mut d = json!({
        "channel_id": a.ch.id.to_string(),
        "user_id": me.id.to_string(),
        "emoji": null,
        "animation_type": kind,
        "animation_id": id,
    });
    match a.ch.guild_id {
        Some(gid) => {
            super::soundboard::in_voice(&state, &cid, me.id).await?;
            d["guild_id"] = json!(gid.to_string());
            state.dispatch(Target::Guild { guild_id: gid, channel_id: Some(a.ch.id) }, "VOICE_CHANNEL_EFFECT_SEND", d);
        }
        None => {
            let in_call: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM private_voice_states WHERE channel_id = $1 AND user_id = $2)")
                .bind(a.ch.id)
                .bind(me.id)
                .fetch_one(&state.db)
                .await?;
            if !in_call {
                return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"));
            }
            state.dispatch(Target::Users(a.recipients.clone()), "VOICE_CHANNEL_EFFECT_SEND", d);
        }
    }
    Ok(no_content())
}
