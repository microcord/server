//! Remote authentication (QR code login). A desktop opens the remote auth WebSocket
//! (`/remote-auth` on the gateway), proves it holds an RSA key and shows
//! `https://<host>/ra/<fingerprint>` as a QR code. A logged-in phone then calls the
//! routes below; the desktop finally swaps the ticket it got for an encrypted token.
//!
//! Sessions live in Postgres, so the phone's requests can land on any node; the
//! desktop's socket hears about them through `__REMOTE_AUTH` bus events.

use std::time::Duration;

use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::State as AxState;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use rsa::pkcs8::DecodePublicKey;
use rsa::traits::PublicKeyParts;
use rsa::{Oaep, RsaPublicKey};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::{no_content, Auth};
use crate::bus::{Event, Target};
use crate::error::{ApiError, ApiResult};
use crate::state::State;

pub const EVENT: &str = "__REMOTE_AUTH";
const TIMEOUT_MS: u64 = 150_000;
const HEARTBEAT_MS: u64 = 41_250;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/users/@me/remote-auth", post(create))
        .route("/users/@me/remote-auth/finish", post(finish))
        .route("/users/@me/remote-auth/cancel", post(cancel))
        .route("/users/@me/remote-auth/login", post(login))
}

fn hash(s: &str) -> String {
    Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn random_token() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}

fn encrypt(key_der: &[u8], data: &[u8]) -> ApiResult<String> {
    let key = RsaPublicKey::from_public_key_der(key_der).map_err(|_| ApiError::coded(StatusCode::INTERNAL_SERVER_ERROR, 0, "500: Internal Server Error"))?;
    let out = key.encrypt(&mut rand::thread_rng(), Oaep::new::<Sha256>(), data).map_err(|_| ApiError::coded(StatusCode::INTERNAL_SERVER_ERROR, 0, "500: Internal Server Error"))?;
    Ok(STANDARD.encode(out))
}

fn publish(state: &State, fingerprint: &str, msg: Value) {
    state.bus.publish(Event::new(Target::nobody(), EVENT, json!({"fingerprint": fingerprint, "msg": msg})));
}

fn unknown() -> ApiError {
    ApiError::coded(StatusCode::BAD_REQUEST, 10012, "Unknown Remote Auth Session")
}

#[derive(Deserialize)]
struct CreateBody {
    fingerprint: String,
}

async fn create(AxState(state): AxState<State>, Auth(me): Auth, Json(b): Json<CreateBody>) -> ApiResult<Json<Value>> {
    let handshake = random_token();
    let key: Option<Vec<u8>> = sqlx::query_scalar(
        "UPDATE remote_auth_sessions SET user_id = $2, handshake_hash = $3
         WHERE fingerprint = $1 AND user_id IS NULL AND expires_at > now() RETURNING public_key",
    )
    .bind(&b.fingerprint)
    .bind(me.id)
    .bind(hash(&handshake))
    .fetch_optional(&state.db)
    .await?;
    let key = key.ok_or_else(unknown)?;
    let user = crate::db::user(&state.db, me.id).await?.ok_or_else(unknown)?;
    let payload = format!("{}:{}:{}:{}", user.id, user.discriminator_str(), user.avatar.as_deref().unwrap_or("0"), user.username);
    publish(&state, &b.fingerprint, json!({"op": "pending_ticket", "encrypted_user_payload": encrypt(&key, payload.as_bytes())?}));
    Ok(Json(json!({"handshake_token": handshake})))
}

#[derive(Deserialize)]
struct HandshakeBody {
    handshake_token: String,
    #[serde(default)]
    #[allow(dead_code)]
    temporary_token: bool,
}

async fn finish(AxState(state): AxState<State>, Auth(me): Auth, Json(b): Json<HandshakeBody>) -> ApiResult<Response> {
    let ticket = random_token();
    let fp: Option<String> = sqlx::query_scalar(
        "UPDATE remote_auth_sessions SET ticket_hash = $3
         WHERE handshake_hash = $1 AND user_id = $2 AND ticket_hash IS NULL AND expires_at > now() RETURNING fingerprint",
    )
    .bind(hash(&b.handshake_token))
    .bind(me.id)
    .bind(hash(&ticket))
    .fetch_optional(&state.db)
    .await?;
    let fp = fp.ok_or_else(unknown)?;
    publish(&state, &fp, json!({"op": "pending_login", "ticket": ticket}));
    Ok(no_content())
}

async fn cancel(AxState(state): AxState<State>, Auth(me): Auth, Json(b): Json<HandshakeBody>) -> ApiResult<Response> {
    let fp: Option<String> = sqlx::query_scalar("DELETE FROM remote_auth_sessions WHERE handshake_hash = $1 AND user_id = $2 RETURNING fingerprint")
        .bind(hash(&b.handshake_token))
        .bind(me.id)
        .fetch_optional(&state.db)
        .await?;
    if let Some(fp) = fp {
        publish(&state, &fp, json!({"op": "cancel"}));
    }
    Ok(no_content())
}

#[derive(Deserialize)]
struct LoginBody {
    ticket: String,
}

async fn login(AxState(state): AxState<State>, Json(b): Json<LoginBody>) -> ApiResult<Json<Value>> {
    let row: Option<(Vec<u8>, Option<i64>)> =
        sqlx::query_as("DELETE FROM remote_auth_sessions WHERE ticket_hash = $1 AND expires_at > now() RETURNING public_key, user_id")
            .bind(hash(&b.ticket))
            .fetch_optional(&state.db)
            .await?;
    let invalid = || ApiError::field("ticket", "INVALID_REMOTE_AUTH_TICKET", "Invalid ticket.");
    let (key, uid) = row.ok_or_else(invalid)?;
    let uid = uid.ok_or_else(invalid)?;
    crate::db::user(&state.db, uid).await?.filter(|u| !u.disabled && !u.deleted).ok_or_else(invalid)?;
    let token = crate::auth::create_token(&state.cfg.security.token_secret, uid, chrono::Utc::now().timestamp_millis());
    Ok(Json(json!({"encrypted_token": encrypt(&key, token.as_bytes())?})))
}

// ---- the desktop's WebSocket ----

/// A browser page may only open the socket from an allowed origin, so a stranger's
/// site can't show a QR code that logs the scanner into it. Native clients send none.
fn origin_ok(state: &State, headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get("origin").and_then(|v| v.to_str().ok()) else { return true };
    let origin = origin.trim_end_matches('/');
    let allowed = &state.cfg.gateway.remote_auth_origins;
    if !allowed.is_empty() {
        return allowed.iter().any(|a| a.trim_end_matches('/') == origin);
    }
    let own = |u: &str| url::Url::parse(u).ok().map(|u| u.origin().ascii_serialization());
    [own(&state.cfg.api.public_url), own(&state.cfg.gateway.public_url)].into_iter().flatten().any(|o| o == origin)
}

#[derive(Deserialize)]
pub struct RaQuery {
    v: Option<u8>,
}

pub async fn upgrade(AxState(state): AxState<State>, axum::extract::Query(q): axum::extract::Query<RaQuery>, headers: HeaderMap, ws: WebSocketUpgrade) -> Response {
    if !origin_ok(&state, &headers) {
        let origin = headers.get("origin").and_then(|v| v.to_str().ok()).unwrap_or_default();
        tracing::warn!(origin, "refused the QR login socket from this page origin; add it to gateway.remote_auth_origins to allow it");
        return (StatusCode::FORBIDDEN, "origin not allowed").into_response();
    }
    ws.max_message_size(64 * 1024).max_frame_size(64 * 1024).on_upgrade(move |socket| session(state, socket, q.v))
}

async fn send(ws: &mut WebSocket, v: Value) -> bool {
    ws.send(Message::Text(v.to_string().into())).await.is_ok()
}

async fn close(mut ws: WebSocket, code: u16, reason: &str) {
    let _ = ws.send(Message::Close(Some(CloseFrame { code, reason: reason.to_string().into() }))).await;
}

async fn session(state: State, mut ws: WebSocket, v: Option<u8>) {
    if v != Some(2) {
        return close(ws, 4000, "Invalid version").await;
    }
    let mut events = state.bus.subscribe();
    if !send(&mut ws, json!({"op": "hello", "timeout_ms": TIMEOUT_MS, "heartbeat_interval": HEARTBEAT_MS})).await {
        return;
    }
    let deadline = tokio::time::sleep(Duration::from_millis(TIMEOUT_MS));
    tokio::pin!(deadline);
    let mut key: Option<(Vec<u8>, Vec<u8>)> = None; // (spki, nonce)
    let mut fingerprint: Option<String> = None;
    loop {
        tokio::select! {
            _ = &mut deadline => {
                close(ws, 4003, "Timeout").await;
                break;
            }
            ev = events.recv() => {
                let Some(fp) = fingerprint.as_deref() else { continue };
                let ev = match ev {
                    Ok(ev) => ev,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                };
                if ev.name != EVENT || ev.data["fingerprint"] != fp {
                    continue;
                }
                let msg = ev.data["msg"].clone();
                let op = msg["op"].as_str().unwrap_or("").to_string();
                if !send(&mut ws, msg).await {
                    break;
                }
                if op == "pending_login" || op == "cancel" {
                    close(ws, 1000, "").await;
                    break;
                }
            }
            m = ws.recv() => {
                let text = match m {
                    Some(Ok(Message::Text(t))) => t.to_string(),
                    Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => continue,
                    _ => break,
                };
                let Ok(p) = serde_json::from_str::<Value>(&text) else {
                    close(ws, 4001, "Decode error").await;
                    break;
                };
                match (p["op"].as_str().unwrap_or(""), key.is_some(), fingerprint.is_some()) {
                    ("heartbeat", _, _) => {
                        if !send(&mut ws, json!({"op": "heartbeat_ack"})).await { break }
                    }
                    ("init", false, _) => {
                        let Some(spki) = p["encoded_public_key"].as_str().and_then(|k| STANDARD.decode(k).ok()) else {
                            close(ws, 4001, "Decode error").await;
                            break;
                        };
                        let Ok(pk) = RsaPublicKey::from_public_key_der(&spki) else {
                            close(ws, 4001, "Decode error").await;
                            break;
                        };
                        if pk.size() * 8 != 2048 {
                            close(ws, 4001, "Decode error").await;
                            break;
                        }
                        let nonce: Vec<u8> = rand::random::<[u8; 32]>().to_vec();
                        let Ok(enc) = pk.encrypt(&mut rand::thread_rng(), Oaep::new::<Sha256>(), &nonce) else {
                            close(ws, 4002, "Handshake failure").await;
                            break;
                        };
                        key = Some((spki, nonce));
                        if !send(&mut ws, json!({"op": "nonce_proof", "encrypted_nonce": STANDARD.encode(enc)})).await { break }
                    }
                    ("nonce_proof", true, false) => {
                        let (spki, nonce) = key.clone().unwrap();
                        let given = p["nonce"].as_str().and_then(|n| URL_SAFE_NO_PAD.decode(n.trim_end_matches('=')).ok());
                        if given.as_deref() != Some(&nonce[..]) {
                            close(ws, 4002, "Handshake failure").await;
                            break;
                        }
                        let fp = URL_SAFE_NO_PAD.encode(Sha256::digest(&spki));
                        let _ = sqlx::query("DELETE FROM remote_auth_sessions WHERE expires_at < now()").execute(&state.db).await;
                        let ok = sqlx::query(
                            "INSERT INTO remote_auth_sessions (fingerprint, public_key, expires_at) VALUES ($1, $2, now() + make_interval(secs => $3))
                             ON CONFLICT (fingerprint) DO UPDATE SET public_key = EXCLUDED.public_key, user_id = NULL, handshake_hash = NULL, ticket_hash = NULL, expires_at = EXCLUDED.expires_at",
                        )
                        .bind(&fp)
                        .bind(&spki)
                        .bind(TIMEOUT_MS as f64 / 1000.0)
                        .execute(&state.db)
                        .await;
                        if ok.is_err() {
                            close(ws, 4002, "Handshake failure").await;
                            break;
                        }
                        fingerprint = Some(fp.clone());
                        if !send(&mut ws, json!({"op": "pending_remote_init", "fingerprint": fp})).await { break }
                    }
                    _ => {
                        close(ws, 4001, "Decode error").await;
                        break;
                    }
                }
            }
        }
    }
    // A desktop that left without logging in leaves nothing behind but a finished ticket.
    if let Some(fp) = fingerprint {
        let _ = sqlx::query("DELETE FROM remote_auth_sessions WHERE fingerprint = $1 AND ticket_hash IS NULL").bind(fp).execute(&state.db).await;
    }
}
