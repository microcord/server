//! OAuth2 for third-party apps: authorization codes, access and refresh tokens,
//! client credentials, and the small set of routes a Bearer token may use.

use axum::extract::State as AxState;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};

use super::applications::{app, AppRow};
use crate::error::{ApiError, ApiResult};
use crate::models::UserRow;
use crate::state::State;

/// Access tokens carry this prefix so they never parse as session tokens.
const ACCESS_PREFIX: &str = "oa.";
const LIFETIME_SECS: i64 = 604_800;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/oauth2/token", post(token))
        .route("/oauth2/token/revoke", post(revoke))
        .route("/oauth2/@me", get(current_authorization))
}

fn random_token(n: usize) -> String {
    use base64::Engine;
    use rand::Rng;
    let mut b = vec![0u8; n];
    rand::thread_rng().fill(&mut b[..]);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

pub async fn issue_code(state: &State, a: &AppRow, user_id: i64, scopes: &[String], redirect: Option<&str>) -> ApiResult<String> {
    let code = random_token(24);
    sqlx::query("INSERT INTO oauth2_codes (code, application_id, user_id, scopes, redirect_uri) VALUES ($1,$2,$3,$4,$5)")
        .bind(&code)
        .bind(a.id)
        .bind(user_id)
        .bind(scopes)
        .bind(redirect)
        .execute(&state.db)
        .await?;
    Ok(code)
}

/// One grant per user and app, shown in Authorized Apps.
pub async fn grants_json(state: &State, user_id: i64) -> ApiResult<Vec<Value>> {
    let rows: Vec<(i64, Vec<String>)> = sqlx::query_as(
        "SELECT DISTINCT ON (application_id) application_id, scopes FROM oauth2_grants WHERE user_id = $1 ORDER BY application_id, created_at DESC",
    )
    .bind(user_id)
    .fetch_all(&state.db)
    .await?;
    let mut out = vec![];
    for (aid, scopes) in rows {
        let Some(a) = app(state, aid).await? else { continue };
        out.push(json!({"id": aid.to_string(), "scopes": scopes, "application": a.partial_json(None), "integration_type": 1}));
    }
    Ok(out)
}

pub async fn revoke_grants(state: &State, user_id: i64, app_id: i64) -> ApiResult<()> {
    let r = sqlx::query("DELETE FROM oauth2_grants WHERE user_id = $1 AND application_id = $2").bind(user_id).bind(app_id).execute(&state.db).await?;
    if r.rows_affected() > 0 {
        state.dispatch_user(user_id, "OAUTH2_TOKEN_DELETE", json!({"id": app_id.to_string(), "application_id": app_id.to_string()}));
    }
    Ok(())
}

fn oauth_error(error: &str, description: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({"error": error, "error_description": description}))).into_response()
}

#[derive(Deserialize)]
struct TokenForm {
    grant_type: String,
    code: Option<String>,
    redirect_uri: Option<String>,
    refresh_token: Option<String>,
    scope: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
}

/// The client from HTTP Basic auth or the form body.
async fn client(state: &State, headers: &HeaderMap, f: &TokenForm) -> ApiResult<Option<AppRow>> {
    let (id, secret) = match headers.get("authorization").and_then(|v| v.to_str().ok()).and_then(|h| h.strip_prefix("Basic ")) {
        Some(b) => {
            use base64::Engine;
            let raw = base64::engine::general_purpose::STANDARD.decode(b.trim()).ok().and_then(|v| String::from_utf8(v).ok()).unwrap_or_default();
            let (i, s) = raw.split_once(':').unwrap_or((&raw, ""));
            (i.to_string(), s.to_string())
        }
        None => (f.client_id.clone().unwrap_or_default(), f.client_secret.clone().unwrap_or_default()),
    };
    let Ok(id) = id.parse::<i64>() else { return Ok(None) };
    let Some(a) = app(state, id).await? else { return Ok(None) };
    // Constant-time enough for a random 32-byte secret compared once.
    if secret.is_empty() || !bool::from(subtle_eq(secret.as_bytes(), a.secret.as_bytes())) {
        return Ok(None);
    }
    Ok(Some(a))
}

fn subtle_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

async fn grant(state: &State, a: &AppRow, user_id: Option<i64>, scopes: &[String], refresh: bool) -> ApiResult<Value> {
    let access = format!("{ACCESS_PREFIX}{}", random_token(24));
    let refresh_token = refresh.then(|| random_token(24));
    sqlx::query("INSERT INTO oauth2_grants (id, application_id, user_id, scopes, access_token, refresh_token, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7)")
        .bind(state.next_id())
        .bind(a.id)
        .bind(user_id)
        .bind(scopes)
        .bind(&access)
        .bind(&refresh_token)
        .bind(Utc::now() + Duration::seconds(LIFETIME_SECS))
        .execute(&state.db)
        .await?;
    if let Some(uid) = user_id.filter(|u| *u != a.owner_id || refresh) {
        state.dispatch_user(uid, "OAUTH2_TOKEN_CREATE", json!({"id": a.id.to_string(), "scopes": scopes, "application": a.partial_json(None), "integration_type": 1}));
    }
    let mut v = json!({"access_token": access, "token_type": "Bearer", "expires_in": LIFETIME_SECS, "scope": scopes.join(" ")});
    if let Some(r) = refresh_token {
        v["refresh_token"] = json!(r);
    }
    Ok(v)
}

async fn token(AxState(state): AxState<State>, headers: HeaderMap, Form(f): Form<TokenForm>) -> ApiResult<Response> {
    let Some(a) = client(&state, &headers, &f).await? else {
        return Ok((StatusCode::UNAUTHORIZED, Json(json!({"error": "invalid_client"}))).into_response());
    };
    match f.grant_type.as_str() {
        "authorization_code" => {
            let row: Option<(i64, i64, Vec<String>, Option<String>, chrono::DateTime<Utc>)> =
                sqlx::query_as("DELETE FROM oauth2_codes WHERE code = $1 RETURNING application_id, user_id, scopes, redirect_uri, created_at")
                    .bind(f.code.as_deref().unwrap_or(""))
                    .fetch_optional(&state.db)
                    .await?;
            let Some((aid, uid, scopes, redirect, at)) = row else {
                return Ok(oauth_error("invalid_grant", "Invalid \"code\" in request."));
            };
            if aid != a.id || Utc::now() - at > Duration::minutes(10) {
                return Ok(oauth_error("invalid_grant", "Invalid \"code\" in request."));
            }
            if redirect.is_some() && redirect != f.redirect_uri {
                return Ok(oauth_error("invalid_grant", "Invalid \"redirect_uri\" in request."));
            }
            Ok(Json(grant(&state, &a, Some(uid), &scopes, true).await?).into_response())
        }
        "refresh_token" => {
            let row: Option<(Option<i64>, Vec<String>)> =
                sqlx::query_as("DELETE FROM oauth2_grants WHERE refresh_token = $1 AND application_id = $2 RETURNING user_id, scopes")
                    .bind(f.refresh_token.as_deref().unwrap_or(""))
                    .bind(a.id)
                    .fetch_optional(&state.db)
                    .await?;
            let Some((uid, scopes)) = row else {
                return Ok(oauth_error("invalid_grant", "Invalid \"refresh_token\" in request."));
            };
            Ok(Json(grant(&state, &a, uid, &scopes, true).await?).into_response())
        }
        "client_credentials" => {
            // Acts as the app's owner, limited to identify and its own command edits.
            let wanted: Vec<String> = f.scope.as_deref().unwrap_or("identify").split_whitespace().map(str::to_string).collect();
            let allowed = ["identify", "connections", "guilds", "applications.commands.update", "applications.commands.permissions.update"];
            if let Some(bad) = wanted.iter().find(|s| !allowed.contains(&s.as_str())) {
                return Ok(oauth_error("invalid_scope", &format!("Scope \"{bad}\" is not allowed here.")));
            }
            Ok(Json(grant(&state, &a, Some(a.owner_id), &wanted, false).await?).into_response())
        }
        _ => Ok(oauth_error("unsupported_grant_type", "Unsupported grant type")),
    }
}

#[derive(Deserialize)]
struct RevokeForm {
    token: String,
    client_id: Option<String>,
    client_secret: Option<String>,
}

async fn revoke(AxState(state): AxState<State>, headers: HeaderMap, Form(f): Form<RevokeForm>) -> ApiResult<Response> {
    let tf = TokenForm { grant_type: String::new(), code: None, redirect_uri: None, refresh_token: None, scope: None, client_id: f.client_id, client_secret: f.client_secret };
    let Some(a) = client(&state, &headers, &tf).await? else {
        return Ok((StatusCode::UNAUTHORIZED, Json(json!({"error": "invalid_client"}))).into_response());
    };
    let gone: Vec<(Option<i64>, String)> = sqlx::query_as("DELETE FROM oauth2_grants WHERE application_id = $1 AND (access_token = $2 OR refresh_token = $2) RETURNING user_id, access_token")
        .bind(a.id)
        .bind(&f.token)
        .fetch_all(&state.db)
        .await?;
    for (uid, access) in gone {
        if let Some(uid) = uid {
            state.dispatch_user(uid, "OAUTH2_TOKEN_REVOKE", json!({"access_token": access, "application_id": a.id.to_string()}));
        }
    }
    Ok(Json(json!({})).into_response())
}

pub struct OAuthGrant {
    pub application_id: i64,
    pub user: Option<UserRow>,
    pub scopes: Vec<String>,
    pub expires_at: chrono::DateTime<Utc>,
}

pub async fn lookup(state: &State, token: &str) -> ApiResult<Option<OAuthGrant>> {
    if !token.starts_with(ACCESS_PREFIX) {
        return Ok(None);
    }
    let row: Option<(i64, Option<i64>, Vec<String>, chrono::DateTime<Utc>)> =
        sqlx::query_as("SELECT application_id, user_id, scopes, expires_at FROM oauth2_grants WHERE access_token = $1 AND expires_at > now()")
            .bind(token)
            .fetch_optional(&state.db)
            .await?;
    let Some((application_id, uid, scopes, expires_at)) = row else { return Ok(None) };
    let user = match uid {
        Some(u) => crate::db::user(&state.db, u).await?.filter(|u| !u.disabled && !u.deleted),
        None => None,
    };
    if uid.is_some() && user.is_none() {
        return Ok(None);
    }
    Ok(Some(OAuthGrant { application_id, user, scopes, expires_at }))
}

/// Which scope a Bearer token needs for this route, or None when Bearer tokens may not use it.
pub fn scope_for(method: &Method, path: &str) -> Option<&'static str> {
    let p = path.trim_end_matches('/');
    let p = p.strip_prefix("/api").unwrap_or(p);
    let p = match p.strip_prefix("/v") {
        Some(rest) => rest.find('/').map(|i| &rest[i..]).unwrap_or(""),
        None => p,
    };
    let seg: Vec<&str> = p.split('/').filter(|s| !s.is_empty()).collect();
    match (method.as_str(), seg.as_slice()) {
        ("GET", ["users", "@me"]) => Some("identify"),
        ("GET", ["oauth2", "@me"]) => Some(""),
        ("GET", ["users", "@me", "guilds"]) => Some("guilds"),
        ("GET", ["users", "@me", "guilds", _, "member"]) => Some("guilds.members.read"),
        ("GET", ["users", "@me", "connections"]) => Some("connections"),
        ("GET", ["users", "@me", "channels"]) => Some("dm_channels.read"),
        ("GET", ["users", _, "messages"]) => Some("dm_channels.messages.read"),
        ("POST", ["users", _, "messages"]) | ("PATCH" | "DELETE", ["users", _, "messages", _]) => Some("dm_channels.messages.write"),
        ("GET" | "POST" | "PUT" | "PATCH" | "DELETE", ["applications", _, "commands", ..]) => Some("applications.commands.update"),
        ("GET", ["applications", _, "guilds", _, "commands", "permissions"]) => Some("applications.commands.permissions.update"),
        ("GET" | "POST" | "PUT" | "PATCH" | "DELETE", ["applications", _, "guilds", _, "commands"]) => Some("applications.commands.update"),
        ("GET" | "POST" | "PATCH" | "DELETE", ["applications", _, "guilds", _, "commands", _]) => Some("applications.commands.update"),
        ("GET" | "PUT", ["applications", _, "guilds", _, "commands", _, "permissions"]) => Some("applications.commands.permissions.update"),
        _ => None,
    }
}

async fn current_authorization(AxState(state): AxState<State>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let tok = headers.get("authorization").and_then(|v| v.to_str().ok()).and_then(|h| h.strip_prefix("Bearer ")).ok_or(ApiError::Unauthorized)?;
    let g = lookup(&state, tok.trim()).await?.ok_or(ApiError::Unauthorized)?;
    let a = app(&state, g.application_id).await?.ok_or(ApiError::Unauthorized)?;
    let mut v = json!({"application": a.partial_json(None), "scopes": g.scopes, "expires": g.expires_at.to_rfc3339()});
    if let Some(u) = &g.user {
        if g.scopes.iter().any(|s| s == "identify") {
            v["user"] = u.public_json();
        }
    }
    Ok(Json(v))
}
