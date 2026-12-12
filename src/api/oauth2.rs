//! OAuth2 for third-party apps: authorization codes, access and refresh tokens,
//! client credentials, the device flow, PKCE, OpenID user info, and the small set of
//! routes a Bearer token may use.

use axum::extract::{Path, State as AxState};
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
        .route("/oauth2/userinfo", get(userinfo))
        .route("/oauth2/keys", get(keys))
        .route("/oauth2/device/authorize", post(device_authorize))
        .route("/oauth2/device/verify", post(device_verify))
        .route("/oauth2/device/finish", post(device_finish))
        .route("/oauth2/applications/{application_id}/tokens", get(app_tokens))
}

/// Application flag: the client secret is not needed (PKCE and device apps).
const PUBLIC_OAUTH2_CLIENT: i64 = 1 << 8;
const DEVICE_CODE_SECS: i64 = 300;
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

fn random_token(n: usize) -> String {
    use base64::Engine;
    use rand::Rng;
    let mut b = vec![0u8; n];
    rand::thread_rng().fill(&mut b[..]);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

pub async fn issue_code(
    state: &State,
    a: &AppRow,
    user_id: i64,
    scopes: &[String],
    redirect: Option<&str>,
    pkce: Option<(&str, &str)>,
    nonce: Option<&str>,
) -> ApiResult<String> {
    let code = random_token(24);
    sqlx::query("INSERT INTO oauth2_codes (code, application_id, user_id, scopes, redirect_uri, code_challenge, code_challenge_method, nonce) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)")
        .bind(&code)
        .bind(a.id)
        .bind(user_id)
        .bind(scopes)
        .bind(redirect)
        .bind(pkce.map(|p| p.0))
        .bind(pkce.map(|p| p.1))
        .bind(nonce)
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

/// Drops grants that can no longer be used: the access token has expired and
/// there is no refresh token, or the refresh token is too old as well.
pub async fn sweep(state: &State) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "DELETE FROM oauth2_grants WHERE expires_at < now() AND (refresh_token IS NULL OR created_at < now() - make_interval(days => $1))",
    )
    .bind(state.cfg.applications.refresh_token_days as i32)
    .execute(&state.db)
    .await?
    .rows_affected())
}

/// Ends every app's access to the user, as after a password reset: the account may
/// have been in someone else's hands, and so may the apps they authorized.
pub async fn revoke_all_grants(state: &State, user_id: i64) -> ApiResult<()> {
    let apps: Vec<i64> = sqlx::query_scalar("DELETE FROM oauth2_grants WHERE user_id = $1 RETURNING application_id").bind(user_id).fetch_all(&state.db).await?;
    let mut apps = apps;
    apps.sort_unstable();
    apps.dedup();
    for app_id in apps {
        state.dispatch_user(user_id, "OAUTH2_TOKEN_DELETE", json!({"id": app_id.to_string(), "application_id": app_id.to_string()}));
    }
    Ok(())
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
    code_verifier: Option<String>,
    device_code: Option<String>,
}

/// The client from HTTP Basic auth or the form body, and whether it proved itself
/// with its secret (a public client may leave the secret out).
async fn client(state: &State, headers: &HeaderMap, f: &TokenForm) -> ApiResult<Option<(AppRow, bool)>> {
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
    // A public client may leave the secret out; one it sends must still match.
    if secret.is_empty() && a.flags & PUBLIC_OAUTH2_CLIENT != 0 {
        return Ok(Some((a, false)));
    }
    if secret.is_empty() || !crate::auth::ct_eq(secret.as_bytes(), a.secret.as_bytes()) {
        return Ok(None);
    }
    Ok(Some((a, true)))
}

pub(crate) async fn grant(state: &State, a: &AppRow, user_id: Option<i64>, scopes: &[String], refresh: bool) -> ApiResult<Value> {
    grant_with_nonce(state, a, user_id, scopes, refresh, None).await
}

/// Like `grant`; `nonce` is the OpenID Connect nonce from the authorize request.
async fn grant_with_nonce(state: &State, a: &AppRow, user_id: Option<i64>, scopes: &[String], refresh: bool, nonce: Option<&str>) -> ApiResult<Value> {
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
    if let Some(uid) = user_id.filter(|_| scopes.iter().any(|s| s == "openid")) {
        if let Some(u) = crate::db::user(&state.db, uid).await? {
            v["id_token"] = json!(id_token(state, a, &u, scopes, nonce));
        }
    }
    Ok(v)
}

/// Scopes only a client that proved itself with its secret may hold. Anyone can act
/// as a public client, so a token from one could set a user's own linked-roles data.
const SECRET_ONLY_SCOPES: &[&str] = &["role_connections.write"];

/// `scopes` without those a client that didn't send its secret may not hold.
fn for_client(scopes: Vec<String>, authenticated: bool) -> Vec<String> {
    if authenticated {
        return scopes;
    }
    scopes.into_iter().filter(|s| !SECRET_ONLY_SCOPES.contains(&s.as_str())).collect()
}

async fn token(AxState(state): AxState<State>, headers: HeaderMap, Form(f): Form<TokenForm>) -> ApiResult<Response> {
    let Some((a, authenticated)) = client(&state, &headers, &f).await? else {
        return Ok((StatusCode::UNAUTHORIZED, Json(json!({"error": "invalid_client"}))).into_response());
    };
    match f.grant_type.as_str() {
        "authorization_code" => {
            #[allow(clippy::type_complexity)]
            let row: Option<(i64, i64, Vec<String>, Option<String>, chrono::DateTime<Utc>, Option<String>, Option<String>, Option<String>)> = sqlx::query_as(
                "DELETE FROM oauth2_codes WHERE code = $1 RETURNING application_id, user_id, scopes, redirect_uri, created_at, code_challenge, code_challenge_method, nonce",
            )
            .bind(f.code.as_deref().unwrap_or(""))
            .fetch_optional(&state.db)
            .await?;
            let Some((aid, uid, scopes, redirect, at, challenge, method, nonce)) = row else {
                return Ok(oauth_error("invalid_grant", "Invalid \"code\" in request."));
            };
            if aid != a.id || Utc::now() - at > Duration::minutes(10) {
                return Ok(oauth_error("invalid_grant", "Invalid \"code\" in request."));
            }
            if redirect.is_some() && redirect != f.redirect_uri {
                return Ok(oauth_error("invalid_grant", "Invalid \"redirect_uri\" in request."));
            }
            if !pkce_ok(challenge.as_deref(), method.as_deref(), f.code_verifier.as_deref()) {
                return Ok(oauth_error("invalid_grant", "Invalid \"code_verifier\" in request."));
            }
            // A public client can only use a code it bound to a verifier.
            if challenge.is_none() && !authenticated {
                return Ok(oauth_error("invalid_client", "A client secret or PKCE is required."));
            }
            let scopes = for_client(scopes, authenticated);
            Ok(Json(grant_with_nonce(&state, &a, Some(uid), &scopes, true, nonce.as_deref()).await?).into_response())
        }
        "refresh_token" => {
            let row: Option<(Option<i64>, Vec<String>)> =
                sqlx::query_as(
                    "DELETE FROM oauth2_grants WHERE refresh_token = $1 AND application_id = $2 AND created_at > now() - make_interval(days => $3)
                     RETURNING user_id, scopes",
                )
                    .bind(f.refresh_token.as_deref().unwrap_or(""))
                    .bind(a.id)
                    .bind(state.cfg.applications.refresh_token_days as i32)
                    .fetch_optional(&state.db)
                    .await?;
            let Some((uid, scopes)) = row else {
                return Ok(oauth_error("invalid_grant", "Invalid \"refresh_token\" in request."));
            };
            let scopes = for_client(scopes, authenticated);
            Ok(Json(grant(&state, &a, uid, &scopes, true).await?).into_response())
        }
        "client_credentials" => {
            // Acts as the app's owner, limited to identify and its own command edits.
            // Anyone knows a client id, so this one always needs the secret.
            if !authenticated {
                return Ok((StatusCode::UNAUTHORIZED, Json(json!({"error": "invalid_client"}))).into_response());
            }
            let wanted: Vec<String> = f.scope.as_deref().unwrap_or("identify").split_whitespace().map(str::to_string).collect();
            let allowed = ["identify", "connections", "guilds", "applications.commands.update", "applications.commands.permissions.update"];
            if let Some(bad) = wanted.iter().find(|s| !allowed.contains(&s.as_str())) {
                return Ok(oauth_error("invalid_scope", &format!("Scope \"{bad}\" is not allowed here.")));
            }
            Ok(Json(grant(&state, &a, Some(a.owner_id), &wanted, false).await?).into_response())
        }
        DEVICE_GRANT => {
            let row: Option<(i64, Vec<String>, Option<i64>, bool, chrono::DateTime<Utc>)> =
                sqlx::query_as("SELECT application_id, scopes, approved_by, denied, created_at FROM oauth2_device_codes WHERE device_code = $1")
                    .bind(f.device_code.as_deref().unwrap_or(""))
                    .fetch_optional(&state.db)
                    .await?;
            let Some((aid, scopes, approved, denied, at)) = row.filter(|r| r.0 == a.id) else {
                return Ok(oauth_error("invalid_grant", "Invalid \"device_code\" in request."));
            };
            if Utc::now() - at > Duration::seconds(DEVICE_CODE_SECS) {
                sqlx::query("DELETE FROM oauth2_device_codes WHERE device_code = $1").bind(f.device_code.as_deref()).execute(&state.db).await?;
                return Ok(oauth_error("expired_token", "The device code has expired."));
            }
            if denied {
                sqlx::query("DELETE FROM oauth2_device_codes WHERE device_code = $1").bind(f.device_code.as_deref()).execute(&state.db).await?;
                return Ok(oauth_error("access_denied", "The user denied the request."));
            }
            let Some(uid) = approved else {
                return Ok(oauth_error("authorization_pending", "The user has not finished authorizing yet."));
            };
            let gone = sqlx::query("DELETE FROM oauth2_device_codes WHERE device_code = $1").bind(f.device_code.as_deref()).execute(&state.db).await?;
            if gone.rows_affected() == 0 {
                return Ok(oauth_error("invalid_grant", "Invalid \"device_code\" in request."));
            }
            let _ = aid;
            let scopes = for_client(scopes, authenticated);
            Ok(Json(grant(&state, &a, Some(uid), &scopes, true).await?).into_response())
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
    let tf = TokenForm { grant_type: String::new(), code: None, redirect_uri: None, refresh_token: None, scope: None, client_id: f.client_id, client_secret: f.client_secret, code_verifier: None, device_code: None };
    let Some((a, _)) = client(&state, &headers, &tf).await? else {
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

/// A route's path segments after `/api/v{n}`.
fn segments(path: &str) -> Vec<&str> {
    let p = path.trim_end_matches('/');
    let p = p.strip_prefix("/api").unwrap_or(p);
    let p = match p.strip_prefix("/v") {
        Some(rest) => rest.find('/').map(|i| &rest[i..]).unwrap_or(""),
        None => p,
    };
    p.split('/').filter(|s| !s.is_empty()).collect()
}

/// Whether a Bearer token granted to `application_id` may use this path: one
/// under `/applications/{id}` must name that same application, or a token
/// given to one app could edit the commands of any other app its user owns.
pub fn path_allows_app(path: &str, application_id: i64) -> bool {
    match segments(path).as_slice() {
        ["applications", id, ..] | ["users", "@me", "applications", id, ..] => *id == application_id.to_string(),
        _ => true,
    }
}

/// Which scope a Bearer token needs for this route, or None when Bearer tokens may not use it.
pub fn scope_for(method: &Method, path: &str) -> Option<&'static str> {
    let seg = segments(path);
    match (method.as_str(), seg.as_slice()) {
        ("GET", ["users", "@me"]) => Some("identify"),
        ("GET", ["oauth2", "@me"]) => Some(""),
        ("GET", ["users", "@me", "guilds"]) => Some("guilds"),
        ("GET", ["users", "@me", "guilds", _, "member"]) => Some("guilds.members.read"),
        ("GET", ["users", "@me", "connections"]) => Some("connections"),
        // An app keeps its user's linked-roles connection with this scope.
        ("GET" | "PUT" | "DELETE", ["users", "@me", "applications", _, "role-connection"]) => Some("role_connections.write"),
        ("GET", ["users", "@me", "channels"]) => Some("dm_channels.read"),
        ("GET", ["users", _, "messages"]) => Some("dm_channels.messages.read"),
        ("POST", ["users", _, "messages"]) | ("PATCH" | "DELETE", ["users", _, "messages", _]) => Some("dm_channels.messages.write"),
        ("GET" | "POST" | "PUT" | "PATCH" | "DELETE", ["applications", _, "commands", ..]) => Some("applications.commands.update"),
        ("GET", ["applications", _, "guilds", _, "commands", "permissions"]) => Some("applications.commands.permissions.update"),
        ("GET" | "POST" | "PUT" | "PATCH" | "DELETE", ["applications", _, "guilds", _, "commands"]) => Some("applications.commands.update"),
        ("GET" | "POST" | "PATCH" | "DELETE", ["applications", _, "guilds", _, "commands", _]) => Some("applications.commands.update"),
        ("GET" | "PUT", ["applications", _, "guilds", _, "commands", _, "permissions"]) => Some("applications.commands.permissions.update"),
        // The lobby routes documented for OAuth2; the rest are for bots only.
        ("PUT", ["lobbies"])
        | ("DELETE", ["lobbies", _, "members", "@me"])
        | ("POST", ["lobbies", _, "members", _, "invites"])
        | ("PATCH", ["lobbies", _, "channel-linking"])
        | ("GET" | "POST", ["lobbies", _, "messages"])
        | ("DELETE", ["lobbies", _, "messages", _]) => Some("lobbies.write"),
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

fn pkce_ok(challenge: Option<&str>, method: Option<&str>, verifier: Option<&str>) -> bool {
    use base64::Engine;
    use sha2::Digest;
    let Some(challenge) = challenge else { return true };
    let Some(v) = verifier.filter(|v| (43..=128).contains(&v.len())) else { return false };
    let got = match method.unwrap_or("plain") {
        "S256" => base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(v.as_bytes())),
        _ => v.to_string(),
    };
    crate::auth::ct_eq(got.as_bytes(), challenge.as_bytes())
}

fn bearer(headers: &HeaderMap) -> Option<String> {
    headers.get("authorization").and_then(|v| v.to_str().ok()).and_then(|h| h.strip_prefix("Bearer ")).map(|t| t.trim().to_string())
}

/// OpenID Connect user info for an `openid` token.
async fn userinfo(AxState(state): AxState<State>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let g = lookup(&state, &bearer(&headers).ok_or(ApiError::Unauthorized)?).await?.ok_or(ApiError::Unauthorized)?;
    if !g.scopes.iter().any(|s| s == "openid") {
        return Err(ApiError::Unauthorized);
    }
    let u = g.user.ok_or(ApiError::Unauthorized)?;
    let has = |s: &str| g.scopes.iter().any(|x| x == s);
    let mut v = json!({"sub": u.id.to_string()});
    if has("email") {
        v["email"] = json!(u.email);
        v["email_verified"] = json!(u.verified);
    }
    if has("identify") {
        let cdn = state.cfg.cdn.public_url.trim_end_matches('/');
        let pub_json = u.public_json();
        v["preferred_username"] = pub_json["username"].clone();
        v["nickname"] = pub_json["global_name"].clone();
        v["picture"] = match pub_json["avatar"].as_str() {
            Some(h) => json!(format!("{cdn}/avatars/{}/{h}.png", u.id)),
            None => json!(format!("{cdn}/embed/avatars/{}.png", (u.id >> 22) % 6)),
        };
        v["locale"] = json!(u.locale);
    }
    Ok(Json(v))
}

/// The ID token signing key: P-256, derived from the server's token secret so it
/// stays the same across restarts and instances.
fn signing_key(state: &State) -> p256::ecdsa::SigningKey {
    use sha2::Digest;
    let mut seed = sha2::Sha256::digest(format!("oidc-id-token:{}", state.cfg.security.token_secret).as_bytes());
    loop {
        if let Ok(k) = p256::ecdsa::SigningKey::from_bytes(&seed) {
            return k;
        }
        seed = sha2::Sha256::digest(seed);
    }
}

fn b64(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

fn jwk(state: &State) -> Value {
    let point = signing_key(state).verifying_key().to_encoded_point(false);
    let (x, y) = (b64(point.x().map(|x| x.as_slice()).unwrap_or(&[])), b64(point.y().map(|y| y.as_slice()).unwrap_or(&[])));
    let kid = {
        use sha2::Digest;
        b64(&sha2::Sha256::digest(format!("{x}.{y}").as_bytes())[..12])
    };
    json!({"kty": "EC", "crv": "P-256", "x": x, "y": y, "kid": kid, "alg": "ES256", "use": "sig"})
}

/// A signed OpenID Connect ID token for this user and app.
pub(crate) fn id_token(state: &State, a: &AppRow, u: &UserRow, scopes: &[String], nonce: Option<&str>) -> String {
    use p256::ecdsa::signature::Signer;
    let now = Utc::now().timestamp();
    let key = jwk(state);
    let header = json!({"alg": "ES256", "typ": "JWT", "kid": key["kid"]});
    let mut claims = json!({
        "iss": state.cfg.api.public_url.trim_end_matches('/'),
        "sub": u.id.to_string(),
        "aud": a.id.to_string(),
        "iat": now,
        "auth_time": now,
        "exp": now + 3600,
    });
    if let Some(n) = nonce {
        claims["nonce"] = json!(n);
    }
    if scopes.iter().any(|s| s == "email") {
        claims["email"] = json!(u.email);
        claims["email_verified"] = json!(u.verified);
    }
    if scopes.iter().any(|s| s == "identify") {
        let p = u.public_json();
        claims["preferred_username"] = p["username"].clone();
        claims["nickname"] = p["global_name"].clone();
    }
    let signing_input = format!("{}.{}", b64(header.to_string().as_bytes()), b64(claims.to_string().as_bytes()));
    let sig: p256::ecdsa::Signature = signing_key(state).sign(signing_input.as_bytes());
    format!("{signing_input}.{}", b64(&sig.to_bytes()))
}

/// The key set that verifies the ID tokens above.
async fn keys(AxState(state): AxState<State>) -> Json<Value> {
    Json(json!({"keys": [jwk(&state)]}))
}

#[derive(Deserialize)]
struct DeviceForm {
    client_id: Option<String>,
    client_secret: Option<String>,
    scope: Option<String>,
}

fn user_code() -> String {
    use rand::Rng;
    const ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ23456789";
    let mut r = rand::thread_rng();
    (0..8).map(|_| ALPHABET[r.gen_range(0..ALPHABET.len())] as char).collect()
}

async fn device_authorize(AxState(state): AxState<State>, headers: HeaderMap, Form(f): Form<DeviceForm>) -> ApiResult<Response> {
    let tf = TokenForm {
        grant_type: String::new(),
        code: None,
        redirect_uri: None,
        refresh_token: None,
        scope: None,
        client_id: f.client_id,
        client_secret: f.client_secret,
        code_verifier: None,
        device_code: None,
    };
    let Some((a, _)) = client(&state, &headers, &tf).await? else {
        return Ok((StatusCode::UNAUTHORIZED, Json(json!({"error": "invalid_client"}))).into_response());
    };
    let scopes: Vec<String> = f.scope.as_deref().unwrap_or("identify").split_whitespace().map(str::to_string).collect();
    if scopes.iter().any(|s| s == "bot" || s == "webhook.incoming") {
        return Ok(oauth_error("invalid_scope", "This scope can't be granted to a device."));
    }
    sqlx::query("DELETE FROM oauth2_device_codes WHERE created_at < now() - interval '1 hour'").execute(&state.db).await?;
    let device_code = random_token(30);
    let code = user_code();
    sqlx::query("INSERT INTO oauth2_device_codes (device_code, user_code, application_id, scopes) VALUES ($1,$2,$3,$4)")
        .bind(&device_code)
        .bind(&code)
        .bind(a.id)
        .bind(&scopes)
        .execute(&state.db)
        .await?;
    let base = state.cfg.api.public_url.trim_end_matches('/');
    Ok(Json(json!({
        "device_code": device_code,
        "user_code": code,
        "verification_uri": format!("{base}/activate"),
        "verification_uri_complete": format!("{base}/activate?user_code={code}"),
        "expires_in": DEVICE_CODE_SECS,
        "interval": 5,
    }))
    .into_response())
}

#[derive(Deserialize)]
struct DeviceBody {
    user_code: String,
    result: Option<String>,
}

fn unknown_code() -> ApiError {
    ApiError::coded(StatusCode::NOT_FOUND, 10012, "Unknown device code")
}

async fn device_row(state: &State, code: &str) -> ApiResult<(i64, Vec<String>, Option<i64>, bool)> {
    let code: String = code.trim().to_uppercase().chars().filter(|c| *c != '-' && *c != ' ').collect();
    sqlx::query_as("SELECT application_id, scopes, approved_by, denied FROM oauth2_device_codes WHERE user_code = $1 AND created_at > now() - make_interval(secs => $2)")
        .bind(code)
        .bind(DEVICE_CODE_SECS as f64)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(unknown_code)
}

async fn device_verify(AxState(state): AxState<State>, super::Auth(_me): super::Auth, Json(b): Json<DeviceBody>) -> ApiResult<Json<Value>> {
    let (aid, scopes, approved, denied) = device_row(&state, &b.user_code).await?;
    let status = if denied { "denied" } else if approved.is_some() { "granted" } else { "pending" };
    Ok(Json(json!({"scopes": scopes, "client_id": aid.to_string(), "two_way_link_code": null, "type": status})))
}

async fn device_finish(AxState(state): AxState<State>, super::Auth(me): super::Auth, Json(b): Json<DeviceBody>) -> ApiResult<Response> {
    let used = || ApiError::coded(StatusCode::BAD_REQUEST, 50035, "This device code was already used");
    let (_, _, approved, denied) = device_row(&state, &b.user_code).await?;
    if approved.is_some() || denied {
        return Err(used());
    }
    let code: String = b.user_code.trim().to_uppercase().chars().filter(|c| *c != '-' && *c != ' ').collect();
    // The WHERE repeats the checks so two answers racing can't both land.
    let open = format!("user_code = $1 AND approved_by IS NULL AND NOT denied AND created_at > now() - make_interval(secs => {DEVICE_CODE_SECS})");
    let done = match b.result.as_deref() {
        Some("granted") => sqlx::query(&format!("UPDATE oauth2_device_codes SET approved_by = $2 WHERE {open}")).bind(&code).bind(me.id).execute(&state.db).await?,
        Some("denied") => sqlx::query(&format!("UPDATE oauth2_device_codes SET denied = true WHERE {open}")).bind(&code).execute(&state.db).await?,
        _ => return Err(ApiError::field("result", "BASE_TYPE_CHOICES", "Value must be one of granted, denied.")),
    };
    if done.rows_affected() == 0 {
        return Err(used());
    }
    Ok(super::no_content())
}

/// Every live grant the current user gave one app.
async fn app_tokens(AxState(state): AxState<State>, super::Auth(me): super::Auth, Path(application_id): Path<String>) -> ApiResult<Json<Value>> {
    let aid = super::parse_id("application_id", &application_id)?;
    let a = app(&state, aid).await?.ok_or_else(super::applications::unknown_application)?;
    let rows: Vec<(i64, Vec<String>)> =
        sqlx::query_as("SELECT id, scopes FROM oauth2_grants WHERE user_id = $1 AND application_id = $2 AND expires_at > now() ORDER BY created_at DESC")
            .bind(me.id)
            .bind(aid)
            .fetch_all(&state.db)
            .await?;
    Ok(Json(Value::Array(rows.into_iter().map(|(id, scopes)| json!({"id": id.to_string(), "scopes": scopes, "application": a.partial_json(None), "integration_type": 1})).collect())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_tokens_stay_on_their_own_application() {
        assert!(path_allows_app("/api/v9/applications/42/commands", 42));
        assert!(!path_allows_app("/api/v9/applications/43/commands", 42));
        assert!(!path_allows_app("/api/applications/43/guilds/1/commands", 42));
        assert!(path_allows_app("/api/v9/users/@me", 42));
        assert_eq!(scope_for(&Method::GET, "/api/v10/users/@me/"), Some("identify"));
    }
}
