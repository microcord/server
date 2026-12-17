//! REST API.

pub mod admin;
pub mod auth;
pub mod mfa;
pub mod join_requests;
pub mod applications;
pub mod interactions;
pub mod oauth2;
pub mod teams;
pub mod app_extras;
pub mod activities;
pub mod linked_roles;
pub mod partner_sdk;
pub mod channels;
pub mod messages;
pub mod emojis;
pub mod events;
pub mod voice;
pub mod calls;
pub mod streams;
pub mod extras;
pub mod guild_pages;
pub mod guild_channels;
pub mod members;
pub mod roles;
pub mod notification_settings;
pub mod read_states;
pub mod recurrence;
pub mod polls;
pub mod soundboard;
pub mod stage;
pub mod automod;
pub mod templates;
pub mod lookups;
pub mod announce;
pub mod guilds;
pub mod invites;
pub mod friend_invites;
pub mod voice_keys;
pub mod notification_center;
pub mod remote_auth;
pub mod small_routes;
pub mod commerce;
pub mod unsupported;
pub mod forum_extras;
pub mod integrations;
pub mod phone;
pub mod recovery;
pub mod directory;
pub mod game_claims;
pub mod partner_dms;
pub mod member_guide;
pub mod service_webhooks;
pub mod misc;
pub mod reactions;
pub mod web_compat;
pub mod stickers;
pub mod threads;
pub mod search;
pub mod webhooks;
pub mod audit;
pub mod uploads;
pub mod users;
pub mod account;
pub mod reports;
pub mod email;
pub mod discovery;
pub mod lobbies;
pub mod app_widgets;
pub mod computed_perms;
pub mod app_identities;
pub mod invite_targets;
pub mod entitlements;
pub mod client_compat;
pub mod e2ee;

use std::time::Duration;

use axum::extract::{FromRequestParts, MatchedPath, Request, State as AxState};
use axum::http::request::Parts;
use axum::http::{HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde_json::{json, Value};
use tower_http::cors::{AllowHeaders, AllowMethods, AllowOrigin, CorsLayer};

use crate::error::ApiError;
use crate::models::UserRow;
use crate::state::State;

/// The logged-in user, from the `Authorization` header.
pub struct Auth(pub UserRow);

impl FromRequestParts<State> for Auth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &State) -> Result<Self, Self::Rejection> {
        let header = parts
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .ok_or(ApiError::Unauthorized)?;
        if let Some(tok) = header.strip_prefix("Bearer ").map(str::trim).filter(|t| t.starts_with("oa.")) {
            // A third-party app's OAuth2 token: only the routes its scopes cover.
            let g = oauth2::lookup(state, tok).await?.ok_or(ApiError::Unauthorized)?;
            let need = oauth2::scope_for(&parts.method, parts.uri.path()).ok_or(ApiError::Unauthorized)?;
            if (!need.is_empty() && !g.scopes.iter().any(|s| s == need)) || !oauth2::path_allows_app(parts.uri.path(), g.application_id) {
                return Err(ApiError::coded(axum::http::StatusCode::FORBIDDEN, 50001, "Missing Access"));
            }
            let user = g.user.clone().ok_or(ApiError::Unauthorized)?;
            parts.extensions.insert(OAuthScopes(g.scopes));
            parts.extensions.insert(OAuthApp(g.application_id));
            return Ok(Auth(user));
        }
        let client = parts.headers.get("x-super-properties").and_then(|v| v.to_str().ok()).map(client_from_super_properties);
        let user = authenticate_client(state, header, client).await?.ok_or(ApiError::Unauthorized)?;
        Ok(Auth(user))
    }
}

/// What a session shows about its client: (os, platform).
pub type ClientInfo = (Option<String>, Option<String>);

/// Reads os and browser from the base64 JSON clients send as X-Super-Properties.
pub fn client_from_super_properties(raw: &str) -> ClientInfo {
    use base64::Engine;
    let v: Value = base64::engine::general_purpose::STANDARD
        .decode(raw.trim())
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Value::Null);
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).filter(|x| !x.is_empty()).map(|x| x.chars().take(64).collect());
    (s("os"), s("browser"))
}

/// Set on requests made with an OAuth2 Bearer token.
#[derive(Clone)]
pub struct OAuthScopes(pub Vec<String>);

/// The application an OAuth2 Bearer token was granted to.
#[derive(Clone, Copy)]
pub struct OAuthApp(pub i64);

/// Resolves a token to an active user.
pub async fn authenticate(state: &State, token: &str) -> Result<Option<UserRow>, ApiError> {
    authenticate_client(state, token, None).await
}

/// Like [`authenticate`], also refusing logged-out sessions and keeping the session list current.
pub async fn authenticate_client(state: &State, token: &str, client: Option<ClientInfo>) -> Result<Option<UserRow>, ApiError> {
    let Some(user) = authenticate_token(state, token).await? else { return Ok(None) };
    if user.bot {
        return Ok(Some(user));
    }
    let hash = crate::auth::session_hash(token);
    let row: Option<(bool, chrono::DateTime<chrono::Utc>)> =
        sqlx::query_as("SELECT revoked, last_used FROM auth_sessions WHERE id_hash = $1").bind(&hash).fetch_optional(&state.db).await?;
    match row {
        Some((true, _)) => return Ok(None),
        Some((false, last)) if last > chrono::Utc::now() - chrono::Duration::minutes(5) => {}
        _ => {
            let (os, platform) = client.unwrap_or((None, None));
            sqlx::query(
                "INSERT INTO auth_sessions (id_hash, user_id, os, platform) VALUES ($1,$2,$3,$4)
                 ON CONFLICT (id_hash) DO UPDATE SET last_used = now(),
                   os = coalesce(EXCLUDED.os, auth_sessions.os), platform = coalesce(EXCLUDED.platform, auth_sessions.platform)",
            )
            .bind(&hash)
            .bind(user.id)
            .bind(os)
            .bind(platform)
            .execute(&state.db)
            .await?;
        }
    }
    Ok(Some(user))
}

async fn authenticate_token(state: &State, token: &str) -> Result<Option<UserRow>, ApiError> {
    let Some(claims) = crate::auth::verify_token(&state.cfg.security.token_secret, token) else {
        return Ok(None);
    };
    let Some(user) = crate::db::user(&state.db, claims.user_id).await? else {
        return Ok(None);
    };
    if user.disabled || user.deleted || claims.issued_at_ms() < user.tokens_valid_after.timestamp_millis() {
        return Ok(None);
    }
    Ok(Some(user))
}

/// Parses a snowflake path or query value, mapping junk to a form error like Discord.
pub fn parse_id(field: &str, s: &str) -> Result<i64, ApiError> {
    s.parse::<i64>()
        .ok()
        .filter(|v| *v >= 0)
        .ok_or_else(|| ApiError::field(field, "NUMBER_TYPE_COERCE", format!("Value \"{s}\" is not snowflake.")))
}

/// Reads a snowflake from a JSON body field, given as a string or a number.
/// Missing or null is `None`; anything else that isn't a snowflake is a form error.
pub fn json_id(field: &str, v: &serde_json::Value) -> Result<Option<i64>, ApiError> {
    use serde_json::Value;
    match v {
        Value::Null => Ok(None),
        Value::String(s) => parse_id(field, s).map(Some),
        Value::Number(n) => match n.as_i64().filter(|n| *n >= 0) {
            Some(n) => Ok(Some(n)),
            None => Err(ApiError::field(field, "NUMBER_TYPE_COERCE", format!("Value \"{n}\" is not snowflake."))),
        },
        other => Err(ApiError::field(field, "NUMBER_TYPE_COERCE", format!("Value \"{other}\" is not snowflake."))),
    }
}

/// Like `json_id`, for a field that must be there.
pub fn json_id_required(field: &str, v: &serde_json::Value) -> Result<i64, ApiError> {
    json_id(field, v)?.ok_or_else(|| ApiError::field(field, "BASE_TYPE_REQUIRED", "This field is required"))
}

fn routes() -> Router<State> {
    Router::new()
        .merge(auth::routes())
        .merge(computed_perms::routes())
        .merge(app_identities::routes())
        .merge(invite_targets::routes())
        .merge(entitlements::routes())
        .merge(mfa::routes())
        .merge(join_requests::routes())
        .merge(applications::routes())
        .merge(interactions::routes())
        .merge(oauth2::routes())
        .merge(teams::routes())
        .merge(app_extras::routes()).merge(activities::routes()).merge(linked_roles::routes()).merge(partner_sdk::routes())
        .merge(users::routes())
        .merge(guilds::routes())
        .merge(guild_channels::routes())
        .merge(roles::routes())
        .merge(members::routes())
        .merge(channels::routes())
        .merge(messages::routes())
        .merge(invites::routes())
        .merge(friend_invites::routes())
        .merge(voice_keys::routes())
        .merge(notification_center::routes())
        .merge(remote_auth::routes())
        .merge(small_routes::routes())
        .merge(commerce::routes())
        .merge(unsupported::routes())
        .merge(client_compat::routes())
        .merge(forum_extras::routes())
        .merge(integrations::routes())
        .merge(phone::routes())
        .merge(recovery::routes())
        .merge(directory::routes())
        .merge(game_claims::routes())
        .merge(partner_dms::routes())
        .merge(member_guide::routes())
        .merge(misc::routes())
        .merge(reactions::routes())
        .merge(web_compat::routes())
        .merge(emojis::routes())
        .merge(stickers::routes())
        .merge(threads::routes())
        .merge(search::routes())
        .merge(events::routes())
        .merge(voice::routes())
        .merge(calls::routes())
        .merge(streams::routes())
        .merge(extras::routes())
        .merge(notification_settings::routes())
        .merge(guild_pages::routes())
        .merge(account::routes())
        .merge(read_states::routes())
        .merge(polls::routes())
        .merge(soundboard::routes())
        .merge(stage::routes())
        .merge(automod::routes())
        .merge(templates::routes())
        .merge(lookups::routes())
        .merge(announce::routes())
        .merge(webhooks::routes())
        .merge(audit::routes())
        .merge(reports::routes())
        .merge(email::routes())
        .merge(discovery::routes())
        .merge(lobbies::routes())
        .merge(app_widgets::routes())
        .merge(e2ee::routes())
}

pub fn router(state: State) -> Router {
    let cfg = &state.cfg.api;
    let mut app: Router<State> = Router::new();
    for v in &cfg.versions {
        app = app.nest(&format!("/api/v{v}"), routes());
    }
    app = app.nest("/api", routes());
    app = app.route("/.well-known/spacebar", axum::routing::get(misc::well_known_spacebar));
    if state.cfg.admin.enabled {
        app = app.nest("/admin", admin::routes()).route("/admin/", axum::routing::get(admin::page));
    }

    let cors = {
        let any_origin = cfg.cors_origins.iter().any(|o| o == "*");
        let origin = if any_origin {
            AllowOrigin::mirror_request()
        } else {
            AllowOrigin::list(cfg.cors_origins.iter().filter_map(|o| o.parse::<HeaderValue>().ok()))
        };
        CorsLayer::new()
            .allow_origin(origin)
            .allow_methods(AllowMethods::mirror_request())
            .allow_headers(AllowHeaders::mirror_request())
            // Credentials (the recent-MFA cookie) only go to origins named in the
            // config, never to any site that asks.
            .allow_credentials(!any_origin)
            .max_age(Duration::from_secs(600))
            .expose_headers([
                "x-ratelimit-limit".parse().unwrap(),
                "x-ratelimit-remaining".parse().unwrap(),
                "x-ratelimit-reset".parse().unwrap(),
                "x-ratelimit-reset-after".parse().unwrap(),
                "x-ratelimit-bucket".parse().unwrap(),
                "x-ratelimit-scope".parse().unwrap(),
                "retry-after".parse().unwrap(),
            ])
    };

    let inner = app
        .fallback(fallback)
        .layer(middleware::from_fn_with_state(state.clone(), rate_limit))
        .layer(middleware::from_fn_with_state(state.clone(), log_errors))
        .layer(cors)
        .with_state(state);
    // Rewrite the path before routing: routes match the raw path, and clients send
    // `%40me` for `@me` (the web client's reaction hover bar and badges do).
    Router::new().fallback_service(tower::ServiceExt::map_request(inner, decode_at_signs))
}

/// Turns `%40` (any case) in the path into `@`, so `/users/%40me` routes like `/users/@me`.
/// Only `@` is decoded: it is the one character route literals use that clients encode.
fn decode_at_signs(mut req: Request) -> Request {
    let uri = req.uri();
    if !uri.path().contains("%4") {
        return req;
    }
    let path = uri.path();
    let mut out = String::with_capacity(path.len());
    let mut rest = path;
    let mut changed = false;
    while let Some(i) = rest.find('%') {
        out.push_str(&rest[..i]);
        if rest[i..].len() >= 3 && rest[i + 1..i + 3].eq_ignore_ascii_case("40") {
            out.push('@');
            changed = true;
        } else {
            out.push_str(&rest[i..(i + 3).min(rest.len())]);
        }
        rest = &rest[(i + 3).min(rest.len())..];
    }
    out.push_str(rest);
    if !changed {
        return req;
    }
    let pq = match uri.query() {
        Some(q) => format!("{out}?{q}"),
        None => out,
    };
    let mut parts = uri.clone().into_parts();
    if let Ok(p) = pq.parse() {
        parts.path_and_query = Some(p);
        if let Ok(u) = axum::http::Uri::from_parts(parts) {
            *req.uri_mut() = u;
        }
    }
    req
}

async fn fallback(AxState(state): AxState<State>, method: Method, uri: axum::http::Uri) -> Response {
    let path = uri.path();
    if let Some(rest) = path.strip_prefix("/api/v") {
        let ver: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(v) = ver.parse::<u8>() {
            if !state.cfg.api.versions.contains(&v) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"message": format!("Invalid API version: {v}"), "code": 50041})),
                )
                    .into_response();
            }
        }
    }
    // Unknown routes are always Discord's 404. The old `stub_unknown_routes` answered
    // every unknown GET with `[]`, which clients parsed as an empty result (or failed to
    // parse where they expect an object) and which hid real misses.
    let _ = method;
    ApiError::NotFound.into_response()
}

/// Strips `/api` and `/api/vN` so buckets are shared across versions.
fn route_template(path: &str) -> &str {
    let p = path.strip_prefix("/api").unwrap_or(path);
    if let Some(rest) = p.strip_prefix("/v") {
        if let Some(i) = rest.find('/') {
            if rest[..i].chars().all(|c| c.is_ascii_digit()) {
                return &rest[i..];
            }
        }
    }
    p
}

/// The "major parameter" Discord scopes buckets by (channel, guild or webhook ID).
fn major_param(path: &str) -> &str {
    let mut segs = path.split('/').filter(|s| !s.is_empty());
    while let Some(s) = segs.next() {
        if s == "channels" || s == "guilds" || s == "webhooks" {
            return segs.next().unwrap_or("");
        }
    }
    ""
}

/// Routes that check a password or code, or create an account (see `rate_limits.auth_per_minute`).
const AUTH_ROUTES: &[&str] = &[
    "/auth/login",
    "/admin/api/login",
    "/auth/register",
    "/auth/mfa/{kind}",
    "/auth/handoff/exchange",
    "/users/@me/remote-auth/login",
    "/unique-username/username-attempt-unauthed",
    "/auth/register/phone",
    "/auth/forgot",
    "/auth/reset",
    "/phone-verifications/verify",
    "/phone-verifications/resend",
    // Reporting without an account mails codes and stores rows for anyone.
    "/reporting/review",
    "/reporting/unauthenticated/{kind}",
    "/reporting/unauthenticated/{kind}/code",
    "/reporting/unauthenticated/{kind}/verify",
];

async fn rate_limit(AxState(state): AxState<State>, req: Request, next: Next) -> Response {
    let rl = &state.cfg.rate_limits;
    if !rl.enabled || req.method() == Method::OPTIONS {
        return next.run(req).await;
    }
    let template = req
        .extensions()
        .get::<MatchedPath>()
        .map(|m| route_template(m.as_str()).to_string())
        .unwrap_or_else(|| "unknown".into());
    let key = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|t| crate::auth::verify_token(&state.cfg.security.token_secret, t))
        .map(|c| c.user_id.to_string())
        .unwrap_or_else(|| state.client_ip(req.headers(), req.extensions()));

    let is_message_send = req.method() == Method::POST && template == "/channels/{channel_id}/messages";
    let (limit, window) = if is_message_send {
        (rl.message_limit, Duration::from_millis(rl.message_window_ms))
    } else {
        (rl.default_limit, Duration::from_millis(rl.default_window_ms))
    };
    let bucket = format!("{} {} {}", req.method(), template, major_param(req.uri().path()));
    let mut asks = vec![
        crate::ratelimit::Ask { bucket: "global", key: &key, limit: rl.global_per_second, window: Duration::from_secs(1) },
        crate::ratelimit::Ask { bucket: &bucket, key: &key, limit, window },
    ];
    // Routes that check passwords or codes, or create accounts, get a tight per-address
    // budget on top, whoever the caller claims to be.
    let ip;
    if AUTH_ROUTES.contains(&template.as_str()) && req.method() == Method::POST {
        ip = state.client_ip(req.headers(), req.extensions());
        asks.push(crate::ratelimit::Ask { bucket: "auth", key: &ip, limit: rl.auth_per_minute, window: Duration::from_secs(60) });
    }
    let mut checked = state.ratelimit.check_all(&asks).await;
    if asks.len() > 2 {
        if let Some(Err(retry)) = checked.pop() {
            return ApiError::RateLimited { retry_after: retry, global: false }.into_response();
        }
    }
    let route = checked.pop().expect("two asks");
    if let Some(Err(retry)) = checked.pop() {
        return ApiError::RateLimited { retry_after: retry, global: true }.into_response();
    }
    match route {
        Err(retry) => ApiError::RateLimited { retry_after: retry, global: false }.into_response(),
        Ok(info) => {
            let mut res = next.run(req).await;
            let h = res.headers_mut();
            let reset = crate::ratelimit::unix_now_f64() + info.reset_after;
            h.insert("x-ratelimit-limit", info.limit.into());
            h.insert("x-ratelimit-remaining", info.remaining.into());
            h.insert("x-ratelimit-reset", format!("{reset:.3}").parse().unwrap());
            h.insert("x-ratelimit-reset-after", format!("{:.3}", info.reset_after).parse().unwrap());
            h.insert("x-ratelimit-bucket", info.bucket.parse().unwrap());
            res
        }
    }
}

async fn log_errors(AxState(state): AxState<State>, req: Request, next: Next) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let res = next.run(req).await;
    let status = res.status();
    if state.cfg.api.log_unhandled_routes && (status == StatusCode::NOT_FOUND || status.is_server_error()) {
        tracing::warn!(target: "dcb::compat", %method, %path, status = status.as_u16(), "route answered with an error");
    }
    discord_shaped(res).await
}

/// The framework rejects bad bodies, paths and query strings with plain text. Clients
/// expect Discord's JSON errors, with the field that was wrong.
async fn discord_shaped(res: Response) -> Response {
    let status = res.status();
    let plain = res
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/plain"));
    // The router's own 405 comes with no body at all.
    let bare = res.headers().get(axum::http::header::CONTENT_TYPE).is_none()
        && matches!(status, StatusCode::METHOD_NOT_ALLOWED | StatusCode::PAYLOAD_TOO_LARGE);
    if !status.is_client_error() || !(plain || bare) {
        return res;
    }
    let (parts, body) = res.into_parts();
    let text = axum::body::to_bytes(body, 64 * 1024).await.map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    let mut res = rejection_error(status, &text).into_response();
    for (k, v) in parts.headers.iter() {
        if k != axum::http::header::CONTENT_TYPE && k != axum::http::header::CONTENT_LENGTH {
            res.headers_mut().insert(k.clone(), v.clone());
        }
    }
    res
}

/// Discord's error for one of the framework's plain-text rejections.
fn rejection_error(status: StatusCode, text: &str) -> ApiError {
    use crate::error::{describe_data_error, dotted_path};
    match status {
        StatusCode::METHOD_NOT_ALLOWED => return ApiError::MethodNotAllowed,
        StatusCode::NOT_FOUND => return ApiError::NotFound,
        StatusCode::PAYLOAD_TOO_LARGE => {
            return ApiError::coded(StatusCode::PAYLOAD_TOO_LARGE, 40005, "Request entity too large");
        }
        _ => {}
    }
    if text.starts_with("Expected request with `Content-Type") {
        return ApiError::field(
            "",
            "CONTENT_TYPE_INVALID",
            "Expected \"Content-Type\" header to be one of {'application/json'}.",
        );
    }
    if text.starts_with("Failed to parse the request body as JSON") {
        return ApiError::invalid_json();
    }
    // "Failed to deserialize the JSON body into the target type: {path}: {serde message}"
    // and "Failed to deserialize query string: {path}: {serde message}".
    for prefix in ["Failed to deserialize the JSON body into the target type: ", "Failed to deserialize query string: ", "Failed to deserialize form: "] {
        if let Some(rest) = text.strip_prefix(prefix) {
            let (path, msg) = split_serde_path(rest);
            let (path, code, message) = describe_data_error(&dotted_path(&path), msg);
            return ApiError::field(&path, code, message);
        }
    }
    // Path segments: "Invalid URL: Cannot parse `channel_id` with value `abc` to a `i64`",
    // or without the key name for tuple paths.
    if let Some(rest) = text.strip_prefix("Invalid URL: ") {
        let ticks: Vec<&str> = rest.split('`').skip(1).step_by(2).collect();
        let (key, value) = match ticks.as_slice() {
            [k, v, _ty] if rest.contains(" with value ") => (k.to_string(), v.to_string()),
            [v, _ty] => (String::new(), v.to_string()),
            _ => (String::new(), String::new()),
        };
        let snowflake = key.is_empty() || key == "id" || key.ends_with("_id");
        let what = if snowflake { "snowflake" } else { "int" };
        return ApiError::field(&key, "NUMBER_TYPE_COERCE", format!("Value \"{value}\" is not {what}."));
    }
    if status == StatusCode::UNAUTHORIZED {
        return ApiError::Unauthorized;
    }
    ApiError::field("", "BASE_TYPE_INVALID", text.to_string())
}

/// serde_path_to_error prints "path: message"; the root has no path.
fn split_serde_path(s: &str) -> (String, &str) {
    // A path is identifiers, indices and dots, never spaces.
    if let Some((p, m)) = s.split_once(": ") {
        if !p.is_empty() && !p.contains(' ') && !p.contains('`') {
            return (p.to_string(), m);
        }
    }
    (String::new(), s)
}

/// 204 No Content.
pub fn no_content() -> Response {
    StatusCode::NO_CONTENT.into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shaped(status: StatusCode, text: &str) -> serde_json::Value {
        let res = rejection_error(status, text).into_response();
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let body = rt.block_on(axum::body::to_bytes(res.into_body(), 1 << 16)).unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    #[test]
    fn framework_rejections_become_discord_errors() {
        assert_eq!(shaped(StatusCode::NOT_FOUND, ""), serde_json::json!({"message": "404: Not Found", "code": 0}));
        assert_eq!(shaped(StatusCode::METHOD_NOT_ALLOWED, "")["code"], 0);
        assert_eq!(shaped(StatusCode::PAYLOAD_TOO_LARGE, "")["code"], 40005);
        let v = shaped(StatusCode::UNSUPPORTED_MEDIA_TYPE, "Expected request with `Content-Type: application/json`");
        assert_eq!(v["errors"]["_errors"][0]["code"], "CONTENT_TYPE_INVALID", "{v}");
        let v = shaped(StatusCode::BAD_REQUEST, "Failed to parse the request body as JSON: key must be a string at line 1 column 2");
        assert_eq!(v["code"], 50109, "{v}");
        let v = shaped(StatusCode::UNPROCESSABLE_ENTITY, "Failed to deserialize the JSON body into the target type: name: missing field `name` at line 1 column 2");
        assert_eq!(v["code"], 50035, "{v}");
        let v = shaped(StatusCode::BAD_REQUEST, "Failed to deserialize query string: limit: invalid digit found in string");
        assert_eq!(v["code"], 50035, "{v}");
    }

    #[test]
    fn templates_and_major() {
        assert_eq!(route_template("/api/v9/channels/{channel_id}/messages"), "/channels/{channel_id}/messages");
        assert_eq!(route_template("/api/users/@me"), "/users/@me");
        assert_eq!(major_param("/api/v9/channels/123/messages"), "123");
        assert_eq!(major_param("/api/v9/users/@me"), "");
    }
}

#[cfg(test)]
mod path_decoding_tests {
    use super::decode_at_signs;
    use axum::extract::Request;

    fn path(uri: &str) -> String {
        let req = Request::builder().uri(uri).body(axum::body::Body::empty()).unwrap();
        decode_at_signs(req).uri().to_string()
    }

    #[test]
    fn only_at_signs_are_decoded() {
        assert_eq!(path("/api/v9/users/%40me/badges"), "/api/v9/users/@me/badges");
        assert_eq!(
            path("/api/v9/channels/1/messages/2/reactions/%F0%9F%98%86/%40me?location=Message%20Hover%20Bar&type=0"),
            "/api/v9/channels/1/messages/2/reactions/%F0%9F%98%86/@me?location=Message%20Hover%20Bar&type=0"
        );
        assert_eq!(path("/api/v9/users/%40ME"), "/api/v9/users/@ME");
        assert_eq!(path("/a/%2Fb/%4"), "/a/%2Fb/%4");
        assert_eq!(path("/a?x=%40"), "/a?x=%40");
    }
}
