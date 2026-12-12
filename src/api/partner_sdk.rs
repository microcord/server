//! Social SDK provisional accounts: an app signs in its own players without a
//! Discord login. Only bot-issued identities are supported; tokens from outside
//! identity providers (OIDC, Steam, Epic and the rest) can't be checked here yet.

use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::post;
use axum::extract::State as AxState;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::Value;

use super::applications::{app, unknown_application, AppRow, APP_COLUMNS};
use super::{no_content, Auth};
use crate::error::{ApiError, ApiResult, FormErrors};
use crate::models::UserRow;
use crate::state::State;

/// User flag for provisional accounts.
const PROVISIONAL_ACCOUNT: i64 = 1 << 23;
const BOT_PROVIDER: &str = "DISCORD_BOT";
const SDK_SCOPES: [&str; 3] = ["sdk.social_layer", "identify", "openid"];

pub fn routes() -> Router<State> {
    Router::new()
        .route("/partner-sdk/token", post(token))
        .route("/partner-sdk/token/bot", post(token_bot))
        .route("/partner-sdk/child-token", post(child_token))
        .route("/partner-sdk/provisional-accounts/unmerge", post(unmerge))
        .route("/partner-sdk/provisional-accounts/unmerge/bot", post(unmerge_bot))
}

async fn bot_app(state: &State, me: &UserRow) -> ApiResult<AppRow> {
    if !me.bot {
        return Err(ApiError::coded(StatusCode::FORBIDDEN, 20002, "Only bots can use this endpoint"));
    }
    sqlx::query_as::<_, AppRow>(&format!("SELECT {APP_COLUMNS} FROM applications WHERE bot_user_id = $1"))
        .bind(me.id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(unknown_application)
}

async fn provisional_user(state: &State, a: &AppRow, provider: &str, external_id: &str, name: Option<&str>) -> ApiResult<i64> {
    let existing: Option<i64> = sqlx::query_scalar("SELECT user_id FROM provisional_accounts WHERE application_id = $1 AND external_type = $2 AND external_id = $3")
        .bind(a.id)
        .bind(provider)
        .bind(external_id)
        .fetch_optional(&state.db)
        .await?;
    if let Some(uid) = existing {
        let flags: Option<i64> = sqlx::query_scalar("SELECT flags FROM users WHERE id = $1").bind(uid).fetch_optional(&state.db).await?;
        if flags.is_some_and(|f| f & PROVISIONAL_ACCOUNT == 0) {
            return Err(ApiError::coded(StatusCode::BAD_REQUEST, 530010, "User account is non-provisional and should be authed through OAuth2"));
        }
        if let Some(n) = name {
            sqlx::query("UPDATE users SET global_name = $2 WHERE id = $1").bind(uid).bind(n).execute(&state.db).await?;
        }
        return Ok(uid);
    }
    let id = state.next_id();
    let username = format!("provisional_{:x}", id);
    let mut tx = state.db.begin().await?;
    sqlx::query("INSERT INTO users (id, username, discriminator, global_name, flags) VALUES ($1, $2, 0, $3, $4)")
        .bind(id)
        .bind(&username)
        .bind(name)
        .bind(PROVISIONAL_ACCOUNT)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO provisional_accounts (application_id, external_type, external_id, user_id) VALUES ($1,$2,$3,$4)")
        .bind(a.id)
        .bind(provider)
        .bind(external_id)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(id)
}

fn sdk_scopes() -> Vec<String> {
    SDK_SCOPES.iter().map(|s| s.to_string()).collect()
}

#[derive(Deserialize)]
struct BotBody {
    external_user_id: String,
    preferred_global_name: Option<String>,
}

fn check_bot_body(b: &BotBody) -> ApiResult<()> {
    let mut errs = FormErrors::default();
    if b.external_user_id.is_empty() || b.external_user_id.len() > 1024 {
        errs.add("external_user_id", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 1024 in length.");
    }
    if let Some(n) = &b.preferred_global_name {
        if n.trim().is_empty() || n.chars().count() > 32 {
            errs.add("preferred_global_name", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 32 in length.");
        }
    }
    errs.into_result()
}

async fn token_bot(AxState(state): AxState<State>, Auth(me): Auth, Json(b): Json<BotBody>) -> ApiResult<Json<Value>> {
    let a = bot_app(&state, &me).await?;
    check_bot_body(&b)?;
    let uid = provisional_user(&state, &a, BOT_PROVIDER, &b.external_user_id, b.preferred_global_name.as_deref().map(str::trim)).await?;
    Ok(Json(super::oauth2::grant(&state, &a, Some(uid), &sdk_scopes(), a.flags & (1 << 8) == 0).await?))
}

#[derive(Deserialize)]
struct ExternalBody {
    client_id: String,
    client_secret: Option<String>,
    external_auth_type: String,
    external_auth_token: String,
}

/// The app, checked by its secret unless it's a public client.
async fn client(state: &State, b: &ExternalBody) -> ApiResult<AppRow> {
    let a = app(state, super::parse_id("client_id", &b.client_id)?).await?.ok_or_else(unknown_application)?;
    let public = a.flags & (1 << 8) != 0;
    let secret = b.client_secret.as_deref().unwrap_or("");
    if !(public && secret.is_empty()) && !crate::auth::ct_eq(secret.as_bytes(), a.secret.as_bytes()) {
        return Err(ApiError::coded(StatusCode::UNAUTHORIZED, 0, "401: Unauthorized"));
    }
    Ok(a)
}

/// The provisional user behind an external token, for the auth types this server can check.
async fn external_user(state: &State, a: &AppRow, b: &ExternalBody) -> ApiResult<i64> {
    match b.external_auth_type.as_str() {
        "DISCORD_BOT_ISSUED_ACCESS_TOKEN" => {
            let g = super::oauth2::lookup(state, &b.external_auth_token).await?.filter(|g| g.application_id == a.id);
            let uid = g.and_then(|g| g.user).map(|u| u.id).ok_or_else(|| ApiError::field("external_auth_token", "BASE_TYPE_INVALID", "Invalid token"))?;
            let known: Option<i64> = sqlx::query_scalar("SELECT user_id FROM provisional_accounts WHERE application_id = $1 AND user_id = $2").bind(a.id).bind(uid).fetch_optional(&state.db).await?;
            known.ok_or_else(|| ApiError::field("external_auth_token", "BASE_TYPE_INVALID", "Invalid token"))
        }
        "OIDC" | "EPIC_ONLINE_SERVICES_ACCESS_TOKEN" | "EPIC_ONLINE_SERVICES_ID_TOKEN" | "STEAM_SESSION_TICKET" | "UNITY_SERVICES_ID_TOKEN" | "APPLE_ID_TOKEN"
        | "PLAYSTATION_NETWORK_ID_TOKEN" => Err(ApiError::field("external_auth_type", "BASE_TYPE_CHOICES", "This server can't check tokens from that provider yet.")),
        _ => Err(ApiError::field("external_auth_type", "BASE_TYPE_CHOICES", "Unknown external auth type.")),
    }
}

async fn token(AxState(state): AxState<State>, Json(b): Json<ExternalBody>) -> ApiResult<Json<Value>> {
    let a = client(&state, &b).await?;
    let uid = external_user(&state, &a, &b).await?;
    Ok(Json(super::oauth2::grant(&state, &a, Some(uid), &sdk_scopes(), a.flags & (1 << 8) == 0).await?))
}

#[derive(Deserialize)]
struct ChildBody {
    child_application_id: String,
    parent_access_token: String,
}

/// Another app of the same owner or team gets a token for the same player.
async fn child_token(AxState(state): AxState<State>, Json(b): Json<ChildBody>) -> ApiResult<Json<Value>> {
    if b.parent_access_token.len() > 10240 {
        return Err(ApiError::field("parent_access_token", "BASE_TYPE_MAX_LENGTH", "Must be 10240 or fewer in length."));
    }
    let g = super::oauth2::lookup(&state, &b.parent_access_token).await?.ok_or(ApiError::Unauthorized)?;
    let parent = app(&state, g.application_id).await?.ok_or(ApiError::Unauthorized)?;
    let child = app(&state, super::parse_id("child_application_id", &b.child_application_id)?).await?.ok_or_else(unknown_application)?;
    let related = child.owner_id == parent.owner_id || (child.team_id.is_some() && child.team_id == parent.team_id);
    if !related || child.id == parent.id {
        return Err(ApiError::missing_access());
    }
    let user = g.user.ok_or(ApiError::Unauthorized)?;
    // The child gets at most the game SDK's scopes, whatever the parent token held.
    let sdk = sdk_scopes();
    let scopes: Vec<String> = g.scopes.iter().filter(|s| sdk.contains(s)).cloned().collect();
    Ok(Json(super::oauth2::grant(&state, &child, Some(user.id), &scopes, false).await?))
}

async fn drop_tokens(state: &State, a: &AppRow, uid: i64) -> ApiResult<()> {
    super::oauth2::revoke_grants(state, uid, a.id).await
}

async fn unmerge(AxState(state): AxState<State>, Json(b): Json<ExternalBody>) -> ApiResult<Response> {
    let a = client(&state, &b).await?;
    let uid = external_user(&state, &a, &b).await?;
    drop_tokens(&state, &a, uid).await?;
    Ok(no_content())
}

#[derive(Deserialize)]
struct UnmergeBot {
    external_user_id: String,
}

async fn unmerge_bot(AxState(state): AxState<State>, Auth(me): Auth, Json(b): Json<UnmergeBot>) -> ApiResult<Response> {
    let a = bot_app(&state, &me).await?;
    let uid: Option<i64> = sqlx::query_scalar("SELECT user_id FROM provisional_accounts WHERE application_id = $1 AND external_type = $2 AND external_id = $3")
        .bind(a.id)
        .bind(BOT_PROVIDER)
        .bind(&b.external_user_id)
        .fetch_optional(&state.db)
        .await?;
    let uid = uid.ok_or_else(ApiError::unknown_user)?;
    drop_tokens(&state, &a, uid).await?;
    Ok(no_content())
}
