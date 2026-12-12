//! Linked roles: an application's role connection metadata, and each user's role
//! connection to it, which guilds can require for a role.

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Map, Value};

use super::applications::{app, unknown_application, AppRow};
use super::{parse_id, Auth};
use crate::error::{ApiError, ApiResult, FormErrors};
use crate::state::State;
use super::app_extras::{set_setting, setting, str_field};

pub fn routes() -> Router<State> {
    let app = "/applications/{application_id}";
    Router::new()
        .route(&format!("{app}/role-connections/metadata"), get(get_rc_metadata).put(put_rc_metadata))
        .route("/users/@me/applications/role-connections", get(my_role_connections))
        .route("/users/@me/applications/{application_id}/role-connection", get(get_role_connection).put(put_role_connection).delete(delete_role_connection))
}

async fn get_rc_metadata(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = app(&state, parse_id("application_id", &application_id)?).await?.ok_or_else(unknown_application)?;
    let _ = me;
    Ok(Json(setting(&a, "role_connection_metadata").as_array().cloned().map(Value::Array).unwrap_or_else(|| json!([]))))
}

async fn put_rc_metadata(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>, Json(b): Json<Vec<Value>>) -> ApiResult<Json<Value>> {
    let a = super::applications::managed_app(&state, &me, &application_id).await?;
    if b.len() > 5 {
        return Err(ApiError::field("", "BASE_TYPE_MAX_LENGTH", "Must be 5 or fewer in length."));
    }
    let mut errs = FormErrors::default();
    let mut out = vec![];
    for (i, m) in b.iter().enumerate() {
        let t = m.get("type").and_then(|v| v.as_i64()).unwrap_or(0);
        if !(1..=8).contains(&t) {
            errs.add(&format!("{i}.type"), "BASE_TYPE_CHOICES", "Value must be between 1 and 8.");
        }
        let key = m.get("key").and_then(|v| v.as_str()).unwrap_or("");
        if key.is_empty() || key.len() > 50 || !key.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
            errs.add(&format!("{i}.key"), "BASE_TYPE_INVALID", "Keys are 1-50 characters of a-z, 0-9 and _.");
        }
        str_field(&mut errs, m, "name", 1, 100, true);
        str_field(&mut errs, m, "description", 1, 200, true);
        let mut c = json!({"type": t, "key": key, "name": m["name"], "description": m["description"]});
        for k in ["name_localizations", "description_localizations"] {
            if let Some(v) = m.get(k).filter(|v| v.is_object()) {
                c[k] = v.clone();
            }
        }
        out.push(c);
    }
    errs.into_result()?;
    set_setting(&state, a.id, "role_connection_metadata", Value::Array(out.clone())).await?;
    Ok(Json(Value::Array(out)))
}

async fn role_connection_json(state: &State, a: &AppRow, uid: i64, full: bool) -> ApiResult<Value> {
    let row: Option<(Option<String>, Option<String>, sqlx::types::Json<Value>)> =
        sqlx::query_as("SELECT platform_name, platform_username, metadata FROM application_role_connections WHERE application_id = $1 AND user_id = $2")
            .bind(a.id)
            .bind(uid)
            .fetch_optional(&state.db)
            .await?;
    let (name, username, meta) = row.map(|(n, u, m)| (n, u, m.0)).unwrap_or((None, None, json!({})));
    let mut v = json!({"platform_name": name, "platform_username": username, "metadata": meta});
    if full {
        v["application"] = a.partial_json(None);
        v["application_metadata"] = setting(a, "role_connection_metadata").as_array().cloned().map(Value::Array).unwrap_or_else(|| json!([]));
    }
    Ok(v)
}

/// The app this request may read a role connection for: an OAuth2 token for that app
/// (role_connections.write), or the user themselves.
async fn rc_app(state: &State, application_id: &str) -> ApiResult<AppRow> {
    app(state, parse_id("application_id", application_id)?).await?.ok_or_else(unknown_application)
}

async fn get_role_connection(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = rc_app(&state, &application_id).await?;
    Ok(Json(role_connection_json(&state, &a, me.id, false).await?))
}

async fn put_role_connection(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    scopes: Option<axum::Extension<super::OAuthScopes>>,
    Path(application_id): Path<String>,
    Json(b): Json<Value>,
) -> ApiResult<Json<Value>> {
    let a = rc_app(&state, &application_id).await?;
    // Only the app may write a user's connection, through its OAuth2 token.
    if scopes.is_none() {
        return Err(ApiError::coded(StatusCode::UNAUTHORIZED, 0, "401: Unauthorized"));
    }
    let mut errs = FormErrors::default();
    let name = str_field(&mut errs, &b, "platform_name", 0, 50, false);
    let username = str_field(&mut errs, &b, "platform_username", 0, 100, false);
    let defs = setting(&a, "role_connection_metadata").as_array().cloned().unwrap_or_default();
    let mut meta = Map::new();
    if let Some(m) = b.get("metadata").and_then(|v| v.as_object()) {
        for (k, v) in m {
            if !defs.iter().any(|d| d["key"] == json!(k)) {
                errs.add(&format!("metadata.{k}"), "BASE_TYPE_INVALID", "Unknown metadata key.");
                continue;
            }
            let s = match v {
                Value::String(s) => s.clone(),
                Value::Bool(x) => (if *x { "1" } else { "0" }).into(),
                other => other.to_string(),
            };
            if s.chars().count() > 100 {
                errs.add(&format!("metadata.{k}"), "BASE_TYPE_BAD_LENGTH", "Must be between 0 and 100 in length.");
                continue;
            }
            meta.insert(k.clone(), Value::String(s));
        }
    }
    errs.into_result()?;
    sqlx::query(
        "INSERT INTO application_role_connections (application_id, user_id, platform_name, platform_username, metadata) VALUES ($1,$2,$3,$4,$5)
         ON CONFLICT (application_id, user_id) DO UPDATE SET platform_name = EXCLUDED.platform_name, platform_username = EXCLUDED.platform_username, metadata = EXCLUDED.metadata",
    )
    .bind(a.id)
    .bind(me.id)
    .bind(name)
    .bind(username)
    .bind(sqlx::types::Json(Value::Object(meta)))
    .execute(&state.db)
    .await?;
    let full = role_connection_json(&state, &a, me.id, true).await?;
    state.dispatch_user(me.id, "USER_CONNECTIONS_UPDATE", json!({}));
    Ok(Json(json!({"platform_name": full["platform_name"], "platform_username": full["platform_username"], "metadata": full["metadata"]})))
}

/// DELETE: the app drops the user's connection, through its OAuth2 token like PUT.
async fn delete_role_connection(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    scopes: Option<axum::Extension<super::OAuthScopes>>,
    Path(application_id): Path<String>,
) -> ApiResult<Response> {
    let a = rc_app(&state, &application_id).await?;
    if scopes.is_none() {
        return Err(ApiError::coded(StatusCode::UNAUTHORIZED, 0, "401: Unauthorized"));
    }
    let gone = sqlx::query("DELETE FROM application_role_connections WHERE application_id = $1 AND user_id = $2").bind(a.id).bind(me.id).execute(&state.db).await?.rows_affected();
    if gone > 0 {
        state.dispatch_user(me.id, "USER_CONNECTIONS_UPDATE", json!({}));
    }
    Ok(super::no_content())
}

async fn my_role_connections(AxState(state): AxState<State>, Auth(me): Auth) -> ApiResult<Json<Value>> {
    let ids: Vec<i64> = sqlx::query_scalar("SELECT application_id FROM application_role_connections WHERE user_id = $1 ORDER BY application_id").bind(me.id).fetch_all(&state.db).await?;
    let mut out = vec![];
    for id in ids {
        if let Some(a) = app(&state, id).await? {
            out.push(role_connection_json(&state, &a, me.id, true).await?);
        }
    }
    Ok(Json(Value::Array(out)))
}
