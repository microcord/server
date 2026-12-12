//! The rest of the developer-application surface: testers, rich presence and keyed
//! assets, embedded activities (config, shelf, running instances), activity links,
//! linked roles, identity providers, disclosures and the application directory.

use axum::extract::{Multipart, Path, Query, State as AxState};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Map, Value};

use super::applications::{app, editable_app, full_for, unknown_application, viewable_app, AppRow, APP_COLUMNS};
use super::{no_content, parse_id, Auth};
use crate::bus::Target;
use crate::error::{ApiError, ApiResult, FormErrors};
use crate::models::UserRow;
use crate::permissions as perm;
use crate::state::State;

/// Application flag: the app can run as an embedded activity.
const FLAG_EMBEDDED: i64 = 1 << 17;
/// Application flag: social SDK enabled.
const FLAG_SOCIAL_SDK: i64 = 1 << 27;

pub fn routes() -> Router<State> {
    let app = "/applications/{application_id}";
    Router::new()
        .route("/applications-with-assets", get(with_assets))
        .route("/oauth2/applications/{application_id}/allowlist", get(list_testers).post(add_tester))
        .route("/oauth2/applications/{application_id}/allowlist/{user_id}", axum::routing::delete(remove_tester))
        .route("/oauth2/allowlist/accept", post(accept_tester))
        .route("/oauth2/applications/{application_id}/assets", get(list_rp_assets).post(create_rp_asset))
        .route("/oauth2/applications/{application_id}/assets/{asset_id}", axum::routing::delete(delete_rp_asset))
        .route(&format!("{app}/request-additional-intents"), post(request_intents))
        .route(&format!("{app}/discoverability-state"), get(discoverability))
        .route(&format!("{app}/set-embedded"), post(set_embedded))
        .route(&format!("{app}/embedded-activity-config"), get(get_activity_config).patch(patch_activity_config))
        .route(&format!("{app}/proxy-config"), get(get_proxy_config).post(set_proxy_config))
        .route(&format!("{app}/external-assets"), post(external_assets))
        .route(&format!("{app}/assets"), get(list_assets).post(create_asset))
        .route(&format!("{app}/assets/upload"), post(asset_upload_slot))
        .route(&format!("{app}/{{asset_key}}"), axum::routing::patch(patch_asset).delete(delete_asset))
        .route(&format!("{app}/attachment"), post(attachment))
        .route(&format!("{app}/disclosures"), get(get_disclosures).post(ack_disclosures))
        .route(&format!("{app}/role-connections/metadata"), get(get_rc_metadata).put(put_rc_metadata))
        .route(&format!("{app}/managed-links"), get(list_links).post(create_managed_link))
        .route(&format!("{app}/managed-links/"), get(list_links).post(create_managed_link))
        .route(&format!("{app}/managed-links/{{link_id}}"), get(get_managed_link).patch(patch_managed_link).delete(delete_managed_link))
        .route(&format!("{app}/quick-links"), post(create_quick_link))
        .route(&format!("{app}/quick-links/"), post(create_quick_link))
        .route(&format!("{app}/quick-links/{{link_id}}"), get(get_quick_link))
        .route(&format!("{app}/verification"), get(verification))
        .route(&format!("{app}/auto-verification"), post(auto_verification))
        .route(&format!("{app}/social-sdk/enable"), post(enable_social_sdk))
        .route(&format!("{app}/external-identity-provider-configurations"), get(list_idps))
        .route(&format!("{app}/external-identity-provider-configurations/{{provider_type}}"), put(put_idp).delete(delete_idp))
        .route(&format!("{app}/activity-instances/{{instance_id}}"), get(get_instance))
        .route(&format!("{app}/activities/{{location_id}}/instances/{{instance_id}}/leave"), post(leave_instance))
        .route("/activities/shelf", get(shelf))
        .route("/activities/{a}/test-mode", get(test_mode))
        .route("/activities/{a}/instances/{b}", get(channel_instances))
        .route("/activities/{a}/{b}", post(launch))
        .route("/users/@me/applications/role-connections", get(my_role_connections))
        .route("/users/@me/applications/{application_id}/role-connection", get(get_role_connection).put(put_role_connection).delete(delete_role_connection))
        .route("/unverified-applications", post(report_unverified))
        .route("/unverified-applications/icons", post(unverified_icon))
        .route("/social-sdk/releases", get(sdk_releases))
        .route("/social-sdk/releases/{version}", get(sdk_release))
        .route("/application-directory-static/categories", get(dir_categories))
        .route("/application-directory-static/collections", get(dir_collections))
        .route("/application-directory-static/applications/{application_id}", get(dir_app))
        .route("/application-directory-static/applications/{application_id}/similar", get(dir_similar))
        .route("/application-directory/applications/{application_id}/embed", get(dir_embed))
        .route("/application-directory-static/search", get(dir_search))
}

fn setting(a: &AppRow, k: &str) -> Value {
    a.settings.0.get(k).cloned().unwrap_or(Value::Null)
}

async fn set_setting(state: &State, app_id: i64, k: &str, v: Value) -> ApiResult<()> {
    sqlx::query("UPDATE applications SET settings = jsonb_set(settings, $2, $3, true) WHERE id = $1")
        .bind(app_id)
        .bind(vec![k.to_string()])
        .bind(sqlx::types::Json(v))
        .execute(&state.db)
        .await?;
    Ok(())
}

fn random_token(n: usize) -> String {
    use base64::Engine;
    use rand::Rng;
    let mut b = vec![0u8; n];
    rand::thread_rng().fill(&mut b[..]);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn str_field(errs: &mut FormErrors, b: &Value, k: &str, min: usize, max: usize, required: bool) -> Option<String> {
    match b.get(k) {
        Some(Value::String(s)) => {
            let n = s.chars().count();
            if n < min || n > max {
                errs.add(k, "BASE_TYPE_BAD_LENGTH", format!("Must be between {min} and {max} in length."));
            }
            Some(s.clone())
        }
        None | Some(Value::Null) if !required => None,
        _ => {
            errs.add(k, "BASE_TYPE_REQUIRED", "This field is required");
            None
        }
    }
}

// ---- applications with assets -------------------------------------------------------

async fn with_assets(AxState(state): AxState<State>, Auth(me): Auth) -> ApiResult<Json<Value>> {
    let rows = super::applications::my_apps(&state, &me, true).await?;
    let mut out = vec![];
    for a in &rows {
        let mut v = full_for(&state, a).await?;
        v["assets"] = Value::Array(rp_assets(&state, a.id).await?);
        out.push(v);
    }
    Ok(Json(Value::Array(out)))
}

// ---- testers ------------------------------------------------------------------------

async fn list_testers(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = viewable_app(&state, &me, &application_id).await?;
    let rows: Vec<(i64, i16)> = sqlx::query_as("SELECT user_id, state FROM application_testers WHERE application_id = $1 ORDER BY user_id").bind(a.id).fetch_all(&state.db).await?;
    let ids: Vec<i64> = rows.iter().map(|r| r.0).collect();
    let users = crate::db::users(&state.db, &ids).await?;
    Ok(Json(Value::Array(rows.iter().filter_map(|(u, s)| Some(json!({"user": users.get(u)?.public_json(), "state": s}))).collect())))
}

#[derive(Deserialize)]
struct AddTester {
    username: String,
    discriminator: Option<String>,
}

async fn add_tester(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>, Json(b): Json<AddTester>) -> ApiResult<Json<Value>> {
    let a = editable_app(&state, &me, &application_id).await?;
    let disc: i16 = b.discriminator.as_deref().filter(|d| !d.is_empty()).and_then(|d| d.parse().ok()).unwrap_or(0);
    let uid: Option<i64> = sqlx::query_scalar("SELECT id FROM users WHERE lower(username) = lower($1) AND discriminator = $2 AND NOT bot AND NOT deleted")
        .bind(b.username.trim())
        .bind(disc)
        .fetch_optional(&state.db)
        .await?;
    let user = crate::db::user(&state.db, uid.ok_or_else(ApiError::unknown_user)?).await?.ok_or_else(ApiError::unknown_user)?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM application_testers WHERE application_id = $1").bind(a.id).fetch_one(&state.db).await?;
    if count >= 50 {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 30039, "Maximum number of application testers reached (50)"));
    }
    let token = random_token(18);
    sqlx::query("INSERT INTO application_testers (application_id, user_id, token) VALUES ($1,$2,$3) ON CONFLICT (application_id, user_id) DO NOTHING")
        .bind(a.id)
        .bind(user.id)
        .bind(&token)
        .execute(&state.db)
        .await?;
    // No mail goes out; the invitee learns the token from this event.
    state.dispatch_user(user.id, "APPLICATION_TESTER_INVITE", json!({"application": a.partial_json(None), "token": token}));
    Ok(Json(json!({"user": user.public_json(), "state": 1})))
}

async fn remove_tester(AxState(state): AxState<State>, Auth(me): Auth, Path((application_id, user_id)): Path<(String, String)>) -> ApiResult<Response> {
    let a = editable_app(&state, &me, &application_id).await?;
    let uid = parse_id("user_id", &user_id)?;
    sqlx::query("DELETE FROM application_testers WHERE application_id = $1 AND user_id = $2").bind(a.id).bind(uid).execute(&state.db).await?;
    Ok(no_content())
}

#[derive(Deserialize)]
struct TokenQuery {
    token: String,
}

async fn accept_tester(AxState(state): AxState<State>, Auth(me): Auth, Query(q): Query<TokenQuery>) -> ApiResult<Json<Value>> {
    let r = sqlx::query("UPDATE application_testers SET state = 2 WHERE token = $1 AND user_id = $2").bind(&q.token).bind(me.id).execute(&state.db).await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50035, "Invalid tester invite"));
    }
    Ok(Json(json!({"token": null})))
}

// ---- rich presence (OAuth2) assets -------------------------------------------------

async fn rp_assets(state: &State, app_id: i64) -> ApiResult<Vec<Value>> {
    let rows: Vec<(i64, String, i16)> =
        sqlx::query_as("SELECT id, name, asset_type FROM application_assets WHERE application_id = $1 AND kind = 0 ORDER BY id").bind(app_id).fetch_all(&state.db).await?;
    Ok(rows.into_iter().map(|(id, name, t)| json!({"id": id.to_string(), "type": t, "name": name})).collect())
}

/// Anyone may list them; rich presence shows them to everyone.
async fn list_rp_assets(AxState(state): AxState<State>, Path(application_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = app(&state, parse_id("application_id", &application_id)?).await?.ok_or_else(unknown_application)?;
    Ok(Json(Value::Array(rp_assets(&state, a.id).await?)))
}

#[derive(Deserialize)]
struct RpAsset {
    name: String,
    #[serde(rename = "type", default)]
    kind: Option<i16>,
    image: String,
}

async fn create_rp_asset(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>, Json(b): Json<RpAsset>) -> ApiResult<(StatusCode, Json<Value>)> {
    let a = editable_app(&state, &me, &application_id).await?;
    let name = b.name.trim().to_lowercase();
    if name.is_empty() || name.chars().count() > 32 {
        return Err(ApiError::field("name", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 32 in length."));
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM application_assets WHERE application_id = $1 AND kind = 0").bind(a.id).fetch_one(&state.db).await?;
    if count >= 300 {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 30042, "Maximum number of assets reached (300)"));
    }
    let img = crate::storage::decode_image("image", &b.image, state.cfg.limits.image_max_bytes)?;
    let id = state.next_id();
    state.storage.put(&format!("app-assets/{}/{id}", a.id), &img.data).await.map_err(|e| ApiError::Internal(e.to_string()))?;
    let t = b.kind.unwrap_or(1).clamp(1, 2);
    sqlx::query("INSERT INTO application_assets (id, application_id, kind, name, asset_type) VALUES ($1,$2,0,$3,$4)")
        .bind(id)
        .bind(a.id)
        .bind(&name)
        .bind(t)
        .execute(&state.db)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(d) if d.is_unique_violation() => ApiError::field("name", "APPLICATION_ASSET_NAME_TAKEN", "An asset with this name already exists."),
            e => e.into(),
        })?;
    Ok((StatusCode::CREATED, Json(json!({"id": id.to_string(), "type": t, "name": name}))))
}

async fn delete_rp_asset(AxState(state): AxState<State>, Auth(me): Auth, Path((application_id, asset_id)): Path<(String, String)>) -> ApiResult<Response> {
    let a = editable_app(&state, &me, &application_id).await?;
    let id = parse_id("asset_id", &asset_id)?;
    let r = sqlx::query("DELETE FROM application_assets WHERE id = $1 AND application_id = $2 AND kind = 0").bind(id).bind(a.id).execute(&state.db).await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::coded(StatusCode::NOT_FOUND, 10049, "Unknown Asset"));
    }
    let _ = state.storage.delete(&format!("app-assets/{}/{id}", a.id)).await;
    Ok(no_content())
}

// ---- keyed application assets -------------------------------------------------------

#[derive(sqlx::FromRow)]
struct AssetRow {
    id: i64,
    name: String,
    visibility: String,
    metadata: sqlx::types::Json<Value>,
    updated_at: chrono::DateTime<Utc>,
}

impl AssetRow {
    fn json(&self) -> Value {
        json!({"asset_id": self.id.to_string(), "asset_type": "image", "key": self.name, "metadata": self.metadata.0, "updated_at": self.updated_at.to_rfc3339(), "visibility": self.visibility})
    }
}

async fn keyed_assets(state: &State, app_id: i64, public_only: bool) -> ApiResult<Vec<AssetRow>> {
    Ok(sqlx::query_as(
        "SELECT id, name, visibility, metadata, updated_at FROM application_assets WHERE application_id = $1 AND kind = 1 AND (NOT $2 OR visibility = 'public') ORDER BY name",
    )
    .bind(app_id)
    .bind(public_only)
    .fetch_all(&state.db)
    .await?)
}

async fn list_assets(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = viewable_app(&state, &me, &application_id).await?;
    Ok(Json(Value::Array(keyed_assets(&state, a.id, false).await?.iter().map(AssetRow::json).collect())))
}

#[derive(Deserialize)]
struct SlotBody {
    filename: String,
    file_size: u64,
}

async fn asset_upload_slot(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>, Json(b): Json<SlotBody>) -> ApiResult<Json<Value>> {
    editable_app(&state, &me, &application_id).await?;
    super::uploads::slot_limit(&state, me.id).await?;
    if b.file_size as usize > state.cfg.limits.image_max_bytes {
        return Err(ApiError::coded(StatusCode::PAYLOAD_TOO_LARGE, 40005, "Request entity too large"));
    }
    let (url, name) = super::uploads::slot_for(&state, me.id, &b.filename, b.file_size);
    Ok(Json(json!({"url": url, "upload_url": url, "upload_filename": name})))
}

/// Moves a pre-uploaded image into place and returns its metadata.
async fn take_upload(state: &State, me: &UserRow, uploaded: &str, app_id: i64, asset_id: i64) -> ApiResult<Value> {
    let slot = uploaded.split('/').next().unwrap_or("");
    if !slot.starts_with(&format!("{}-", me.id)) || slot.len() > 64 {
        return Err(ApiError::field("uploaded_filename", "BASE_TYPE_INVALID", "Unknown upload"));
    }
    let data = state
        .storage
        .get(&format!("pending/{slot}"))
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .ok_or_else(|| ApiError::field("uploaded_filename", "BASE_TYPE_INVALID", "Unknown upload"))?;
    let ct = crate::storage::sniff(&data);
    if !ct.starts_with("image/") {
        return Err(ApiError::field("uploaded_filename", "BINARY_TYPE_MAX_SIZE", "The file must be a JPEG, PNG, GIF or WebP image."));
    }
    let (w, h) = crate::storage::image_size(&data).unwrap_or((0, 0));
    state.storage.put(&format!("app-assets/{app_id}/{asset_id}"), &data).await.map_err(|e| ApiError::Internal(e.to_string()))?;
    let _ = state.storage.delete(&format!("pending/{slot}")).await;
    Ok(json!({"content_type": ct, "width": w, "height": h, "is_animated": ct == "image/gif"}))
}

fn visibility(errs: &mut FormErrors, v: Option<&Value>) -> Option<String> {
    match v {
        Some(Value::String(s)) if s == "public" || s == "private" => Some(s.clone()),
        None | Some(Value::Null) => None,
        _ => {
            errs.add("visibility", "BASE_TYPE_CHOICES", "Value must be one of public, private.");
            None
        }
    }
}

async fn create_asset(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>, Json(b): Json<Value>) -> ApiResult<(StatusCode, Json<Value>)> {
    let a = editable_app(&state, &me, &application_id).await?;
    // The legacy shape (name, type, image) makes a rich presence asset.
    if b.get("image").is_some() {
        let rp: RpAsset = serde_json::from_value(b).map_err(|e| ApiError::field("image", "BASE_TYPE_INVALID", e.to_string()))?;
        return create_rp_asset(AxState(state), Auth(me), Path(application_id), Json(rp)).await;
    }
    let mut errs = FormErrors::default();
    let key = str_field(&mut errs, &b, "key", 1, 64, true);
    let uploaded = str_field(&mut errs, &b, "uploaded_filename", 1, 512, true);
    let vis = visibility(&mut errs, b.get("visibility")).unwrap_or_else(|| "public".into());
    if let Some(k) = &key {
        if !k.chars().all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c)) || k == "assets" {
            errs.add("key", "BASE_TYPE_INVALID", "Keys may only use letters, numbers, _ - and .");
        }
    }
    errs.into_result()?;
    let id = state.next_id();
    let meta = take_upload(&state, &me, uploaded.as_deref().unwrap_or(""), a.id, id).await?;
    let row: AssetRow = sqlx::query_as(
        "INSERT INTO application_assets (id, application_id, kind, name, visibility, metadata) VALUES ($1,$2,1,$3,$4,$5)
         ON CONFLICT (application_id, kind, name) DO UPDATE SET id = EXCLUDED.id, visibility = EXCLUDED.visibility, metadata = EXCLUDED.metadata, updated_at = now()
         RETURNING id, name, visibility, metadata, updated_at",
    )
    .bind(id)
    .bind(a.id)
    .bind(key.unwrap_or_default())
    .bind(vis)
    .bind(sqlx::types::Json(meta))
    .fetch_one(&state.db)
    .await?;
    Ok((StatusCode::CREATED, Json(row.json())))
}

fn unknown_asset() -> ApiError {
    ApiError::coded(StatusCode::NOT_FOUND, 10049, "Unknown Asset")
}

async fn patch_asset(AxState(state): AxState<State>, Auth(me): Auth, Path((application_id, key)): Path<(String, String)>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let a = editable_app(&state, &me, &application_id).await?;
    let row: AssetRow = sqlx::query_as("SELECT id, name, visibility, metadata, updated_at FROM application_assets WHERE application_id = $1 AND kind = 1 AND name = $2")
        .bind(a.id)
        .bind(&key)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(unknown_asset)?;
    let mut errs = FormErrors::default();
    let vis = visibility(&mut errs, b.get("visibility")).unwrap_or(row.visibility.clone());
    let uploaded = str_field(&mut errs, &b, "uploaded_filename", 1, 512, false);
    errs.into_result()?;
    let meta = match uploaded {
        Some(u) => take_upload(&state, &me, &u, a.id, row.id).await?,
        None => row.metadata.0.clone(),
    };
    let row: AssetRow = sqlx::query_as("UPDATE application_assets SET visibility = $2, metadata = $3, updated_at = now() WHERE id = $1 RETURNING id, name, visibility, metadata, updated_at")
        .bind(row.id)
        .bind(vis)
        .bind(sqlx::types::Json(meta))
        .fetch_one(&state.db)
        .await?;
    Ok(Json(row.json()))
}

async fn delete_asset(AxState(state): AxState<State>, Auth(me): Auth, Path((application_id, key)): Path<(String, String)>) -> ApiResult<Response> {
    let a = editable_app(&state, &me, &application_id).await?;
    let id: Option<i64> = sqlx::query_scalar("DELETE FROM application_assets WHERE application_id = $1 AND kind = 1 AND name = $2 RETURNING id")
        .bind(a.id)
        .bind(&key)
        .fetch_optional(&state.db)
        .await?;
    let id = id.ok_or_else(unknown_asset)?;
    let _ = state.storage.delete(&format!("app-assets/{}/{id}", a.id)).await;
    Ok(no_content())
}

#[derive(Deserialize)]
struct ExternalBody {
    urls: Vec<String>,
}

async fn external_assets(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>, Json(b): Json<ExternalBody>) -> ApiResult<Json<Value>> {
    // The app itself (its bot or an OAuth2 token for it) or anyone running it.
    let a = app(&state, parse_id("application_id", &application_id)?).await?.ok_or_else(unknown_application)?;
    let _ = me;
    if b.urls.is_empty() || b.urls.len() > 2 || b.urls.iter().any(|u| u.len() > 256) {
        return Err(ApiError::field("urls", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 2 URLs of at most 256 characters."));
    }
    let Some(px) = state.unfurler.clone() else {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50035, "The media proxy is turned off on this server"));
    };
    let cdn = state.cfg.cdn.public_url.trim_end_matches('/').to_string();
    let mut out = vec![];
    for u in &b.urls {
        let Ok(parsed) = reqwest::Url::parse(u) else { continue };
        if !matches!(parsed.scheme(), "http" | "https") {
            continue;
        }
        let full = px.proxy_url(u);
        let path = full.strip_prefix(&format!("{cdn}/")).unwrap_or(&full).to_string();
        out.push(json!({"url": u, "external_asset_path": path}));
    }
    let _ = a;
    Ok(Json(Value::Array(out)))
}

async fn attachment(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>, mut mp: Multipart) -> ApiResult<Json<Value>> {
    let a = app(&state, parse_id("application_id", &application_id)?).await?.ok_or_else(unknown_application)?;
    let _ = me;
    while let Some(field) = mp.next_field().await.map_err(|e| ApiError::field("file", "BASE_TYPE_INVALID", e.to_string()))? {
        if field.name() != Some("file") {
            continue;
        }
        let name = crate::storage::clean_filename(field.file_name().unwrap_or("image.png"));
        let data = field.bytes().await.map_err(|e| ApiError::field("file", "BASE_TYPE_INVALID", e.to_string()))?;
        if data.len() > state.cfg.limits.image_max_bytes {
            return Err(ApiError::coded(StatusCode::PAYLOAD_TOO_LARGE, 40005, "Request entity too large"));
        }
        let ct = crate::storage::sniff(&data);
        if !matches!(ct, "image/png" | "image/jpeg" | "image/gif") {
            return Err(ApiError::field("file", "BASE_TYPE_INVALID", "The file must be a JPEG, PNG or GIF image."));
        }
        let id = state.next_id();
        state.storage.put(&format!("attachments/{}/{id}/{name}", a.id), &data).await.map_err(|e| ApiError::Internal(e.to_string()))?;
        let (w, h) = crate::storage::image_size(&data).unwrap_or((0, 0));
        let url = format!("{}/attachments/{}/{id}/{name}", state.cfg.cdn.public_url.trim_end_matches('/'), a.id);
        return Ok(Json(json!({"attachment": {
            "id": id.to_string(), "filename": name, "size": data.len(), "url": url, "proxy_url": url,
            "width": w, "height": h, "content_type": ct, "ephemeral": true,
        }})));
    }
    Err(ApiError::field("file", "BASE_TYPE_REQUIRED", "This field is required"))
}

// ---- small per-app settings ---------------------------------------------------------

async fn request_intents(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>, Json(b): Json<Value>) -> ApiResult<Response> {
    let a = editable_app(&state, &me, &application_id).await?;
    let mut errs = FormErrors::default();
    str_field(&mut errs, &b, "application_description", 50, 2000, true);
    errs.into_result()?;
    // There is no review queue: the limited intent flags asked for are granted.
    const LIMITED: i64 = (1 << 13) | (1 << 15) | (1 << 19);
    let want = b.get("intents_flags_requested").and_then(|v| v.as_i64()).unwrap_or(0) & LIMITED;
    sqlx::query("UPDATE applications SET flags = flags | $2 WHERE id = $1").bind(a.id).bind(want).execute(&state.db).await?;
    Ok(no_content())
}

async fn discoverability(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = viewable_app(&state, &me, &application_id).await?;
    let listed = setting(&a, "discoverable").as_bool().unwrap_or(false);
    Ok(Json(json!({"discoverability_state": if listed { 3 } else { 1 }, "discovery_eligibility_flags": 0x7fff, "bad_commands": []})))
}

#[derive(Deserialize)]
struct EmbeddedBody {
    embedded: bool,
}

async fn set_embedded(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>, Json(b): Json<EmbeddedBody>) -> ApiResult<Response> {
    let a = editable_app(&state, &me, &application_id).await?;
    let flags = if b.embedded { a.flags | FLAG_EMBEDDED } else { a.flags & !FLAG_EMBEDDED };
    sqlx::query("UPDATE applications SET flags = $2 WHERE id = $1").bind(a.id).bind(flags).execute(&state.db).await?;
    Ok(no_content())
}

fn activity_config(a: &AppRow) -> Value {
    let mut v = json!({
        "application_id": a.id.to_string(),
        "activity_preview_video_asset_id": null,
        "supported_platforms": ["web"],
        "default_orientation_lock_state": 1,
        "tablet_default_orientation_lock_state": 1,
        "requires_age_gate": false,
        "legacy_responsive_aspect_ratio": false,
        "premium_tier_requirement": null,
        "free_period_starts_at": null,
        "free_period_ends_at": null,
        "client_platform_config": {"web": {"label_type": 0, "label_until": null, "release_phase": "global_launch", "omit_badge_from_surfaces": []}},
        "shelf_rank": 100,
        "has_csp_exception": false,
        "displays_advertisements": false,
        "supported_locales": [],
        "blocked_locales": [],
    });
    if let Some(Value::Object(saved)) = a.settings.0.get("embedded_activity_config") {
        for (k, x) in saved {
            v[k] = x.clone();
        }
    }
    v
}

async fn get_activity_config(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = viewable_app(&state, &me, &application_id).await?;
    Ok(Json(activity_config(&a)))
}

const ACTIVITY_KEYS: &[&str] = &[
    "activity_preview_video_asset_id",
    "supported_platforms",
    "default_orientation_lock_state",
    "tablet_default_orientation_lock_state",
    "requires_age_gate",
    "free_period_starts_at",
    "free_period_ends_at",
    "client_platform_config",
    "shelf_rank",
    "supported_locales",
    "blocked_locales",
    "legacy_responsive_aspect_ratio",
    "displays_advertisements",
];

async fn patch_activity_config(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let a = editable_app(&state, &me, &application_id).await?;
    let mut saved = a.settings.0.get("embedded_activity_config").cloned().filter(Value::is_object).unwrap_or_else(|| json!({}));
    let mut errs = FormErrors::default();
    for k in ACTIVITY_KEYS {
        if let Some(v) = b.get(*k) {
            if k.ends_with("orientation_lock_state") && !matches!(v.as_i64(), Some(1..=3)) {
                errs.add(k, "BASE_TYPE_CHOICES", "Value must be one of 1, 2, 3.");
            }
            if *k == "supported_platforms" && !v.as_array().is_some_and(|p| p.iter().all(|x| matches!(x.as_str(), Some("web" | "android" | "ios")))) {
                errs.add(k, "BASE_TYPE_CHOICES", "Value must be web, android or ios.");
            }
            saved[*k] = v.clone();
        }
    }
    errs.into_result()?;
    set_setting(&state, a.id, "embedded_activity_config", saved).await?;
    let a = app(&state, a.id).await?.ok_or_else(unknown_application)?;
    Ok(Json(activity_config(&a)))
}

async fn get_proxy_config(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = viewable_app(&state, &me, &application_id).await?;
    Ok(Json(json!({"url_map": setting(&a, "proxy_url_map").as_array().cloned().unwrap_or_default()})))
}

async fn set_proxy_config(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let a = editable_app(&state, &me, &application_id).await?;
    let map = b.get("url_map").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let mut clean = vec![];
    for (i, m) in map.iter().enumerate() {
        let (Some(prefix), Some(target)) = (m.get("prefix").and_then(|v| v.as_str()), m.get("target").and_then(|v| v.as_str())) else {
            return Err(ApiError::field(&format!("url_map.{i}"), "BASE_TYPE_REQUIRED", "prefix and target are required"));
        };
        if !prefix.starts_with('/') || target.contains("://") || target.is_empty() {
            return Err(ApiError::field(&format!("url_map.{i}"), "BASE_TYPE_INVALID", "prefix must start with / and target must be a bare host."));
        }
        clean.push(json!({"prefix": prefix, "target": target}));
    }
    set_setting(&state, a.id, "proxy_url_map", Value::Array(clean.clone())).await?;
    Ok(Json(json!({"url_map": clean})))
}

async fn get_disclosures(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = app(&state, parse_id("application_id", &application_id)?).await?.ok_or_else(unknown_application)?;
    let acked: Vec<i64> = sqlx::query_scalar("SELECT jsonb_array_elements_text(coalesce(settings->'acked_disclosures'->$2, '[]'))::bigint FROM applications WHERE id = $1")
        .bind(a.id)
        .bind(me.id.to_string())
        .fetch_all(&state.db)
        .await?;
    Ok(Json(json!({"disclosures": [], "acked_disclosures": acked, "all_acked": true})))
}

#[derive(Deserialize)]
struct AckBody {
    disclosures: Vec<i64>,
}

async fn ack_disclosures(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>, Json(b): Json<AckBody>) -> ApiResult<Json<Value>> {
    let a = app(&state, parse_id("application_id", &application_id)?).await?.ok_or_else(unknown_application)?;
    let mut all = a.settings.0.get("acked_disclosures").cloned().filter(Value::is_object).unwrap_or_else(|| json!({}));
    let mut mine: Vec<i64> = all.get(me.id.to_string()).and_then(|v| v.as_array()).map(|v| v.iter().filter_map(|x| x.as_i64()).collect()).unwrap_or_default();
    mine.extend(b.disclosures);
    mine.sort_unstable();
    mine.dedup();
    all[me.id.to_string()] = json!(mine);
    set_setting(&state, a.id, "acked_disclosures", all).await?;
    Ok(Json(json!({"disclosures": mine})))
}

async fn verification(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>) -> ApiResult<Json<Value>> {
    viewable_app(&state, &me, &application_id).await?;
    Ok(Json(json!({"eligibility": {"guild_count": true, "size": true, "team": true, "data_policy": true, "verified": true}})))
}

async fn auto_verification(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>) -> ApiResult<Response> {
    let a = editable_app(&state, &me, &application_id).await?;
    // Every app may verify here; the flag shows the checkmark.
    const VERIFIED: i64 = 1 << 16;
    sqlx::query("UPDATE applications SET flags = flags | $2 WHERE id = $1").bind(a.id).bind(VERIFIED).execute(&state.db).await?;
    Ok(no_content())
}

async fn enable_social_sdk(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let a = editable_app(&state, &me, &application_id).await?;
    let mut errs = FormErrors::default();
    str_field(&mut errs, &b, "name", 1, 100, true);
    str_field(&mut errs, &b, "business_email", 3, 320, true);
    errs.into_result()?;
    sqlx::query("UPDATE applications SET flags = flags | $2 WHERE id = $1").bind(a.id).bind(FLAG_SOCIAL_SDK).execute(&state.db).await?;
    let a = app(&state, a.id).await?.ok_or_else(unknown_application)?;
    Ok(Json(full_for(&state, &a).await?))
}

async fn sdk_releases(Auth(_me): Auth) -> Json<Value> {
    Json(json!({"releases": [], "latest_version": null}))
}

async fn sdk_release(Auth(_me): Auth, Path(_v): Path<String>) -> ApiResult<Json<Value>> {
    Err(ApiError::coded(StatusCode::NOT_FOUND, 10000, "Unknown SDK release"))
}

// ---- external identity providers ---------------------------------------------------

fn idps(a: &AppRow) -> Map<String, Value> {
    setting(a, "identity_providers").as_object().cloned().unwrap_or_default()
}

async fn list_idps(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = viewable_app(&state, &me, &application_id).await?;
    Ok(Json(Value::Array(idps(&a).into_values().collect())))
}

async fn put_idp(AxState(state): AxState<State>, Auth(me): Auth, Path((application_id, provider)): Path<(String, String)>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let a = editable_app(&state, &me, &application_id).await?;
    let t: i64 = provider.parse().map_err(|_| ApiError::field("identity_provider_type", "NUMBER_TYPE_COERCE", "Not a number"))?;
    let clients = b.get("clients").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let issuer = b.get("oidc_issuer_url").cloned().unwrap_or(Value::Null);
    if let Some(u) = issuer.as_str() {
        if reqwest::Url::parse(u).map(|x| x.scheme() != "https").unwrap_or(true) {
            return Err(ApiError::field("oidc_issuer_url", "URL_TYPE_INVALID_URL", "Not a well formed https URL."));
        }
    }
    let first_client = clients.first().and_then(|c| c.get("client_id")).cloned().unwrap_or(json!(""));
    let v = json!({"application_id": a.id.to_string(), "provider_type": t, "client_id": first_client, "oidc_issuer_url": issuer, "clients": clients});
    let mut all = idps(&a);
    all.insert(t.to_string(), v.clone());
    set_setting(&state, a.id, "identity_providers", Value::Object(all)).await?;
    Ok(Json(v))
}

async fn delete_idp(AxState(state): AxState<State>, Auth(me): Auth, Path((application_id, provider)): Path<(String, String)>) -> ApiResult<Response> {
    let a = editable_app(&state, &me, &application_id).await?;
    let mut all = idps(&a);
    all.remove(&provider);
    set_setting(&state, a.id, "identity_providers", Value::Object(all)).await?;
    Ok(no_content())
}

// ---- linked roles -------------------------------------------------------------------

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

// ---- activity links ------------------------------------------------------------------

const MANAGED: i16 = 0;
const QUICK: i16 = 1;

async fn link_body(state: &State, a: &AppRow, b: &Value, link_id: &str, partial: bool, old: Option<&Value>) -> ApiResult<Value> {
    let mut errs = FormErrors::default();
    let title = str_field(&mut errs, b, "title", 1, 32, !partial);
    let description = str_field(&mut errs, b, "description", 1, 64, !partial);
    let custom_id = str_field(&mut errs, b, "custom_id", 1, 256, false);
    if !partial && b.get("image").is_none() {
        errs.add("image", "BASE_TYPE_REQUIRED", "This field is required");
    }
    errs.into_result()?;
    let mut v = old.cloned().unwrap_or_else(|| json!({"application_id": a.id.to_string(), "link_id": link_id}));
    if let Some(t) = title {
        v["title"] = json!(t);
    }
    if let Some(d) = description {
        v["description"] = json!(d);
    }
    if b.get("custom_id").is_some() {
        v["custom_id"] = json!(custom_id);
    }
    if let Some(img) = b.get("image").and_then(|v| v.as_str()) {
        let hash = crate::storage::store_image(state, "image", &format!("app-assets/{}", a.id), Some(img)).await?;
        v["asset_path"] = json!(hash);
    }
    Ok(v)
}

async fn list_links(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = super::applications::managed_app(&state, &me, &application_id).await?;
    let rows: Vec<sqlx::types::Json<Value>> = sqlx::query_scalar("SELECT data FROM activity_links WHERE application_id = $1 AND kind = 0 ORDER BY link_id").bind(a.id).fetch_all(&state.db).await?;
    Ok(Json(Value::Array(rows.into_iter().map(|r| r.0).collect())))
}

async fn create_managed_link(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>, Json(b): Json<Value>) -> ApiResult<(StatusCode, Json<Value>)> {
    let a = super::applications::managed_app(&state, &me, &application_id).await?;
    let id = random_token(6);
    let v = link_body(&state, &a, &b, &id, false, None).await?;
    sqlx::query("INSERT INTO activity_links (link_id, application_id, kind, data) VALUES ($1,$2,0,$3)").bind(&id).bind(a.id).bind(sqlx::types::Json(&v)).execute(&state.db).await?;
    Ok((StatusCode::CREATED, Json(v)))
}

async fn find_link(state: &State, app_id: i64, link_id: &str, kind: i16) -> ApiResult<Value> {
    let v: Option<sqlx::types::Json<Value>> = sqlx::query_scalar("SELECT data FROM activity_links WHERE link_id = $1 AND application_id = $2 AND kind = $3 AND (expires_at IS NULL OR expires_at > now())")
        .bind(link_id)
        .bind(app_id)
        .bind(kind)
        .fetch_optional(&state.db)
        .await?;
    v.map(|j| j.0).ok_or_else(|| ApiError::coded(StatusCode::NOT_FOUND, 10086, "Unknown Activity Link"))
}

async fn get_managed_link(AxState(state): AxState<State>, Auth(me): Auth, Path((application_id, link_id)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let a = app(&state, parse_id("application_id", &application_id)?).await?.ok_or_else(unknown_application)?;
    let _ = me;
    Ok(Json(find_link(&state, a.id, &link_id, MANAGED).await?))
}

async fn patch_managed_link(AxState(state): AxState<State>, Auth(me): Auth, Path((application_id, link_id)): Path<(String, String)>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let a = super::applications::managed_app(&state, &me, &application_id).await?;
    let old = find_link(&state, a.id, &link_id, MANAGED).await?;
    let v = link_body(&state, &a, &b, &link_id, true, Some(&old)).await?;
    sqlx::query("UPDATE activity_links SET data = $2 WHERE link_id = $1").bind(&link_id).bind(sqlx::types::Json(&v)).execute(&state.db).await?;
    Ok(Json(v))
}

async fn delete_managed_link(AxState(state): AxState<State>, Auth(me): Auth, Path((application_id, link_id)): Path<(String, String)>) -> ApiResult<Response> {
    let a = super::applications::managed_app(&state, &me, &application_id).await?;
    let r = sqlx::query("DELETE FROM activity_links WHERE link_id = $1 AND application_id = $2 AND kind = 0").bind(&link_id).bind(a.id).execute(&state.db).await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::coded(StatusCode::NOT_FOUND, 10086, "Unknown Activity Link"));
    }
    Ok(no_content())
}

async fn create_quick_link(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>, Json(b): Json<Value>) -> ApiResult<(StatusCode, Json<Value>)> {
    let a = app(&state, parse_id("application_id", &application_id)?).await?.ok_or_else(unknown_application)?;
    let _ = me;
    let id = random_token(6);
    let v = link_body(&state, &a, &b, &id, false, None).await?;
    sqlx::query("INSERT INTO activity_links (link_id, application_id, kind, data, expires_at) VALUES ($1,$2,1,$3, now() + interval '30 days')")
        .bind(&id)
        .bind(a.id)
        .bind(sqlx::types::Json(&v))
        .execute(&state.db)
        .await?;
    Ok((StatusCode::CREATED, Json(v)))
}

async fn get_quick_link(AxState(state): AxState<State>, Path((application_id, link_id)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let a = app(&state, parse_id("application_id", &application_id)?).await?.ok_or_else(unknown_application)?;
    Ok(Json(find_link(&state, a.id, &link_id, QUICK).await?))
}

// ---- embedded activities -----------------------------------------------------------

#[derive(Deserialize)]
struct GuildQuery {
    #[allow(dead_code)]
    guild_id: Option<String>,
}

/// Activities on the shelf: every embedded app, by shelf rank.
async fn shelf_json(state: &State, only: Option<i64>) -> ApiResult<Value> {
    let rows = sqlx::query_as::<_, AppRow>(&format!(
        "SELECT {APP_COLUMNS} FROM applications WHERE flags & $1 <> 0 AND ($2::bigint IS NULL OR id = $2) ORDER BY id"
    ))
    .bind(FLAG_EMBEDDED)
    .bind(only)
    .fetch_all(&state.db)
    .await?;
    let mut activities: Vec<Value> = rows.iter().map(activity_config).collect();
    activities.sort_by_key(|c| c["shelf_rank"].as_i64().unwrap_or(100));
    let mut assets = Map::new();
    for a in &rows {
        assets.insert(a.id.to_string(), Value::Array(keyed_assets(state, a.id, true).await?.iter().map(AssetRow::json).collect()));
    }
    Ok(json!({"activities": activities, "applications": rows.iter().map(|a| a.partial_json(None)).collect::<Vec<_>>(), "assets": assets}))
}

async fn shelf(AxState(state): AxState<State>, Auth(_me): Auth, Query(_q): Query<GuildQuery>) -> ApiResult<Json<Value>> {
    Ok(Json(shelf_json(&state, None).await?))
}

async fn test_mode(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = viewable_app(&state, &me, &application_id).await?;
    Ok(Json(json!({"application_id": a.id.to_string()})))
}

#[derive(sqlx::FromRow)]
struct InstanceRow {
    instance_id: i64,
    application_id: i64,
    channel_id: i64,
    guild_id: Option<i64>,
    launch_id: i64,
    participants: sqlx::types::Json<Value>,
}

impl InstanceRow {
    fn location_id(&self) -> String {
        match self.guild_id {
            Some(g) => format!("gc-{g}-{}", self.channel_id),
            None => format!("pc-{}", self.channel_id),
        }
    }
    fn json(&self) -> Value {
        json!({
            "application_id": self.application_id.to_string(),
            "composite_instance_id": format!("i-{}-{}", self.instance_id, self.location_id()),
            "instance_id": self.instance_id.to_string(),
            "launch_id": self.launch_id.to_string(),
            "location": {"id": self.location_id(), "kind": if self.guild_id.is_some() { "gc" } else { "pc" }, "channel_id": self.channel_id.to_string(), "guild_id": self.guild_id.map(|g| g.to_string())},
            "participants": self.participants.0,
        })
    }
}

const INSTANCE_COLUMNS: &str = "instance_id, application_id, channel_id, guild_id, launch_id, participants";

/// Tells everyone who can see the channel that the activity changed.
async fn instance_changed(state: &State, i: &InstanceRow) -> ApiResult<()> {
    let target = match i.guild_id {
        Some(g) => Target::Guild { guild_id: g, channel_id: Some(i.channel_id) },
        None => Target::Users(crate::db::recipients(&state.db, i.channel_id).await?),
    };
    let mut v = i.json();
    v["guild_id"] = json!(i.guild_id.map(|g| g.to_string()));
    v["channel_id"] = json!(i.channel_id.to_string());
    state.dispatch(target, "EMBEDDED_ACTIVITY_UPDATE_V2", v);
    Ok(())
}

async fn launch(AxState(state): AxState<State>, Auth(me): Auth, headers: HeaderMap, Path((channel_id, application_id)): Path<(String, String)>) -> ApiResult<Response> {
    let access = super::channels::channel_access(&state, &channel_id, me.id).await?;
    let a = app(&state, parse_id("application_id", &application_id)?).await?.ok_or_else(unknown_application)?;
    if a.flags & FLAG_EMBEDDED == 0 {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50035, "This application is not an embedded activity"));
    }
    if let Some(gid) = access.ch.guild_id {
        if access.perms & perm::USE_EMBEDDED_ACTIVITIES == 0 {
            return Err(ApiError::missing_permissions());
        }
        if access.perms & perm::USE_EXTERNAL_APPS == 0 && !super::applications::is_installed(&state, a.id, super::applications::INSTALL_GUILD, gid).await? {
            return Err(ApiError::missing_permissions());
        }
    }
    let session = headers.get("x-discord-session-id").and_then(|v| v.to_str().ok()).unwrap_or("").chars().take(64).collect::<String>();
    let member = match access.ch.guild_id {
        Some(g) => crate::db::member(&state.db, g, me.id).await?.map(|m| m.json(Some(&me))),
        None => None,
    };
    let participant = json!({"user_id": me.id.to_string(), "member": member, "session_id": session, "nonce": null});
    let id = state.next_id();
    let row: InstanceRow = sqlx::query_as(&format!(
        "INSERT INTO activity_instances (instance_id, application_id, channel_id, guild_id, launch_id, participants) VALUES ($1,$2,$3,$4,$1,$5)
         ON CONFLICT (application_id, channel_id) DO UPDATE SET participants =
           (SELECT coalesce(jsonb_agg(p), '[]'::jsonb) FROM jsonb_array_elements(activity_instances.participants) p WHERE p->>'user_id' <> $6) || $5
         RETURNING {INSTANCE_COLUMNS}"
    ))
    .bind(id)
    .bind(a.id)
    .bind(access.ch.id)
    .bind(access.ch.guild_id)
    .bind(sqlx::types::Json(json!([participant])))
    .bind(me.id.to_string())
    .fetch_one(&state.db)
    .await?;
    instance_changed(&state, &row).await?;
    Ok(no_content())
}

async fn channel_instances(AxState(state): AxState<State>, Auth(me): Auth, Path((application_id, channel_id)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let access = super::channels::channel_access(&state, &channel_id, me.id).await?;
    let aid = parse_id("application_id", &application_id)?;
    let rows: Vec<InstanceRow> = sqlx::query_as(&format!("SELECT {INSTANCE_COLUMNS} FROM activity_instances WHERE application_id = $1 AND channel_id = $2"))
        .bind(aid)
        .bind(access.ch.id)
        .fetch_all(&state.db)
        .await?;
    Ok(Json(json!({"instances": rows.iter().map(|r| r.instance_id.to_string()).collect::<Vec<_>>()})))
}

fn instance_id_of(composite: &str) -> ApiResult<i64> {
    // i-{instance}-{location} or a bare instance id.
    let raw = composite.strip_prefix("i-").map(|r| r.split('-').next().unwrap_or("")).unwrap_or(composite);
    parse_id("instance_id", raw)
}

/// The app's own bot (or an OAuth2 token for it) may look up an instance.
async fn get_instance(AxState(state): AxState<State>, Auth(me): Auth, Path((application_id, instance_id)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let a = app(&state, parse_id("application_id", &application_id)?).await?.ok_or_else(unknown_application)?;
    let iid = instance_id_of(&instance_id)?;
    let row: InstanceRow = sqlx::query_as(&format!("SELECT {INSTANCE_COLUMNS} FROM activity_instances WHERE instance_id = $1 AND application_id = $2"))
        .bind(iid)
        .bind(a.id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::coded(StatusCode::NOT_FOUND, 10087, "Unknown Activity Instance"))?;
    let is_app = a.bot_user_id == Some(me.id) || a.owner_id == me.id;
    let is_participant = row.participants.0.as_array().is_some_and(|p| p.iter().any(|x| x["user_id"] == json!(me.id.to_string())));
    if !is_app && !is_participant {
        return Err(ApiError::coded(StatusCode::NOT_FOUND, 10087, "Unknown Activity Instance"));
    }
    Ok(Json(row.json()))
}

async fn leave_instance(AxState(state): AxState<State>, Auth(me): Auth, Path((application_id, _location_id, instance_id)): Path<(String, String, String)>) -> ApiResult<Response> {
    let aid = parse_id("application_id", &application_id)?;
    let iid = instance_id_of(&instance_id)?;
    let row: Option<InstanceRow> = sqlx::query_as(&format!(
        "UPDATE activity_instances SET participants =
           (SELECT coalesce(jsonb_agg(p), '[]'::jsonb) FROM jsonb_array_elements(participants) p WHERE p->>'user_id' <> $3)
         WHERE instance_id = $1 AND application_id = $2 RETURNING {INSTANCE_COLUMNS}"
    ))
    .bind(iid)
    .bind(aid)
    .bind(me.id.to_string())
    .fetch_optional(&state.db)
    .await?;
    let row = row.ok_or_else(|| ApiError::coded(StatusCode::NOT_FOUND, 10087, "Unknown Activity Instance"))?;
    if row.participants.0.as_array().is_none_or(|p| p.is_empty()) {
        sqlx::query("DELETE FROM activity_instances WHERE instance_id = $1").bind(row.instance_id).execute(&state.db).await?;
    }
    instance_changed(&state, &row).await?;
    Ok(no_content())
}

/// Drops a user from every activity in a channel (they left the voice channel or the call).
pub async fn leave_all(state: &State, user_id: i64, channel_id: i64) -> ApiResult<()> {
    let rows: Vec<InstanceRow> = sqlx::query_as(&format!(
        "UPDATE activity_instances SET participants =
           (SELECT coalesce(jsonb_agg(p), '[]'::jsonb) FROM jsonb_array_elements(participants) p WHERE p->>'user_id' <> $2)
         WHERE channel_id = $1 AND participants @> jsonb_build_array(jsonb_build_object('user_id', $2::text)) RETURNING {INSTANCE_COLUMNS}"
    ))
    .bind(channel_id)
    .bind(user_id.to_string())
    .fetch_all(&state.db)
    .await?;
    for row in rows {
        if row.participants.0.as_array().is_none_or(|p| p.is_empty()) {
            sqlx::query("DELETE FROM activity_instances WHERE instance_id = $1").bind(row.instance_id).execute(&state.db).await?;
        }
        instance_changed(state, &row).await?;
    }
    Ok(())
}

// ---- unverified applications --------------------------------------------------------

async fn report_unverified(Auth(_me): Auth, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let mut errs = FormErrors::default();
    let name = str_field(&mut errs, &b, "name", 2, 100, true);
    str_field(&mut errs, &b, "icon", 32, 32, true);
    match b.get("os").and_then(|v| v.as_str()) {
        Some("win32" | "darwin" | "linux") => {}
        _ => errs.add("os", "BASE_TYPE_CHOICES", "Value must be one of win32, darwin, linux."),
    }
    errs.into_result()?;
    // Nothing records unknown games; the client only needs to know whether to upload the icon.
    Ok(Json(json!({"name": name, "hash": b["icon"], "missing_data": []})))
}

async fn unverified_icon(Auth(_me): Auth) -> Response {
    no_content()
}

// ---- application directory ----------------------------------------------------------

/// Apps listed in the directory: those whose owners turned discoverability on.
async fn listed(state: &State) -> ApiResult<Vec<AppRow>> {
    Ok(sqlx::query_as::<_, AppRow>(&format!("SELECT {APP_COLUMNS} FROM applications WHERE (settings->>'discoverable')::boolean IS TRUE ORDER BY id")).fetch_all(&state.db).await?)
}

fn dir_json(a: &AppRow, bot: Option<&UserRow>) -> Value {
    let mut v = a.partial_json(bot);
    v["categories"] = json!([]);
    v["directory_entry"] = json!({
        "guild_count": setting(a, "guild_count").as_i64().unwrap_or(0),
        "detailed_description": setting(a, "detailed_description").as_str().unwrap_or(&a.description),
        "carousel_items": [], "supported_locales": [], "external_urls": [], "popular_application_commands": [],
        "short_description": a.description,
    });
    v
}

const CATEGORIES: &[(i64, &str)] = &[(4, "Entertainment"), (6, "Games"), (8, "Moderation"), (9, "Social"), (10, "Utility"), (11, "Music")];

async fn dir_categories(Auth(_me): Auth) -> Json<Value> {
    Json(Value::Array(CATEGORIES.iter().map(|(id, n)| json!({"id": id, "name": n})).collect()))
}

async fn dir_collections(Auth(_me): Auth) -> Json<Value> {
    Json(json!([]))
}

async fn dir_entry(state: &State, application_id: &str) -> ApiResult<AppRow> {
    let a = app(state, parse_id("application_id", application_id)?).await?.ok_or_else(unknown_application)?;
    if !setting(&a, "discoverable").as_bool().unwrap_or(false) {
        return Err(unknown_application());
    }
    Ok(a)
}

async fn dir_app(AxState(state): AxState<State>, Auth(_me): Auth, Path(application_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = dir_entry(&state, &application_id).await?;
    let bot = match a.bot_user_id {
        Some(b) => crate::db::user(&state.db, b).await?,
        None => None,
    };
    Ok(Json(dir_json(&a, bot.as_ref())))
}

async fn dir_embed(AxState(state): AxState<State>, Path(application_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = dir_entry(&state, &application_id).await?;
    Ok(Json(dir_json(&a, None)))
}

async fn dir_similar(AxState(state): AxState<State>, Auth(_me): Auth, Path(application_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = dir_entry(&state, &application_id).await?;
    let tags: Vec<String> = a.settings.0.get("tags").and_then(|t| t.as_array()).map(|t| t.iter().filter_map(|x| x.as_str().map(str::to_lowercase)).collect()).unwrap_or_default();
    let apps: Vec<Value> = listed(&state)
        .await?
        .iter()
        .filter(|o| o.id != a.id)
        .filter(|o| o.settings.0.get("tags").and_then(|t| t.as_array()).is_some_and(|t| t.iter().any(|x| x.as_str().is_some_and(|s| tags.contains(&s.to_lowercase())))))
        .take(10)
        .map(|o| dir_json(o, None))
        .collect();
    Ok(Json(json!({"applications": apps, "load_id": state.next_id().to_string()})))
}

#[derive(Deserialize)]
struct SearchQuery {
    query: Option<String>,
    page: Option<usize>,
    page_size: Option<usize>,
}

async fn dir_search(AxState(state): AxState<State>, Auth(_me): Auth, Query(q): Query<SearchQuery>) -> ApiResult<Json<Value>> {
    let needle = q.query.unwrap_or_default().to_lowercase();
    let hits: Vec<AppRow> = listed(&state)
        .await?
        .into_iter()
        .filter(|a| needle.is_empty() || a.name.to_lowercase().contains(&needle) || a.description.to_lowercase().contains(&needle))
        .collect();
    let size = q.page_size.unwrap_or(20).clamp(1, 50);
    let page = q.page.unwrap_or(1).max(1);
    let total = hits.len();
    let results: Vec<Value> = hits.iter().skip((page - 1) * size).take(size).map(|a| json!({"type": 1, "data": dir_json(a, None)})).collect();
    Ok(Json(json!({
        "result_count": results.len(), "num_pages": total.div_ceil(size).max(1), "total_count": total,
        "type": "application", "results": results, "load_id": state.next_id().to_string(), "counts_by_category": {},
    })))
}
