//! An app's SKUs and entitlements, for testing premium features. Developers make
//! SKUs and grant test entitlements to users or guilds; bots list, check and
//! consume them, and get ENTITLEMENT_CREATE/UPDATE/DELETE over the gateway. Nothing
//! is ever sold, so there are no purchases and no subscriptions.

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::applications::{managed_app, AppRow};
use super::{no_content, parse_id, Auth};
use crate::error::{ApiError, ApiResult};
use crate::models::UserRow;
use crate::state::State;

pub const SKU_DURABLE: i16 = 2;
pub const SKU_CONSUMABLE: i16 = 3;
const SKU_TYPES: [i16; 4] = [SKU_DURABLE, SKU_CONSUMABLE, 5, 6];
const SKU_AVAILABLE: i32 = 1 << 2;
const MAX_SKUS: i64 = 50;
const TEST_MODE_PURCHASE: i16 = 4;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/store/skus", post(create_sku))
        .route("/store/skus/{sku_id}", get(get_sku).patch(patch_sku))
        .route("/applications/{application_id}/skus", get(list_skus))
        .route("/applications/{application_id}/entitlements", get(list).post(create_test))
        .route("/applications/{application_id}/entitlements/{entitlement_id}", get(get_one).delete(delete_test))
        .route("/applications/{application_id}/entitlements/{entitlement_id}/consume", post(consume))
        .route("/users/@me/entitlements", get(mine))
        .route("/users/@me/applications/{application_id}/entitlements", get(mine_for_app))
        .route("/guilds/{guild_id}/entitlements", get(guild_entitlements))
}

#[derive(sqlx::FromRow)]
struct SkuRow {
    id: i64,
    application_id: i64,
    #[sqlx(rename = "type")]
    kind: i16,
    name: String,
    flags: i32,
}

impl SkuRow {
    fn json(&self) -> Value {
        json!({
            "id": self.id.to_string(),
            "type": self.kind,
            "application_id": self.application_id.to_string(),
            "name": self.name,
            "slug": slug(&self.name),
            "flags": self.flags,
            "dependent_sku_id": null,
            "access_type": 1,
            "features": [],
            "release_date": null,
            "premium": false,
            "show_age_gate": false,
            "manifest_labels": null,
        })
    }
}

fn slug(name: &str) -> String {
    let s: String = name.to_lowercase().chars().map(|c| if c.is_alphanumeric() { c } else { '-' }).collect();
    s.split('-').filter(|p| !p.is_empty()).collect::<Vec<_>>().join("-")
}

#[derive(sqlx::FromRow)]
pub struct EntitlementRow {
    id: i64,
    application_id: i64,
    sku_id: i64,
    user_id: Option<i64>,
    guild_id: Option<i64>,
    #[sqlx(rename = "type")]
    kind: i16,
    deleted: bool,
    consumed: bool,
    starts_at: Option<chrono::DateTime<chrono::Utc>>,
    ends_at: Option<chrono::DateTime<chrono::Utc>>,
}

const ENT_COLUMNS: &str = "id, application_id, sku_id, user_id, guild_id, type, deleted, consumed, starts_at, ends_at";

impl EntitlementRow {
    pub fn json(&self) -> Value {
        let t = |v: &Option<chrono::DateTime<chrono::Utc>>| v.map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Micros, false));
        let mut v = json!({
            "id": self.id.to_string(),
            "sku_id": self.sku_id.to_string(),
            "application_id": self.application_id.to_string(),
            "type": self.kind,
            "deleted": self.deleted,
            "consumed": self.consumed,
            "starts_at": t(&self.starts_at),
            "ends_at": t(&self.ends_at),
            "promotion_id": null,
            "gift_code_flags": 0,
        });
        if let Some(u) = self.user_id {
            v["user_id"] = json!(u.to_string());
        }
        if let Some(g) = self.guild_id {
            v["guild_id"] = json!(g.to_string());
        }
        v
    }

    /// The bot, the user it is for, and the guild's members when it is a guild's.
    fn dispatch(&self, state: &State, app: &AppRow, event: &str) {
        let v = self.json();
        if let Some(bot) = app.bot_user_id {
            state.dispatch_user(bot, event, v.clone());
        }
        if let Some(u) = self.user_id {
            state.dispatch_user(u, event, v.clone());
        }
        if let Some(g) = self.guild_id {
            state.dispatch_guild(g, event, v);
        }
    }
}

fn unknown_sku() -> ApiError {
    ApiError::coded(StatusCode::NOT_FOUND, 10027, "Unknown SKU")
}

fn unknown_entitlement() -> ApiError {
    ApiError::coded(StatusCode::NOT_FOUND, 10029, "Unknown Entitlement")
}

/// A name, plain or localized (`{"default": ...}`), 1 to 256 characters.
fn sku_name(v: &Value) -> ApiResult<String> {
    let s = v.as_str().or_else(|| v.get("default").and_then(|d| d.as_str())).unwrap_or("").trim().to_string();
    if s.is_empty() || s.chars().count() > 256 {
        return Err(ApiError::field("name", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 256 in length."));
    }
    Ok(s)
}

async fn sku_for_manager(state: &State, me: &UserRow, sku_id: &str) -> ApiResult<SkuRow> {
    let id = parse_id("sku_id", sku_id)?;
    let s = sqlx::query_as::<_, SkuRow>("SELECT id, application_id, type, name, flags FROM skus WHERE id = $1").bind(id).fetch_optional(&state.db).await?.ok_or_else(unknown_sku)?;
    managed_app(state, me, &s.application_id.to_string()).await.map_err(|_| unknown_sku())?;
    Ok(s)
}

async fn create_sku(AxState(state): AxState<State>, Auth(me): Auth, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let app_id = b.get("application_id").and_then(|v| v.as_str()).ok_or_else(|| ApiError::field("application_id", "BASE_TYPE_REQUIRED", "This field is required"))?;
    let app = managed_app(&state, &me, app_id).await?;
    let kind = b.get("type").and_then(|v| v.as_i64()).map(|v| v as i16).filter(|t| SKU_TYPES.contains(t)).ok_or_else(|| ApiError::field("type", "BASE_TYPE_CHOICES", "Value must be one of {2, 3, 5, 6}."))?;
    let name = sku_name(b.get("name").unwrap_or(&Value::Null))?;
    let flags = b.get("flags").and_then(|v| v.as_i64()).unwrap_or(0) as i32 & SKU_AVAILABLE;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM skus WHERE application_id = $1").bind(app.id).fetch_one(&state.db).await?;
    if n >= MAX_SKUS {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 30000, format!("Maximum number of SKUs reached ({MAX_SKUS})")));
    }
    let s = sqlx::query_as::<_, SkuRow>("INSERT INTO skus (id, application_id, type, name, flags) VALUES ($1,$2,$3,$4,$5) RETURNING id, application_id, type, name, flags")
        .bind(state.next_id())
        .bind(app.id)
        .bind(kind)
        .bind(&name)
        .bind(flags)
        .fetch_one(&state.db)
        .await?;
    Ok(Json(s.json()))
}

async fn get_sku(AxState(state): AxState<State>, Auth(me): Auth, Path(sku_id): Path<String>) -> ApiResult<Json<Value>> {
    Ok(Json(sku_for_manager(&state, &me, &sku_id).await?.json()))
}

async fn patch_sku(AxState(state): AxState<State>, Auth(me): Auth, Path(sku_id): Path<String>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let s = sku_for_manager(&state, &me, &sku_id).await?;
    let name = match b.get("name") {
        Some(v) => sku_name(v)?,
        None => s.name.clone(),
    };
    let flags = b.get("flags").and_then(|v| v.as_i64()).map(|f| f as i32 & SKU_AVAILABLE).unwrap_or(s.flags);
    let s = sqlx::query_as::<_, SkuRow>("UPDATE skus SET name = $2, flags = $3 WHERE id = $1 RETURNING id, application_id, type, name, flags")
        .bind(s.id)
        .bind(&name)
        .bind(flags)
        .fetch_one(&state.db)
        .await?;
    Ok(Json(s.json()))
}

/// The app's SKUs: for its bot and its developers.
async fn list_skus(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>) -> ApiResult<Json<Value>> {
    let app = managed_app(&state, &me, &application_id).await?;
    let rows = sqlx::query_as::<_, SkuRow>("SELECT id, application_id, type, name, flags FROM skus WHERE application_id = $1 ORDER BY id").bind(app.id).fetch_all(&state.db).await?;
    Ok(Json(Value::Array(rows.iter().map(SkuRow::json).collect())))
}

#[derive(Deserialize)]
struct ListQuery {
    user_id: Option<String>,
    sku_ids: Option<String>,
    before: Option<String>,
    after: Option<String>,
    limit: Option<i64>,
    guild_id: Option<String>,
    exclude_ended: Option<String>,
    exclude_deleted: Option<String>,
}

fn qid(name: &str, v: &Option<String>) -> ApiResult<Option<i64>> {
    v.as_deref().filter(|s| !s.is_empty()).map(|s| parse_id(name, s)).transpose()
}

async fn list(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>, Query(q): Query<ListQuery>) -> ApiResult<Json<Value>> {
    let app = managed_app(&state, &me, &application_id).await?;
    let skus: Option<Vec<i64>> = q
        .sku_ids
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|s| s.split(',').map(|x| parse_id("sku_ids", x.trim())).collect::<ApiResult<Vec<_>>>())
        .transpose()?;
    let limit = q.limit.unwrap_or(100).clamp(1, 100);
    let flag = |v: &Option<String>, d: bool| v.as_deref().and_then(crate::qbool::parse).unwrap_or(d);
    let (after, before) = (qid("after", &q.after)?, qid("before", &q.before)?);
    let rows = sqlx::query_as::<_, EntitlementRow>(&format!(
        "SELECT {ENT_COLUMNS} FROM entitlements WHERE application_id = $1
           AND ($2::bigint IS NULL OR user_id = $2) AND ($3::bigint IS NULL OR guild_id = $3)
           AND ($4::bigint[] IS NULL OR sku_id = ANY($4))
           AND ($5::bigint IS NULL OR id < $5) AND ($6::bigint IS NULL OR id > $6)
           AND (NOT $7 OR ends_at IS NULL OR ends_at > now()) AND (NOT $8 OR NOT deleted)
         ORDER BY id {} LIMIT $9",
        if after.is_some() && before.is_none() { "ASC" } else { "DESC" }
    ))
    .bind(app.id)
    .bind(qid("user_id", &q.user_id)?)
    .bind(qid("guild_id", &q.guild_id)?)
    .bind(skus)
    .bind(before)
    .bind(after)
    .bind(flag(&q.exclude_ended, false))
    .bind(flag(&q.exclude_deleted, true))
    .bind(limit)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(Value::Array(rows.iter().map(EntitlementRow::json).collect())))
}

async fn entitlement(state: &State, app_id: i64, entitlement_id: &str) -> ApiResult<EntitlementRow> {
    let id = parse_id("entitlement_id", entitlement_id)?;
    sqlx::query_as::<_, EntitlementRow>(&format!("SELECT {ENT_COLUMNS} FROM entitlements WHERE id = $1 AND application_id = $2"))
        .bind(id)
        .bind(app_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(unknown_entitlement)
}

async fn get_one(AxState(state): AxState<State>, Auth(me): Auth, Path((application_id, entitlement_id)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let app = managed_app(&state, &me, &application_id).await?;
    Ok(Json(entitlement(&state, app.id, &entitlement_id).await?.json()))
}

#[derive(Deserialize)]
struct TestBody {
    sku_id: String,
    owner_id: String,
    owner_type: i64,
}

/// Test grants an application may hold at once.
const MAX_TEST_ENTITLEMENTS: i64 = 1000;

async fn create_test(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>, Json(b): Json<TestBody>) -> ApiResult<Json<Value>> {
    let app = managed_app(&state, &me, &application_id).await?;
    let sku_id = parse_id("sku_id", &b.sku_id)?;
    let owner = parse_id("owner_id", &b.owner_id)?;
    let known: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM skus WHERE id = $1 AND application_id = $2)").bind(sku_id).bind(app.id).fetch_one(&state.db).await?;
    if !known {
        return Err(unknown_sku());
    }
    // Only for a guild the app is in, or a user who uses it: the grant is announced to
    // them, so any id would let an app send events to strangers.
    let (user_id, guild_id) = match b.owner_type {
        1 => {
            crate::db::guild(&state.db, owner).await?.ok_or_else(ApiError::unknown_guild)?;
            if !super::applications::app_in_guild(&state, &app, owner).await? {
                return Err(ApiError::unknown_guild());
            }
            (None, Some(owner))
        }
        2 => {
            crate::db::user(&state.db, owner).await?.filter(|u| !u.deleted).ok_or_else(ApiError::unknown_user)?;
            if !super::applications::user_uses_app(&state, app.id, owner).await? {
                return Err(ApiError::unknown_user());
            }
            (Some(owner), None)
        }
        _ => return Err(ApiError::field("owner_type", "BASE_TYPE_CHOICES", "Value must be one of {1, 2}.")),
    };
    state.ratelimit.enforce("test_entitlement", &app.id.to_string(), 60, std::time::Duration::from_secs(60)).await?;
    let live: i64 = sqlx::query_scalar("SELECT count(*) FROM entitlements WHERE application_id = $1 AND type = $2 AND NOT deleted")
        .bind(app.id)
        .bind(TEST_MODE_PURCHASE)
        .fetch_one(&state.db)
        .await?;
    if live >= MAX_TEST_ENTITLEMENTS {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 30000, format!("Maximum number of test entitlements reached ({MAX_TEST_ENTITLEMENTS})")));
    }
    let e = sqlx::query_as::<_, EntitlementRow>(&format!(
        "INSERT INTO entitlements (id, application_id, sku_id, user_id, guild_id, type) VALUES ($1,$2,$3,$4,$5,$6) RETURNING {ENT_COLUMNS}"
    ))
    .bind(state.next_id())
    .bind(app.id)
    .bind(sku_id)
    .bind(user_id)
    .bind(guild_id)
    .bind(TEST_MODE_PURCHASE)
    .fetch_one(&state.db)
    .await?;
    e.dispatch(&state, &app, "ENTITLEMENT_CREATE");
    // A test grant lasts for ever, so it has no dates.
    let mut v = e.json();
    if let Some(o) = v.as_object_mut() {
        o.remove("starts_at");
        o.remove("ends_at");
    }
    Ok(Json(v))
}

async fn delete_test(AxState(state): AxState<State>, Auth(me): Auth, Path((application_id, entitlement_id)): Path<(String, String)>) -> ApiResult<Response> {
    let app = managed_app(&state, &me, &application_id).await?;
    let e = entitlement(&state, app.id, &entitlement_id).await?;
    if e.kind != TEST_MODE_PURCHASE || e.deleted {
        return Err(unknown_entitlement());
    }
    let e = sqlx::query_as::<_, EntitlementRow>(&format!("UPDATE entitlements SET deleted = TRUE WHERE id = $1 RETURNING {ENT_COLUMNS}")).bind(e.id).fetch_one(&state.db).await?;
    e.dispatch(&state, &app, "ENTITLEMENT_DELETE");
    Ok(no_content())
}

async fn consume(AxState(state): AxState<State>, Auth(me): Auth, Path((application_id, entitlement_id)): Path<(String, String)>) -> ApiResult<Response> {
    let app = managed_app(&state, &me, &application_id).await?;
    let e = entitlement(&state, app.id, &entitlement_id).await?;
    if e.deleted {
        return Err(unknown_entitlement());
    }
    let kind: i16 = sqlx::query_scalar("SELECT type FROM skus WHERE id = $1").bind(e.sku_id).fetch_one(&state.db).await?;
    if kind != SKU_CONSUMABLE {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50035, "Only entitlements to consumable SKUs can be consumed"));
    }
    if !e.consumed {
        let e = sqlx::query_as::<_, EntitlementRow>(&format!("UPDATE entitlements SET consumed = TRUE WHERE id = $1 RETURNING {ENT_COLUMNS}")).bind(e.id).fetch_one(&state.db).await?;
        e.dispatch(&state, &app, "ENTITLEMENT_UPDATE");
    }
    Ok(no_content())
}

/// What an interaction carries: the app's live entitlements for the user and the guild.
pub async fn active(state: &State, app_id: i64, user_id: i64, guild_id: Option<i64>) -> ApiResult<Vec<Value>> {
    let rows = sqlx::query_as::<_, EntitlementRow>(&format!(
        "SELECT {ENT_COLUMNS} FROM entitlements WHERE application_id = $1 AND (user_id = $2 OR guild_id = $3)
           AND NOT deleted AND NOT consumed AND (ends_at IS NULL OR ends_at > now()) ORDER BY id LIMIT 100"
    ))
    .bind(app_id)
    .bind(user_id)
    .bind(guild_id)
    .fetch_all(&state.db)
    .await?;
    Ok(rows.iter().map(EntitlementRow::json).collect())
}

#[derive(Deserialize)]
struct MineQuery {
    with_sku: Option<String>,
    exclude_consumed: Option<String>,
}

async fn owned(state: &State, cond: &str, id: i64, app: Option<i64>, q: &MineQuery) -> ApiResult<Json<Value>> {
    let excl = q.exclude_consumed.as_deref().and_then(crate::qbool::parse).unwrap_or(true);
    let rows = sqlx::query_as::<_, EntitlementRow>(&format!(
        "SELECT {ENT_COLUMNS} FROM entitlements WHERE {cond} = $1 AND ($2::bigint IS NULL OR application_id = $2)
           AND NOT deleted AND (NOT $3 OR NOT consumed) ORDER BY id LIMIT 500"
    ))
    .bind(id)
    .bind(app)
    .bind(excl)
    .fetch_all(&state.db)
    .await?;
    let with_sku = q.with_sku.as_deref().and_then(crate::qbool::parse).unwrap_or(false);
    let mut out = vec![];
    for e in &rows {
        let mut v = e.json();
        if with_sku {
            let s = sqlx::query_as::<_, SkuRow>("SELECT id, application_id, type, name, flags FROM skus WHERE id = $1").bind(e.sku_id).fetch_optional(&state.db).await?;
            v["sku"] = s.map(|s| s.json()).unwrap_or(Value::Null);
        }
        out.push(v);
    }
    Ok(Json(Value::Array(out)))
}

async fn mine(AxState(state): AxState<State>, Auth(me): Auth, Query(q): Query<MineQuery>) -> ApiResult<Json<Value>> {
    owned(&state, "user_id", me.id, None, &q).await
}

async fn mine_for_app(AxState(state): AxState<State>, Auth(me): Auth, Path(application_id): Path<String>, Query(q): Query<MineQuery>) -> ApiResult<Json<Value>> {
    let app_id = parse_id("application_id", &application_id)?;
    // Like Discord, an app this instance doesn't know just has no entitlements for the
    // user: the web client asks for Nitro's app at every start.
    if super::applications::app(&state, app_id).await?.is_none() {
        return Ok(Json(json!([])));
    }
    owned(&state, "user_id", me.id, Some(app_id), &q).await
}

async fn guild_entitlements(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, Query(q): Query<MineQuery>) -> ApiResult<Json<Value>> {
    let (g, _) = super::guilds::guild_access(&state, &guild_id, me.id).await?;
    owned(&state, "guild_id", g.id, None, &q).await
}
