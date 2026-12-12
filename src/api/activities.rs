//! Embedded activities: the activity shelf, launching, running instances and test
//! mode, plus activity links (managed and quick links) that open an activity.

use axum::extract::{Path, Query, State as AxState};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};

use super::applications::{app, unknown_application, viewable_app, AppRow, APP_COLUMNS};
use super::{no_content, parse_id, Auth};
use crate::bus::Target;
use crate::error::{ApiError, ApiResult, FormErrors};
use crate::permissions as perm;
use crate::state::State;
use super::app_extras::{activity_config, keyed_assets, random_token, str_field, AssetRow, FLAG_EMBEDDED};

pub fn routes() -> Router<State> {
    let app = "/applications/{application_id}";
    Router::new()
        .route(&format!("{app}/managed-links"), get(list_links).post(create_managed_link))
        .route(&format!("{app}/managed-links/"), get(list_links).post(create_managed_link))
        .route(&format!("{app}/managed-links/{{link_id}}"), get(get_managed_link).patch(patch_managed_link).delete(delete_managed_link))
        .route(&format!("{app}/quick-links"), post(create_quick_link))
        .route(&format!("{app}/quick-links/"), post(create_quick_link))
        .route(&format!("{app}/quick-links/{{link_id}}"), get(get_quick_link))
        .route(&format!("{app}/activity-instances/{{instance_id}}"), get(get_instance))
        .route(&format!("{app}/activities/{{location_id}}/instances/{{instance_id}}/leave"), post(leave_instance))
        .route("/activities/shelf", get(shelf))
        .route("/activities/{a}/test-mode", get(test_mode))
        .route("/activities/{a}/instances/{b}", get(channel_instances))
        .route("/activities/{a}/{b}", post(launch))
}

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
