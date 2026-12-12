//! Developer teams: a group of users that owns applications together.
//!
//! The team owner holds every right; admins manage members and apps but can't delete
//! team-owned apps; developers can edit apps and read secrets; read-only members can
//! only look. Payouts, Stripe and company records belong to a store this server doesn't
//! run, so those routes answer with empty, "not set up" data.

use axum::extract::{Path, Query, State as AxState};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::{no_content, parse_id, Auth};
use crate::error::{ApiError, ApiResult};
use crate::models::UserRow;
use crate::state::State;

pub const INVITED: i16 = 1;
pub const ACCEPTED: i16 = 2;

pub fn routes() -> Router<State> {
    let t = "/teams/{team_id}";
    Router::new()
        .route("/teams", get(list).post(create))
        .route("/teams/invite/accept", post(accept_invite))
        .route(t, get(get_one).patch(patch))
        .route(&format!("{t}/delete"), post(delete))
        .route(&format!("{t}/members"), get(members).post(add_member))
        .route(&format!("{t}/members/{{user_id}}"), axum::routing::patch(patch_member).delete(remove_member))
        .route(&format!("{t}/applications"), get(applications))
        .route(&format!("{t}/stripe/connect/redirect-url"), post(stripe_url))
        .route(&format!("{t}/payouts/onboarding"), get(payout_onboarding))
        .route(&format!("{t}/payouts"), get(payouts))
        .route(&format!("{t}/payouts/{{payout_id}}/report"), get(payout_report))
        .route(&format!("{t}/companies"), post(create_company))
        .route(&format!("{t}/identity/verification"), get(get_verification).post(create_verification))
        .route("/companies", get(search_companies))
        .route("/company/{company_id}", get(get_company))
}

#[derive(sqlx::FromRow, Clone)]
pub struct TeamRow {
    pub id: i64,
    pub name: String,
    pub icon: Option<String>,
    pub owner_user_id: i64,
}

/// What a user may do in a team, from least to most.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Role {
    ReadOnly,
    Developer,
    Admin,
    Owner,
}

impl Role {
    fn parse(s: &str) -> Option<Role> {
        match s {
            "read_only" => Some(Role::ReadOnly),
            "developer" => Some(Role::Developer),
            "admin" => Some(Role::Admin),
            _ => None,
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            Role::ReadOnly => "read_only",
            Role::Developer => "developer",
            Role::Admin | Role::Owner => "admin",
        }
    }
}

fn unknown_team() -> ApiError {
    ApiError::coded(StatusCode::NOT_FOUND, 10030, "Unknown Team")
}

pub async fn team(state: &State, id: i64) -> ApiResult<Option<TeamRow>> {
    Ok(sqlx::query_as("SELECT id, name, icon, owner_user_id FROM teams WHERE id = $1").bind(id).fetch_optional(&state.db).await?)
}

/// The user's role in the team, if they are its owner or an accepted member.
pub async fn role_of(state: &State, t: &TeamRow, user_id: i64) -> ApiResult<Option<Role>> {
    if t.owner_user_id == user_id {
        return Ok(Some(Role::Owner));
    }
    let r: Option<String> = sqlx::query_scalar("SELECT role FROM team_members WHERE team_id = $1 AND user_id = $2 AND membership_state = 2")
        .bind(t.id)
        .bind(user_id)
        .fetch_optional(&state.db)
        .await?;
    Ok(r.as_deref().and_then(Role::parse))
}

/// Role in the team that owns an application, if any.
pub async fn role_in_team_of(state: &State, team_id: Option<i64>, user_id: i64) -> ApiResult<Option<Role>> {
    let Some(tid) = team_id else { return Ok(None) };
    let Some(t) = team(state, tid).await? else { return Ok(None) };
    role_of(state, &t, user_id).await
}

async fn access(state: &State, team_id: &str, me: &UserRow, need: Role) -> ApiResult<(TeamRow, Role)> {
    if me.bot {
        return Err(ApiError::missing_access());
    }
    let t = team(state, parse_id("team_id", team_id)?).await?.ok_or_else(unknown_team)?;
    let r = role_of(state, &t, me.id).await?.ok_or_else(unknown_team)?;
    if r < need {
        return Err(ApiError::missing_access());
    }
    Ok((t, r))
}

async fn member_rows(state: &State, team_id: i64) -> ApiResult<Vec<(i64, String, i16)>> {
    Ok(sqlx::query_as("SELECT user_id, role, membership_state FROM team_members WHERE team_id = $1 ORDER BY user_id").bind(team_id).fetch_all(&state.db).await?)
}

async fn members_json(state: &State, t: &TeamRow) -> ApiResult<Vec<Value>> {
    let rows = member_rows(state, t.id).await?;
    let ids: Vec<i64> = rows.iter().map(|r| r.0).collect();
    let users = crate::db::users(&state.db, &ids).await?;
    Ok(rows
        .iter()
        .filter_map(|(uid, role, ms)| {
            let u = users.get(uid)?;
            Some(json!({"user": u.public_json(), "team_id": t.id.to_string(), "membership_state": ms, "role": role}))
        })
        .collect())
}

pub async fn team_json(state: &State, t: &TeamRow) -> ApiResult<Value> {
    Ok(json!({
        "id": t.id.to_string(),
        "name": t.name,
        "icon": t.icon,
        "owner_user_id": t.owner_user_id.to_string(),
        "members": members_json(state, t).await?,
        "payout_account_status": null,
        "payout_account_statuses": [],
    }))
}

/// Tells every accepted member (and the owner) that the team changed.
async fn notify(state: &State, t: &TeamRow, event: &str, data: Value) -> ApiResult<()> {
    let mut ids: Vec<i64> = sqlx::query_scalar("SELECT user_id FROM team_members WHERE team_id = $1 AND membership_state = 2").bind(t.id).fetch_all(&state.db).await?;
    ids.push(t.owner_user_id);
    ids.sort_unstable();
    ids.dedup();
    state.dispatch(crate::bus::Target::Users(ids), event, data);
    Ok(())
}

#[derive(Deserialize)]
struct ListQuery {
    #[serde(default, deserialize_with = "crate::qbool::opt")]
    #[allow(dead_code)]
    include_payout_account_status: Option<bool>,
}

async fn list(AxState(state): AxState<State>, Auth(me): Auth, Query(_q): Query<ListQuery>) -> ApiResult<Json<Value>> {
    let rows: Vec<TeamRow> = sqlx::query_as(
        "SELECT id, name, icon, owner_user_id FROM teams WHERE owner_user_id = $1
         OR id IN (SELECT team_id FROM team_members WHERE user_id = $1 AND membership_state = 2) ORDER BY id",
    )
    .bind(me.id)
    .fetch_all(&state.db)
    .await?;
    let mut out = vec![];
    for t in &rows {
        out.push(team_json(&state, t).await?);
    }
    Ok(Json(Value::Array(out)))
}

fn check_name(name: &str) -> ApiResult<String> {
    let n = name.trim();
    if !(1..=100).contains(&n.chars().count()) {
        return Err(ApiError::field("name", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 100 in length."));
    }
    Ok(n.to_string())
}

#[derive(Deserialize)]
struct CreateBody {
    name: String,
}

async fn create(AxState(state): AxState<State>, Auth(me): Auth, Json(b): Json<CreateBody>) -> ApiResult<(StatusCode, Json<Value>)> {
    if me.bot {
        return Err(ApiError::missing_access());
    }
    let name = check_name(&b.name)?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM teams WHERE owner_user_id = $1").bind(me.id).fetch_one(&state.db).await?;
    if count >= 25 {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 30023, "Maximum number of teams reached (25)"));
    }
    let id = state.next_id();
    sqlx::query("INSERT INTO teams (id, name, owner_user_id) VALUES ($1,$2,$3)").bind(id).bind(&name).bind(me.id).execute(&state.db).await?;
    // The owner is listed as an accepted admin, like Discord does.
    sqlx::query("INSERT INTO team_members (team_id, user_id, role, membership_state) VALUES ($1,$2,'admin',2)").bind(id).bind(me.id).execute(&state.db).await?;
    let t = team(&state, id).await?.ok_or_else(unknown_team)?;
    let v = team_json(&state, &t).await?;
    state.dispatch_user(me.id, "TEAM_CREATE", v.clone());
    Ok((StatusCode::CREATED, Json(v)))
}

async fn get_one(AxState(state): AxState<State>, Auth(me): Auth, Path(team_id): Path<String>) -> ApiResult<Json<Value>> {
    let (t, _) = access(&state, &team_id, &me, Role::ReadOnly).await?;
    Ok(Json(team_json(&state, &t).await?))
}

async fn patch(AxState(state): AxState<State>, Auth(me): Auth, Path(team_id): Path<String>, headers: HeaderMap, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let (t, role) = access(&state, &team_id, &me, Role::Admin).await?;
    super::mfa::require_mfa(&state, &me, &headers).await?;
    let mut name = t.name.clone();
    if let Some(n) = b.get("name").and_then(|v| v.as_str()) {
        name = check_name(n)?;
    }
    let icon = match b.get("icon") {
        Some(Value::Null) => None,
        Some(Value::String(s)) => crate::storage::store_image(&state, "icon", &format!("team-icons/{}", t.id), Some(s)).await?,
        _ => t.icon.clone(),
    };
    let mut owner = t.owner_user_id;
    if let Some(o) = b.get("owner_user_id").filter(|v| !v.is_null()) {
        let new_owner = o.as_str().map(str::to_string).unwrap_or_else(|| o.to_string());
        let new_owner = parse_id("owner_user_id", &new_owner)?;
        if new_owner != t.owner_user_id {
            if role != Role::Owner {
                return Err(ApiError::missing_access());
            }
            let ms: Option<i16> = sqlx::query_scalar("SELECT membership_state FROM team_members WHERE team_id = $1 AND user_id = $2")
                .bind(t.id)
                .bind(new_owner)
                .fetch_optional(&state.db)
                .await?;
            if ms != Some(ACCEPTED) {
                return Err(ApiError::field("owner_user_id", "TEAM_OWNERSHIP_TRANSFER_INVALID", "The new owner must be an accepted member of the team."));
            }
            owner = new_owner;
        }
    }
    sqlx::query("UPDATE teams SET name = $2, icon = $3, owner_user_id = $4 WHERE id = $1").bind(t.id).bind(&name).bind(&icon).bind(owner).execute(&state.db).await?;
    if owner != t.owner_user_id {
        sqlx::query("UPDATE team_members SET role = 'admin' WHERE team_id = $1 AND user_id IN ($2, $3)").bind(t.id).bind(owner).bind(t.owner_user_id).execute(&state.db).await?;
        sqlx::query("UPDATE applications SET owner_id = $2 WHERE team_id = $1").bind(t.id).bind(owner).execute(&state.db).await?;
    }
    let t = team(&state, t.id).await?.ok_or_else(unknown_team)?;
    let v = team_json(&state, &t).await?;
    notify(&state, &t, "TEAM_UPDATE", v.clone()).await?;
    Ok(Json(v))
}

async fn delete(AxState(state): AxState<State>, Auth(me): Auth, Path(team_id): Path<String>, headers: HeaderMap) -> ApiResult<Response> {
    let (t, role) = access(&state, &team_id, &me, Role::Owner).await?;
    debug_assert_eq!(role, Role::Owner);
    super::mfa::require_mfa(&state, &me, &headers).await?;
    let apps: i64 = sqlx::query_scalar("SELECT count(*) FROM applications WHERE team_id = $1").bind(t.id).fetch_one(&state.db).await?;
    if apps > 0 {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50047, "Cannot delete a team that owns applications"));
    }
    notify(&state, &t, "TEAM_DELETE", json!({"id": t.id.to_string()})).await?;
    sqlx::query("DELETE FROM teams WHERE id = $1").bind(t.id).execute(&state.db).await?;
    Ok(no_content())
}

async fn members(AxState(state): AxState<State>, Auth(me): Auth, Path(team_id): Path<String>) -> ApiResult<Json<Value>> {
    let (t, _) = access(&state, &team_id, &me, Role::ReadOnly).await?;
    Ok(Json(Value::Array(members_json(&state, &t).await?)))
}

#[derive(Deserialize)]
struct AddMember {
    username: String,
    discriminator: Option<String>,
    #[serde(default)]
    role: Option<String>,
}

async fn add_member(AxState(state): AxState<State>, Auth(me): Auth, Path(team_id): Path<String>, headers: HeaderMap, Json(b): Json<AddMember>) -> ApiResult<Json<Value>> {
    let (t, my_role) = access(&state, &team_id, &me, Role::Admin).await?;
    super::mfa::require_mfa(&state, &me, &headers).await?;
    let role = Role::parse(b.role.as_deref().unwrap_or("read_only")).ok_or_else(|| ApiError::field("role", "BASE_TYPE_CHOICES", "Value must be one of admin, developer, read_only."))?;
    if role == Role::Admin && my_role != Role::Owner {
        return Err(ApiError::missing_access());
    }
    let disc: i16 = b.discriminator.as_deref().filter(|d| !d.is_empty()).and_then(|d| d.parse().ok()).unwrap_or(0);
    let uid: Option<i64> = sqlx::query_scalar("SELECT id FROM users WHERE lower(username) = lower($1) AND discriminator = $2 AND NOT bot AND NOT deleted")
        .bind(b.username.trim())
        .bind(disc)
        .fetch_optional(&state.db)
        .await?;
    let user = match uid {
        Some(id) => crate::db::user(&state.db, id).await?.ok_or_else(ApiError::unknown_user)?,
        None => return Err(ApiError::unknown_user()),
    };
    if !user.verified {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50080, "The user must have a verified email address"));
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM team_members WHERE team_id = $1").bind(t.id).fetch_one(&state.db).await?;
    if count >= 50 {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 30040, "Maximum number of team members reached (50)"));
    }
    let token = {
        use base64::Engine;
        use rand::Rng;
        let mut b = [0u8; 18];
        rand::thread_rng().fill(&mut b[..]);
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
    };
    let r = sqlx::query("INSERT INTO team_members (team_id, user_id, role, membership_state, invite_token) VALUES ($1,$2,$3,1,$4) ON CONFLICT DO NOTHING")
        .bind(t.id)
        .bind(user.id)
        .bind(role.as_str())
        .bind(&token)
        .execute(&state.db)
        .await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50001, "That user is already on the team"));
    }
    let v = json!({"user": user.public_json(), "team_id": t.id.to_string(), "membership_state": INVITED, "role": role.as_str()});
    // No mail is sent; the invitee sees the invite as a team in an invited state.
    state.dispatch_user(user.id, "TEAM_MEMBER_ADD", json!({"team": {"id": t.id.to_string(), "name": t.name, "icon": t.icon}, "member": v, "invite_token": token}));
    notify(&state, &t, "TEAM_MEMBER_ADD", v.clone()).await?;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct AcceptBody {
    token: String,
}

async fn accept_invite(AxState(state): AxState<State>, Auth(me): Auth, Json(b): Json<AcceptBody>) -> ApiResult<Json<Value>> {
    let tid: Option<i64> = sqlx::query_scalar("UPDATE team_members SET membership_state = 2, invite_token = NULL WHERE invite_token = $1 AND user_id = $2 RETURNING team_id")
        .bind(&b.token)
        .bind(me.id)
        .fetch_optional(&state.db)
        .await?;
    let tid = tid.ok_or_else(|| ApiError::coded(StatusCode::BAD_REQUEST, 10030, "Unknown Team invite"))?;
    let t = team(&state, tid).await?.ok_or_else(unknown_team)?;
    let v = team_json(&state, &t).await?;
    notify(&state, &t, "TEAM_MEMBER_UPDATE", json!({"team_id": t.id.to_string(), "user": me.public_json(), "membership_state": ACCEPTED})).await?;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct PatchMember {
    role: Option<String>,
}

async fn target_member(state: &State, t: &TeamRow, user_id: &str) -> ApiResult<(i64, Role, i16)> {
    let uid = parse_id("user_id", user_id)?;
    let row: Option<(String, i16)> =
        sqlx::query_as("SELECT role, membership_state FROM team_members WHERE team_id = $1 AND user_id = $2").bind(t.id).bind(uid).fetch_optional(&state.db).await?;
    let (role, ms) = row.ok_or_else(|| ApiError::coded(StatusCode::NOT_FOUND, 10013, "Unknown Team Member"))?;
    let role = if uid == t.owner_user_id { Role::Owner } else { Role::parse(&role).unwrap_or(Role::ReadOnly) };
    Ok((uid, role, ms))
}

async fn patch_member(AxState(state): AxState<State>, Auth(me): Auth, Path((team_id, user_id)): Path<(String, String)>, Json(b): Json<PatchMember>) -> ApiResult<Json<Value>> {
    let (t, my_role) = access(&state, &team_id, &me, Role::Admin).await?;
    let (uid, their_role, ms) = target_member(&state, &t, &user_id).await?;
    let new = match b.role.as_deref() {
        Some(r) => Role::parse(r).ok_or_else(|| ApiError::field("role", "BASE_TYPE_CHOICES", "Value must be one of admin, developer, read_only."))?,
        None => their_role.min(Role::Admin),
    };
    // Only the owner may touch admins, and nobody changes the owner's role.
    if their_role == Role::Owner || ((their_role == Role::Admin || new == Role::Admin) && my_role != Role::Owner) {
        return Err(ApiError::missing_access());
    }
    sqlx::query("UPDATE team_members SET role = $3 WHERE team_id = $1 AND user_id = $2").bind(t.id).bind(uid).bind(new.as_str()).execute(&state.db).await?;
    let user = crate::db::user(&state.db, uid).await?.ok_or_else(ApiError::unknown_user)?;
    let v = json!({"user": user.public_json(), "team_id": t.id.to_string(), "membership_state": ms, "role": new.as_str()});
    notify(&state, &t, "TEAM_MEMBER_UPDATE", v.clone()).await?;
    Ok(Json(v))
}

async fn remove_member(AxState(state): AxState<State>, Auth(me): Auth, Path((team_id, user_id)): Path<(String, String)>) -> ApiResult<Response> {
    let t = team(&state, parse_id("team_id", &team_id)?).await?.ok_or_else(unknown_team)?;
    let uid = parse_id("user_id", &user_id)?;
    // Anyone may leave or decline; removing others takes an admin (the owner for admins).
    if uid != me.id {
        let my_role = role_of(&state, &t, me.id).await?.ok_or_else(unknown_team)?;
        let (_, their_role, _) = target_member(&state, &t, &user_id).await?;
        if my_role < Role::Admin || (their_role >= Role::Admin && my_role != Role::Owner) {
            return Err(ApiError::missing_access());
        }
    }
    if uid == t.owner_user_id {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50001, "The team owner can't leave the team"));
    }
    let r = sqlx::query("DELETE FROM team_members WHERE team_id = $1 AND user_id = $2").bind(t.id).bind(uid).execute(&state.db).await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::coded(StatusCode::NOT_FOUND, 10013, "Unknown Team Member"));
    }
    let data = json!({"team_id": t.id.to_string(), "user_id": uid.to_string()});
    notify(&state, &t, "TEAM_MEMBER_REMOVE", data.clone()).await?;
    state.dispatch_user(uid, "TEAM_MEMBER_REMOVE", data);
    Ok(no_content())
}

async fn applications(AxState(state): AxState<State>, Auth(me): Auth, Path(team_id): Path<String>) -> ApiResult<Json<Value>> {
    let (t, _) = access(&state, &team_id, &me, Role::ReadOnly).await?;
    Ok(Json(Value::Array(super::applications::team_apps_json(&state, t.id).await?)))
}

fn no_payouts() -> ApiError {
    ApiError::coded(StatusCode::BAD_REQUEST, 50001, "Payouts are not available on this server")
}

async fn stripe_url(AxState(state): AxState<State>, Auth(me): Auth, Path(team_id): Path<String>) -> ApiResult<Json<Value>> {
    access(&state, &team_id, &me, Role::Owner).await?;
    Err(no_payouts())
}

async fn payout_onboarding(AxState(state): AxState<State>, Auth(me): Auth, Path(team_id): Path<String>) -> ApiResult<Json<Value>> {
    access(&state, &team_id, &me, Role::Owner).await?;
    Err(no_payouts())
}

async fn payouts(AxState(state): AxState<State>, Auth(me): Auth, Path(team_id): Path<String>) -> ApiResult<Json<Value>> {
    access(&state, &team_id, &me, Role::ReadOnly).await?;
    Ok(Json(json!([])))
}

async fn payout_report(AxState(state): AxState<State>, Auth(me): Auth, Path((team_id, _payout_id)): Path<(String, String)>) -> ApiResult<Response> {
    access(&state, &team_id, &me, Role::ReadOnly).await?;
    Ok(ApiError::coded(StatusCode::NOT_FOUND, 10000, "Unknown Payout").into_response())
}

/// Companies are only names; nothing about them is stored.
async fn create_company(AxState(state): AxState<State>, Auth(me): Auth, Path(team_id): Path<String>, Json(b): Json<CreateBody>) -> ApiResult<Json<Value>> {
    access(&state, &team_id, &me, Role::Admin).await?;
    let name = check_name(&b.name)?;
    Ok(Json(json!({"id": state.next_id().to_string(), "name": name})))
}

#[derive(Deserialize)]
struct CompanyQuery {
    name: Option<String>,
}

async fn search_companies(Auth(_me): Auth, Query(q): Query<CompanyQuery>) -> ApiResult<Response> {
    if q.name.as_deref().is_none_or(|n| n.trim().is_empty()) {
        return Ok(no_content());
    }
    Ok(Json(json!([])).into_response())
}

async fn get_company(Auth(_me): Auth, Path(_company_id): Path<String>) -> ApiResult<Json<Value>> {
    Err(ApiError::coded(StatusCode::NOT_FOUND, 10000, "Unknown Company"))
}

async fn get_verification(AxState(state): AxState<State>, Auth(me): Auth, Path(team_id): Path<String>) -> ApiResult<Response> {
    access(&state, &team_id, &me, Role::Owner).await?;
    Ok(no_content())
}

async fn create_verification(AxState(state): AxState<State>, Auth(me): Auth, Path(team_id): Path<String>) -> ApiResult<Json<Value>> {
    access(&state, &team_id, &me, Role::Owner).await?;
    Err(ApiError::coded(StatusCode::BAD_REQUEST, 50001, "Identity verification is not available on this server"))
}
