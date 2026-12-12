//! Friend invites (invite type 2): links that make whoever opens them a friend
//! of the inviter, plus the friend-members lookup on guild invites.

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};

use super::Auth;
use crate::error::{ApiError, ApiResult};
use crate::models::ts;
use crate::state::State;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/users/@me/invites", get(list).post(create).delete(revoke_all))
        .route("/invites/{code}/friend-members", get(friend_members))
}

#[derive(sqlx::FromRow, Clone)]
pub struct FriendInvite {
    pub code: String,
    pub inviter_id: i64,
    pub max_age: i32,
    pub max_uses: i32,
    pub uses: i32,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
}

const COLS: &str = "code, inviter_id, max_age, max_uses, uses, created_at, expires_at";

impl FriendInvite {
    fn expired(&self) -> bool {
        self.expires_at.is_some_and(|e| e < Utc::now()) || (self.max_uses > 0 && self.uses >= self.max_uses)
    }
}

/// A live (unexpired, not used up) friend invite by code.
pub async fn find(state: &State, code: &str) -> ApiResult<Option<FriendInvite>> {
    let row: Option<FriendInvite> = sqlx::query_as(&format!("SELECT {COLS} FROM friend_invites WHERE code = $1"))
        .bind(code)
        .fetch_optional(&state.db)
        .await?;
    Ok(row.filter(|r| !r.expired()))
}

pub async fn json(state: &State, inv: &FriendInvite, meta: bool) -> ApiResult<Value> {
    let mut v = json!({
        "type": 2,
        "code": inv.code,
        "expires_at": inv.expires_at.as_ref().map(ts),
        "channel": null,
        "flags": 0,
    });
    if let Some(u) = crate::db::user(&state.db, inv.inviter_id).await? {
        v["inviter"] = u.public_json();
    }
    if meta {
        v["uses"] = json!(inv.uses);
        v["max_uses"] = json!(inv.max_uses);
        v["max_age"] = json!(inv.max_age);
        v["temporary"] = json!(false);
        v["created_at"] = json!(ts(&inv.created_at));
    }
    Ok(v)
}

/// Accepting a friend invite befriends the inviter and uses the invite up by one.
pub async fn accept(state: &State, me: i64, inv: &FriendInvite) -> ApiResult<Value> {
    if me == inv.inviter_id {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 80003, "Cannot send friend request to self"));
    }
    super::misc::make_friends(state, me, inv.inviter_id).await?;
    sqlx::query("UPDATE friend_invites SET uses = uses + 1 WHERE code = $1").bind(&inv.code).execute(&state.db).await?;
    let mut v = json(state, inv, false).await?;
    v["new_member"] = json!(false);
    Ok(v)
}

/// Deletes one friend invite; only its inviter may.
pub async fn delete(state: &State, me: i64, inv: &FriendInvite) -> ApiResult<Value> {
    if inv.inviter_id != me {
        return Err(ApiError::missing_permissions());
    }
    let v = json(state, inv, true).await?;
    sqlx::query("DELETE FROM friend_invites WHERE code = $1").bind(&inv.code).execute(&state.db).await?;
    Ok(v)
}

async fn mine(state: &State, me: i64) -> ApiResult<Vec<FriendInvite>> {
    let rows: Vec<FriendInvite> = sqlx::query_as(&format!("SELECT {COLS} FROM friend_invites WHERE inviter_id = $1 ORDER BY created_at"))
        .bind(me)
        .fetch_all(&state.db)
        .await?;
    Ok(rows.into_iter().filter(|r| !r.expired()).collect())
}

async fn list(AxState(state): AxState<State>, Auth(me): Auth) -> ApiResult<Json<Value>> {
    let mut out = Vec::new();
    for inv in mine(&state, me.id).await? {
        out.push(json(&state, &inv, true).await?);
    }
    Ok(Json(Value::Array(out)))
}

#[derive(Deserialize, Default)]
struct Create {
    code: Option<String>,
}

fn new_code() -> String {
    use rand::Rng;
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rng = rand::thread_rng();
    (0..10).map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char).collect()
}

async fn create(AxState(state): AxState<State>, Auth(me): Auth, body: Option<Json<Create>>) -> ApiResult<Json<Value>> {
    if me.bot {
        return Err(ApiError::coded(StatusCode::FORBIDDEN, 20001, "Bots cannot use this endpoint"));
    }
    let code = match body.and_then(|b| b.0.code) {
        Some(c) => {
            let c = c.trim().to_string();
            if c.len() < 2 || c.len() > 32 || !c.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-') {
                return Err(ApiError::field("code", "INVALID_INVITE_CODE", "Invalid invite code."));
            }
            c
        }
        None => new_code(),
    };
    let taken: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM invites WHERE code = $1) OR EXISTS (SELECT 1 FROM friend_invites WHERE code = $1)")
        .bind(&code)
        .fetch_one(&state.db)
        .await?;
    if taken {
        return Err(ApiError::field("code", "INVALID_INVITE_CODE", "Invite code is already taken."));
    }
    let row: FriendInvite = sqlx::query_as(&format!(
        "INSERT INTO friend_invites (code, inviter_id, expires_at) VALUES ($1, $2, now() + interval '7 days') RETURNING {COLS}"
    ))
    .bind(&code)
    .bind(me.id)
    .fetch_one(&state.db)
    .await?;
    Ok(Json(json(&state, &row, true).await?))
}

async fn revoke_all(AxState(state): AxState<State>, Auth(me): Auth) -> ApiResult<Json<Value>> {
    let rows = mine(&state, me.id).await?;
    let mut out = Vec::new();
    for inv in &rows {
        out.push(json(&state, inv, true).await?);
    }
    sqlx::query("DELETE FROM friend_invites WHERE inviter_id = $1").bind(me.id).execute(&state.db).await?;
    Ok(Json(Value::Array(out)))
}

/// IDs of the caller's friends who are members of the invite's guild.
async fn friend_members(AxState(state): AxState<State>, Auth(me): Auth, Path(code): Path<String>) -> ApiResult<Json<Value>> {
    if find(&state, &code).await?.is_some() {
        return Ok(Json(json!({"friend_member_ids": []})));
    }
    let inv = crate::db::invite(&state.db, &code).await?.filter(|i| !i.expired()).ok_or_else(ApiError::unknown_invite)?;
    let Some(gid) = inv.guild_id else { return Ok(Json(json!({"friend_member_ids": []}))) };
    let ids: Vec<i64> = sqlx::query_scalar(
        "SELECT r.target_id FROM relationships r JOIN members m ON m.user_id = r.target_id AND m.guild_id = $2 \
         WHERE r.user_id = $1 AND r.type = 1 ORDER BY r.target_id LIMIT 200",
    )
    .bind(me.id)
    .bind(gid)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(json!({"friend_member_ids": ids.iter().map(|i| i.to_string()).collect::<Vec<_>>()})))
}
