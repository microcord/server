//! Invites for some users only ("target users"), and roles an invite gives when
//! someone joins with it, from Discord's API docs. A targeted invite is shown to
//! and accepted by its target users only (and by whoever manages it). Lists are
//! processed at once, so the job status is always finished.

use axum::extract::{Multipart, Path, State as AxState};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::{no_content, parse_id, Auth};
use crate::error::{ApiError, ApiResult};
use crate::models::InviteRow;
use crate::permissions as perm;
use crate::state::State;

pub const MAX_TARGETS: usize = 1000;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/invites/{code}/target-users", get(list).put(replace))
        .route("/invites/{code}/target-users/job-status", get(job_status))
        .route("/invites/{code}/target-users/bulk-add", post(bulk_add))
        .route("/invites/{code}/target-users/bulk-delete", post(bulk_delete))
        .route("/invites/{code}/target-users/{user_id}", put(add_one).delete(remove_one))
}

/// (targeted, role ids, when the target list last changed)
pub async fn extras(state: &State, code: &str) -> ApiResult<(bool, Vec<i64>, Option<chrono::DateTime<chrono::Utc>>)> {
    let r: Option<(bool, Vec<i64>, Option<chrono::DateTime<chrono::Utc>>)> =
        sqlx::query_as("SELECT targeted, role_ids, targets_updated_at FROM invites WHERE code = $1").bind(code).fetch_optional(&state.db).await?;
    Ok(r.unwrap_or((false, vec![], None)))
}

/// Whether the user may see and accept the invite: anyone for an ordinary invite,
/// otherwise its target users, its inviter and those who manage the guild.
pub async fn allows(state: &State, inv: &InviteRow, uid: Option<i64>) -> ApiResult<bool> {
    let (targeted, _, _) = extras(state, &inv.code).await?;
    if !targeted {
        return Ok(true);
    }
    let Some(uid) = uid else { return Ok(false) };
    if inv.inviter_id == Some(uid) {
        return Ok(true);
    }
    let listed: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM invite_target_users WHERE code = $1 AND user_id = $2)")
        .bind(&inv.code)
        .bind(uid)
        .fetch_one(&state.db)
        .await?;
    if listed {
        return Ok(true);
    }
    Ok(match inv.guild_id {
        Some(gid) => crate::db::perm_context(&state.db, gid, uid).await?.is_some_and(|c| c.has(perm::MANAGE_GUILD)),
        None => false,
    })
}

/// Replaces (or adds to) the target list and marks the invite as targeted.
pub async fn set_targets(state: &State, code: &str, ids: &[i64], replace: bool) -> ApiResult<()> {
    let mut tx = state.db.begin().await?;
    if replace {
        sqlx::query("DELETE FROM invite_target_users WHERE code = $1").bind(code).execute(&mut *tx).await?;
    }
    sqlx::query("INSERT INTO invite_target_users (code, user_id) SELECT $1, unnest($2::bigint[]) ON CONFLICT DO NOTHING")
        .bind(code)
        .bind(ids)
        .execute(&mut *tx)
        .await?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM invite_target_users WHERE code = $1").bind(code).fetch_one(&mut *tx).await?;
    if count as usize > MAX_TARGETS {
        return Err(ApiError::field("user_ids", "BASE_TYPE_MAX_LENGTH", format!("An invite can have at most {MAX_TARGETS} target users.")));
    }
    sqlx::query("UPDATE invites SET targeted = TRUE, targets_updated_at = now() WHERE code = $1").bind(code).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

/// Validates the target ids sent when creating an invite.
pub fn parse_targets(field: &str, ids: &[String]) -> ApiResult<Vec<i64>> {
    if ids.len() > MAX_TARGETS {
        return Err(ApiError::field(field, "BASE_TYPE_MAX_LENGTH", format!("Must be {MAX_TARGETS} or fewer in length.")));
    }
    let mut out = Vec::with_capacity(ids.len());
    for (i, s) in ids.iter().enumerate() {
        out.push(s.parse::<i64>().ok().filter(|v| *v > 0).ok_or_else(|| ApiError::field(&format!("{field}.{i}"), "NUMBER_TYPE_COERCE", format!("Value \"{s}\" is not snowflake.")))?);
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// The invite, when `me` is its inviter or has `extra` (or MANAGE_GUILD) in its guild.
async fn managed(state: &State, code: &str, me: i64, extra: u64) -> ApiResult<InviteRow> {
    let inv = crate::db::invite(&state.db, code).await?.filter(|i| !i.expired()).ok_or_else(ApiError::unknown_invite)?;
    let Some(gid) = inv.guild_id else { return Err(ApiError::unknown_invite()) };
    let ctx = crate::db::perm_context(&state.db, gid, me).await?.ok_or_else(ApiError::unknown_invite)?;
    if inv.inviter_id != Some(me) && !ctx.has(perm::MANAGE_GUILD) && (extra == 0 || !ctx.has(extra)) {
        return Err(ApiError::missing_permissions());
    }
    Ok(inv)
}

async fn targets(state: &State, code: &str) -> ApiResult<Vec<i64>> {
    Ok(sqlx::query_scalar("SELECT user_id FROM invite_target_users WHERE code = $1 ORDER BY user_id").bind(code).fetch_all(&state.db).await?)
}

/// A CSV with a `user_id` header and one id per line.
async fn list(AxState(state): AxState<State>, Auth(me): Auth, Path(code): Path<String>) -> ApiResult<Response> {
    let inv = managed(&state, &code, me.id, perm::VIEW_AUDIT_LOG).await?;
    let mut csv = String::from("user_id\n");
    for id in targets(&state, &inv.code).await? {
        csv.push_str(&id.to_string());
        csv.push('\n');
    }
    Ok(([(header::CONTENT_TYPE, "text/csv; charset=utf-8")], csv).into_response())
}

/// Bad lines reported at most, so a large bad file doesn't make a huge answer.
const MAX_CSV_ERRORS: usize = 50;

/// Reads a CSV of user ids: an optional `user_id` header, one id per line. Every bad
/// line is reported the way Discord does.
pub fn parse_csv(text: &str) -> Result<Vec<i64>, Vec<String>> {
    let (mut ids, mut errs) = (vec![], vec![]);
    for (i, line) in text.lines().enumerate() {
        let cell = line.split(',').next().unwrap_or("").trim().trim_matches('"');
        if cell.is_empty() || (i == 0 && cell.eq_ignore_ascii_case("user_id")) {
            continue;
        }
        if errs.len() >= MAX_CSV_ERRORS {
            break;
        }
        if !cell.bytes().all(|b| b.is_ascii_digit()) {
            errs.push(format!("Line {}: invalid user ID format", i + 1));
        } else {
            match cell.parse::<i64>() {
                Ok(v) if v > 0 && cell.len() >= 15 => ids.push(v),
                _ => errs.push(format!("Line {}: invalid user ID - must be a valid Discord snowflake", i + 1)),
            }
        }
    }
    if !errs.is_empty() {
        return Err(errs);
    }
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

/// The 400 Discord sends for bad lines in a target users file.
pub fn csv_error(errs: Vec<String>) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({"target_users_file": errs}))).into_response()
}

/// Reads `target_users_file` out of a multipart body: its ids, or the bad lines.
pub async fn csv_from_multipart(mp: &mut Multipart) -> ApiResult<Option<Result<Vec<i64>, Vec<String>>>> {
    let bad = |e: axum::extract::multipart::MultipartError| ApiError::coded(StatusCode::BAD_REQUEST, 50109, format!("Invalid form body ({e})"));
    let mut out = None;
    while let Some(mut f) = mp.next_field().await.map_err(bad)? {
        if f.name() != Some("target_users_file") {
            continue;
        }
        let mut data = Vec::new();
        while let Some(c) = f.chunk().await.map_err(bad)? {
            data.extend_from_slice(&c);
            if data.len() > 64 * 1024 {
                return Err(ApiError::field("target_users_file", "BINARY_TYPE_MAX_SIZE", "File cannot be larger than 64 kb."));
            }
        }
        out = Some(parse_csv(&String::from_utf8_lossy(&data)));
    }
    Ok(out)
}

async fn replace(AxState(state): AxState<State>, Auth(me): Auth, Path(code): Path<String>, mut mp: Multipart) -> ApiResult<Response> {
    let inv = managed(&state, &code, me.id, 0).await?;
    let ids = match csv_from_multipart(&mut mp).await?.ok_or_else(|| ApiError::field("target_users_file", "BASE_TYPE_REQUIRED", "This field is required"))? {
        Ok(ids) => ids,
        Err(errs) => return Ok(csv_error(errs)),
    };
    if ids.len() > MAX_TARGETS {
        return Ok(csv_error(vec![format!("A file can list at most {MAX_TARGETS} users")]));
    }
    set_targets(&state, &inv.code, &ids, true).await?;
    Ok(no_content())
}

#[derive(Deserialize)]
struct UserIds {
    user_ids: Vec<String>,
}

async fn bulk_add(AxState(state): AxState<State>, Auth(me): Auth, Path(code): Path<String>, Json(b): Json<UserIds>) -> ApiResult<Response> {
    let inv = managed(&state, &code, me.id, 0).await?;
    let ids = parse_targets("user_ids", &b.user_ids)?;
    set_targets(&state, &inv.code, &ids, false).await?;
    Ok(no_content())
}

async fn bulk_delete(AxState(state): AxState<State>, Auth(me): Auth, Path(code): Path<String>, Json(b): Json<UserIds>) -> ApiResult<Response> {
    let inv = managed(&state, &code, me.id, 0).await?;
    let ids = parse_targets("user_ids", &b.user_ids)?;
    sqlx::query("DELETE FROM invite_target_users WHERE code = $1 AND user_id = ANY($2)").bind(&inv.code).bind(&ids).execute(&state.db).await?;
    sqlx::query("UPDATE invites SET targets_updated_at = now() WHERE code = $1").bind(&inv.code).execute(&state.db).await?;
    Ok(no_content())
}

async fn add_one(AxState(state): AxState<State>, Auth(me): Auth, Path((code, user_id)): Path<(String, String)>) -> ApiResult<Response> {
    let inv = managed(&state, &code, me.id, 0).await?;
    let uid = parse_id("user_id", &user_id)?;
    set_targets(&state, &inv.code, &[uid], false).await?;
    Ok(no_content())
}

async fn remove_one(AxState(state): AxState<State>, Auth(me): Auth, Path((code, user_id)): Path<(String, String)>) -> ApiResult<Response> {
    let inv = managed(&state, &code, me.id, 0).await?;
    let uid = parse_id("user_id", &user_id)?;
    sqlx::query("DELETE FROM invite_target_users WHERE code = $1 AND user_id = $2").bind(&inv.code).bind(uid).execute(&state.db).await?;
    sqlx::query("UPDATE invites SET targets_updated_at = now() WHERE code = $1").bind(&inv.code).execute(&state.db).await?;
    Ok(no_content())
}

async fn job_status(AxState(state): AxState<State>, Auth(me): Auth, Path(code): Path<String>) -> ApiResult<Json<Value>> {
    let inv = managed(&state, &code, me.id, perm::VIEW_AUDIT_LOG).await?;
    let (targeted, _, at) = extras(&state, &inv.code).await?;
    if !targeted {
        return Ok(Json(json!({"status": 0, "total_users": 0, "processed_users": 0, "created_at": null, "completed_at": null, "error_message": null})));
    }
    let n = targets(&state, &inv.code).await?.len();
    let at = at.map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Micros, false));
    Ok(Json(json!({"status": 2, "total_users": n, "processed_users": n, "created_at": at, "completed_at": at, "error_message": null})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_lines() {
        assert_eq!(parse_csv("user_id\n123456789012345678\n123456789012345678\n\n223456789012345678\n"), Ok(vec![123456789012345678, 223456789012345678]));
        assert_eq!(parse_csv("1234567890123456789\nabc\n12\n"), Err(vec!["Line 2: invalid user ID format".into(), "Line 3: invalid user ID - must be a valid Discord snowflake".into()]));
    }
}
