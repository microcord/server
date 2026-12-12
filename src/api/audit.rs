//! Guild audit log: entries are written by the handlers that change things and
//! read back with GET /guilds/{id}/audit-logs. Old entries are pruned by the
//! housekeeping loop (`limits.audit_log_retention_days`).

use axum::extract::{FromRequestParts, Path, Query, State as AxState};
use axum::http::request::Parts;
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::{parse_id, Auth};
use crate::error::{ApiError, ApiResult};
use crate::permissions as perm;
use crate::state::State;

/// The `X-Audit-Log-Reason` header (URL-encoded, at most 512 characters).
pub struct AuditReason(pub Option<String>);

impl<S: Send + Sync> FromRequestParts<S> for AuditReason {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let raw = parts.headers.get("x-audit-log-reason").and_then(|v| v.to_str().ok());
        Ok(AuditReason(raw.map(|r| percent_decode(r).chars().take(512).collect()).filter(|r: &String| !r.trim().is_empty())))
    }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() + 1 && s.is_char_boundary(i + 3) {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[derive(sqlx::FromRow)]
struct Entry {
    id: i64,
    user_id: Option<i64>,
    action_type: i16,
    target_id: Option<i64>,
    reason: Option<String>,
    changes: sqlx::types::Json<Value>,
    options: Option<sqlx::types::Json<Value>>,
}

impl Entry {
    fn json(&self) -> Value {
        let mut v = json!({
            "id": self.id.to_string(),
            "user_id": self.user_id.map(|u| u.to_string()),
            "target_id": self.target_id.map(|t| t.to_string()),
            "action_type": self.action_type,
        });
        if self.changes.0.as_array().is_some_and(|c| !c.is_empty()) {
            v["changes"] = self.changes.0.clone();
        }
        if let Some(o) = &self.options {
            v["options"] = o.0.clone();
        }
        if let Some(r) = &self.reason {
            v["reason"] = json!(r);
        }
        v
    }
}

/// Records an audit log entry and sends GUILD_AUDIT_LOG_ENTRY_CREATE to members
/// who may view the log. Never fails the calling request.
pub async fn log(state: &State, guild_id: i64, user_id: i64, action: i16, target: Option<i64>, reason: Option<&str>, changes: Value) {
    log_with(state, guild_id, user_id, action, target, reason, changes, None).await
}

#[allow(clippy::too_many_arguments)]
pub async fn log_with(state: &State, guild_id: i64, user_id: i64, action: i16, target: Option<i64>, reason: Option<&str>, changes: Value, options: Option<Value>) {
    let id = state.next_id();
    let res = sqlx::query(
        "INSERT INTO audit_log_entries (id, guild_id, user_id, action_type, target_id, reason, changes, options) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(id)
    .bind(guild_id)
    .bind(user_id)
    .bind(action)
    .bind(target)
    .bind(reason)
    .bind(sqlx::types::Json(&changes))
    .bind(options.as_ref().map(sqlx::types::Json))
    .execute(&state.db)
    .await;
    if let Err(e) = res {
        tracing::warn!("audit log write failed: {e}");
        return;
    }
    let entry = Entry { id, user_id: Some(user_id), action_type: action, target_id: target, reason: reason.map(str::to_string), changes: sqlx::types::Json(changes), options: options.map(sqlx::types::Json) };
    if let Ok(viewers) = viewers(state, guild_id).await {
        let mut ev = entry.json();
        ev["guild_id"] = json!(guild_id.to_string());
        state.dispatch(crate::bus::Target::Users(viewers), "GUILD_AUDIT_LOG_ENTRY_CREATE", ev);
    }
}

/// Members who hold VIEW_AUDIT_LOG (or ADMINISTRATOR) through a role, plus the owner.
async fn viewers(state: &State, guild_id: i64) -> sqlx::Result<Vec<i64>> {
    let bits = (perm::VIEW_AUDIT_LOG | perm::ADMINISTRATOR) as i64;
    sqlx::query_scalar(
        "SELECT m.user_id FROM members m WHERE m.guild_id = $1 AND (
            m.user_id = (SELECT owner_id FROM guilds WHERE id = $1)
            OR EXISTS (SELECT 1 FROM roles r WHERE r.guild_id = $1 AND (r.permissions & $2) <> 0 AND (r.id = $1 OR r.id = ANY(m.roles)))
         )",
    )
    .bind(guild_id)
    .bind(bits)
    .fetch_all(&state.db)
    .await
}

pub fn routes() -> Router<State> {
    Router::new().route("/guilds/{guild_id}/audit-logs", get(list))
}

#[derive(Deserialize, Default)]
struct ListQuery {
    user_id: Option<String>,
    action_type: Option<i16>,
    before: Option<String>,
    after: Option<String>,
    limit: Option<i64>,
}

async fn list(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, Query(q): Query<ListQuery>) -> ApiResult<Json<Value>> {
    let (g, ctx) = super::guilds::guild_access(&state, &guild_id, me.id).await?;
    if !ctx.has(perm::VIEW_AUDIT_LOG) {
        return Err(ApiError::missing_permissions());
    }
    let limit = q.limit.unwrap_or(50).clamp(1, 100);
    let user = q.user_id.as_deref().map(|u| parse_id("user_id", u)).transpose()?;
    let before = q.before.as_deref().map(|b| parse_id("before", b)).transpose()?;
    let after = q.after.as_deref().map(|a| parse_id("after", a)).transpose()?;
    // With only `after`, Discord pages forward (oldest first).
    let forward = after.is_some() && before.is_none();
    let rows: Vec<Entry> = sqlx::query_as(&format!(
        "SELECT id, user_id, action_type, target_id, reason, changes, options FROM audit_log_entries
         WHERE guild_id = $1 AND ($2::bigint IS NULL OR user_id = $2) AND ($3::smallint IS NULL OR action_type = $3)
           AND ($4::bigint IS NULL OR id < $4) AND ($5::bigint IS NULL OR id > $5)
         ORDER BY id {} LIMIT $6",
        if forward { "ASC" } else { "DESC" }
    ))
    .bind(g.id)
    .bind(user)
    .bind(q.action_type)
    .bind(before)
    .bind(after)
    .bind(limit)
    .fetch_all(&state.db)
    .await?;
    let mut user_ids: Vec<i64> = rows.iter().filter_map(|r| r.user_id).collect();
    user_ids.extend(rows.iter().filter(|r| matches!(r.action_type, 20 | 22 | 23 | 24 | 25)).filter_map(|r| r.target_id));
    user_ids.sort_unstable();
    user_ids.dedup();
    let users = crate::db::users(&state.db, &user_ids).await?;
    let hooks: Vec<(i64, i64, i64, String, Option<String>)> = sqlx::query_as("SELECT id, guild_id, channel_id, name, avatar FROM webhooks WHERE guild_id = $1").bind(g.id).fetch_all(&state.db).await?;
    Ok(Json(json!({
        "audit_log_entries": rows.iter().map(|r| r.json()).collect::<Vec<_>>(),
        "users": users.values().map(|u| u.public_json()).collect::<Vec<_>>(),
        "webhooks": hooks.iter().map(|(id, gid, cid, name, avatar)| json!({"id": id.to_string(), "type": 1, "guild_id": gid.to_string(), "channel_id": cid.to_string(), "name": name, "avatar": avatar, "application_id": null})).collect::<Vec<_>>(),
        "integrations": [],
        "threads": [],
        "application_commands": [],
        "auto_moderation_rules": [],
        "guild_scheduled_events": [],
    })))
}

/// Deletes entries older than the retention window.
pub async fn prune(db: &sqlx::PgPool, retention_days: i64) -> sqlx::Result<u64> {
    let cutoff = chrono::Utc::now() - chrono::Duration::days(retention_days);
    let cutoff_id = crate::snowflake::from_timestamp_ms(cutoff.timestamp_millis().max(0) as u64);
    Ok(sqlx::query("DELETE FROM audit_log_entries WHERE id < $1").bind(cutoff_id).execute(db).await?.rows_affected())
}

#[cfg(test)]
mod tests {
    #[test]
    fn decodes_reason() {
        assert_eq!(super::percent_decode("spam%20and%20%C3%BCber"), "spam and über");
        assert_eq!(super::percent_decode("100%"), "100%");
    }
}
