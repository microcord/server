//! Invite lookup, joining and deletion.

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::audit::AuditReason;
use super::Auth;
use crate::error::{ApiError, ApiResult};
use crate::models::*;
use crate::permissions as perm;
use crate::state::State;

pub fn routes() -> Router<State> {
    Router::new().route("/invites/{code}", get(get_invite).post(accept_invite).delete(delete_invite))
}

/// Invite object. `meta` adds uses/max_uses/created_at, `counts` adds approximate counts.
pub async fn invite_json(state: &State, inv: &InviteRow, meta: bool, counts: bool) -> ApiResult<Value> {
    let ch = crate::db::channel(&state.db, inv.channel_id).await?;
    let mut v = json!({
        "type": 0,
        "code": inv.code,
        "expires_at": opt_ts(&inv.expires_at),
        "channel": ch.as_ref().map(|c| json!({"id": c.id.to_string(), "type": c.kind, "name": c.name})),
    });
    if let Some(gid) = inv.guild_id {
        if let Some(g) = crate::db::guild(&state.db, gid).await? {
            let props = g.properties_json(&state.cfg.features.guild_features);
            v["guild_id"] = json!(gid.to_string());
            v["guild"] = json!({
                "id": gid.to_string(),
                "name": props["name"],
                "icon": props["icon"],
                "splash": props["splash"],
                "banner": props["banner"],
                "description": props["description"],
                "features": props["features"],
                "verification_level": props["verification_level"],
                "vanity_url_code": props["vanity_url_code"],
                "nsfw_level": props["nsfw_level"],
                "nsfw": props["nsfw"],
                "premium_subscription_count": props["premium_subscription_count"],
            });
            if counts {
                v["approximate_member_count"] = json!(crate::db::member_count(&state.db, gid).await?);
                v["approximate_presence_count"] = json!(0);
            }
        }
    }
    if let Some(uid) = inv.inviter_id {
        if let Some(u) = crate::db::user(&state.db, uid).await? {
            v["inviter"] = u.public_json();
        }
    }
    let (_, role_ids, _) = super::invite_targets::extras(state, &inv.code).await?;
    if let (false, Some(gid)) = (role_ids.is_empty(), inv.guild_id) {
        let roles = crate::db::roles(&state.db, gid).await?;
        v["roles"] = Value::Array(
            roles
                .iter()
                .filter(|r| role_ids.contains(&r.id))
                .map(|r| json!({"id": r.id.to_string(), "name": r.name, "position": r.position, "color": r.color, "icon": r.icon, "unicode_emoji": r.unicode_emoji}))
                .collect(),
        );
    }
    if meta {
        v["uses"] = json!(inv.uses);
        v["max_uses"] = json!(inv.max_uses);
        v["max_age"] = json!(inv.max_age);
        v["temporary"] = json!(inv.temporary);
        v["created_at"] = json!(ts(&inv.created_at));
    }
    Ok(v)
}

async fn valid_invite(state: &State, code: &str) -> ApiResult<InviteRow> {
    let inv = crate::db::invite(&state.db, code).await?.ok_or_else(ApiError::unknown_invite)?;
    if inv.expired() {
        return Err(ApiError::unknown_invite());
    }
    Ok(inv)
}

#[derive(Deserialize)]
struct InviteQuery {
    with_counts: Option<String>,
}

async fn get_invite(AxState(state): AxState<State>, auth: Option<Auth>, Path(code): Path<String>, Query(q): Query<InviteQuery>) -> ApiResult<Json<Value>> {
    if let Some(fi) = super::friend_invites::find(&state, &code).await? {
        return Ok(Json(super::friend_invites::json(&state, &fi, false).await?));
    }
    let inv = valid_invite(&state, &code).await?;
    // A targeted invite doesn't exist for anyone it isn't meant for.
    if !super::invite_targets::allows(&state, &inv, auth.map(|a| a.0.id)).await? {
        return Err(ApiError::unknown_invite());
    }
    let counts = q.with_counts.as_deref().and_then(crate::qbool::parse) != Some(false);
    Ok(Json(invite_json(&state, &inv, false, counts).await?))
}

/// Adds the user to the invite's guild. Returns whether they were newly added.
pub async fn join_with_invite(state: &State, user_id: i64, inv: &InviteRow) -> ApiResult<bool> {
    let Some(gid) = inv.guild_id else { return Ok(false) };
    if crate::db::is_banned(&state.db, gid, user_id).await? {
        return Err(ApiError::coded(StatusCode::FORBIDDEN, 40007, "The user is banned from this guild."));
    }
    if crate::db::member(&state.db, gid, user_id).await?.is_some() {
        return Ok(false);
    }
    if !super::invite_targets::allows(state, inv, Some(user_id)).await? {
        return Err(ApiError::unknown_invite());
    }
    // Paused invites (feature or AutoMod incident action) only let existing members through.
    if let Some(g) = crate::db::guild(&state.db, gid).await? {
        if super::automod::invites_paused(&g) {
            return Err(ApiError::unknown_invite());
        }
    }
    if crate::db::guild_count_for_user(&state.db, user_id).await? >= state.cfg.limits.guilds_per_user {
        return Err(ApiError::max_guilds(state.cfg.limits.guilds_per_user));
    }
    let user = crate::db::user(&state.db, user_id).await?.ok_or_else(ApiError::unknown_user)?;
    let added = super::guilds::add_member(state, gid, &user).await?;
    if added {
        sqlx::query("UPDATE invites SET uses = uses + 1 WHERE code = $1").bind(&inv.code).execute(&state.db).await?;
        // Single-use invites disappear once used up.
        if inv.max_uses > 0 && inv.uses + 1 >= inv.max_uses {
            sqlx::query("DELETE FROM invites WHERE code = $1").bind(&inv.code).execute(&state.db).await?;
            state.dispatch(
                crate::bus::Target::Guild { guild_id: gid, channel_id: Some(inv.channel_id) },
                "INVITE_DELETE",
                json!({"code": inv.code, "guild_id": gid.to_string(), "channel_id": inv.channel_id.to_string()}),
            );
        }
        post_join_message(state, gid, user_id).await?;
        // Roles the invite gives, if they still exist, still aren't managed, and the
        // invite's creator could still give them today (still a member with MANAGE_ROLES,
        // the role still below their highest and granting nothing they lack).
        let (_, mut role_ids, _) = super::invite_targets::extras(state, &inv.code).await?;
        if !role_ids.is_empty() {
            let creator = match inv.inviter_id {
                Some(uid) => crate::db::perm_context(&state.db, gid, uid).await?,
                None => None,
            };
            match creator {
                Some(ctx) if ctx.has(crate::permissions::MANAGE_ROLES) => {
                    let roles = crate::db::roles(&state.db, gid).await?;
                    let (top, base) = (ctx.top_position(&roles), ctx.base());
                    role_ids.retain(|id| roles.iter().any(|r| r.id == *id && r.position < top && (r.permissions as u64) & !base == 0));
                }
                _ => role_ids.clear(),
            }
        }
        if !role_ids.is_empty() {
            let r = sqlx::query(
                "UPDATE members SET roles = ARRAY(SELECT DISTINCT x FROM unnest(roles || ARRAY(SELECT id FROM roles WHERE guild_id = $1 AND id = ANY($3) AND id <> $1 AND NOT managed)) x)
                 WHERE guild_id = $1 AND user_id = $2",
            )
            .bind(gid)
            .bind(user_id)
            .bind(&role_ids)
            .execute(&state.db)
            .await?;
            if r.rows_affected() > 0 {
                super::members::member_update_dispatch(state, gid, user_id).await?;
            }
        }
    }
    Ok(added)
}

/// Posts the "user joined" system message in the guild's system channel, if that is on.
pub async fn post_join_message(state: &State, gid: i64, user_id: i64) -> ApiResult<()> {
    if let Some(g) = crate::db::guild(&state.db, gid).await? {
        if let Some(sys) = g.system_channel_id.filter(|_| g.system_channel_flags & 1 == 0) {
            let row = state
                .messages
                .insert(crate::store::NewMessage {
                    id: state.next_id(),
                    channel_id: sys,
                    guild_id: Some(gid),
                    author_id: user_id,
                    content: String::new(),
                    tts: false,
                    mention_everyone: false,
                    mentions: vec![],
                    mention_roles: vec![],
                    kind: 7,
                    flags: 0,
                    nonce: None,
                    embeds: json!([]),
                    attachments: serde_json::json!([]),
                    sticker_items: serde_json::json!([]),
                    webhook_id: None,
                    author_override: None,
                    extra: None,
                    message_reference: None,
                })
                .await;
            if let Ok(row) = row {
                let mut v = crate::views::messages_json(state, std::slice::from_ref(&row)).await?.remove(0);
                v["guild_id"] = json!(gid.to_string());
                let mut member = crate::db::member(&state.db, gid, user_id).await?.map(|m| m.json(None)).unwrap_or(Value::Null);
                if let Some(o) = member.as_object_mut() {
                    o.remove("user_id");
                }
                v["member"] = member;
                state.dispatch(crate::bus::Target::Guild { guild_id: gid, channel_id: Some(sys) }, "MESSAGE_CREATE", v);
            }
        }
    }
    Ok(())
}

async fn accept_invite(AxState(state): AxState<State>, Auth(me): Auth, Path(code): Path<String>) -> ApiResult<Json<Value>> {
    if let Some(fi) = super::friend_invites::find(&state, &code).await? {
        return Ok(Json(super::friend_invites::accept(&state, me.id, &fi).await?));
    }
    let inv = valid_invite(&state, &code).await?;
    let new_member = join_with_invite(&state, me.id, &inv).await?;
    let mut v = invite_json(&state, &inv, false, true).await?;
    v["new_member"] = json!(new_member);
    Ok(Json(v))
}

async fn delete_invite(AxState(state): AxState<State>, Auth(me): Auth,
    AuditReason(reason): AuditReason, Path(code): Path<String>) -> ApiResult<Json<Value>> {
    if let Some(fi) = super::friend_invites::find(&state, &code).await? {
        return Ok(Json(super::friend_invites::delete(&state, me.id, &fi).await?));
    }
    let inv = crate::db::invite(&state.db, &code).await?.ok_or_else(ApiError::unknown_invite)?;
    let Some(gid) = inv.guild_id else { return Err(ApiError::unknown_invite()) };
    let ctx = crate::db::perm_context(&state.db, gid, me.id).await?.ok_or_else(ApiError::unknown_invite)?;
    let ch = crate::db::channel(&state.db, inv.channel_id).await?;
    let can = ctx.has(perm::MANAGE_GUILD) || ch.as_ref().is_some_and(|c| ctx.channel(c) & perm::MANAGE_CHANNELS != 0);
    if !can {
        return Err(ApiError::missing_permissions());
    }
    let v = invite_json(&state, &inv, true, false).await?;
    sqlx::query("DELETE FROM invites WHERE code = $1").bind(&code).execute(&state.db).await?;
    state.dispatch(
        crate::bus::Target::Guild { guild_id: gid, channel_id: Some(inv.channel_id) },
        "INVITE_DELETE",
        json!({"code": inv.code, "guild_id": gid.to_string(), "channel_id": inv.channel_id.to_string()}),
    );
    super::audit::log(&state, gid, me.id, 42, None, reason.as_deref(), json!([{"key": "code", "old_value": inv.code}])).await;
    Ok(Json(v))
}
