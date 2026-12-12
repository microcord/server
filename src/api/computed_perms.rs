//! Computed permissions, as Discord's API docs describe them: a member's or a
//! role's permissions in a guild, or in one channel with its overwrites applied.

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::channels::channel_access;
use super::guilds::guild_access;
use super::{parse_id, Auth};
use crate::db::PermContext;
use crate::error::{ApiError, ApiResult};
use crate::models::{channel_type, ChannelRow};
use crate::permissions::{self as perm, Overwrite};
use crate::state::State;

/// Kept by voice-channel members who can't connect.
const SET_VOICE_CHANNEL_STATUS: u64 = 1 << 48;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/channels/{channel_id}/permissions/member/{user_id}", get(channel_member))
        .route("/channels/{channel_id}/permissions/role/{role_id}", get(channel_role))
        .route("/guilds/{guild_id}/permissions/member/{user_id}", get(guild_member))
        .route("/guilds/{guild_id}/permissions/role/{role_id}", get(guild_role))
}

#[derive(Deserialize)]
struct ImplicitQuery {
    implicit: Option<bool>,
}

fn answer(p: u64) -> Json<Value> {
    Json(json!({ "permissions": p.to_string() }))
}

/// Overwrites in the order Discord applies them: @everyone, the roles, then the member.
/// Implicit masking drops what the base action (seeing, sending, connecting) would need.
pub fn with_overwrites(base: u64, guild_id: i64, member: Option<i64>, roles: &[i64], overwrites: &[Overwrite], implicit: bool, voice: bool) -> u64 {
    if base & perm::ADMINISTRATOR != 0 || base == perm::ALL {
        return perm::ALL;
    }
    let mut p = base;
    if let Some(ow) = overwrites.iter().find(|o| o.id == guild_id && o.kind == 0) {
        p = (p & !ow.deny) | ow.allow;
    }
    let (mut allow, mut deny) = (0u64, 0u64);
    for ow in overwrites.iter().filter(|o| o.kind == 0 && o.id != guild_id && roles.contains(&o.id)) {
        allow |= ow.allow;
        deny |= ow.deny;
    }
    p = (p & !deny) | allow;
    if let Some(uid) = member {
        if let Some(ow) = overwrites.iter().find(|o| o.id == uid && o.kind == 1) {
            p = (p & !ow.deny) | ow.allow;
        }
    }
    if implicit {
        if p & perm::VIEW_CHANNEL == 0 {
            return 0;
        }
        if voice && p & perm::CONNECT == 0 {
            p &= perm::VIEW_CHANNEL | SET_VOICE_CHANNEL_STATUS;
        }
        if p & perm::SEND_MESSAGES == 0 {
            p &= !(perm::SEND_TTS_MESSAGES | perm::MENTION_EVERYONE | perm::EMBED_LINKS | perm::ATTACH_FILES);
        }
    }
    p
}

/// The channel whose overwrites count: a thread uses its parent's. Needs the caller
/// to see the channel, and to be able to connect to a voice or stage channel.
async fn target_channel(state: &State, cid: &str, me: i64) -> ApiResult<(ChannelRow, i64)> {
    let a = channel_access(state, cid, me).await?;
    let Some(gid) = a.ch.guild_id else {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"));
    };
    let mut need = perm::VIEW_CHANNEL;
    if channel_type::is_voice(a.ch.kind) {
        need |= perm::CONNECT;
    }
    if a.perms & need != need {
        return Err(ApiError::missing_permissions());
    }
    let ch = match (channel_type::is_thread(a.ch.kind), a.ch.parent_id) {
        (true, Some(p)) => crate::db::channel(&state.db, p).await?.ok_or_else(ApiError::unknown_channel)?,
        _ => a.ch,
    };
    Ok((ch, gid))
}

/// The guild's @everyone and the given role, as a member holding only that role.
async fn role_context(state: &State, gid: i64, rid: &str) -> ApiResult<PermContext> {
    let rid = parse_id("role_id", rid)?;
    let owner_id: i64 = sqlx::query_scalar("SELECT owner_id FROM guilds WHERE id = $1").bind(gid).fetch_optional(&state.db).await?.ok_or_else(ApiError::unknown_guild)?;
    let roles: Vec<(i64, i64)> = sqlx::query_as("SELECT id, permissions FROM roles WHERE guild_id = $1").bind(gid).fetch_all(&state.db).await?;
    if !roles.iter().any(|r| r.0 == rid) {
        return Err(ApiError::unknown_role());
    }
    Ok(PermContext {
        guild_id: gid,
        owner_id,
        user_id: -1,
        roles: roles.into_iter().map(|(id, p)| perm::RolePerm { id, permissions: p as u64 }).collect(),
        member_roles: if rid == gid { vec![] } else { vec![rid] },
        pending: false,
        silenced: false,
    })
}

async fn member_context(state: &State, gid: i64, uid: &str) -> ApiResult<PermContext> {
    let uid = parse_id("user_id", uid)?;
    crate::db::perm_context(&state.db, gid, uid).await?.ok_or_else(ApiError::unknown_member)
}

async fn channel_member(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((cid, uid)): Path<(String, String)>,
    Query(q): Query<ImplicitQuery>,
) -> ApiResult<Json<Value>> {
    let (ch, gid) = target_channel(&state, &cid, me.id).await?;
    let ctx = member_context(&state, gid, &uid).await?;
    let bot = crate::db::user(&state.db, ctx.user_id).await?.is_some_and(|u| u.bot);
    let implicit = q.implicit.unwrap_or(true) && !bot;
    Ok(answer(with_overwrites(ctx.base(), gid, Some(ctx.user_id), &ctx.member_roles, ch.overwrites(), implicit, channel_type::is_voice(ch.kind))))
}

async fn channel_role(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((cid, rid)): Path<(String, String)>,
    Query(q): Query<ImplicitQuery>,
) -> ApiResult<Json<Value>> {
    let (ch, gid) = target_channel(&state, &cid, me.id).await?;
    let ctx = role_context(&state, gid, &rid).await?;
    Ok(answer(with_overwrites(ctx.base(), gid, None, &ctx.member_roles, ch.overwrites(), q.implicit.unwrap_or(true), channel_type::is_voice(ch.kind))))
}

async fn guild_member(AxState(state): AxState<State>, Auth(me): Auth, Path((gid, uid)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let (g, _) = guild_access(&state, &gid, me.id).await?;
    Ok(answer(member_context(&state, g.id, &uid).await?.base()))
}

async fn guild_role(AxState(state): AxState<State>, Auth(me): Auth, Path((gid, rid)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let (g, _) = guild_access(&state, &gid, me.id).await?;
    Ok(answer(role_context(&state, g.id, &rid).await?.base()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn implicit_masking() {
        let g = 1;
        let base = perm::VIEW_CHANNEL | perm::SEND_MESSAGES | perm::EMBED_LINKS | perm::CONNECT | perm::SPEAK;
        let deny_send = [Overwrite { id: g, kind: 0, allow: 0, deny: perm::SEND_MESSAGES }];
        assert_eq!(with_overwrites(base, g, None, &[], &deny_send, true, false), perm::VIEW_CHANNEL | perm::CONNECT | perm::SPEAK);
        assert_eq!(with_overwrites(base, g, None, &[], &deny_send, false, false), base & !perm::SEND_MESSAGES);
        let deny_connect = [Overwrite { id: g, kind: 0, allow: 0, deny: perm::CONNECT }];
        assert_eq!(with_overwrites(base, g, None, &[], &deny_connect, true, true), perm::VIEW_CHANNEL);
        let hide = [Overwrite { id: 5, kind: 1, allow: 0, deny: perm::VIEW_CHANNEL }];
        assert_eq!(with_overwrites(base, g, Some(5), &[], &hide, true, false), 0);
        assert_eq!(with_overwrites(base, g, None, &[], &hide, true, false), base);
    }
}
