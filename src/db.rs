//! Data access. Plain runtime queries so the crate builds without a database.

use std::collections::HashMap;

use sqlx::PgPool;

use crate::models::*;
use crate::permissions::{self, RolePerm};

pub async fn user(db: &PgPool, id: i64) -> sqlx::Result<Option<UserRow>> {
    sqlx::query_as::<_, UserRow>(&format!("SELECT {USER_COLUMNS} FROM users WHERE id = $1"))
        .bind(id)
        .fetch_optional(db)
        .await
}

pub async fn users(db: &PgPool, ids: &[i64]) -> sqlx::Result<HashMap<i64, UserRow>> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = sqlx::query_as::<_, UserRow>(&format!("SELECT {USER_COLUMNS} FROM users WHERE id = ANY($1)"))
        .bind(ids)
        .fetch_all(db)
        .await?;
    Ok(rows.into_iter().map(|u| (u.id, u)).collect())
}

/// Finds a user by email or username, with the password hash.
/// The account a login form names, by email, unique username, or (with `phone` set)
/// a verified phone number in E.164 form, with its password hash.
pub async fn user_for_login(db: &PgPool, login: &str, phone: Option<&str>) -> sqlx::Result<Option<(UserRow, Option<String>)>> {
    let row = sqlx::query_as::<_, UserRow>(&format!(
        "SELECT {USER_COLUMNS} FROM users WHERE (lower(email) = lower($1) OR (lower(username) = lower($1) AND discriminator = 0) OR phone = $2) AND NOT deleted LIMIT 1"
    ))
    .bind(login)
    .bind(phone)
    .fetch_optional(db)
    .await?;
    match row {
        None => Ok(None),
        Some(u) => {
            let hash: Option<String> = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
                .bind(u.id)
                .fetch_one(db)
                .await?;
            Ok(Some((u, hash)))
        }
    }
}

pub async fn username_taken(db: &PgPool, username: &str) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE lower(username) = lower($1) AND discriminator = 0)")
        .bind(username)
        .fetch_one(db)
        .await
}

pub async fn email_taken(db: &PgPool, email: &str) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE lower(email) = lower($1))")
        .bind(email)
        .fetch_one(db)
        .await
}

pub async fn guild(db: &PgPool, id: i64) -> sqlx::Result<Option<GuildRow>> {
    sqlx::query_as::<_, GuildRow>("SELECT * FROM guilds WHERE id = $1").bind(id).fetch_optional(db).await
}

pub async fn guild_ids_for_user(db: &PgPool, user_id: i64) -> sqlx::Result<Vec<i64>> {
    sqlx::query_scalar("SELECT guild_id FROM members WHERE user_id = $1 ORDER BY joined_at")
        .bind(user_id)
        .fetch_all(db)
        .await
}

pub async fn guilds_for_user(db: &PgPool, user_id: i64) -> sqlx::Result<Vec<GuildRow>> {
    sqlx::query_as::<_, GuildRow>(
        "SELECT g.* FROM guilds g JOIN members m ON m.guild_id = g.id WHERE m.user_id = $1 ORDER BY m.joined_at",
    )
    .bind(user_id)
    .fetch_all(db)
    .await
}

pub async fn guild_count_for_user(db: &PgPool, user_id: i64) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT count(*) FROM members WHERE user_id = $1").bind(user_id).fetch_one(db).await
}

pub async fn roles(db: &PgPool, guild_id: i64) -> sqlx::Result<Vec<RoleRow>> {
    sqlx::query_as::<_, RoleRow>("SELECT * FROM roles WHERE guild_id = $1 ORDER BY position, id")
        .bind(guild_id)
        .fetch_all(db)
        .await
}

pub async fn role(db: &PgPool, guild_id: i64, role_id: i64) -> sqlx::Result<Option<RoleRow>> {
    sqlx::query_as::<_, RoleRow>("SELECT * FROM roles WHERE guild_id = $1 AND id = $2")
        .bind(guild_id)
        .bind(role_id)
        .fetch_optional(db)
        .await
}

pub async fn channels(db: &PgPool, guild_id: i64) -> sqlx::Result<Vec<ChannelRow>> {
    sqlx::query_as::<_, ChannelRow>(&format!(
        "SELECT {CHANNEL_COLUMNS} FROM channels WHERE guild_id = $1 AND type NOT IN (10, 11, 12) ORDER BY position, id"
    ))
    .bind(guild_id)
    .fetch_all(db)
    .await
}

pub async fn channel(db: &PgPool, id: i64) -> sqlx::Result<Option<ChannelRow>> {
    sqlx::query_as::<_, ChannelRow>(&format!("SELECT {CHANNEL_COLUMNS} FROM channels WHERE id = $1"))
        .bind(id)
        .fetch_optional(db)
        .await
}

pub async fn channel_count(db: &PgPool, guild_id: i64) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT count(*) FROM channels WHERE guild_id = $1 AND type NOT IN (10, 11, 12)").bind(guild_id).fetch_one(db).await
}

pub async fn private_channels(db: &PgPool, user_id: i64) -> sqlx::Result<Vec<ChannelRow>> {
    sqlx::query_as::<_, ChannelRow>(&format!(
        "SELECT {CHANNEL_COLUMNS} FROM channels WHERE id IN (SELECT channel_id FROM channel_recipients WHERE user_id = $1) ORDER BY last_message_id DESC NULLS LAST"
    ))
    .bind(user_id)
    .fetch_all(db)
    .await
}

pub async fn recipients(db: &PgPool, channel_id: i64) -> sqlx::Result<Vec<i64>> {
    sqlx::query_scalar("SELECT user_id FROM channel_recipients WHERE channel_id = $1")
        .bind(channel_id)
        .fetch_all(db)
        .await
}

pub async fn member(db: &PgPool, guild_id: i64, user_id: i64) -> sqlx::Result<Option<MemberRow>> {
    sqlx::query_as::<_, MemberRow>(&format!(
        "SELECT {MEMBER_COLUMNS} FROM members WHERE guild_id = $1 AND user_id = $2"
    ))
    .bind(guild_id)
    .bind(user_id)
    .fetch_optional(db)
    .await
}

pub async fn members(db: &PgPool, guild_id: i64, after: i64, limit: i64) -> sqlx::Result<Vec<MemberRow>> {
    sqlx::query_as::<_, MemberRow>(&format!(
        "SELECT {MEMBER_COLUMNS} FROM members WHERE guild_id = $1 AND user_id > $2 ORDER BY user_id LIMIT $3"
    ))
    .bind(guild_id)
    .bind(after)
    .bind(limit)
    .fetch_all(db)
    .await
}

pub async fn members_by_ids(db: &PgPool, guild_id: i64, user_ids: &[i64]) -> sqlx::Result<Vec<MemberRow>> {
    sqlx::query_as::<_, MemberRow>(&format!(
        "SELECT {MEMBER_COLUMNS} FROM members WHERE guild_id = $1 AND user_id = ANY($2)"
    ))
    .bind(guild_id)
    .bind(user_ids)
    .fetch_all(db)
    .await
}

pub async fn member_count(db: &PgPool, guild_id: i64) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT count(*) FROM members WHERE guild_id = $1").bind(guild_id).fetch_one(db).await
}

pub async fn member_ids(db: &PgPool, guild_id: i64) -> sqlx::Result<Vec<i64>> {
    sqlx::query_scalar("SELECT user_id FROM members WHERE guild_id = $1").bind(guild_id).fetch_all(db).await
}

pub async fn bump_guild_version(db: &PgPool, guild_id: i64) -> sqlx::Result<()> {
    sqlx::query("UPDATE guilds SET version = version + 1 WHERE id = $1").bind(guild_id).execute(db).await?;
    Ok(())
}

/// Everything needed to compute a member's permissions in a guild.
pub struct PermContext {
    pub guild_id: i64,
    pub owner_id: i64,
    pub user_id: i64,
    pub roles: Vec<RolePerm>,
    pub member_roles: Vec<i64>,
    /// Hasn't passed the member verification gate yet: can look, not act.
    pub pending: bool,
    /// Timed out or quarantined: like Discord, can look but not act, unless an
    /// administrator.
    pub silenced: bool,
}

/// What a member who hasn't passed member verification may still do.
pub const PENDING_MASK: u64 = permissions::VIEW_CHANNEL | permissions::READ_MESSAGE_HISTORY;

impl PermContext {
    pub fn base(&self) -> u64 {
        self.mask(permissions::base_permissions(self.guild_id, self.owner_id, self.user_id, &self.roles, &self.member_roles))
    }

    pub fn channel(&self, ch: &ChannelRow) -> u64 {
        self.mask(permissions::channel_permissions(self.base(), self.guild_id, self.user_id, &self.member_roles, ch.overwrites()))
    }

    /// Cuts permissions down to looking for members who are pending
    /// verification, timed out or quarantined (who may also fix their nickname). Never applies to the owner,
    /// and timeouts don't apply to administrators.
    fn mask(&self, p: u64) -> u64 {
        if self.user_id == self.owner_id {
            p
        } else if self.pending {
            p & PENDING_MASK
        } else if self.silenced && p & permissions::ADMINISTRATOR == 0 {
            // A quarantined name has to be changeable, or there's no way out.
            p & (PENDING_MASK | permissions::CHANGE_NICKNAME)
        } else {
            p
        }
    }

    pub fn has(&self, perm: u64) -> bool {
        self.base() & perm == perm
    }

    /// Highest role position of the member (owner counts as above everything).
    pub fn top_position(&self, all_roles: &[RoleRow]) -> i32 {
        if self.user_id == self.owner_id {
            return i32::MAX;
        }
        all_roles
            .iter()
            .filter(|r| self.member_roles.contains(&r.id))
            .map(|r| r.position)
            .max()
            .unwrap_or(0)
    }
}

/// Permissions in any guild channel, threads included. A thread uses its parent's
/// overwrites; posting in it needs SEND_MESSAGES_IN_THREADS (reported as
/// SEND_MESSAGES); a private thread is visible only to its members and to those
/// with MANAGE_THREADS; a locked thread takes posts only from MANAGE_THREADS.
pub async fn channel_perms(db: &PgPool, ctx: &PermContext, ch: &ChannelRow) -> sqlx::Result<u64> {
    use crate::models::channel_type;
    if !channel_type::is_thread(ch.kind) {
        return Ok(ctx.channel(ch));
    }
    let Some(parent) = (match ch.parent_id {
        Some(p) => channel(db, p).await?,
        None => None,
    }) else {
        return Ok(0);
    };
    let mut p = ctx.channel(&parent);
    if p & permissions::VIEW_CHANNEL == 0 {
        return Ok(0);
    }
    let manage = p & permissions::MANAGE_THREADS != 0;
    if ch.kind == channel_type::PRIVATE_THREAD && !manage && thread_member(db, ch.id, ctx.user_id).await?.is_none() {
        return Ok(0);
    }
    if p & permissions::SEND_MESSAGES_IN_THREADS != 0 {
        p |= permissions::SEND_MESSAGES;
    } else {
        p &= !permissions::SEND_MESSAGES;
    }
    if ch.locked && !manage {
        p &= !permissions::SEND_MESSAGES;
    }
    Ok(p)
}

/// (join_timestamp, flags) when the user is in the thread.
pub async fn thread_member(db: &PgPool, thread_id: i64, user_id: i64) -> sqlx::Result<Option<(chrono::DateTime<chrono::Utc>, i32)>> {
    sqlx::query_as("SELECT join_timestamp, flags FROM thread_members WHERE thread_id = $1 AND user_id = $2").bind(thread_id).bind(user_id).fetch_optional(db).await
}

/// Active (unarchived) threads of a guild.
pub async fn active_threads(db: &PgPool, guild_id: i64) -> sqlx::Result<Vec<ChannelRow>> {
    sqlx::query_as::<_, ChannelRow>(&format!("SELECT {CHANNEL_COLUMNS} FROM channels WHERE guild_id = $1 AND type IN (10, 11, 12) AND NOT archived ORDER BY id DESC"))
        .bind(guild_id)
        .fetch_all(db)
        .await
}

/// Returns `None` when the user is not a member of the guild.
/// Members whose roles grant any of `bits` (pass ADMINISTRATOR along with the
/// permission you need), plus the owner. Members who haven't passed member
/// verification are left out, as their permissions are masked. One query, so
/// it is cheap even for large guilds.
pub async fn members_with_any(db: &PgPool, guild_id: i64, bits: u64) -> sqlx::Result<Vec<i64>> {
    sqlx::query_scalar(
        "SELECT m.user_id FROM members m JOIN guilds g ON g.id = m.guild_id
         WHERE m.guild_id = $1 AND (m.user_id = g.owner_id OR (NOT m.pending AND EXISTS (
            SELECT 1 FROM roles r WHERE r.guild_id = $1 AND (r.id = $1 OR r.id = ANY(m.roles)) AND (r.permissions & $2) <> 0)))",
    )
    .bind(guild_id)
    .bind(bits as i64)
    .fetch_all(db)
    .await
}

pub async fn perm_context(db: &PgPool, guild_id: i64, user_id: i64) -> sqlx::Result<Option<PermContext>> {
    let owner: Option<i64> = sqlx::query_scalar("SELECT owner_id FROM guilds WHERE id = $1")
        .bind(guild_id)
        .fetch_optional(db)
        .await?;
    let Some(owner_id) = owner else { return Ok(None) };
    let member: Option<(Vec<i64>, bool, bool)> = sqlx::query_as(
        "SELECT roles, pending, (communication_disabled_until > now() OR flags & $3 <> 0) IS TRUE FROM members WHERE guild_id = $1 AND user_id = $2",
    )
            .bind(guild_id)
            .bind(user_id)
            .bind(crate::api::automod::QUARANTINED_NAME)
            .fetch_optional(db)
            .await?;
    let Some((member_roles, pending, silenced)) = member else { return Ok(None) };
    let roles: Vec<(i64, i64)> = sqlx::query_as("SELECT id, permissions FROM roles WHERE guild_id = $1")
        .bind(guild_id)
        .fetch_all(db)
        .await?;
    Ok(Some(PermContext {
        guild_id,
        owner_id,
        user_id,
        roles: roles.into_iter().map(|(id, p)| RolePerm { id, permissions: p as u64 }).collect(),
        member_roles,
        pending,
        silenced,
    }))
}

pub async fn invite(db: &PgPool, code: &str) -> sqlx::Result<Option<InviteRow>> {
    sqlx::query_as::<_, InviteRow>("SELECT * FROM invites WHERE code = $1").bind(code).fetch_optional(db).await
}

pub async fn is_banned(db: &PgPool, guild_id: i64, user_id: i64) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM bans WHERE guild_id = $1 AND user_id = $2)")
        .bind(guild_id)
        .bind(user_id)
        .fetch_one(db)
        .await
}

pub async fn read_states(db: &PgPool, user_id: i64) -> sqlx::Result<Vec<(i64, i64, i32, Option<chrono::DateTime<chrono::Utc>>)>> {
    sqlx::query_as("SELECT channel_id, last_message_id, mention_count, last_pin_timestamp FROM read_states WHERE user_id = $1")
        .bind(user_id)
        .fetch_all(db)
        .await
}
