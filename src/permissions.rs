//! Permission bits and the computation Discord clients expect.

use serde::{Deserialize, Serialize};

pub const CREATE_INSTANT_INVITE: u64 = 1 << 0;
pub const KICK_MEMBERS: u64 = 1 << 1;
pub const BAN_MEMBERS: u64 = 1 << 2;
pub const ADMINISTRATOR: u64 = 1 << 3;
pub const MANAGE_CHANNELS: u64 = 1 << 4;
pub const MANAGE_GUILD: u64 = 1 << 5;
pub const ADD_REACTIONS: u64 = 1 << 6;
pub const VIEW_AUDIT_LOG: u64 = 1 << 7;
pub const PRIORITY_SPEAKER: u64 = 1 << 8;
pub const STREAM: u64 = 1 << 9;
pub const VIEW_CHANNEL: u64 = 1 << 10;
pub const SEND_MESSAGES: u64 = 1 << 11;
pub const SEND_TTS_MESSAGES: u64 = 1 << 12;
pub const MANAGE_MESSAGES: u64 = 1 << 13;
pub const EMBED_LINKS: u64 = 1 << 14;
pub const ATTACH_FILES: u64 = 1 << 15;
pub const READ_MESSAGE_HISTORY: u64 = 1 << 16;
pub const MENTION_EVERYONE: u64 = 1 << 17;
pub const USE_EXTERNAL_EMOJIS: u64 = 1 << 18;
pub const VIEW_GUILD_INSIGHTS: u64 = 1 << 19;
pub const CONNECT: u64 = 1 << 20;
pub const SPEAK: u64 = 1 << 21;
pub const MUTE_MEMBERS: u64 = 1 << 22;
pub const DEAFEN_MEMBERS: u64 = 1 << 23;
pub const MOVE_MEMBERS: u64 = 1 << 24;
pub const USE_VAD: u64 = 1 << 25;
pub const CHANGE_NICKNAME: u64 = 1 << 26;
pub const MANAGE_NICKNAMES: u64 = 1 << 27;
pub const MANAGE_ROLES: u64 = 1 << 28;
pub const MANAGE_WEBHOOKS: u64 = 1 << 29;
pub const MANAGE_GUILD_EXPRESSIONS: u64 = 1 << 30;
pub const USE_APPLICATION_COMMANDS: u64 = 1 << 31;
pub const REQUEST_TO_SPEAK: u64 = 1 << 32;
pub const MANAGE_EVENTS: u64 = 1 << 33;
pub const MANAGE_THREADS: u64 = 1 << 34;
pub const CREATE_PUBLIC_THREADS: u64 = 1 << 35;
pub const CREATE_PRIVATE_THREADS: u64 = 1 << 36;
pub const USE_EXTERNAL_STICKERS: u64 = 1 << 37;
pub const SEND_MESSAGES_IN_THREADS: u64 = 1 << 38;
pub const USE_EMBEDDED_ACTIVITIES: u64 = 1 << 39;
pub const MODERATE_MEMBERS: u64 = 1 << 40;
pub const VIEW_CREATOR_MONETIZATION_ANALYTICS: u64 = 1 << 41;
pub const USE_SOUNDBOARD: u64 = 1 << 42;
pub const CREATE_GUILD_EXPRESSIONS: u64 = 1 << 43;
pub const CREATE_EVENTS: u64 = 1 << 44;
pub const USE_EXTERNAL_SOUNDS: u64 = 1 << 45;
pub const SEND_VOICE_MESSAGES: u64 = 1 << 46;
pub const SEND_POLLS: u64 = 1 << 49;
pub const USE_EXTERNAL_APPS: u64 = 1 << 50;
pub const PIN_MESSAGES: u64 = 1 << 51;
pub const BYPASS_SLOWMODE: u64 = 1 << 52;

pub const ALL: u64 = (1 << 53) - 1;

/// Permissions given to @everyone in a new guild.
pub const DEFAULT_EVERYONE: u64 = CREATE_INSTANT_INVITE
    | ADD_REACTIONS
    | STREAM
    | VIEW_CHANNEL
    | SEND_MESSAGES
    | EMBED_LINKS
    | ATTACH_FILES
    | READ_MESSAGE_HISTORY
    | USE_EXTERNAL_EMOJIS
    | CONNECT
    | SPEAK
    | USE_VAD
    | CHANGE_NICKNAME
    | USE_APPLICATION_COMMANDS
    | REQUEST_TO_SPEAK
    | CREATE_PUBLIC_THREADS
    | CREATE_PRIVATE_THREADS
    | USE_EXTERNAL_STICKERS
    | SEND_MESSAGES_IN_THREADS
    | USE_EMBEDDED_ACTIVITIES
    | USE_SOUNDBOARD
    | CREATE_GUILD_EXPRESSIONS
    | CREATE_EVENTS
    | USE_EXTERNAL_SOUNDS
    | SEND_VOICE_MESSAGES
    | SEND_POLLS
    | USE_EXTERNAL_APPS;

/// A channel permission overwrite as stored and sent to clients.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Overwrite {
    #[serde(with = "crate::models::id")]
    pub id: i64,
    /// 0 = role, 1 = member.
    #[serde(rename = "type", deserialize_with = "crate::models::int_or_string")]
    pub kind: i64,
    /// Both default to none when a client leaves one out, as Discord allows.
    #[serde(with = "crate::models::perm_string", default)]
    pub allow: u64,
    #[serde(with = "crate::models::perm_string", default)]
    pub deny: u64,
}

/// Most overwrites a channel may carry.
pub const MAX_OVERWRITES: usize = 500;

/// Every permission bit that changes between two overwrite lists: allowed,
/// denied or cleared, for any role or member. Someone editing overwrites may
/// only touch bits they hold themselves.
pub fn overwrite_changes(old: &[Overwrite], new: &[Overwrite]) -> u64 {
    let find = |list: &[Overwrite], id: i64| list.iter().find(|o| o.id == id).map(|o| (o.allow, o.deny)).unwrap_or((0, 0));
    let mut changed = 0;
    for o in old.iter().chain(new) {
        let (oa, od) = find(old, o.id);
        let (na, nd) = find(new, o.id);
        changed |= (oa ^ na) | (od ^ nd);
    }
    changed
}

/// Checks the shape of a new overwrite list: role or member kinds only, no
/// repeated ids, and not too many.
pub fn overwrites_valid(list: &[Overwrite]) -> bool {
    list.len() <= MAX_OVERWRITES
        && list.iter().all(|o| matches!(o.kind, 0 | 1))
        && list.iter().enumerate().all(|(i, o)| !list[..i].iter().any(|p| p.id == o.id))
}

/// A role's id and permissions, enough to compute.
#[derive(Debug, Clone, Copy)]
pub struct RolePerm {
    pub id: i64,
    pub permissions: u64,
}

/// Guild-level permissions of a member.
pub fn base_permissions(
    guild_id: i64,
    owner_id: i64,
    user_id: i64,
    roles: &[RolePerm],
    member_roles: &[i64],
) -> u64 {
    if user_id == owner_id {
        return ALL;
    }
    let mut perms = roles.iter().find(|r| r.id == guild_id).map(|r| r.permissions).unwrap_or(0);
    for r in roles {
        if member_roles.contains(&r.id) {
            perms |= r.permissions;
        }
    }
    if perms & ADMINISTRATOR != 0 {
        return ALL;
    }
    perms
}

/// Applies a channel's overwrites to guild-level permissions.
pub fn channel_permissions(
    base: u64,
    guild_id: i64,
    user_id: i64,
    member_roles: &[i64],
    overwrites: &[Overwrite],
) -> u64 {
    if base & ADMINISTRATOR != 0 || base == ALL {
        return ALL;
    }
    let mut perms = base;
    if let Some(ow) = overwrites.iter().find(|o| o.id == guild_id && o.kind == 0) {
        perms &= !ow.deny;
        perms |= ow.allow;
    }
    let (mut allow, mut deny) = (0u64, 0u64);
    for ow in overwrites.iter().filter(|o| o.kind == 0 && o.id != guild_id) {
        if member_roles.contains(&ow.id) {
            allow |= ow.allow;
            deny |= ow.deny;
        }
    }
    perms &= !deny;
    perms |= allow;
    if let Some(ow) = overwrites.iter().find(|o| o.id == user_id && o.kind == 1) {
        perms &= !ow.deny;
        perms |= ow.allow;
    }
    if perms & VIEW_CHANNEL == 0 {
        return 0;
    }
    if perms & SEND_MESSAGES == 0 {
        perms &= !(SEND_TTS_MESSAGES | MENTION_EVERYONE | EMBED_LINKS | ATTACH_FILES);
    }
    perms
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overwrite_edits_count_every_touched_bit() {
        let old = vec![Overwrite { id: 1, kind: 0, allow: SEND_MESSAGES, deny: 0 }];
        let same = old.clone();
        assert_eq!(overwrite_changes(&old, &same), 0);
        let grant = vec![Overwrite { id: 1, kind: 0, allow: SEND_MESSAGES | ADMINISTRATOR, deny: 0 }];
        assert_eq!(overwrite_changes(&old, &grant), ADMINISTRATOR);
        assert_eq!(overwrite_changes(&old, &[]), SEND_MESSAGES);
        let other = vec![old[0].clone(), Overwrite { id: 2, kind: 1, allow: 0, deny: VIEW_CHANNEL }];
        assert_eq!(overwrite_changes(&old, &other), VIEW_CHANNEL);
        assert!(!overwrites_valid(&[old[0].clone(), old[0].clone()]));
        assert!(!overwrites_valid(&[Overwrite { id: 3, kind: 7, allow: 0, deny: 0 }]));
    }

    #[test]
    fn owner_has_all() {
        assert_eq!(base_permissions(1, 5, 5, &[], &[]), ALL);
    }

    #[test]
    fn overwrites_apply_in_order() {
        let g = 1;
        let roles = [RolePerm { id: g, permissions: DEFAULT_EVERYONE }, RolePerm { id: 2, permissions: 0 }];
        let base = base_permissions(g, 99, 7, &roles, &[2]);
        assert!(base & SEND_MESSAGES != 0);
        let ows = vec![
            Overwrite { id: g, kind: 0, allow: 0, deny: SEND_MESSAGES },
            Overwrite { id: 2, kind: 0, allow: SEND_MESSAGES, deny: 0 },
        ];
        let p = channel_permissions(base, g, 7, &[2], &ows);
        assert!(p & SEND_MESSAGES != 0);
        let p2 = channel_permissions(base, g, 8, &[], &ows);
        assert!(p2 & SEND_MESSAGES == 0);
        assert!(p2 & ATTACH_FILES == 0);
        let hidden = vec![Overwrite { id: 8, kind: 1, allow: 0, deny: VIEW_CHANNEL }];
        assert_eq!(channel_permissions(base, g, 8, &[], &hidden), 0);
    }

    #[test]
    fn admin_role() {
        let roles = [RolePerm { id: 1, permissions: 0 }, RolePerm { id: 3, permissions: ADMINISTRATOR }];
        assert_eq!(base_permissions(1, 99, 7, &roles, &[3]), ALL);
    }
}
