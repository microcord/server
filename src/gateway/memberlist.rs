//! Lazy member list (opcode 14 / 37 → GUILD_MEMBER_LIST_UPDATE).

use std::collections::HashMap;

use serde_json::{json, Value};

use crate::error::ApiResult;
use crate::models::ChannelRow;
use crate::permissions::{self as perm, Overwrite};
use crate::state::State;

/// MurmurHash3 x86 32-bit, as the client uses for member list ids.
pub fn murmur3_32(data: &[u8], seed: u32) -> u32 {
    const C1: u32 = 0xcc9e2d51;
    const C2: u32 = 0x1b873593;
    let mut h = seed;
    let chunks = data.chunks_exact(4);
    let tail = chunks.remainder();
    for c in chunks {
        let mut k = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        k = k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h ^= k;
        h = h.rotate_left(13).wrapping_mul(5).wrapping_add(0xe6546b64);
    }
    let mut k: u32 = 0;
    if tail.len() >= 3 {
        k ^= (tail[2] as u32) << 16;
    }
    if tail.len() >= 2 {
        k ^= (tail[1] as u32) << 8;
    }
    if !tail.is_empty() {
        k ^= tail[0] as u32;
        k = k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h ^= k;
    }
    h ^= data.len() as u32;
    h ^= h >> 16;
    h = h.wrapping_mul(0x85ebca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2ae35);
    h ^= h >> 16;
    h
}

/// The list id for a channel: "everyone", or a hash of the overwrites touching VIEW_CHANNEL.
pub fn list_id(overwrites: &[Overwrite]) -> String {
    let mut parts: Vec<String> = overwrites
        .iter()
        .filter_map(|o| {
            if o.allow & perm::VIEW_CHANNEL != 0 {
                Some(format!("allow:{}", o.id))
            } else if o.deny & perm::VIEW_CHANNEL != 0 {
                Some(format!("deny:{}", o.id))
            } else {
                None
            }
        })
        .collect();
    if parts.is_empty() {
        return "everyone".into();
    }
    parts.sort();
    murmur3_32(parts.join(",").as_bytes(), 0).to_string()
}

/// Builds the SYNC operations for the requested ranges of a channel's member list.
pub async fn build(state: &State, guild_id: i64, ch: &ChannelRow, ranges: &[(usize, usize)]) -> ApiResult<Value> {
    let db = &state.db;
    let g = crate::db::guild(db, guild_id).await?.ok_or_else(crate::error::ApiError::unknown_guild)?;
    let roles = crate::db::roles(db, guild_id).await?;
    let perms_roles: Vec<perm::RolePerm> = roles.iter().map(|r| perm::RolePerm { id: r.id, permissions: r.permissions as u64 }).collect();
    // MVP: lists are built from up to 1000 members; very large guilds need an indexed list service.
    let members = crate::db::members(db, guild_id, 0, 1000).await?;
    let ids: Vec<i64> = members.iter().map(|m| m.user_id).collect();
    let users = crate::db::users(db, &ids).await?;
    let presences = &state.gateway.presences;

    // Only members who can see the channel.
    let visible: Vec<_> = members
        .iter()
        .filter(|m| {
            let base = perm::base_permissions(guild_id, g.owner_id, m.user_id, &perms_roles, &m.roles);
            perm::channel_permissions(base, guild_id, m.user_id, &m.roles, ch.overwrites()) & perm::VIEW_CHANNEL != 0
        })
        .collect();

    let mut hoisted: Vec<_> = roles.iter().filter(|r| r.hoist && r.id != guild_id).collect();
    hoisted.sort_by(|a, b| b.position.cmp(&a.position).then(a.id.cmp(&b.id)));

    let name_of = |uid: i64, nick: &Option<String>| -> String {
        nick.clone()
            .or_else(|| users.get(&uid).and_then(|u| u.global_name.clone()))
            .or_else(|| users.get(&uid).map(|u| u.username.clone()))
            .unwrap_or_default()
            .to_lowercase()
    };

    let mut groups: Vec<(String, Vec<&crate::models::MemberRow>)> = hoisted.iter().map(|r| (r.id.to_string(), vec![])).collect();
    let mut online = vec![];
    let mut offline = vec![];
    for m in &visible {
        if !presences.is_online(m.user_id) {
            offline.push(*m);
            continue;
        }
        let top = hoisted.iter().position(|r| m.roles.contains(&r.id));
        match top {
            Some(i) => groups[i].1.push(*m),
            None => online.push(*m),
        }
    }
    groups.push(("online".into(), online));
    groups.push(("offline".into(), offline));
    for (_, list) in groups.iter_mut() {
        list.sort_by_key(|m| name_of(m.user_id, &m.nick));
    }

    let online_count = visible.iter().filter(|m| presences.is_online(m.user_id)).count();
    let mut items = vec![];
    let mut group_counts = vec![];
    for (id, list) in &groups {
        if list.is_empty() && id != "online" && id != "offline" {
            continue;
        }
        if list.is_empty() {
            group_counts.push(json!({"id": id, "count": 0}));
            continue;
        }
        group_counts.push(json!({"id": id, "count": list.len()}));
        items.push(json!({"group": {"id": id, "count": list.len()}}));
        for m in list {
            let mut mj = m.json(users.get(&m.user_id));
            mj["presence"] = presences.json(m.user_id, None);
            items.push(json!({ "member": mj }));
        }
    }

    let mut ops = vec![];
    for (start, end) in ranges {
        let end = (*end).min(start.saturating_add(199));
        let slice: Vec<Value> = items.iter().skip(*start).take(end.saturating_sub(*start) + 1).cloned().collect();
        ops.push(json!({"op": "SYNC", "range": [start, end], "items": slice}));
    }
    Ok(json!({
        "guild_id": guild_id.to_string(),
        "id": list_id(ch.overwrites()),
        "member_count": visible.len(),
        "online_count": online_count,
        "groups": group_counts,
        "ops": ops,
    }))
}

/// Parses `channels: {id: [[0, 99], ...]}` from a subscription payload.
pub fn parse_channel_ranges(v: &Value) -> HashMap<i64, Vec<(usize, usize)>> {
    let mut out = HashMap::new();
    if let Some(m) = v.as_object() {
        for (k, ranges) in m {
            let Ok(cid) = k.parse::<i64>() else { continue };
            let rs: Vec<(usize, usize)> = ranges
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|r| {
                            let r = r.as_array()?;
                            Some((r.first()?.as_u64()? as usize, r.get(1)?.as_u64()? as usize))
                        })
                        .filter(|(s, e)| e >= s)
                        .take(5)
                        .collect()
                })
                .unwrap_or_default();
            out.insert(cid, rs);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn murmur_matches_reference_vectors() {
        assert_eq!(murmur3_32(b"", 0), 0);
        assert_eq!(murmur3_32(b"", 1), 0x514E28B7);
        assert_eq!(murmur3_32(b"hello", 0), 0x248bfa47);
        assert_eq!(murmur3_32(b"The quick brown fox jumps over the lazy dog", 0), 0x2e4ff723);
    }

    #[test]
    fn list_ids() {
        assert_eq!(list_id(&[]), "everyone");
        let ow = vec![Overwrite { id: 5, kind: 0, allow: 0, deny: perm::SEND_MESSAGES }];
        assert_eq!(list_id(&ow), "everyone");
        let ow = vec![Overwrite { id: 5, kind: 0, allow: 0, deny: perm::VIEW_CHANNEL }];
        assert_eq!(list_id(&ow), murmur3_32(b"deny:5", 0).to_string());
    }

    #[test]
    fn ranges_parse() {
        let r = parse_channel_ranges(&serde_json::json!({"123": [[0, 99], [100, 199]], "bad": [[0, 1]]}));
        assert_eq!(r.get(&123).unwrap(), &vec![(0, 99), (100, 199)]);
        assert_eq!(r.len(), 1);
    }
}
