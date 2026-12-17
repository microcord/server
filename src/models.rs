//! Database rows and their JSON shapes as Discord clients expect them.

use chrono::{DateTime, Utc};
use serde_json::{json, Value};

use crate::permissions::Overwrite;

/// Serializes `i64` snowflakes as strings and accepts strings or numbers.
pub mod id {
    use serde::{de, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &i64, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            S(String),
            N(i64),
        }
        match Raw::deserialize(d)? {
            Raw::S(s) => s.parse().map_err(de::Error::custom),
            Raw::N(n) => Ok(n),
        }
    }
}

/// Optional snowflake: `null` or missing becomes `None`.
pub mod opt_id {
    use serde::{de, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Option<i64>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(v) => s.serialize_str(&v.to_string()),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<i64>, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            S(String),
            N(i64),
        }
        match Option::<Raw>::deserialize(d)? {
            None => Ok(None),
            Some(Raw::S(s)) if s.is_empty() => Ok(None),
            Some(Raw::S(s)) => s.parse().map(Some).map_err(de::Error::custom),
            Some(Raw::N(n)) => Ok(Some(n)),
        }
    }
}

/// Permission bitfields are strings on the wire.
pub mod perm_string {
    use serde::{de, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            S(String),
            N(u64),
        }
        match Raw::deserialize(d)? {
            Raw::S(s) if s.is_empty() => Ok(0),
            Raw::S(s) => s.parse().map_err(de::Error::custom),
            Raw::N(n) => Ok(n),
        }
    }
}

pub fn int_or_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    id::deserialize(d)
}

/// Discord's timestamp format: `2024-01-01T00:00:00.000000+00:00`.
pub fn ts(t: &DateTime<Utc>) -> String {
    t.format("%Y-%m-%dT%H:%M:%S%.6f+00:00").to_string()
}

pub fn opt_ts(t: &Option<DateTime<Utc>>) -> Value {
    match t {
        Some(t) => Value::String(ts(t)),
        None => Value::Null,
    }
}

pub fn id_str(id: i64) -> Value {
    Value::String(id.to_string())
}

pub fn opt_id_str(id: Option<i64>) -> Value {
    id.map(id_str).unwrap_or(Value::Null)
}

pub fn ids(v: &[i64]) -> Value {
    Value::Array(v.iter().map(|i| id_str(*i)).collect())
}

pub mod channel_type {
    pub const GUILD_TEXT: i16 = 0;
    pub const DM: i16 = 1;
    pub const GUILD_VOICE: i16 = 2;
    pub const GROUP_DM: i16 = 3;
    pub const GUILD_CATEGORY: i16 = 4;
    pub const GUILD_NEWS: i16 = 5;
    pub const ANNOUNCEMENT_THREAD: i16 = 10;
    pub const PUBLIC_THREAD: i16 = 11;
    pub const PRIVATE_THREAD: i16 = 12;
    pub const GUILD_STAGE_VOICE: i16 = 13;
    pub const GUILD_FORUM: i16 = 15;
    pub const GUILD_MEDIA: i16 = 16;

    pub fn is_guild(t: i16) -> bool {
        !matches!(t, DM | GROUP_DM)
    }
    pub fn is_voice(t: i16) -> bool {
        matches!(t, GUILD_VOICE | GUILD_STAGE_VOICE)
    }
    pub fn is_text_based(t: i16) -> bool {
        matches!(t, GUILD_TEXT | DM | GUILD_VOICE | GROUP_DM | GUILD_NEWS | GUILD_STAGE_VOICE) || is_thread(t)
    }
    pub fn is_thread(t: i16) -> bool {
        matches!(t, ANNOUNCEMENT_THREAD | PUBLIC_THREAD | PRIVATE_THREAD)
    }
    pub fn is_forum(t: i16) -> bool {
        matches!(t, GUILD_FORUM | GUILD_MEDIA)
    }
    /// Types a client may create in a guild for now.
    pub fn creatable(t: i16) -> bool {
        matches!(t, GUILD_TEXT | GUILD_VOICE | GUILD_CATEGORY | GUILD_NEWS | GUILD_STAGE_VOICE | GUILD_FORUM | GUILD_MEDIA)
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct UserRow {
    pub id: i64,
    pub username: String,
    pub discriminator: i16,
    pub global_name: Option<String>,
    pub avatar: Option<String>,
    pub banner: Option<String>,
    pub accent_color: Option<i32>,
    pub bio: String,
    pub pronouns: String,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub verified: bool,
    pub mfa_enabled: bool,
    pub flags: i64,
    pub premium_type: i16,
    pub bot: bool,
    pub system: bool,
    pub locale: String,
    pub disabled: bool,
    pub deleted: bool,
    pub tokens_valid_after: DateTime<Utc>,
    pub authenticator_types: Vec<i16>,
    pub deletion_scheduled_at: Option<DateTime<Utc>>,
    pub self_disabled: bool,
}

pub const USER_COLUMNS: &str = "id, username, discriminator, global_name, avatar, banner, accent_color, bio, pronouns, email, phone, verified, mfa_enabled, flags, premium_type, bot, system, locale, disabled, deleted, tokens_valid_after, authenticator_types, deletion_scheduled_at, self_disabled";

impl UserRow {
    pub fn discriminator_str(&self) -> String {
        if self.discriminator == 0 { "0".into() } else { format!("{:04}", self.discriminator) }
    }

    /// The partial user object anyone can see.
    pub fn public_json(&self) -> Value {
        let mut v = json!({
            "id": self.id.to_string(),
            "username": self.username,
            "discriminator": self.discriminator_str(),
            "global_name": self.global_name,
            "avatar": self.avatar,
            "avatar_decoration_data": null,
            "collectibles": null,
            "display_name_styles": null,
            "banner": self.banner,
            "accent_color": self.accent_color,
            "public_flags": self.flags & PUBLIC_FLAGS_MASK,
            "primary_guild": null,
            "clan": null,
        });
        if self.bot {
            v["bot"] = Value::Bool(true);
        }
        if self.system {
            v["system"] = Value::Bool(true);
        }
        v
    }

    /// The full user object for the user themself.
    pub fn private_json(&self, premium_override: u8) -> Value {
        let mut v = self.public_json();
        let premium = if premium_override > 0 { premium_override as i64 } else { self.premium_type as i64 };
        let extra = json!({
            "flags": self.flags,
            "email": self.email,
            "verified": self.verified,
            "mfa_enabled": self.mfa_enabled,
            "phone": self.phone,
            "premium_type": premium,
            "premium": premium > 0,
            "locale": self.locale,
            "nsfw_allowed": true,
            "bio": self.bio,
            "pronouns": self.pronouns,
            "purchased_flags": 0,
            "premium_usage_flags": 0,
            "mobile": false,
            "desktop": false,
            "authenticator_types": self.authenticator_types,
            "age_verification_status": 1,
        });
        for (k, val) in extra.as_object().unwrap() {
            v[k] = val.clone();
        }
        v
    }
}

/// Flags clients may see on other users.
pub const PUBLIC_FLAGS_MASK: i64 = 0x0000_0000_FFFF_FFFF & !(1 << 20);

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct GuildRow {
    pub id: i64,
    pub name: String,
    pub icon: Option<String>,
    pub banner: Option<String>,
    pub splash: Option<String>,
    pub discovery_splash: Option<String>,
    pub description: Option<String>,
    pub owner_id: i64,
    pub afk_channel_id: Option<i64>,
    pub afk_timeout: i32,
    pub verification_level: i16,
    pub default_message_notifications: i16,
    pub explicit_content_filter: i16,
    pub mfa_level: i16,
    pub nsfw_level: i16,
    pub premium_tier: i16,
    pub system_channel_id: Option<i64>,
    pub system_channel_flags: i32,
    pub rules_channel_id: Option<i64>,
    pub public_updates_channel_id: Option<i64>,
    pub safety_alerts_channel_id: Option<i64>,
    pub preferred_locale: String,
    pub vanity_url_code: Option<String>,
    pub features: Vec<String>,
    pub max_members: i32,
    pub premium_progress_bar_enabled: bool,
    pub version: i64,
    pub created_at: DateTime<Utc>,
    pub incidents_data: Option<Value>,
}

impl GuildRow {
    /// Guild properties without roles/emojis/stickers (the `properties` of client state v2).
    pub fn properties_json(&self, extra_features: &[String]) -> Value {
        let mut features = self.features.clone();
        for f in extra_features {
            if !features.contains(f) {
                features.push(f.clone());
            }
        }
        json!({
            "id": self.id.to_string(),
            "name": self.name,
            "icon": self.icon,
            "description": self.description,
            "home_header": null,
            "splash": self.splash,
            "discovery_splash": self.discovery_splash,
            "features": features,
            "banner": self.banner,
            "owner_id": self.owner_id.to_string(),
            "application_id": null,
            "region": "deprecated",
            "afk_channel_id": opt_id_str(self.afk_channel_id),
            "afk_timeout": self.afk_timeout,
            "system_channel_id": opt_id_str(self.system_channel_id),
            "system_channel_flags": self.system_channel_flags,
            "widget_enabled": false,
            "widget_channel_id": null,
            "verification_level": self.verification_level,
            "default_message_notifications": self.default_message_notifications,
            "mfa_level": self.mfa_level,
            "explicit_content_filter": self.explicit_content_filter,
            "max_presences": null,
            "max_members": self.max_members,
            "max_stage_video_channel_users": 50,
            "max_video_channel_users": 25,
            "vanity_url_code": self.vanity_url_code,
            "premium_tier": self.premium_tier,
            "preferred_locale": self.preferred_locale,
            "rules_channel_id": opt_id_str(self.rules_channel_id),
            "safety_alerts_channel_id": opt_id_str(self.safety_alerts_channel_id),
            "public_updates_channel_id": opt_id_str(self.public_updates_channel_id),
            "hub_type": null,
            "premium_progress_bar_enabled": self.premium_progress_bar_enabled,
            "latest_onboarding_question_id": null,
            "nsfw": self.nsfw_level == 1,
            "nsfw_level": self.nsfw_level,
            "incidents_data": self.incidents_data,
            "inventory_settings": null,
            "embed_enabled": false,
            "embed_channel_id": null,
        })
    }

    /// The REST guild object.
    pub fn rest_json(&self, roles: &[RoleRow], extra_features: &[String]) -> Value {
        let mut v = self.properties_json(extra_features);
        v["roles"] = Value::Array(roles.iter().map(|r| r.json()).collect());
        v["emojis"] = json!([]);
        v["stickers"] = json!([]);
        v["premium_subscription_count"] = json!(0);
        v
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct RoleRow {
    pub id: i64,
    pub guild_id: i64,
    pub name: String,
    pub color: i32,
    pub hoist: bool,
    pub icon: Option<String>,
    pub unicode_emoji: Option<String>,
    pub position: i32,
    pub permissions: i64,
    pub managed: bool,
    pub mentionable: bool,
    pub flags: i32,
    /// `{"bot_id": ...}` and the like for managed roles.
    #[sqlx(default)]
    pub tags: Option<sqlx::types::Json<Value>>,
}

impl RoleRow {
    pub fn json(&self) -> Value {
        json!({
            "id": self.id.to_string(),
            "name": self.name,
            "description": null,
            "permissions": (self.permissions as u64).to_string(),
            "position": self.position,
            "color": self.color,
            "colors": {"primary_color": self.color, "secondary_color": null, "tertiary_color": null},
            "hoist": self.hoist,
            "managed": self.managed,
            "mentionable": self.mentionable,
            "icon": self.icon,
            "unicode_emoji": self.unicode_emoji,
            "flags": self.flags,
            "tags": self.tags.as_ref().map(|t| t.0.clone()).unwrap_or_else(|| json!({})),
        })
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ChannelRow {
    pub id: i64,
    #[sqlx(rename = "type")]
    pub kind: i16,
    pub guild_id: Option<i64>,
    pub position: i32,
    pub name: Option<String>,
    pub topic: Option<String>,
    pub nsfw: bool,
    pub last_message_id: Option<i64>,
    pub last_pin_timestamp: Option<DateTime<Utc>>,
    pub bitrate: Option<i32>,
    pub user_limit: Option<i32>,
    pub rate_limit_per_user: i32,
    pub parent_id: Option<i64>,
    pub owner_id: Option<i64>,
    pub icon: Option<String>,
    pub flags: i32,
    pub permission_overwrites: sqlx::types::Json<Vec<Overwrite>>,
    pub archived: bool,
    pub archive_timestamp: Option<DateTime<Utc>>,
    pub auto_archive_duration: Option<i32>,
    pub locked: bool,
    pub invitable: Option<bool>,
    pub message_count: i32,
    pub total_message_sent: i32,
    pub member_count: i32,
    pub applied_tags: Vec<i64>,
    pub available_tags: sqlx::types::Json<Value>,
    pub default_auto_archive_duration: Option<i32>,
    pub default_thread_rate_limit_per_user: i32,
    pub default_reaction_emoji: Option<sqlx::types::Json<Value>>,
    pub default_sort_order: Option<i16>,
    pub default_forum_layout: i16,
    /// Set on an end-to-end encrypted group DM: its MLS ciphersuite.
    pub e2ee_ciphersuite: Option<i32>,
}

pub const CHANNEL_COLUMNS: &str = "id, type, guild_id, position, name, topic, nsfw, last_message_id, last_pin_timestamp, bitrate, user_limit, rate_limit_per_user, parent_id, owner_id, icon, flags, permission_overwrites, archived, archive_timestamp, auto_archive_duration, locked, invitable, message_count, total_message_sent, member_count, applied_tags, available_tags, default_auto_archive_duration, default_thread_rate_limit_per_user, default_reaction_emoji, default_sort_order, default_forum_layout, e2ee_ciphersuite";

impl ChannelRow {
    pub fn overwrites(&self) -> &[Overwrite] {
        &self.permission_overwrites.0
    }

    /// Guild channel object. `guild_id` is left out inside a guild's channel list.
    pub fn json(&self, include_guild_id: bool) -> Value {
        use channel_type::*;
        let mut v = json!({
            "id": self.id.to_string(),
            "type": self.kind,
        });
        let o = v.as_object_mut().unwrap();
        if include_guild_id {
            if let Some(g) = self.guild_id {
                o.insert("guild_id".into(), id_str(g));
            }
        }
        o.insert("flags".into(), json!(self.flags));
        if is_thread(self.kind) {
            o.insert("name".into(), json!(self.name));
            o.insert("parent_id".into(), opt_id_str(self.parent_id));
            o.insert("owner_id".into(), opt_id_str(self.owner_id));
            o.insert("rate_limit_per_user".into(), json!(self.rate_limit_per_user));
            o.insert("last_message_id".into(), opt_id_str(self.last_message_id));
            if let Some(t) = &self.last_pin_timestamp {
                o.insert("last_pin_timestamp".into(), json!(ts(t)));
            }
            o.insert("message_count".into(), json!(self.message_count));
            o.insert("total_message_sent".into(), json!(self.total_message_sent));
            o.insert("member_count".into(), json!(self.member_count));
            o.insert("applied_tags".into(), json!(ids(&self.applied_tags)));
            let created = crate::snowflake::to_datetime(self.id);
            let mut meta = json!({
                "archived": self.archived,
                "auto_archive_duration": self.auto_archive_duration.unwrap_or(4320),
                "archive_timestamp": ts(self.archive_timestamp.as_ref().unwrap_or(&created)),
                "locked": self.locked,
                "create_timestamp": ts(&created),
            });
            if self.kind == PRIVATE_THREAD {
                meta["invitable"] = json!(self.invitable.unwrap_or(true));
            }
            o.insert("thread_metadata".into(), meta);
            return v;
        }
        if is_guild(self.kind) {
            o.insert("name".into(), json!(self.name));
            o.insert("position".into(), json!(self.position));
            o.insert("parent_id".into(), opt_id_str(self.parent_id));
            o.insert("permission_overwrites".into(), serde_json::to_value(self.overwrites()).unwrap());
            if self.kind != GUILD_CATEGORY {
                o.insert("nsfw".into(), json!(self.nsfw));
                o.insert("rate_limit_per_user".into(), json!(self.rate_limit_per_user));
            }
            if matches!(self.kind, GUILD_TEXT | GUILD_NEWS | GUILD_FORUM | GUILD_MEDIA) {
                o.insert("topic".into(), json!(self.topic));
                o.insert("default_auto_archive_duration".into(), json!(self.default_auto_archive_duration));
                o.insert("default_thread_rate_limit_per_user".into(), json!(self.default_thread_rate_limit_per_user));
            }
            if is_forum(self.kind) {
                o.insert("available_tags".into(), self.available_tags.0.clone());
                o.insert("default_reaction_emoji".into(), self.default_reaction_emoji.as_ref().map(|e| e.0.clone()).unwrap_or(Value::Null));
                o.insert("default_sort_order".into(), json!(self.default_sort_order));
                o.insert("default_forum_layout".into(), json!(self.default_forum_layout));
                o.insert("last_message_id".into(), opt_id_str(self.last_message_id));
            }
            if is_voice(self.kind) {
                o.insert("bitrate".into(), json!(self.bitrate.unwrap_or(64000)));
                o.insert("user_limit".into(), json!(self.user_limit.unwrap_or(0)));
                o.insert("rtc_region".into(), Value::Null);
            }
        }
        if is_text_based(self.kind) {
            o.insert("last_message_id".into(), opt_id_str(self.last_message_id));
            if let Some(t) = &self.last_pin_timestamp {
                o.insert("last_pin_timestamp".into(), json!(ts(t)));
            }
        }
        if self.kind == GROUP_DM {
            o.insert("name".into(), json!(self.name));
            o.insert("icon".into(), json!(self.icon));
            o.insert("owner_id".into(), opt_id_str(self.owner_id));
            if let Some(cs) = self.e2ee_ciphersuite {
                o.insert("microcord_e2ee".into(), crate::e2ee::channel_json(self.id, cs));
            }
        }
        v
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct MemberRow {
    pub guild_id: i64,
    pub user_id: i64,
    pub nick: Option<String>,
    pub avatar: Option<String>,
    pub banner: Option<String>,
    pub bio: String,
    pub roles: Vec<i64>,
    pub joined_at: DateTime<Utc>,
    pub premium_since: Option<DateTime<Utc>>,
    pub deaf: bool,
    pub mute: bool,
    pub pending: bool,
    pub communication_disabled_until: Option<DateTime<Utc>>,
    pub flags: i32,
}

pub const MEMBER_COLUMNS: &str = "guild_id, user_id, nick, avatar, banner, bio, roles, joined_at, premium_since, deaf, mute, pending, communication_disabled_until, flags";

impl MemberRow {
    /// Member object. With `user` it embeds the user, otherwise it carries `user_id`
    /// (the deduplicated form clients ask for with DEDUPE_USER_OBJECTS).
    pub fn json(&self, user: Option<&UserRow>) -> Value {
        let mut v = json!({
            "nick": self.nick,
            "avatar": self.avatar,
            "avatar_decoration_data": null,
            "collectibles": null,
            "display_name_styles": null,
            "banner": self.banner,
            "bio": self.bio,
            "roles": ids(&self.roles),
            "joined_at": ts(&self.joined_at),
            "premium_since": opt_ts(&self.premium_since),
            "deaf": self.deaf,
            "mute": self.mute,
            "pending": self.pending,
            "communication_disabled_until": opt_ts(&self.communication_disabled_until),
            "unusual_dm_activity_until": null,
            "flags": self.flags,
        });
        match user {
            Some(u) => v["user"] = u.public_json(),
            None => v["user_id"] = id_str(self.user_id),
        }
        v
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct MessageRow {
    pub id: i64,
    pub channel_id: i64,
    pub guild_id: Option<i64>,
    pub author_id: i64,
    pub content: String,
    pub edited_timestamp: Option<DateTime<Utc>>,
    pub tts: bool,
    pub mention_everyone: bool,
    pub mentions: Vec<i64>,
    pub mention_roles: Vec<i64>,
    #[sqlx(rename = "type")]
    pub kind: i16,
    pub flags: i32,
    pub pinned: bool,
    pub nonce: Option<String>,
    pub embeds: sqlx::types::Json<Value>,
    pub attachments: sqlx::types::Json<Value>,
    pub components: sqlx::types::Json<Value>,
    pub message_reference: Option<sqlx::types::Json<Value>>,
    pub sticker_items: sqlx::types::Json<Value>,
    pub webhook_id: Option<i64>,
    pub author_override: Option<sqlx::types::Json<Value>>,
    /// Interaction fields (`application_id`, `interaction_metadata`, ...) merged into the object.
    pub extra: Option<sqlx::types::Json<Value>>,
}

pub const MESSAGE_COLUMNS: &str = "id, channel_id, guild_id, author_id, content, edited_timestamp, tts, mention_everyone, mentions, mention_roles, type, flags, pinned, nonce, embeds, attachments, components, message_reference, sticker_items, webhook_id, author_override, extra";

impl MessageRow {
    /// Message object. `users` must contain the author and every mentioned user.
    pub fn json(&self, users: &std::collections::HashMap<i64, UserRow>) -> Value {
        let author = match &self.author_override {
            Some(a) => a.0.clone(),
            None => users.get(&self.author_id).map(|u| u.public_json()).unwrap_or_else(|| deleted_user_json(self.author_id)),
        };
        let mentions: Vec<Value> =
            self.mentions.iter().filter_map(|id| users.get(id).map(|u| u.public_json())).collect();
        let mut v = json!({
            "type": self.kind,
            "content": self.content,
            "mentions": mentions,
            "mention_roles": ids(&self.mention_roles),
            "attachments": self.attachments.0,
            "embeds": self.embeds.0,
            "timestamp": ts(&crate::snowflake::to_datetime(self.id)),
            "edited_timestamp": opt_ts(&self.edited_timestamp),
            "flags": self.flags,
            "components": self.components.0,
            "id": self.id.to_string(),
            "channel_id": self.channel_id.to_string(),
            "author": author,
            "pinned": self.pinned,
            "mention_everyone": self.mention_everyone,
            "tts": self.tts,
        });
        if let Some(r) = &self.message_reference {
            v["message_reference"] = r.0.clone();
        }
        if self.sticker_items.0.as_array().is_some_and(|a| !a.is_empty()) {
            v["sticker_items"] = self.sticker_items.0.clone();
        }
        if let Some(w) = self.webhook_id {
            v["webhook_id"] = json!(w.to_string());
        }
        if let Some(Value::Object(extra)) = self.extra.as_ref().map(|e| &e.0) {
            for (k, x) in extra {
                v[k.as_str()] = x.clone();
            }
        }
        v
    }
}

pub fn deleted_user_json(id: i64) -> Value {
    json!({
        "id": id.to_string(),
        "username": "Deleted User",
        "discriminator": "0",
        "global_name": null,
        "avatar": null,
        "public_flags": 0,
    })
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct InviteRow {
    pub code: String,
    pub guild_id: Option<i64>,
    pub channel_id: i64,
    pub inviter_id: Option<i64>,
    pub max_age: i32,
    pub max_uses: i32,
    pub uses: i32,
    pub temporary: bool,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
}

impl InviteRow {
    pub fn expired(&self) -> bool {
        self.expires_at.map(|e| e < Utc::now()).unwrap_or(false)
            || (self.max_uses > 0 && self.uses >= self.max_uses)
    }
}
