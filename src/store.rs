//! Message storage behind a trait, so large instances can move messages to a
//! wide-column store (ScyllaDB) without touching the API.

use async_trait::async_trait;
use sqlx::PgPool;

use crate::models::{MessageRow, MESSAGE_COLUMNS};

#[derive(Debug, Clone, Copy)]
pub enum Page {
    Latest,
    Before(i64),
    After(i64),
    Around(i64),
}

pub struct NewMessage {
    pub id: i64,
    pub channel_id: i64,
    pub guild_id: Option<i64>,
    pub author_id: i64,
    pub content: String,
    pub tts: bool,
    pub mention_everyone: bool,
    pub mentions: Vec<i64>,
    pub mention_roles: Vec<i64>,
    pub kind: i16,
    pub flags: i32,
    pub nonce: Option<String>,
    pub embeds: serde_json::Value,
    pub attachments: serde_json::Value,
    pub sticker_items: serde_json::Value,
    pub message_reference: Option<serde_json::Value>,
    pub webhook_id: Option<i64>,
    pub author_override: Option<serde_json::Value>,
    /// Merged into the message object (interaction fields, `microcord_e2ee`).
    pub extra: Option<serde_json::Value>,
}

#[async_trait]
pub trait MessageStore: Send + Sync {
    async fn insert(&self, m: NewMessage) -> anyhow::Result<MessageRow>;
    async fn get(&self, channel_id: i64, id: i64) -> anyhow::Result<Option<MessageRow>>;
    /// Newest first, like Discord.
    async fn list(&self, channel_id: i64, page: Page, limit: i64) -> anyhow::Result<Vec<MessageRow>>;
    async fn update_content(
        &self,
        channel_id: i64,
        id: i64,
        content: Option<String>,
        mentions: Option<(Vec<i64>, Vec<i64>, bool)>,
        flags: Option<i32>,
    ) -> anyhow::Result<Option<MessageRow>>;
    async fn delete(&self, channel_id: i64, id: i64) -> anyhow::Result<bool>;
    async fn bulk_delete(&self, channel_id: i64, ids: &[i64]) -> anyhow::Result<Vec<i64>>;
    async fn set_pinned(&self, channel_id: i64, id: i64, pinned: bool) -> anyhow::Result<bool>;
    async fn pinned(&self, channel_id: i64) -> anyhow::Result<Vec<MessageRow>>;
}

pub struct PgMessageStore {
    db: PgPool,
}

impl PgMessageStore {
    pub fn new(db: PgPool) -> Self {
        Self { db }
    }
}

#[async_trait]
impl MessageStore for PgMessageStore {
    async fn insert(&self, m: NewMessage) -> anyhow::Result<MessageRow> {
        let row = sqlx::query_as::<_, MessageRow>(&format!(
            "INSERT INTO messages (id, channel_id, guild_id, author_id, content, tts, mention_everyone, mentions, mention_roles, type, flags, nonce, embeds, message_reference, attachments, sticker_items, webhook_id, author_override, extra)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19) RETURNING {MESSAGE_COLUMNS}"
        ))
        .bind(m.id)
        .bind(m.channel_id)
        .bind(m.guild_id)
        .bind(m.author_id)
        .bind(&m.content)
        .bind(m.tts)
        .bind(m.mention_everyone)
        .bind(&m.mentions)
        .bind(&m.mention_roles)
        .bind(m.kind)
        .bind(m.flags)
        .bind(&m.nonce)
        .bind(sqlx::types::Json(&m.embeds))
        .bind(m.message_reference.as_ref().map(sqlx::types::Json))
        .bind(sqlx::types::Json(&m.attachments))
        .bind(sqlx::types::Json(&m.sticker_items))
        .bind(m.webhook_id)
        .bind(m.author_override.as_ref().map(sqlx::types::Json))
        .bind(m.extra.as_ref().map(sqlx::types::Json))
        .fetch_one(&self.db)
        .await?;
        sqlx::query("UPDATE channels SET last_message_id = $2 WHERE id = $1 AND (last_message_id IS NULL OR last_message_id < $2)")
            .bind(m.channel_id)
            .bind(m.id)
            .execute(&self.db)
            .await?;
        Ok(row)
    }

    async fn get(&self, channel_id: i64, id: i64) -> anyhow::Result<Option<MessageRow>> {
        Ok(sqlx::query_as::<_, MessageRow>(&format!(
            "SELECT {MESSAGE_COLUMNS} FROM messages WHERE channel_id = $1 AND id = $2"
        ))
        .bind(channel_id)
        .bind(id)
        .fetch_optional(&self.db)
        .await?)
    }

    async fn list(&self, channel_id: i64, page: Page, limit: i64) -> anyhow::Result<Vec<MessageRow>> {
        let q = |sql: &str| format!("SELECT {MESSAGE_COLUMNS} FROM messages WHERE channel_id = $1 {sql}");
        let rows = match page {
            Page::Latest => {
                sqlx::query_as::<_, MessageRow>(&q("ORDER BY id DESC LIMIT $2"))
                    .bind(channel_id)
                    .bind(limit)
                    .fetch_all(&self.db)
                    .await?
            }
            Page::Before(b) => {
                sqlx::query_as::<_, MessageRow>(&q("AND id < $2 ORDER BY id DESC LIMIT $3"))
                    .bind(channel_id)
                    .bind(b)
                    .bind(limit)
                    .fetch_all(&self.db)
                    .await?
            }
            Page::After(a) => {
                // Discord returns the messages right after `a`, newest first.
                let mut rows = sqlx::query_as::<_, MessageRow>(&q("AND id > $2 ORDER BY id ASC LIMIT $3"))
                    .bind(channel_id)
                    .bind(a)
                    .bind(limit)
                    .fetch_all(&self.db)
                    .await?;
                rows.reverse();
                rows
            }
            Page::Around(c) => {
                let half = limit / 2;
                let mut newer = sqlx::query_as::<_, MessageRow>(&q("AND id >= $2 ORDER BY id ASC LIMIT $3"))
                    .bind(channel_id)
                    .bind(c)
                    .bind(limit - half)
                    .fetch_all(&self.db)
                    .await?;
                newer.reverse();
                let older = sqlx::query_as::<_, MessageRow>(&q("AND id < $2 ORDER BY id DESC LIMIT $3"))
                    .bind(channel_id)
                    .bind(c)
                    .bind(half)
                    .fetch_all(&self.db)
                    .await?;
                newer.extend(older);
                newer
            }
        };
        Ok(rows)
    }

    async fn update_content(
        &self,
        channel_id: i64,
        id: i64,
        content: Option<String>,
        mentions: Option<(Vec<i64>, Vec<i64>, bool)>,
        flags: Option<i32>,
    ) -> anyhow::Result<Option<MessageRow>> {
        let (m_users, m_roles, m_everyone) = match mentions {
            Some((u, r, e)) => (Some(u), Some(r), Some(e)),
            None => (None, None, None),
        };
        Ok(sqlx::query_as::<_, MessageRow>(&format!(
            "UPDATE messages SET
                content = COALESCE($3, content),
                edited_timestamp = CASE WHEN $3 IS NULL THEN edited_timestamp ELSE now() END,
                mentions = COALESCE($4, mentions),
                mention_roles = COALESCE($5, mention_roles),
                mention_everyone = COALESCE($6, mention_everyone),
                flags = COALESCE($7, flags)
             WHERE channel_id = $1 AND id = $2 RETURNING {MESSAGE_COLUMNS}"
        ))
        .bind(channel_id)
        .bind(id)
        .bind(content)
        .bind(m_users)
        .bind(m_roles)
        .bind(m_everyone)
        .bind(flags)
        .fetch_optional(&self.db)
        .await?)
    }

    async fn delete(&self, channel_id: i64, id: i64) -> anyhow::Result<bool> {
        let r = sqlx::query("DELETE FROM messages WHERE channel_id = $1 AND id = $2")
            .bind(channel_id)
            .bind(id)
            .execute(&self.db)
            .await?;
        Ok(r.rows_affected() > 0)
    }

    async fn bulk_delete(&self, channel_id: i64, ids: &[i64]) -> anyhow::Result<Vec<i64>> {
        Ok(sqlx::query_scalar("DELETE FROM messages WHERE channel_id = $1 AND id = ANY($2) RETURNING id")
            .bind(channel_id)
            .bind(ids)
            .fetch_all(&self.db)
            .await?)
    }

    async fn set_pinned(&self, channel_id: i64, id: i64, pinned: bool) -> anyhow::Result<bool> {
        let r = sqlx::query("UPDATE messages SET pinned = $3 WHERE channel_id = $1 AND id = $2")
            .bind(channel_id)
            .bind(id)
            .bind(pinned)
            .execute(&self.db)
            .await?;
        if r.rows_affected() > 0 {
            sqlx::query("UPDATE channels SET last_pin_timestamp = now() WHERE id = $1")
                .bind(channel_id)
                .execute(&self.db)
                .await?;
        }
        Ok(r.rows_affected() > 0)
    }

    async fn pinned(&self, channel_id: i64) -> anyhow::Result<Vec<MessageRow>> {
        Ok(sqlx::query_as::<_, MessageRow>(&format!(
            "SELECT {MESSAGE_COLUMNS} FROM messages WHERE channel_id = $1 AND pinned ORDER BY id DESC LIMIT 50"
        ))
        .bind(channel_id)
        .fetch_all(&self.db)
        .await?)
    }
}
