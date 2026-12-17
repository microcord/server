//! Announcement channels: following one from another server's channel, and
//! publishing (crossposting) a message to every follower.

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::channels::channel_access;
use super::webhooks::{WebhookRow, COLUMNS};
use super::{parse_id, Auth};
use crate::error::{ApiError, ApiResult};
use crate::models::channel_type;
use crate::permissions as perm;
use crate::state::State;
use crate::store::NewMessage;

/// Message flags: CROSSPOSTED on the original, IS_CROSSPOST on the copies.
const CROSSPOSTED: i32 = 1 << 0;
const IS_CROSSPOST: i32 = 1 << 1;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/channels/{channel_id}/followers", post(follow))
        .route("/channels/{channel_id}/messages/{message_id}/crosspost", post(crosspost))
}

fn wrong_type() -> ApiError {
    ApiError::coded(StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type")
}

#[derive(Deserialize)]
struct Follow {
    webhook_channel_id: String,
}

async fn follow(AxState(state): AxState<State>, Auth(me): Auth, Path(channel_id): Path<String>, Json(b): Json<Follow>) -> ApiResult<Json<Value>> {
    let src = channel_access(&state, &channel_id, me.id).await?;
    if src.ch.kind != channel_type::GUILD_NEWS {
        return Err(wrong_type());
    }
    let dst = channel_access(&state, &b.webhook_channel_id, me.id).await?;
    let dst_guild = dst.ch.guild_id.filter(|_| matches!(dst.ch.kind, 0 | 5)).ok_or_else(wrong_type)?;
    dst.require(perm::MANAGE_WEBHOOKS)?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM webhooks WHERE channel_id = $1").bind(dst.ch.id).fetch_one(&state.db).await?;
    if count >= state.cfg.limits.webhooks_per_channel {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 30007, format!("Maximum number of webhooks reached ({})", state.cfg.limits.webhooks_per_channel)));
    }
    let src_guild = src.ch.guild_id.unwrap_or_default();
    let existing: Option<i64> = sqlx::query_scalar("SELECT id FROM webhooks WHERE type = 2 AND channel_id = $1 AND source_channel_id = $2")
        .bind(dst.ch.id)
        .bind(src.ch.id)
        .fetch_optional(&state.db)
        .await?;
    let id = match existing {
        Some(id) => id,
        None => {
            let g = crate::db::guild(&state.db, src_guild).await?.ok_or_else(ApiError::unknown_guild)?;
            let name: String = format!("{} #{}", g.name, src.ch.name.as_deref().unwrap_or("")).chars().take(80).collect();
            let token: String = {
                use rand::Rng;
                rand::thread_rng().sample_iter(&rand::distributions::Alphanumeric).take(68).map(char::from).collect()
            };
            let id = state.next_id();
            let _row: WebhookRow = sqlx::query_as(&format!(
                "INSERT INTO webhooks (id, type, guild_id, channel_id, user_id, name, avatar, token, source_guild_id, source_channel_id) \
                 VALUES ($1, 2, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING {COLUMNS}"
            ))
            .bind(id)
            .bind(dst_guild)
            .bind(dst.ch.id)
            .bind(me.id)
            .bind(name)
            .bind(&g.icon)
            .bind(token)
            .bind(src_guild)
            .bind(src.ch.id)
            .fetch_one(&state.db)
            .await?;
            state.dispatch(
                crate::bus::Target::Guild { guild_id: dst_guild, channel_id: None },
                "WEBHOOKS_UPDATE",
                json!({"guild_id": dst_guild.to_string(), "channel_id": dst.ch.id.to_string()}),
            );
            super::audit::log(&state, dst_guild, me.id, 50, Some(id), None, json!([])).await;
            // A system message in the following channel, like Discord's "added ... to this channel".
            post_system(&state, dst_guild, dst.ch.id, me.id, format!("{} #{}", g.name, src.ch.name.as_deref().unwrap_or(""))).await?;
            id
        }
    };
    Ok(Json(json!({"channel_id": src.ch.id.to_string(), "webhook_id": id.to_string()})))
}

/// Type 12 (CHANNEL_FOLLOW_ADD) message in the channel that now follows.
async fn post_system(state: &State, guild_id: i64, channel_id: i64, author: i64, content: String) -> ApiResult<()> {
    let row = state
        .messages
        .insert(NewMessage {
            id: state.next_id(),
            channel_id,
            guild_id: Some(guild_id),
            author_id: author,
            content,
            tts: false,
            mention_everyone: false,
            mentions: vec![],
            mention_roles: vec![],
            kind: 12,
            flags: 0,
            nonce: None,
            embeds: json!([]),
            attachments: json!([]),
            sticker_items: json!([]),
            message_reference: None,
            webhook_id: None,
            author_override: None,
            extra: None,
        })
        .await?;
    let mut v = crate::views::messages_json(state, std::slice::from_ref(&row)).await?.remove(0);
    v["guild_id"] = json!(guild_id.to_string());
    state.dispatch(crate::bus::Target::Guild { guild_id, channel_id: Some(channel_id) }, "MESSAGE_CREATE", v);
    Ok(())
}

async fn crosspost(AxState(state): AxState<State>, Auth(me): Auth, Path((channel_id, message_id)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    if a.ch.kind != channel_type::GUILD_NEWS {
        return Err(wrong_type());
    }
    let mid = parse_id("message_id", &message_id)?;
    let m = state.messages.get(a.ch.id, mid).await?.ok_or_else(ApiError::unknown_message)?;
    a.require(perm::SEND_MESSAGES)?;
    if m.author_id != me.id {
        a.require(perm::MANAGE_MESSAGES)?;
    }
    if m.flags & CROSSPOSTED != 0 {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 40033, "This message has already been crossposted."));
    }
    if !matches!(m.kind, 0 | 19) {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50021, "Cannot execute action on a system message"));
    }
    let updated = state.messages.update_content(a.ch.id, mid, None, None, Some(m.flags | CROSSPOSTED)).await?.ok_or_else(ApiError::unknown_message)?;
    let mut v = crate::views::messages_json(&state, std::slice::from_ref(&updated)).await?.remove(0);
    v["guild_id"] = a.guild_id_json();
    state.dispatch(a.target(), "MESSAGE_UPDATE", v.clone());

    let src_guild = a.ch.guild_id.unwrap_or_default();
    let hooks: Vec<WebhookRow> = sqlx::query_as(&format!("SELECT {COLUMNS} FROM webhooks WHERE type = 2 AND source_channel_id = $1"))
        .bind(a.ch.id)
        .fetch_all(&state.db)
        .await?;
    for h in hooks {
        let copy = state
            .messages
            .insert(NewMessage {
                id: state.next_id(),
                channel_id: h.channel_id,
                guild_id: Some(h.guild_id),
                author_id: h.id,
                content: updated.content.clone(),
                tts: false,
                // Mentions point into the source server, so they ping nobody here.
                mention_everyone: false,
                mentions: vec![],
                mention_roles: vec![],
                kind: 0,
                flags: IS_CROSSPOST,
                nonce: None,
                embeds: updated.embeds.0.clone(),
                attachments: updated.attachments.0.clone(),
                sticker_items: json!([]),
                message_reference: Some(json!({
                    "type": 0, "message_id": mid.to_string(), "channel_id": a.ch.id.to_string(), "guild_id": src_guild.to_string()
                })),
                webhook_id: Some(h.id),
                author_override: Some(json!({
                    "id": h.id.to_string(), "username": h.name, "discriminator": "0000", "global_name": null,
                    "avatar": h.avatar, "bot": true, "public_flags": 0, "flags": 0
                })),
                extra: None,
            })
            .await?;
        let mut cv = crate::views::messages_json(&state, std::slice::from_ref(&copy)).await?.remove(0);
        cv["guild_id"] = json!(h.guild_id.to_string());
        state.dispatch(crate::bus::Target::Guild { guild_id: h.guild_id, channel_id: Some(h.channel_id) }, "MESSAGE_CREATE", cv);
    }
    Ok(Json(v))
}
