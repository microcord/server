//! Forum and media channel helpers the clients call while listing posts, plus the
//! soundboard "which server is this sound from" lookup.

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};

use super::channels::channel_access;
use super::{parse_id, Auth};
use crate::error::{ApiError, ApiResult};
use crate::models::channel_type as ct;
use crate::permissions as perm;
use crate::state::State;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/channels/{channel_id}/post-data", post(post_data))
        .route("/channels/{channel_id}/media-post-preview", get(media_post_preview))
        .route("/soundboard-sounds/{sound_id}/guild/{guild_id}", get(sound_guild))
}

#[derive(Deserialize)]
struct PostDataBody {
    #[serde(default)]
    thread_ids: Vec<Value>,
}

fn id_of(v: &Value) -> Option<i64> {
    match v {
        Value::String(s) => s.parse().ok(),
        Value::Number(n) => n.as_i64(),
        _ => None,
    }
}

/// POST /channels/{id}/post-data: owner and first message for each listed post of a
/// forum or media channel. Posts that are gone or not in this channel are left out.
async fn post_data(AxState(state): AxState<State>, Auth(me): Auth, Path(channel_id): Path<String>, Json(b): Json<PostDataBody>) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    if !ct::is_forum(a.ch.kind) {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50024, "Cannot execute action on this channel type"));
    }
    if !a.has(perm::VIEW_CHANNEL | perm::READ_MESSAGE_HISTORY) {
        return Err(ApiError::missing_permissions());
    }
    if b.thread_ids.len() > 100 {
        return Err(ApiError::field("thread_ids", "BASE_TYPE_MAX_LENGTH", "Must be 100 or fewer in length."));
    }
    let gid = a.ch.guild_id.ok_or_else(ApiError::unknown_channel)?;
    let mut threads = Map::new();
    for tid in b.thread_ids.iter().filter_map(id_of) {
        let Some(t) = crate::db::channel(&state.db, tid).await? else { continue };
        if t.parent_id != Some(a.ch.id) || t.kind == ct::PRIVATE_THREAD {
            continue;
        }
        let owner = match t.owner_id {
            Some(oid) => match crate::db::member(&state.db, gid, oid).await? {
                Some(m) => {
                    let u = crate::db::user(&state.db, oid).await?;
                    let mut v = m.json(u.as_ref());
                    if let Some(o) = v.as_object_mut() {
                        o.remove("guild_id");
                    }
                    v
                }
                None => Value::Null,
            },
            None => Value::Null,
        };
        let first = match state.messages.get(tid, tid).await? {
            Some(m) => {
                let mut v = crate::views::messages_json(&state, &[m]).await?;
                crate::views::with_reactions(&state, me.id, &mut v).await?;
                v.pop().unwrap_or(Value::Null)
            }
            None => Value::Null,
        };
        threads.insert(tid.to_string(), json!({"owner": owner, "first_message": first}));
    }
    Ok(Json(json!({"threads": threads})))
}

/// GET /channels/{thread_id}/media-post-preview: a short preview of a media channel post.
async fn media_post_preview(AxState(state): AxState<State>, Auth(me): Auth, Path(channel_id): Path<String>) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    let t = &a.ch;
    let parent = match t.parent_id {
        Some(p) => crate::db::channel(&state.db, p).await?,
        None => None,
    };
    let parent = parent.filter(|p| p.kind == ct::GUILD_MEDIA && t.kind == ct::PUBLIC_THREAD).ok_or_else(ApiError::unknown_channel)?;
    let gid = t.guild_id.ok_or_else(ApiError::unknown_channel)?;
    let g = crate::db::guild(&state.db, gid).await?.ok_or_else(ApiError::unknown_guild)?;
    let first = state.messages.get(t.id, t.id).await?.ok_or_else(ApiError::unknown_message)?;
    let v = crate::views::messages_json(&state, &[first]).await?.pop().unwrap_or(Value::Null);
    let media = v["attachments"].as_array().and_then(|atts| {
        atts.iter()
            .find(|x| x["content_type"].as_str().is_some_and(|c| c.starts_with("image/") || c.starts_with("video/")))
            .cloned()
    });
    let content = v["content"].as_str().unwrap_or("");
    let description: String = content.chars().take(64).collect();
    let mut out = json!({
        "guild_id": gid.to_string(),
        "guild_name": g.name,
        "guild_icon": g.icon,
        "channel_id": t.id.to_string(),
        "parent_channel_id": parent.id.to_string(),
        "message_id": t.id.to_string(),
        "author_id": v["author"]["id"],
        "title": t.name,
        "description": description,
        "has_media_attachment": media.is_some(),
    });
    if let Some(m) = media {
        out["thumbnail"] = m;
    }
    Ok(Json(json!({"media": out})))
}

/// GET /soundboard-sounds/{sound_id}/guild/{guild_id}: the discoverable guild a sound
/// belongs to. Guilds that are not discoverable (and that the caller is not in) are hidden.
async fn sound_guild(AxState(state): AxState<State>, Auth(me): Auth, Path((sound_id, guild_id)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let sid = parse_id("sound_id", &sound_id)?;
    let gid = parse_id("guild_id", &guild_id)?;
    let g = crate::db::guild(&state.db, gid).await?.ok_or_else(ApiError::unknown_guild)?;
    let member = crate::db::member(&state.db, gid, me.id).await?.is_some();
    if !member && !g.features.iter().any(|f| f == "DISCOVERABLE") {
        return Err(ApiError::unknown_guild());
    }
    let exists: Option<i64> = sqlx::query_scalar("SELECT sound_id FROM soundboard_sounds WHERE guild_id = $1 AND sound_id = $2").bind(gid).bind(sid).fetch_optional(&state.db).await?;
    if exists.is_none() {
        return Err(ApiError::coded(StatusCode::NOT_FOUND, 10097, "Unknown Soundboard Sound"));
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM members WHERE guild_id = $1").bind(gid).fetch_one(&state.db).await?;
    Ok(Json(json!({
        "id": gid.to_string(),
        "name": g.name,
        "icon": g.icon,
        "splash": g.splash,
        "discovery_splash": g.discovery_splash,
        "banner": g.banner,
        "description": g.description,
        "features": g.features,
        "preferred_locale": g.preferred_locale,
        "premium_tier": g.premium_tier,
        "vanity_url_code": g.vanity_url_code,
        "approximate_member_count": count,
        "approximate_presence_count": 0,
        "emojis": [],
        "stickers": [],
    })))
}
