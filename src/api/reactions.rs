//! Message reactions, with unicode or custom emojis.

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{delete, get, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::channels::{channel_access, Access};
use super::{no_content, parse_id, Auth};
use crate::error::{ApiError, ApiResult};
use crate::permissions as perm;
use crate::state::State;

/// Most distinct emojis on one message.
const MAX_EMOJIS: i64 = 20;

pub fn routes() -> Router<State> {
    let base = "/channels/{channel_id}/messages/{message_id}/reactions";
    Router::new()
        .route(base, delete(remove_all))
        .route(&format!("{base}/{{emoji}}"), get(list_users).delete(remove_emoji))
        .route(&format!("{base}/{{emoji}}/@me"), put(add_me).delete(remove_me))
        .route(&format!("{base}/{{emoji}}/{{user_id}}"), delete(remove_user))
        // Newer clients put the reaction type in the path.
        .route(&format!("{base}/{{emoji}}/{{kind}}/@me"), put(add_me_typed).delete(remove_me_typed))
        .route(&format!("{base}/{{emoji}}/{{kind}}/{{user_id}}"), delete(remove_user_typed))
}

async fn remove_user_typed(
    state: AxState<State>,
    auth: Auth,
    Path((c, m, emoji, _k, user_id)): Path<(String, String, String, String, String)>,
) -> ApiResult<Response> {
    remove_user(state, auth, Path((c, m, emoji, user_id))).await
}

struct Emoji {
    key: String,
    id: Option<i64>,
    name: String,
}

impl Emoji {
    fn json(&self) -> Value {
        json!({"id": self.id.map(|i| i.to_string()), "name": self.name})
    }
}

fn unknown_emoji() -> ApiError {
    ApiError::coded(StatusCode::BAD_REQUEST, 10014, "Unknown Emoji")
}

fn parse_emoji(raw: &str) -> ApiResult<Emoji> {
    let raw = raw.trim();
    if raw.is_empty() || raw.chars().count() > 32 {
        return Err(unknown_emoji());
    }
    if let Some((name, id)) = raw.split_once(':') {
        // name:id is a custom emoji. Whether it exists is checked when adding.
        let id: i64 = id.parse().map_err(|_| unknown_emoji())?;
        return Ok(Emoji { key: id.to_string(), id: Some(id), name: name.to_string() });
    }
    // A unicode emoji: no letters or digits on their own.
    if raw.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(unknown_emoji());
    }
    Ok(Emoji { key: raw.to_string(), id: None, name: raw.to_string() })
}

async fn load(state: &State, me: i64, channel_id: &str, message_id: &str) -> ApiResult<(Access, i64, i64)> {
    let a = channel_access(state, channel_id, me).await?;
    a.require(perm::READ_MESSAGE_HISTORY)?;
    let mid = parse_id("message_id", message_id)?;
    let m = state.messages.get(a.ch.id, mid).await?.ok_or_else(ApiError::unknown_message)?;
    Ok((a, mid, m.author_id))
}

fn event(a: &Access, mid: i64, e: &Emoji) -> Value {
    json!({
        "channel_id": a.ch.id.to_string(),
        "message_id": mid.to_string(),
        "guild_id": a.guild_id_json(),
        "emoji": e.json(),
        "burst": false,
        "type": 0,
    })
}

async fn add(state: State, me: i64, channel_id: String, message_id: String, emoji: String) -> ApiResult<Response> {
    let mut e = parse_emoji(&emoji)?;
    let (a, mid, author) = load(&state, me, &channel_id, &message_id).await?;
    if let Some(id) = e.id {
        let row = super::emojis::emoji(&state.db, id).await?.ok_or_else(unknown_emoji)?;
        if a.ch.guild_id != Some(row.guild_id) {
            // An emoji from another guild: the user must be in it and allowed external emojis.
            a.require(perm::USE_EXTERNAL_EMOJIS)?;
            if crate::db::member(&state.db, row.guild_id, me).await?.is_none() {
                return Err(unknown_emoji());
            }
        }
        e.name = row.name;
    }
    let existing: (i64, bool) = sqlx::query_as("SELECT count(DISTINCT emoji_key), bool_or(emoji_key = $2) FROM reactions WHERE message_id = $1")
        .bind(mid)
        .bind(&e.key)
        .fetch_one(&state.db)
        .await
        .map(|(c, b): (i64, Option<bool>)| (c, b.unwrap_or(false)))?;
    if !existing.1 {
        // Starting a new reaction needs ADD_REACTIONS; joining one doesn't.
        a.require(perm::ADD_REACTIONS)?;
        if existing.0 >= MAX_EMOJIS {
            return Err(ApiError::coded(StatusCode::BAD_REQUEST, 30010, "Maximum number of reactions reached (20)"));
        }
    }
    let inserted = sqlx::query(
        "INSERT INTO reactions (message_id, channel_id, user_id, emoji_key, emoji_id, emoji_name) VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING",
    )
    .bind(mid)
    .bind(a.ch.id)
    .bind(me)
    .bind(&e.key)
    .bind(e.id)
    .bind(&e.name)
    .execute(&state.db)
    .await?
    .rows_affected();
    if inserted > 0 {
        let mut ev = event(&a, mid, &e);
        ev["user_id"] = json!(me.to_string());
        ev["message_author_id"] = json!(author.to_string());
        ev["burst_colors"] = json!([]);
        if let Some(g) = a.ch.guild_id {
            if let Some(m) = crate::db::member(&state.db, g, me).await? {
                let u = crate::db::user(&state.db, me).await?;
                ev["member"] = m.json(u.as_ref());
            }
        }
        state.dispatch(a.target(), "MESSAGE_REACTION_ADD", ev);
    }
    Ok(no_content())
}

async fn remove(state: &State, a: &Access, mid: i64, e: &Emoji, user: i64) -> ApiResult<()> {
    let n = sqlx::query("DELETE FROM reactions WHERE message_id = $1 AND emoji_key = $2 AND user_id = $3")
        .bind(mid)
        .bind(&e.key)
        .bind(user)
        .execute(&state.db)
        .await?
        .rows_affected();
    if n > 0 {
        let mut ev = event(a, mid, e);
        ev["user_id"] = json!(user.to_string());
        state.dispatch(a.target(), "MESSAGE_REACTION_REMOVE", ev);
    }
    Ok(())
}

async fn add_me(AxState(state): AxState<State>, Auth(me): Auth, Path((c, m, emoji)): Path<(String, String, String)>) -> ApiResult<Response> {
    add(state, me.id, c, m, emoji).await
}

async fn add_me_typed(AxState(state): AxState<State>, Auth(me): Auth, Path((c, m, emoji, _k)): Path<(String, String, String, String)>) -> ApiResult<Response> {
    add(state, me.id, c, m, emoji).await
}

async fn remove_me(AxState(state): AxState<State>, Auth(me): Auth, Path((c, m, emoji)): Path<(String, String, String)>) -> ApiResult<Response> {
    let e = parse_emoji(&emoji)?;
    let (a, mid, _) = load(&state, me.id, &c, &m).await?;
    remove(&state, &a, mid, &e, me.id).await?;
    Ok(no_content())
}

async fn remove_me_typed(
    AxState(state): AxState<State>,
    auth: Auth,
    Path((c, m, emoji, _k)): Path<(String, String, String, String)>,
) -> ApiResult<Response> {
    remove_me(AxState(state), auth, Path((c, m, emoji))).await
}

async fn remove_user(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((c, m, emoji, user_id)): Path<(String, String, String, String)>,
) -> ApiResult<Response> {
    let e = parse_emoji(&emoji)?;
    let (a, mid, _) = load(&state, me.id, &c, &m).await?;
    let uid = parse_id("user_id", &user_id)?;
    if uid != me.id {
        a.require(perm::MANAGE_MESSAGES)?;
    }
    remove(&state, &a, mid, &e, uid).await?;
    Ok(no_content())
}

async fn remove_emoji(AxState(state): AxState<State>, Auth(me): Auth, Path((c, m, emoji)): Path<(String, String, String)>) -> ApiResult<Response> {
    let e = parse_emoji(&emoji)?;
    let (a, mid, _) = load(&state, me.id, &c, &m).await?;
    a.require(perm::MANAGE_MESSAGES)?;
    sqlx::query("DELETE FROM reactions WHERE message_id = $1 AND emoji_key = $2").bind(mid).bind(&e.key).execute(&state.db).await?;
    state.dispatch(a.target(), "MESSAGE_REACTION_REMOVE_EMOJI", event(&a, mid, &e));
    Ok(no_content())
}

async fn remove_all(AxState(state): AxState<State>, Auth(me): Auth, Path((c, m)): Path<(String, String)>) -> ApiResult<Response> {
    let (a, mid, _) = load(&state, me.id, &c, &m).await?;
    a.require(perm::MANAGE_MESSAGES)?;
    sqlx::query("DELETE FROM reactions WHERE message_id = $1").bind(mid).execute(&state.db).await?;
    state.dispatch(
        a.target(),
        "MESSAGE_REACTION_REMOVE_ALL",
        json!({"channel_id": a.ch.id.to_string(), "message_id": mid.to_string(), "guild_id": a.guild_id_json()}),
    );
    Ok(no_content())
}

#[derive(Deserialize)]
struct ListQuery {
    after: Option<String>,
    limit: Option<i64>,
}

async fn list_users(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path((c, m, emoji)): Path<(String, String, String)>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Value>> {
    let e = parse_emoji(&emoji)?;
    let (_, mid, _) = load(&state, me.id, &c, &m).await?;
    let after = match q.after.as_deref() {
        Some(s) => parse_id("after", s)?,
        None => 0,
    };
    let limit = q.limit.unwrap_or(25).clamp(1, 100);
    let ids: Vec<i64> = sqlx::query_scalar("SELECT user_id FROM reactions WHERE message_id = $1 AND emoji_key = $2 AND user_id > $3 ORDER BY user_id LIMIT $4")
        .bind(mid)
        .bind(&e.key)
        .bind(after)
        .bind(limit)
        .fetch_all(&state.db)
        .await?;
    let users = crate::db::users(&state.db, &ids).await?;
    Ok(Json(Value::Array(ids.iter().filter_map(|i| users.get(i)).map(|u| u.public_json()).collect())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emoji_parsing() {
        assert_eq!(parse_emoji("👍").unwrap().name, "👍");
        assert_eq!(parse_emoji("🏳️‍🌈").unwrap().key, "🏳️‍🌈");
        assert!(parse_emoji("abc").is_err());
        assert_eq!(parse_emoji("blob:123").unwrap().key, "123");
        assert!(parse_emoji("blob:abc").is_err());
        assert!(parse_emoji("").is_err());
    }
}
