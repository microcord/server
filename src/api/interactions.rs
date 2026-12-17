//! Interactions: a user runs a command, presses a button or submits a modal; the
//! app answers through the callback route, by gateway or through its own HTTP
//! endpoint, then follows up through the interaction's webhook token.

use std::time::Duration;

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};

use super::applications::{self as apps, AppRow, CommandRow, Runner};
use super::uploads::MessageBody;
use super::{no_content, parse_id, Auth};
use crate::bus::Target;
use crate::error::{ApiError, ApiResult};
use crate::models::{channel_type, MessageRow, UserRow};
use crate::permissions as perm;
use crate::state::State;
use crate::store::NewMessage;

/// base64("interaction:"); interaction tokens start with it, like Discord's.
pub const TOKEN_PREFIX: &str = "aW50ZXJhY3Rpb246";
/// Followups and edits stay possible this long after the interaction.
const TOKEN_LIFETIME_SECS: i64 = 15 * 60;

const EPHEMERAL: i32 = 1 << 6;
const LOADING: i32 = 1 << 7;
const SUPPRESS_EMBEDS: i32 = 1 << 2;
const SUPPRESS_NOTIFICATIONS: i32 = 1 << 12;
const COMPONENTS_V2: i32 = 1 << 15;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/interactions", post(create))
        .route("/interactions/{interaction_id}/{token}/callback", post(callback))
}

pub fn is_token(t: &str) -> bool {
    t.starts_with(TOKEN_PREFIX)
}

fn unknown_interaction() -> ApiError {
    ApiError::coded(StatusCode::NOT_FOUND, 10062, "Unknown interaction")
}

// ---- components ---------------------------------------------------------------------

fn bad_component(path: &str, msg: &str) -> ApiError {
    ApiError::field(path, "COMPONENT_INVALID", msg.to_string())
}

fn check_one(c: &Value, path: &str, depth: u8, count: &mut usize, ids: &mut Vec<String>) -> ApiResult<()> {
    *count += 1;
    let t = c["type"].as_i64().ok_or_else(|| bad_component(&format!("{path}.type"), "Component type is required"))?;
    let mut custom_id = |required: bool| -> ApiResult<()> {
        match c["custom_id"].as_str() {
            Some(id) if !id.is_empty() && id.chars().count() <= 100 => {
                if ids.iter().any(|x| x == id) {
                    return Err(ApiError::field(&format!("{path}.custom_id"), "COMPONENT_CUSTOM_ID_DUPLICATED", "Component custom id cannot be duplicated"));
                }
                ids.push(id.to_string());
                Ok(())
            }
            None if !required => Ok(()),
            _ => Err(bad_component(&format!("{path}.custom_id"), "Must be between 1 and 100 in length.")),
        }
    };
    match t {
        // Action row: up to 5 buttons or one select menu or one text input.
        1 => {
            let kids = c["components"].as_array().ok_or_else(|| bad_component(&format!("{path}.components"), "Action rows need components"))?;
            if kids.is_empty() || kids.len() > 5 {
                return Err(bad_component(&format!("{path}.components"), "Action rows hold 1 to 5 components"));
            }
            for (i, k) in kids.iter().enumerate() {
                if k["type"].as_i64() == Some(1) {
                    return Err(bad_component(&format!("{path}.components.{i}"), "Action rows can't nest"));
                }
                check_one(k, &format!("{path}.components.{i}"), depth + 1, count, ids)?;
            }
        }
        // Button: link buttons carry a url, premium ones a sku, the rest a custom_id.
        2 => {
            let style = c["style"].as_i64().unwrap_or(0);
            if !(1..=6).contains(&style) {
                return Err(bad_component(&format!("{path}.style"), "Invalid button style"));
            }
            if c["label"].as_str().is_some_and(|l| l.chars().count() > 80) {
                return Err(ApiError::field(&format!("{path}.label"), "BASE_TYPE_MAX_LENGTH", "Must be 80 or fewer in length."));
            }
            match style {
                5 => {
                    let ok = c["url"].as_str().and_then(|u| url::Url::parse(u).ok()).is_some_and(|u| matches!(u.scheme(), "http" | "https" | "discord"));
                    if !ok || c.get("custom_id").is_some_and(|v| !v.is_null()) {
                        return Err(bad_component(&format!("{path}.url"), "Link buttons need a url and no custom_id"));
                    }
                }
                6 => {}
                _ => custom_id(true)?,
            }
        }
        // Select menus.
        3 | 5 | 6 | 7 | 8 => {
            custom_id(true)?;
            if t == 3 {
                let opts = c["options"].as_array().map(|o| o.len()).unwrap_or(0);
                if opts == 0 || opts > 25 {
                    return Err(bad_component(&format!("{path}.options"), "Select menus hold 1 to 25 options"));
                }
            }
            let min = c["min_values"].as_i64().unwrap_or(1);
            let max = c["max_values"].as_i64().unwrap_or(1);
            if !(0..=25).contains(&min) || !(1..=25).contains(&max) || min > max {
                return Err(bad_component(&format!("{path}.min_values"), "Invalid min_values or max_values"));
            }
        }
        // Text input (modals only; the caller checks where it sits).
        4 => {
            custom_id(true)?;
        }
        // Components v2 layout pieces.
        9 | 10 | 11 | 12 | 13 | 14 | 17 | 18 => {
            if depth > 3 {
                return Err(bad_component(path, "Components nest too deep"));
            }
            if let Some(kids) = c["components"].as_array() {
                for (i, k) in kids.iter().enumerate() {
                    check_one(k, &format!("{path}.components.{i}"), depth + 1, count, ids)?;
                }
            }
            if let Some(acc) = c.get("accessory").filter(|v| !v.is_null()) {
                check_one(acc, &format!("{path}.accessory"), depth + 1, count, ids)?;
            }
            if let Some(cmp) = c.get("component").filter(|v| !v.is_null()) {
                check_one(cmp, &format!("{path}.component"), depth + 1, count, ids)?;
            }
        }
        _ => return Err(bad_component(&format!("{path}.type"), "Unknown component type")),
    }
    Ok(())
}

/// Checks a message's components and returns them as stored.
pub fn check_components(list: &[Value]) -> ApiResult<Value> {
    let mut count = 0;
    let mut ids = vec![];
    for (i, c) in list.iter().enumerate() {
        check_one(c, &format!("components.{i}"), 0, &mut count, &mut ids)?;
    }
    let v1 = list.iter().all(|c| c["type"].as_i64() == Some(1));
    if (v1 && list.len() > 5) || count > 40 {
        return Err(ApiError::field("components", "BASE_TYPE_MAX_LENGTH", "Too many components"));
    }
    Ok(Value::Array(list.to_vec()))
}

/// The component with this custom_id anywhere in a message or modal.
fn find_component<'a>(v: &'a Value, id: &str) -> Option<&'a Value> {
    match v {
        Value::Array(a) => a.iter().find_map(|c| find_component(c, id)),
        Value::Object(o) => {
            if o.get("custom_id").and_then(|x| x.as_str()) == Some(id) {
                return Some(v);
            }
            ["components", "accessory", "component"].iter().find_map(|k| o.get(*k).and_then(|s| find_component(s, id)))
        }
        _ => None,
    }
}

// ---- rows -----------------------------------------------------------------------------

#[derive(sqlx::FromRow, Clone)]
pub struct InteractionRow {
    pub id: i64,
    pub application_id: i64,
    #[sqlx(rename = "type")]
    pub kind: i16,
    pub token: String,
    pub user_id: i64,
    pub guild_id: Option<i64>,
    pub channel_id: i64,
    pub context: i16,
    pub nonce: Option<String>,
    pub source_message_id: Option<i64>,
    pub data: sqlx::types::Json<Value>,
    pub callback_type: Option<i16>,
    pub response_message_id: Option<i64>,
    pub modal: Option<sqlx::types::Json<Value>>,
    pub created_at: chrono::DateTime<Utc>,
}

const IX_COLUMNS: &str = "id, application_id, type, token, user_id, guild_id, channel_id, context, nonce, source_message_id, data, callback_type, response_message_id, modal, created_at";

pub async fn lookup(state: &State, id: i64) -> ApiResult<Option<InteractionRow>> {
    by_id(state, id).await
}

async fn by_id(state: &State, id: i64) -> ApiResult<Option<InteractionRow>> {
    Ok(sqlx::query_as::<_, InteractionRow>(&format!("SELECT {IX_COLUMNS} FROM interactions WHERE id = $1")).bind(id).fetch_optional(&state.db).await?)
}

async fn by_token(state: &State, application_id: &str, token: &str) -> ApiResult<InteractionRow> {
    let aid = parse_id("webhook_id", application_id)?;
    let ix = sqlx::query_as::<_, InteractionRow>(&format!("SELECT {IX_COLUMNS} FROM interactions WHERE token = $1")).bind(token).fetch_optional(&state.db).await?;
    let ix = ix.filter(|i| i.application_id == aid).ok_or_else(|| ApiError::coded(StatusCode::NOT_FOUND, 10015, "Unknown Webhook"))?;
    if (Utc::now() - ix.created_at).num_seconds() > TOKEN_LIFETIME_SECS {
        return Err(ApiError::coded(StatusCode::UNAUTHORIZED, 50027, "Invalid Webhook Token"));
    }
    Ok(ix)
}

fn new_token(id: i64) -> String {
    use base64::Engine;
    use rand::Rng;
    let mut b = [0u8; 48];
    rand::thread_rng().fill(&mut b[..]);
    let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    // "interaction:" is 12 bytes, so encoding the rest separately keeps the prefix intact.
    format!("{TOKEN_PREFIX}{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!("{id}:{secret}")))
}

// ---- creating an interaction ----------------------------------------------------------

#[derive(Deserialize)]
struct CreateInteraction {
    #[serde(rename = "type")]
    kind: i16,
    application_id: Option<String>,
    guild_id: Option<String>,
    channel_id: String,
    #[serde(default)]
    data: Value,
    nonce: Option<Value>,
    message_id: Option<String>,
}

struct Prepared {
    app: AppRow,
    data: Value,
    source: Option<Value>,
    source_id: Option<i64>,
    via_guild: bool,
    command_name: Option<String>,
    command_type: Option<i64>,
}

async fn create(AxState(state): AxState<State>, Auth(me): Auth, body: MessageBody<CreateInteraction>) -> ApiResult<Response> {
    if me.bot {
        return Err(ApiError::coded(StatusCode::FORBIDDEN, 20001, "Bots cannot use this endpoint"));
    }
    let b = body.payload;
    let a = super::channels::channel_access(&state, &b.channel_id, me.id).await?;
    if let (Some(g), Some(want)) = (a.ch.guild_id, b.guild_id.as_deref()) {
        if want != g.to_string() {
            return Err(ApiError::unknown_channel());
        }
    }
    let nonce = match &b.nonce {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
    };
    if nonce.as_ref().is_some_and(|n| n.len() > 25) {
        return Err(ApiError::field("nonce", "BASE_TYPE_MAX_LENGTH", "Must be 25 or fewer in length."));
    }
    let context: i64 = match a.ch.guild_id {
        Some(_) => 0,
        None => {
            let bot_dm = a.ch.kind == channel_type::DM && {
                let mut found = false;
                for r in a.recipients.iter().filter(|r| **r != me.id) {
                    found |= apps::app_by_bot(&state, *r).await?.is_some();
                }
                found
            };
            if bot_dm { 1 } else { 2 }
        }
    };
    let (roles, perms, is_owner) = match a.ch.guild_id {
        Some(g) => apps::guild_runner_parts(&state, g, me.id).await?,
        None => (vec![], 0, false),
    };
    let runner = Runner {
        user_id: me.id,
        guild_id: a.ch.guild_id,
        roles: &roles,
        perms,
        is_owner,
        channel_id: if channel_type::is_thread(a.ch.kind) { a.ch.parent_id } else { Some(a.ch.id) },
        context,
    };
    let p = match b.kind {
        2 | 4 => prepare_command(&state, &me, &a, &runner, &b, body.files).await?,
        3 => prepare_component(&state, &me, &a, &b).await?,
        5 => prepare_modal(&state, &me, &b, a.ch.id).await?,
        _ => return Err(ApiError::field("type", "BASE_TYPE_CHOICES", "Value must be one of {2, 3, 4, 5}.")),
    };
    if (b.kind == 2 || b.kind == 4) && a.ch.guild_id.is_some() && p.via_guild && !a.has(perm::USE_APPLICATION_COMMANDS) {
        return Err(ApiError::missing_permissions());
    }
    let id = state.next_id();
    let token = new_token(id);
    let mut data = p.data.clone();
    if let Some(n) = &p.command_name {
        data["name"] = json!(n);
    }
    sqlx::query(
        "INSERT INTO interactions (id, application_id, type, token, user_id, guild_id, channel_id, context, nonce, source_message_id, data)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
    )
    .bind(id)
    .bind(p.app.id)
    .bind(b.kind)
    .bind(&token)
    .bind(me.id)
    .bind(a.ch.guild_id)
    .bind(a.ch.id)
    .bind(context as i16)
    .bind(&nonce)
    .bind(p.source_id)
    .bind(sqlx::types::Json(&data))
    .execute(&state.db)
    .await?;
    let ix = by_id(&state, id).await?.ok_or_else(unknown_interaction)?;
    // The client learns the id now, so it can match the later success or failure.
    if b.kind != 4 {
        state.dispatch(Target::User(me.id), "INTERACTION_CREATE", json!({"id": id.to_string(), "nonce": nonce}));
    }
    let payload = interaction_payload(&state, &ix, &p, &me, &a, context).await?;
    deliver(state.clone(), ix, p.app, payload);
    let _ = (p.command_type, p.source);
    Ok(no_content())
}

async fn prepare_command(
    state: &State,
    me: &UserRow,
    a: &super::channels::Access,
    r: &Runner<'_>,
    b: &CreateInteraction,
    files: Vec<super::uploads::InlineFile>,
) -> ApiResult<Prepared> {
    let cid = b.data["id"].as_str().map(|s| parse_id("data.id", s)).transpose()?.ok_or_else(|| ApiError::field("data.id", "BASE_TYPE_REQUIRED", "This field is required"))?;
    let cmd: CommandRow = apps::command(state, cid).await?.ok_or_else(|| ApiError::coded(StatusCode::NOT_FOUND, 10063, "Unknown application command"))?;
    if let Some(want) = &b.application_id {
        if *want != cmd.application_id.to_string() {
            return Err(ApiError::coded(StatusCode::NOT_FOUND, 10063, "Unknown application command"));
        }
    }
    let app = apps::app(state, cmd.application_id).await?.ok_or_else(apps::unknown_application)?;
    if cmd.guild_id.is_some() && cmd.guild_id != a.ch.guild_id {
        return Err(ApiError::coded(StatusCode::NOT_FOUND, 10063, "Unknown application command"));
    }
    // How the app reaches this user here.
    let via_guild = match a.ch.guild_id {
        Some(g) => apps::is_installed(state, app.id, apps::INSTALL_GUILD, g).await?,
        None => app.bot_user_id.is_some_and(|bot| a.recipients.contains(&bot)),
    };
    let via_user = apps::is_installed(state, app.id, apps::INSTALL_USER, me.id).await?;
    if !apps::can_run(state, &app, &cmd, r, via_guild, via_user).await? {
        return Err(ApiError::coded(StatusCode::FORBIDDEN, 50001, "Missing Access"));
    }
    if b.data["version"].as_str().is_some_and(|v| v != cmd.version.to_string()) {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 50035, "This command is outdated, please try again in a few minutes"));
    }
    let mut data = json!({"id": cmd.id.to_string(), "name": cmd.name, "type": cmd.kind});
    if let Some(g) = cmd.guild_id {
        data["guild_id"] = json!(g.to_string());
    }
    let mut resolved = json!({});
    if cmd.kind == 1 {
        let opts = b.data.get("options").cloned().unwrap_or_else(|| json!([]));
        let checked = check_options(cmd.data.0.get("options").unwrap_or(&json!([])), &opts, b.kind == 4, "data.options")?;
        collect_resolved(state, a, &checked, &mut resolved).await?;
        if b.kind == 2 {
            // Attachment options point at files sent with the interaction.
            if let Some(atts) = b.data.get("attachments").and_then(|v| v.as_array()) {
                let refs: Vec<super::uploads::AttachmentRef> = atts.iter().filter_map(|x| serde_json::from_value(x.clone()).ok()).collect();
                if !refs.is_empty() || !files.is_empty() {
                    let built = super::uploads::build_attachments(state, me.id, a.ch.id, Some(refs), files).await?;
                    let mut m = serde_json::Map::new();
                    for (i, att) in built.into_iter().enumerate() {
                        let key = atts.get(i).and_then(|x| x["id"].as_str().map(str::to_string).or_else(|| x["id"].as_i64().map(|n| n.to_string()))).unwrap_or_else(|| i.to_string());
                        m.insert(key, att);
                    }
                    resolved["attachments"] = Value::Object(m);
                }
            }
        }
        if checked.as_array().is_some_and(|a| !a.is_empty()) {
            data["options"] = checked;
        }
    } else {
        let target = b.data["target_id"].as_str().map(|s| parse_id("data.target_id", s)).transpose()?.ok_or_else(|| ApiError::field("data.target_id", "BASE_TYPE_REQUIRED", "This field is required"))?;
        data["target_id"] = json!(target.to_string());
        match cmd.kind {
            2 => {
                let u = crate::db::user(&state.db, target).await?.ok_or_else(ApiError::unknown_user)?;
                resolved["users"] = json!({ target.to_string(): u.public_json() });
                if let Some(g) = a.ch.guild_id {
                    if let Some(m) = crate::db::member(&state.db, g, target).await? {
                        let mut mj = m.json(None);
                        mj.as_object_mut().map(|o| o.remove("user"));
                        resolved["members"] = json!({ target.to_string(): mj });
                    }
                }
            }
            3 => {
                let m = state.messages.get(a.ch.id, target).await?.ok_or_else(ApiError::unknown_message)?;
                let v = crate::views::messages_json(state, std::slice::from_ref(&m)).await?.remove(0);
                resolved["messages"] = json!({ target.to_string(): v });
            }
            _ => {}
        }
    }
    if resolved.as_object().is_some_and(|o| !o.is_empty()) {
        data["resolved"] = resolved;
    }
    Ok(Prepared { app, data, source: None, source_id: None, via_guild, command_name: Some(cmd.name.clone()), command_type: Some(cmd.kind as i64) })
}

/// Checks submitted options against the command's definition and keeps only known ones.
fn check_options(def: &Value, given: &Value, autocomplete: bool, path: &str) -> ApiResult<Value> {
    let defs = def.as_array().cloned().unwrap_or_default();
    let given = given.as_array().cloned().unwrap_or_default();
    let mut out = vec![];
    for (i, g) in given.iter().enumerate() {
        let name = g["name"].as_str().unwrap_or("");
        let d = defs.iter().find(|d| d["name"].as_str() == Some(name)).ok_or_else(|| ApiError::field(&format!("{path}.{i}.name"), "BASE_TYPE_INVALID", "Unknown option"))?;
        let t = d["type"].as_i64().unwrap_or(0);
        let mut o = json!({"name": name, "type": t});
        if t <= 2 {
            o["options"] = check_options(&d["options"], &g["options"], autocomplete, &format!("{path}.{i}.options"))?;
        } else {
            let v = g["value"].clone();
            let ok = match t {
                3 => v.as_str().is_some_and(|s| s.chars().count() <= 6000),
                4 => v.as_i64().is_some(),
                10 => v.as_f64().is_some(),
                5 => v.is_boolean(),
                6 | 7 | 8 | 9 | 11 => v.as_str().is_some_and(|s| s.parse::<i64>().is_ok()),
                _ => false,
            };
            let focused = g["focused"].as_bool() == Some(true);
            if !ok && !(autocomplete && focused) {
                return Err(ApiError::field(&format!("{path}.{i}.value"), "BASE_TYPE_INVALID", "Invalid option value"));
            }
            if !focused {
                if let Some(choices) = d["choices"].as_array().filter(|c| !c.is_empty()) {
                    if !choices.iter().any(|c| c["value"] == v) {
                        return Err(ApiError::field(&format!("{path}.{i}.value"), "BASE_TYPE_CHOICES", "Value must be one of the choices"));
                    }
                }
            }
            o["value"] = v;
            if focused {
                o["focused"] = json!(true);
            }
        }
        out.push(o);
    }
    if !autocomplete {
        for d in &defs {
            if d["required"].as_bool() == Some(true) && !out.iter().any(|o| o["name"] == d["name"]) {
                return Err(ApiError::field(path, "BASE_TYPE_REQUIRED", format!("Option {} is required", d["name"].as_str().unwrap_or(""))));
            }
        }
    }
    Ok(Value::Array(out))
}

async fn collect_resolved(state: &State, a: &super::channels::Access, opts: &Value, resolved: &mut Value) -> ApiResult<()> {
    let mut stack: Vec<Value> = opts.as_array().cloned().unwrap_or_default();
    while let Some(o) = stack.pop() {
        if let Some(sub) = o["options"].as_array() {
            stack.extend(sub.iter().cloned());
            continue;
        }
        let t = o["type"].as_i64().unwrap_or(0);
        let Some(id) = o["value"].as_str().and_then(|s| s.parse::<i64>().ok()) else { continue };
        let key = id.to_string();
        match t {
            6 | 9 => {
                if let Some(u) = crate::db::user(&state.db, id).await? {
                    resolved["users"][&key] = u.public_json();
                    if let Some(g) = a.ch.guild_id {
                        if let Some(m) = crate::db::member(&state.db, g, id).await? {
                            let mut mj = m.json(None);
                            mj.as_object_mut().map(|o| o.remove("user"));
                            resolved["members"][&key] = mj;
                        }
                    }
                    continue;
                }
                if t == 6 {
                    return Err(ApiError::unknown_user());
                }
                if let Some(g) = a.ch.guild_id {
                    let r = crate::db::role(&state.db, g, id).await?.ok_or_else(ApiError::unknown_role)?;
                    resolved["roles"][&key] = r.json();
                }
            }
            8 => {
                let g = a.ch.guild_id.ok_or_else(ApiError::unknown_role)?;
                let r = crate::db::role(&state.db, g, id).await?.ok_or_else(ApiError::unknown_role)?;
                resolved["roles"][&key] = r.json();
            }
            7 => {
                let c = crate::db::channel(&state.db, id).await?.filter(|c| c.guild_id == a.ch.guild_id || c.id == a.ch.id).ok_or_else(ApiError::unknown_channel)?;
                let mut cj = json!({"id": key, "type": c.kind, "name": c.name, "permissions": "0"});
                if let Some(p) = c.parent_id {
                    cj["parent_id"] = json!(p.to_string());
                }
                if let Some(ctx) = &a.ctx {
                    cj["permissions"] = json!(crate::db::channel_perms(&state.db, ctx, &c).await?.to_string());
                }
                resolved["channels"][&key] = cj;
            }
            _ => {}
        }
    }
    Ok(())
}

/// The message a component sits on: a stored message or an ephemeral one.
async fn source_message(state: &State, me: &UserRow, channel_id: i64, mid: i64) -> ApiResult<(Value, i64)> {
    if let Some(m) = state.messages.get(channel_id, mid).await? {
        let author = m.webhook_id.unwrap_or(m.author_id);
        let v = crate::views::messages_json(state, std::slice::from_ref(&m)).await?.remove(0);
        return Ok((v, author));
    }
    let row: Option<(sqlx::types::Json<Value>, i64)> =
        sqlx::query_as("SELECT e.data, i.application_id FROM ephemeral_messages e JOIN interactions i ON i.id = e.interaction_id WHERE e.id = $1 AND e.user_id = $2 AND e.channel_id = $3")
            .bind(mid)
            .bind(me.id)
            .bind(channel_id)
            .fetch_optional(&state.db)
            .await?;
    let (v, aid) = row.ok_or_else(ApiError::unknown_message)?;
    Ok((v.0, aid))
}

async fn prepare_component(state: &State, me: &UserRow, a: &super::channels::Access, b: &CreateInteraction) -> ApiResult<Prepared> {
    let mid = parse_id("message_id", b.message_id.as_deref().unwrap_or(""))?;
    let (msg, author) = source_message(state, me, a.ch.id, mid).await?;
    // The message's author is the app's bot (or, for interaction replies, the app).
    let app = match apps::app_by_bot(state, author).await? {
        Some(x) => x,
        None => apps::app(state, author).await?.ok_or_else(ApiError::unknown_message)?,
    };
    let custom_id = b.data["custom_id"].as_str().unwrap_or("");
    let comp = find_component(&msg["components"], custom_id).ok_or_else(|| bad_component("data.custom_id", "Unknown component"))?;
    if comp["disabled"].as_bool() == Some(true) {
        return Err(bad_component("data.custom_id", "Component is disabled"));
    }
    let ctype = comp["type"].as_i64().unwrap_or(0);
    let mut data = json!({"custom_id": custom_id, "component_type": ctype});
    if (3..=8).contains(&ctype) && ctype != 4 {
        let values = b.data["values"].as_array().cloned().unwrap_or_default();
        let min = comp["min_values"].as_i64().unwrap_or(1) as usize;
        let max = comp["max_values"].as_i64().unwrap_or(1) as usize;
        if values.len() < min || values.len() > max {
            return Err(bad_component("data.values", "Wrong number of values"));
        }
        if ctype == 3 {
            let allowed: Vec<&Value> = comp["options"].as_array().map(|o| o.iter().map(|x| &x["value"]).collect()).unwrap_or_default();
            if values.iter().any(|v| !allowed.contains(&v)) {
                return Err(bad_component("data.values", "Unknown option"));
            }
        } else {
            let mut resolved = json!({});
            let typed: Vec<Value> = values.iter().map(|v| json!({"type": match ctype { 5 => 6, 6 => 8, 8 => 7, _ => 9 }, "value": v})).collect();
            collect_resolved(state, a, &Value::Array(typed), &mut resolved).await?;
            data["resolved"] = resolved;
        }
        data["values"] = Value::Array(values);
    }
    Ok(Prepared { app, data, source: Some(msg), source_id: Some(mid), via_guild: true, command_name: None, command_type: None })
}

async fn prepare_modal(state: &State, me: &UserRow, b: &CreateInteraction, channel_id: i64) -> ApiResult<Prepared> {
    let opener = parse_id("data.id", b.data["id"].as_str().unwrap_or(""))?;
    // A modal answers where it was opened, so it can't be aimed at another channel.
    let ix = by_id(state, opener)
        .await?
        .filter(|i| i.user_id == me.id && i.callback_type == Some(9) && i.channel_id == channel_id)
        .ok_or_else(unknown_interaction)?;
    let modal = ix.modal.as_ref().map(|m| m.0.clone()).unwrap_or_default();
    let custom_id = b.data["custom_id"].as_str().unwrap_or("");
    if modal["custom_id"].as_str() != Some(custom_id) {
        return Err(bad_component("data.custom_id", "Unknown modal"));
    }
    // Keep only inputs that the modal had, with their submitted values.
    let mut rows = vec![];
    let mut stack: Vec<Value> = b.data["components"].as_array().cloned().unwrap_or_default();
    while let Some(c) = stack.pop() {
        if let Some(k) = c["components"].as_array() {
            stack.extend(k.iter().cloned());
            continue;
        }
        if let Some(k) = c.get("component").filter(|v| v.is_object()) {
            stack.push(k.clone());
            continue;
        }
        let Some(id) = c["custom_id"].as_str() else { continue };
        let Some(def) = find_component(&modal["components"], id) else { continue };
        let mut out = json!({"type": def["type"], "custom_id": id});
        if def["type"] == 4 {
            let v = c["value"].as_str().unwrap_or("");
            let max = def["max_length"].as_u64().unwrap_or(4000) as usize;
            let min = def["min_length"].as_u64().unwrap_or(0) as usize;
            let n = v.chars().count();
            if n > max || n < min || (def["required"].as_bool().unwrap_or(true) && n == 0) {
                return Err(bad_component("data.components", "Invalid text input value"));
            }
            out["value"] = json!(v);
        } else if let Some(vals) = c["values"].as_array() {
            let max = def["max_values"].as_u64().unwrap_or(25).min(25) as usize;
            if vals.len() > max || vals.iter().any(|v| v.as_str().is_none_or(|s| s.len() > 100)) {
                return Err(bad_component("data.components", "Invalid select values"));
            }
            out["values"] = Value::Array(vals.clone());
        }
        if rows.len() >= 25 {
            return Err(bad_component("data.components", "Too many components"));
        }
        rows.push(json!({"type": 1, "components": [out]}));
    }
    rows.reverse();
    let app = apps::app(state, ix.application_id).await?.ok_or_else(apps::unknown_application)?;
    Ok(Prepared {
        app,
        data: json!({"custom_id": custom_id, "components": rows}),
        source: None,
        source_id: ix.source_message_id,
        via_guild: true,
        command_name: ix.data.0["name"].as_str().map(str::to_string),
        command_type: None,
    })
}

/// The interaction object the app receives.
async fn interaction_payload(state: &State, ix: &InteractionRow, p: &Prepared, me: &UserRow, a: &super::channels::Access, context: i64) -> ApiResult<Value> {
    let mut chan = json!({"id": a.ch.id.to_string(), "type": a.ch.kind, "name": a.ch.name, "flags": 0});
    if let Some(g) = a.ch.guild_id {
        chan["guild_id"] = json!(g.to_string());
    }
    if let Some(par) = a.ch.parent_id {
        chan["parent_id"] = json!(par.to_string());
    }
    let installed_guild = match ix.guild_id {
        Some(g) => apps::is_installed(state, p.app.id, apps::INSTALL_GUILD, g).await?,
        None => false,
    };
    let mut owners = serde_json::Map::new();
    if installed_guild {
        owners.insert("0".into(), json!(ix.guild_id.unwrap().to_string()));
    } else if context == 1 {
        owners.insert("0".into(), json!("0"));
    }
    if apps::is_installed(state, p.app.id, apps::INSTALL_USER, me.id).await? {
        owners.insert("1".into(), json!(me.id.to_string()));
    }
    // What the bot itself may do in this channel.
    let mut app_perms: u64 = 0;
    if let (Some(g), Some(bot)) = (ix.guild_id, p.app.bot_user_id) {
        if let Some(ctx) = crate::db::perm_context(&state.db, g, bot).await? {
            app_perms = crate::db::channel_perms(&state.db, &ctx, &a.ch).await?;
        }
    }
    if app_perms == 0 {
        app_perms = perm::VIEW_CHANNEL | perm::SEND_MESSAGES | perm::EMBED_LINKS | perm::ATTACH_FILES | perm::USE_EXTERNAL_EMOJIS | perm::ADD_REACTIONS | perm::READ_MESSAGE_HISTORY;
    }
    let mut v = json!({
        "id": ix.id.to_string(),
        "application_id": p.app.id.to_string(),
        "type": ix.kind,
        "data": ix.data.0,
        "channel_id": a.ch.id.to_string(),
        "channel": chan,
        "token": ix.token,
        "version": 1,
        "app_permissions": app_perms.to_string(),
        "locale": me.locale,
        "entitlements": super::entitlements::active(state, p.app.id, me.id, ix.guild_id).await?,
        "entitlement_sku_ids": [],
        "authorizing_integration_owners": Value::Object(owners),
        "context": context,
        "attachment_size_limit": state.cfg.limits.attachment_max_bytes,
    });
    match ix.guild_id {
        Some(g) => {
            v["guild_id"] = json!(g.to_string());
            if let Some(gr) = crate::db::guild(&state.db, g).await? {
                v["guild"] = json!({"id": g.to_string(), "locale": gr.preferred_locale, "features": gr.features});
                v["guild_locale"] = json!(gr.preferred_locale);
            }
            if let Some(m) = crate::db::member(&state.db, g, me.id).await? {
                let mut mj = m.json(Some(me));
                mj["permissions"] = json!(a.perms.to_string());
                v["member"] = mj;
            }
        }
        None => v["user"] = me.public_json(),
    }
    if let Some(src) = &p.source {
        v["message"] = src.clone();
    } else if ix.kind == 5 {
        if let Some(mid) = ix.source_message_id {
            if let Ok((m, _)) = source_message(state, me, a.ch.id, mid).await {
                v["message"] = m;
            }
        }
    }
    Ok(v)
}

fn sign(a: &AppRow, timestamp: &str, body: &[u8]) -> Option<String> {
    use ed25519_dalek::Signer;
    let bytes: [u8; 32] = a.signing_key.as_slice().try_into().ok()?;
    let key = ed25519_dalek::SigningKey::from_bytes(&bytes);
    let mut msg = timestamp.as_bytes().to_vec();
    msg.extend_from_slice(body);
    Some(key.sign(&msg).to_bytes().iter().map(|b| format!("{b:02x}")).collect())
}

async fn post_signed(state: &State, a: &AppRow, url: &str, payload: &Value, corrupt: bool) -> Result<(u16, Value), String> {
    let parsed = reqwest::Url::parse(url).map_err(|_| "Invalid URL".to_string())?;
    let cfg = &state.cfg.applications;
    if !crate::unfurl::outbound_allowed(&parsed, cfg.allow_private_endpoints) {
        return Err("This address can't be reached from here".into());
    }
    let body = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    let ts = Utc::now().timestamp().to_string();
    let mut sig = sign(a, &ts, &body).ok_or("No signing key")?;
    if corrupt {
        sig.replace_range(0..2, if sig.starts_with("00") { "11" } else { "00" });
    }
    let client = crate::unfurl::outbound_client(cfg.allow_private_endpoints, cfg.interaction_timeout_ms);
    let res = client
        .post(parsed)
        .header("content-type", "application/json")
        .header("x-signature-ed25519", sig)
        .header("x-signature-timestamp", ts)
        .body(body)
        .send()
        .await
        .map_err(|e| format!("Request failed: {}", e.without_url()))?;
    let status = res.status().as_u16();
    let text = crate::unfurl::read_capped(res, MAX_RESPONSE_BYTES).await.ok_or("The response was too large")?;
    let v = serde_json::from_slice(&text).unwrap_or(Value::Null);
    Ok((status, v))
}

/// The most an interactions endpoint may send back. Responses are JSON
/// messages, so this is far above anything legitimate.
const MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// Like Discord: the endpoint must answer a signed PING with a PONG and turn away a bad signature.
pub async fn verify_endpoint(state: &State, a: &AppRow, url: &str) -> Result<(), String> {
    let cfg = &state.cfg.applications;
    let parsed = reqwest::Url::parse(url).map_err(|_| "Invalid URL".to_string())?;
    if parsed.scheme() != "https" && !cfg.allow_private_endpoints {
        return Err("The URL must use https".into());
    }
    if !crate::unfurl::outbound_allowed(&parsed, cfg.allow_private_endpoints) {
        return Err("This address can't be reached from here".into());
    }
    if !cfg.verify_endpoints {
        return Ok(());
    }
    let ping = json!({"id": "0", "application_id": a.id.to_string(), "type": 1, "token": "verification", "version": 1, "user": null});
    let (status, body) = post_signed(state, a, url, &ping, false).await?;
    if status != 200 || body["type"].as_i64() != Some(1) {
        return Err("The specified interactions endpoint url could not be verified.".into());
    }
    let (status, _) = post_signed(state, a, url, &ping, true).await?;
    if (200..300).contains(&status) {
        return Err("The endpoint accepted a request with a bad signature.".into());
    }
    Ok(())
}

/// Hands the interaction to the app and starts the clock.
fn deliver(state: State, ix: InteractionRow, app: AppRow, payload: Value) {
    let timeout = Duration::from_millis(state.cfg.applications.interaction_timeout_ms);
    let state2 = state.clone();
    let ix2 = ix.clone();
    tokio::spawn(async move {
        match &app.interactions_endpoint_url {
            Some(url) => match post_signed(&state, &app, url, &payload, false).await {
                Ok((200, resp)) => {
                    let kind = resp["type"].as_i64().unwrap_or(0) as i16;
                    let data = resp.get("data").cloned().unwrap_or(Value::Null);
                    if let Err(e) = respond(&state, &ix, kind, data, vec![]).await {
                        tracing::debug!("interaction {} endpoint reply rejected: {e:?}", ix.id);
                    }
                }
                Ok((status, _)) => tracing::debug!("interaction {} endpoint answered {status}", ix.id),
                Err(e) => tracing::debug!("interaction {} endpoint failed: {e}", ix.id),
            },
            None => {
                if let Some(bot) = app.bot_user_id {
                    state.dispatch(Target::User(bot), "INTERACTION_CREATE", payload);
                }
            }
        }
    });
    tokio::spawn(async move {
        tokio::time::sleep(timeout).await;
        let timed_out = sqlx::query("UPDATE interactions SET callback_type = -1 WHERE id = $1 AND callback_type IS NULL")
            .bind(ix2.id)
            .execute(&state2.db)
            .await
            .map(|r| r.rows_affected() > 0)
            .unwrap_or(false);
        if timed_out && ix2.kind != 4 {
            state2.dispatch(Target::User(ix2.user_id), "INTERACTION_FAILURE", json!({"id": ix2.id.to_string(), "nonce": ix2.nonce, "reason_code": 2}));
        }
    });
}

// ---- answering ------------------------------------------------------------------------

#[derive(Deserialize)]
struct CallbackBody {
    #[serde(rename = "type")]
    kind: i16,
    #[serde(default)]
    data: Value,
}

#[derive(Deserialize, Default)]
struct CallbackQuery {
    #[serde(default, deserialize_with = "crate::qbool::opt")]
    with_response: Option<bool>,
}

async fn callback(
    AxState(state): AxState<State>,
    Path((interaction_id, token)): Path<(String, String)>,
    Query(q): Query<CallbackQuery>,
    body: MessageBody<CallbackBody>,
) -> ApiResult<Response> {
    let id = parse_id("interaction_id", &interaction_id)?;
    let ix = by_id(&state, id).await?.filter(|i| crate::auth::ct_eq(i.token.as_bytes(), token.as_bytes())).ok_or_else(unknown_interaction)?;
    let b = body.payload;
    let msg = respond(&state, &ix, b.kind, b.data, body.files).await?;
    if q.with_response.unwrap_or(false) {
        let mut res = json!({"interaction": {
            "id": ix.id.to_string(), "type": ix.kind,
            "response_message_id": msg.as_ref().map(|m| m["id"].clone()),
            "response_message_loading": b.kind == 5,
            "response_message_ephemeral": msg.as_ref().is_some_and(|m| m["flags"].as_i64().unwrap_or(0) & EPHEMERAL as i64 != 0),
        }});
        if let Some(m) = msg {
            res["resource"] = json!({"type": b.kind, "message": m});
        }
        return Ok(Json(res).into_response());
    }
    Ok(no_content())
}

/// Applies one callback. Returns the message it made or changed, if any.
async fn respond(state: &State, ix: &InteractionRow, kind: i16, data: Value, files: Vec<super::uploads::InlineFile>) -> ApiResult<Option<Value>> {
    let allowed = match ix.kind {
        2 => matches!(kind, 4 | 5 | 9 | 10 | 12),
        3 => matches!(kind, 4 | 5 | 6 | 7 | 9 | 10),
        4 => kind == 8,
        5 => matches!(kind, 4..=7),
        _ => false,
    };
    if !allowed {
        return Err(ApiError::field("type", "INTERACTION_RESPONSE_TYPE_INVALID", "Interaction response type is invalid for this interaction"));
    }
    if (kind == 7 || kind == 6) && ix.source_message_id.is_none() {
        return Err(ApiError::field("type", "INTERACTION_RESPONSE_TYPE_INVALID", "Interaction response type is invalid for this interaction"));
    }
    if kind == 9 {
        check_modal(&data)?;
    }
    // Claim the interaction; the timeout or another answer may have won.
    let claimed = sqlx::query("UPDATE interactions SET callback_type = $2 WHERE id = $1 AND callback_type IS NULL AND created_at > now() - make_interval(secs => $3)")
        .bind(ix.id)
        .bind(kind)
        .bind(state.cfg.applications.interaction_timeout_ms as f64 / 1000.0 + 0.5)
        .execute(&state.db)
        .await?
        .rows_affected()
        > 0;
    if !claimed {
        let now = by_id(state, ix.id).await?;
        return Err(match now.and_then(|n| n.callback_type) {
            Some(t) if t >= 0 => ApiError::coded(StatusCode::BAD_REQUEST, 40060, "Interaction has already been acknowledged."),
            _ => unknown_interaction(),
        });
    }
    let user = Target::User(ix.user_id);
    if !matches!(kind, 8 | 9) {
        // The client clears its "thinking" state before the reply lands.
        state.dispatch(user.clone(), "INTERACTION_SUCCESS", json!({"id": ix.id.to_string(), "nonce": ix.nonce}));
    }
    let out = match kind {
        4 | 5 => {
            let m = post_message(state, ix, &data, files, kind == 5, true).await?;
            sqlx::query("UPDATE interactions SET response_message_id = $2 WHERE id = $1").bind(ix.id).bind(m["id"].as_str().and_then(|s| s.parse::<i64>().ok())).execute(&state.db).await?;
            Some(m)
        }
        6 => None,
        7 => Some(edit_source(state, ix, &data, files).await?),
        8 => {
            let choices = data["choices"].as_array().cloned().unwrap_or_default();
            if choices.len() > 25 {
                return Err(ApiError::field("data.choices", "BASE_TYPE_MAX_LENGTH", "Must be 25 or fewer in length."));
            }
            state.dispatch(user, "APPLICATION_COMMAND_AUTOCOMPLETE_RESPONSE", json!({"choices": choices, "nonce": ix.nonce}));
            return Ok(None);
        }
        9 => {
            sqlx::query("UPDATE interactions SET modal = $2 WHERE id = $1").bind(ix.id).bind(sqlx::types::Json(&data)).execute(&state.db).await?;
            let app = apps::app(state, ix.application_id).await?.ok_or_else(apps::unknown_application)?;
            state.dispatch(
                user,
                "INTERACTION_MODAL_CREATE",
                json!({
                    "id": ix.id.to_string(), "nonce": ix.nonce, "channel_id": ix.channel_id.to_string(),
                    "custom_id": data["custom_id"], "title": data["title"], "components": data["components"],
                    "application": app.partial_json(None),
                }),
            );
            return Ok(None);
        }
        // Launch activity / premium required: nothing to show here.
        _ => None,
    };
    Ok(out)
}

fn check_modal(d: &Value) -> ApiResult<()> {
    let title = d["title"].as_str().unwrap_or("");
    if !(1..=45).contains(&title.chars().count()) {
        return Err(ApiError::field("data.title", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 45 in length."));
    }
    if !d["custom_id"].as_str().is_some_and(|c| (1..=100).contains(&c.chars().count())) {
        return Err(ApiError::field("data.custom_id", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 100 in length."));
    }
    let comps = d["components"].as_array().cloned().unwrap_or_default();
    if comps.is_empty() || comps.len() > 5 {
        return Err(ApiError::field("data.components", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 5 in length."));
    }
    check_components(&comps).map(|_| ())
}

/// Mentions an app's reply may make, by allowed_mentions; roles and @everyone only in guilds.
async fn reply_mentions(state: &State, guild_id: Option<i64>, channel_id: i64, content: &str, am: &Value) -> ApiResult<(Vec<i64>, Vec<i64>, bool)> {
    let parsed = super::messages::parse_mentions(content);
    let parse: Option<Vec<&str>> = am.get("parse").and_then(|p| p.as_array()).map(|a| a.iter().filter_map(|x| x.as_str()).collect());
    let list = |k: &str| am.get(k).and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().and_then(|s| s.parse::<i64>().ok())).collect::<Vec<i64>>());
    let all = am.is_null() || (parse.is_none() && list("users").is_none() && list("roles").is_none());
    let has = |k: &str| all || parse.as_ref().is_some_and(|p| p.contains(&k));
    let pick = |found: &[i64], kind: &str| -> Vec<i64> {
        if has(kind) {
            found.to_vec()
        } else if let Some(l) = list(kind) {
            found.iter().copied().filter(|x| l.contains(x)).collect()
        } else {
            vec![]
        }
    };
    let mut users = pick(&parsed.users, "users");
    match guild_id {
        Some(g) => {
            let known = crate::db::members_by_ids(&state.db, g, &users).await?;
            users.retain(|u| known.iter().any(|m| m.user_id == *u));
            let all_roles = crate::db::roles(&state.db, g).await?;
            let roles = pick(&parsed.roles, "roles").into_iter().filter(|r| *r != g && all_roles.iter().any(|x| x.id == *r)).collect();
            Ok((users, roles, parsed.everyone && has("everyone")))
        }
        None => {
            let rec = crate::db::recipients(&state.db, channel_id).await?;
            users.retain(|u| rec.contains(u));
            Ok((users, vec![], false))
        }
    }
}

fn message_kind(ix: &InteractionRow) -> i16 {
    match ix.kind {
        3 => 19,
        5 if ix.source_message_id.is_some() => 19,
        _ => match ix.data.0["type"].as_i64() {
            Some(2) | Some(3) => 23,
            _ => 20,
        },
    }
}

async fn metadata(state: &State, ix: &InteractionRow, original: Option<i64>) -> ApiResult<(Value, Value)> {
    let user = crate::db::user(&state.db, ix.user_id).await?.map(|u| u.public_json()).unwrap_or(Value::Null);
    let mut owners = serde_json::Map::new();
    if let Some(g) = ix.guild_id {
        if apps::is_installed(state, ix.application_id, apps::INSTALL_GUILD, g).await? {
            owners.insert("0".into(), json!(g.to_string()));
        }
    }
    if apps::is_installed(state, ix.application_id, apps::INSTALL_USER, ix.user_id).await? {
        owners.insert("1".into(), json!(ix.user_id.to_string()));
    }
    let mut meta = json!({
        "id": ix.id.to_string(),
        "type": ix.kind,
        "user": user,
        "authorizing_integration_owners": Value::Object(owners),
    });
    if let Some(n) = ix.data.0["name"].as_str() {
        meta["name"] = json!(n);
        meta["command_type"] = ix.data.0["type"].clone();
    }
    if let Some(o) = original {
        meta["original_response_message_id"] = json!(o.to_string());
    }
    if ix.kind == 3 {
        meta["interacted_message_id"] = json!(ix.source_message_id.map(|m| m.to_string()));
    }
    if ix.kind == 2 && ix.data.0["type"].as_i64().is_some_and(|t| t == 2 || t == 3) {
        meta["target_id"] = ix.data.0["target_id"].clone();
    }
    let legacy = json!({"id": ix.id.to_string(), "type": ix.kind, "name": ix.data.0["name"].as_str().unwrap_or(""), "user": user});
    Ok((meta, legacy))
}

/// Without Mention Everyone, no @everyone/@here and only mentionable roles.
async fn restrict_mentions(state: &State, guild_id: i64, perms: u64, roles: &mut Vec<i64>, everyone: &mut bool) -> ApiResult<()> {
    if perms & perm::MENTION_EVERYONE == 0 {
        *everyone = false;
        let mentionable: Vec<i64> = sqlx::query_scalar("SELECT id FROM roles WHERE guild_id = $1 AND mentionable").bind(guild_id).fetch_all(&state.db).await?;
        roles.retain(|r| mentionable.contains(r));
    }
    Ok(())
}

/// What the member who ran an interaction may do in its channel now: nothing
/// while timed out or held for a quarantined name.
async fn invoker_perms(state: &State, guild_id: i64, channel_id: i64, user_id: i64) -> ApiResult<u64> {
    let (Some(ctx), Some(ch)) = (crate::db::perm_context(&state.db, guild_id, user_id).await?, crate::db::channel(&state.db, channel_id).await?) else {
        return Ok(0);
    };
    let p = crate::db::channel_perms(&state.db, &ctx, &ch).await?;
    if p & perm::ADMINISTRATOR == 0 {
        if let Some(m) = crate::db::member(&state.db, guild_id, user_id).await? {
            if m.communication_disabled_until.is_some_and(|t| t > chrono::Utc::now()) || m.flags & super::automod::QUARANTINED_NAME != 0 {
                return Ok(p & perm::VIEW_CHANNEL);
            }
        }
    }
    Ok(p)
}

/// Posts the reply or a followup as the app's bot. Ephemeral messages go to the user alone.
async fn post_message(state: &State, ix: &InteractionRow, d: &Value, files: Vec<super::uploads::InlineFile>, deferred: bool, initial: bool) -> ApiResult<Value> {
    let app = apps::app(state, ix.application_id).await?.ok_or_else(apps::unknown_application)?;
    let author_id = app.bot_user_id.unwrap_or(app.id);
    let flags_in = d["flags"].as_i64().unwrap_or(0) as i32;
    let mut flags = flags_in & (EPHEMERAL | SUPPRESS_EMBEDS | SUPPRESS_NOTIFICATIONS | COMPONENTS_V2);
    if deferred {
        flags |= LOADING;
    }
    let content = if deferred { String::new() } else { d["content"].as_str().unwrap_or("").to_string() };
    if content.chars().count() > state.cfg.limits.message_length {
        return Err(ApiError::field("data.content", "BASE_TYPE_MAX_LENGTH", format!("Must be {} or fewer in length.", state.cfg.limits.message_length)));
    }
    let mut embeds = if deferred { vec![] } else { d["embeds"].as_array().cloned().unwrap_or_default() };
    embeds.truncate(10);
    let components = match d["components"].as_array() {
        Some(c) if !deferred && !c.is_empty() => check_components(c)?,
        _ => json!([]),
    };
    let refs: Option<Vec<super::uploads::AttachmentRef>> = d.get("attachments").and_then(|a| serde_json::from_value(a.clone()).ok());
    let has_files = !files.is_empty() || refs.as_ref().is_some_and(|r| !r.is_empty());
    let has_poll = d.get("poll").is_some_and(|p| !p.is_null());
    // An app that isn't installed in this guild (a user-installed one) speaks
    // with the invoking member's permissions: without them its reply stays
    // between the app and the member, like Discord does.
    let mut speaker: Option<u64> = None;
    if let Some(g) = ix.guild_id {
        if flags & EPHEMERAL == 0 && !apps::is_installed(state, app.id, apps::INSTALL_GUILD, g).await? {
            let p = invoker_perms(state, g, ix.channel_id, ix.user_id).await?;
            let needed = perm::VIEW_CHANNEL | perm::SEND_MESSAGES | perm::USE_EXTERNAL_APPS;
            if p & needed != needed || (has_files && p & perm::ATTACH_FILES == 0) {
                flags |= EPHEMERAL;
            } else {
                if p & perm::EMBED_LINKS == 0 {
                    embeds.clear();
                }
                speaker = Some(p);
            }
        }
    }
    if !deferred && content.trim().is_empty() && embeds.is_empty() && !has_files && components.as_array().is_some_and(|c| c.is_empty()) && !has_poll {
        return Err(ApiError::cannot_send_empty());
    }
    let refs = refs.map(|v| v.into_iter().filter(|r| r.uploaded_filename.is_none()).collect());
    let attachments = super::uploads::build_attachments(state, author_id, ix.channel_id, refs, files).await?;
    let (users, mut roles, mut everyone) = reply_mentions(state, ix.guild_id, ix.channel_id, &content, &d["allowed_mentions"]).await?;
    if let (Some(p), Some(g)) = (speaker, ix.guild_id) {
        restrict_mentions(state, g, p, &mut roles, &mut everyone).await?;
        if !deferred && !content.is_empty() {
            let member_roles = crate::db::member(&state.db, g, ix.user_id).await?.map(|m| m.roles).unwrap_or_default();
            let parent = crate::db::channel(&state.db, ix.channel_id).await?.and_then(|c| c.parent_id);
            let parsed = super::messages::parse_mentions(&content);
            super::automod::check_message(
                state,
                super::automod::Candidate {
                    guild_id: g,
                    channel_id: ix.channel_id,
                    parent_id: parent,
                    author_id: ix.user_id,
                    message_id: None,
                    roles: &member_roles,
                    exempt: p & (perm::MANAGE_GUILD | perm::ADMINISTRATOR) != 0,
                    content: &content,
                    mentions: parsed.users.len() + parsed.roles.len(),
                },
            )
            .await?;
        }
    }
    let original = if initial { None } else { ix.response_message_id };
    let (meta, legacy) = metadata(state, ix, original).await?;
    let mut extra = json!({"application_id": app.id.to_string(), "interaction_metadata": meta});
    if initial {
        extra["interaction"] = legacy;
    }
    let message_reference = ix.source_message_id.filter(|_| message_kind(ix) == 19).map(|m| {
        json!({"type": 0, "message_id": m.to_string(), "channel_id": ix.channel_id.to_string(), "guild_id": ix.guild_id.map(|g| g.to_string())})
    });
    let kind = if initial { message_kind(ix) } else { 0 };
    let id = state.next_id();
    if flags & EPHEMERAL != 0 {
        let bot = crate::db::user(&state.db, author_id).await?;
        let mention_users = crate::db::users(&state.db, &users).await?;
        let mut v = json!({
            "id": id.to_string(), "type": kind, "content": content, "channel_id": ix.channel_id.to_string(),
            "author": bot.map(|b| b.public_json()).unwrap_or_else(|| crate::models::deleted_user_json(author_id)),
            "attachments": attachments, "embeds": embeds, "components": components,
            "mentions": users.iter().filter_map(|u| mention_users.get(u).map(|x| x.public_json())).collect::<Vec<_>>(),
            "mention_roles": roles.iter().map(|r| r.to_string()).collect::<Vec<_>>(), "mention_everyone": false,
            "pinned": false, "tts": false, "timestamp": crate::snowflake::to_datetime(id).to_rfc3339(), "edited_timestamp": null,
            "flags": flags, "webhook_id": app.id.to_string(),
        });
        if let Some(r) = message_reference {
            v["message_reference"] = r;
        }
        if let Value::Object(e) = extra {
            for (k, x) in e {
                v[k.as_str()] = x;
            }
        }
        sqlx::query("INSERT INTO ephemeral_messages (id, interaction_id, user_id, channel_id, data) VALUES ($1,$2,$3,$4,$5)")
            .bind(id)
            .bind(ix.id)
            .bind(ix.user_id)
            .bind(ix.channel_id)
            .bind(sqlx::types::Json(&v))
            .execute(&state.db)
            .await?;
        let mut event = v.clone();
        if let Some(g) = ix.guild_id {
            event["guild_id"] = json!(g.to_string());
        }
        state.dispatch(Target::User(ix.user_id), "MESSAGE_CREATE", event);
        return Ok(v);
    }
    let row = state
        .messages
        .insert(NewMessage {
            id,
            channel_id: ix.channel_id,
            guild_id: ix.guild_id,
            author_id,
            content,
            tts: d["tts"].as_bool().unwrap_or(false),
            mention_everyone: everyone,
            mentions: users.clone(),
            mention_roles: roles,
            kind,
            flags,
            nonce: None,
            embeds: Value::Array(embeds),
            attachments: Value::Array(attachments),
            sticker_items: json!([]),
            message_reference,
            webhook_id: Some(app.id),
            author_override: None,
            extra: None,
        })
        .await?;
    sqlx::query("UPDATE messages SET components = $2, extra = $3 WHERE id = $1").bind(row.id).bind(sqlx::types::Json(&components)).bind(sqlx::types::Json(&extra)).execute(&state.db).await?;
    if has_poll {
        let p = super::polls::parse(&d["poll"], true)?;
        super::polls::insert(state, row.id, ix.channel_id, author_id, &p).await?;
    }
    let row = MessageRow { components: sqlx::types::Json(components), extra: Some(sqlx::types::Json(extra)), ..row };
    if !users.is_empty() {
        sqlx::query(
            "INSERT INTO read_states (user_id, channel_id, last_message_id, mention_count)
             SELECT u, $2, 0, 1 FROM unnest($1::bigint[]) AS u
             ON CONFLICT (user_id, channel_id) DO UPDATE SET mention_count = read_states.mention_count + 1",
        )
        .bind(&users)
        .bind(ix.channel_id)
        .execute(&state.db)
        .await?;
    }
    let v = crate::views::messages_json(state, std::slice::from_ref(&row)).await?.remove(0);
    let mut event = v.clone();
    let target = match ix.guild_id {
        Some(g) => {
            event["guild_id"] = json!(g.to_string());
            Target::Guild { guild_id: g, channel_id: Some(ix.channel_id) }
        }
        None => Target::Users(crate::db::recipients(&state.db, ix.channel_id).await?),
    };
    state.dispatch(target.clone(), "MESSAGE_CREATE", event);
    if !deferred {
        crate::unfurl::spawn(state, target, ix.guild_id, ix.channel_id, row.id, row.content.clone(), row.flags as i64);
    }
    Ok(v)
}

// ---- editing --------------------------------------------------------------------------

enum Found {
    Stored(Box<MessageRow>),
    Ephemeral(Value),
}

async fn find_message(state: &State, ix: &InteractionRow, message_id: &str) -> ApiResult<Found> {
    let mid = if message_id == "@original" {
        ix.response_message_id.ok_or_else(ApiError::unknown_message)?
    } else {
        parse_id("message_id", message_id)?
    };
    let eph: Option<sqlx::types::Json<Value>> = sqlx::query_scalar("SELECT data FROM ephemeral_messages WHERE id = $1 AND interaction_id = $2").bind(mid).bind(ix.id).fetch_optional(&state.db).await?;
    if let Some(e) = eph {
        return Ok(Found::Ephemeral(e.0));
    }
    let m = state.messages.get(ix.channel_id, mid).await?.ok_or_else(ApiError::unknown_message)?;
    let mine = m.webhook_id == Some(ix.application_id)
        && (Some(m.id) == ix.response_message_id || m.extra.as_ref().is_some_and(|e| e.0["interaction_metadata"]["id"].as_str().and_then(|s| s.parse::<i64>().ok()) == Some(ix.id)));
    if !mine {
        return Err(ApiError::unknown_message());
    }
    Ok(Found::Stored(Box::new(m)))
}

/// The fields of an edit that change a message, applied to its JSON form.
fn apply_edit(v: &mut Value, d: &Value) -> ApiResult<()> {
    if let Some(c) = d.get("content") {
        let c = c.as_str().unwrap_or("");
        v["content"] = json!(c);
    }
    if let Some(e) = d.get("embeds") {
        let mut e = e.as_array().cloned().unwrap_or_default();
        e.truncate(10);
        v["embeds"] = Value::Array(e);
    }
    if let Some(c) = d.get("components") {
        v["components"] = match c.as_array() {
            Some(c) if !c.is_empty() => check_components(c)?,
            _ => json!([]),
        };
    }
    let f = v["flags"].as_i64().unwrap_or(0) & !(LOADING as i64);
    v["flags"] = json!(f);
    v["edited_timestamp"] = json!(Utc::now().to_rfc3339());
    Ok(())
}

async fn edit_found(state: &State, ix: &InteractionRow, found: Found, d: &Value, files: Vec<super::uploads::InlineFile>) -> ApiResult<Value> {
    match found {
        Found::Ephemeral(mut v) => {
            apply_edit(&mut v, d)?;
            if !files.is_empty() {
                let app = apps::app(state, ix.application_id).await?.ok_or_else(apps::unknown_application)?;
                let added = super::uploads::build_attachments(state, app.bot_user_id.unwrap_or(app.id), ix.channel_id, None, files).await?;
                if let Some(a) = v["attachments"].as_array_mut() {
                    a.extend(added);
                }
            }
            let id: i64 = v["id"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0);
            sqlx::query("UPDATE ephemeral_messages SET data = $2 WHERE id = $1").bind(id).bind(sqlx::types::Json(&v)).execute(&state.db).await?;
            let mut event = v.clone();
            if let Some(g) = ix.guild_id {
                event["guild_id"] = json!(g.to_string());
            }
            state.dispatch(Target::User(ix.user_id), "MESSAGE_UPDATE", event);
            Ok(v)
        }
        Found::Stored(m) => {
            let content = d.get("content").map(|c| c.as_str().unwrap_or("").to_string());
            if content.as_ref().is_some_and(|c| c.chars().count() > state.cfg.limits.message_length) {
                return Err(ApiError::field("content", "BASE_TYPE_MAX_LENGTH", format!("Must be {} or fewer in length.", state.cfg.limits.message_length)));
            }
            // A user-installed app edits with the invoking member's permissions.
            let speaker = match ix.guild_id {
                Some(g) if !apps::is_installed(state, ix.application_id, apps::INSTALL_GUILD, g).await? => {
                    let p = invoker_perms(state, g, ix.channel_id, ix.user_id).await?;
                    let needed = perm::VIEW_CHANNEL | perm::SEND_MESSAGES | perm::USE_EXTERNAL_APPS;
                    if p & needed != needed {
                        return Err(ApiError::missing_permissions());
                    }
                    Some(p)
                }
                _ => None,
            };
            let mentions = match &content {
                Some(c) => {
                    let (u, mut r, mut e) = reply_mentions(state, ix.guild_id, ix.channel_id, c, &d["allowed_mentions"]).await?;
                    if let (Some(p), Some(g)) = (speaker, ix.guild_id) {
                        restrict_mentions(state, g, p, &mut r, &mut e).await?;
                    }
                    Some((u, r, e))
                }
                None => None,
            };
            let flags = Some(m.flags & !LOADING);
            state.messages.update_content(m.channel_id, m.id, content.clone(), mentions, flags).await?.ok_or_else(ApiError::unknown_message)?;
            if let Some(e) = d.get("embeds") {
                let mut e = e.as_array().cloned().unwrap_or_default();
                e.truncate(10);
                if speaker.is_some_and(|p| p & perm::EMBED_LINKS == 0) {
                    e.clear();
                }
                sqlx::query("UPDATE messages SET embeds = $2 WHERE id = $1").bind(m.id).bind(sqlx::types::Json(Value::Array(e))).execute(&state.db).await?;
            }
            if let Some(c) = d.get("components") {
                let c = match c.as_array() {
                    Some(c) if !c.is_empty() => check_components(c)?,
                    _ => json!([]),
                };
                sqlx::query("UPDATE messages SET components = $2 WHERE id = $1").bind(m.id).bind(sqlx::types::Json(c)).execute(&state.db).await?;
            }
            let refs: Option<Vec<super::uploads::AttachmentRef>> = d.get("attachments").and_then(|a| serde_json::from_value(a.clone()).ok());
            if refs.is_some() || !files.is_empty() {
                let keep: Vec<String> = refs.iter().flatten().filter_map(|r| r.id.as_ref()).map(|v| v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string())).collect();
                let (kept, removed): (Vec<Value>, Vec<Value>) =
                    m.attachments.0.as_array().cloned().unwrap_or_default().into_iter().partition(|a| a["id"].as_str().is_some_and(|id| keep.iter().any(|k| k == id)));
                let existing: Vec<String> = m.attachments.0.as_array().into_iter().flatten().filter_map(|a| a["id"].as_str().map(str::to_string)).collect();
                let new_refs: Vec<super::uploads::AttachmentRef> =
                    refs.into_iter().flatten().filter(|r| r.uploaded_filename.is_none() && !r.id.as_ref().is_some_and(|v| existing.iter().any(|e| v.as_str() == Some(e) || e.parse::<Value>().is_ok_and(|n| n == *v)))).collect();
                let added = super::uploads::build_attachments(state, m.author_id, m.channel_id, Some(new_refs), files).await?;
                let mut all = kept;
                all.extend(added);
                sqlx::query("UPDATE messages SET attachments = $2 WHERE id = $1").bind(m.id).bind(sqlx::types::Json(Value::Array(all))).execute(&state.db).await?;
                super::uploads::delete_files(state, m.channel_id, &removed).await;
            }
            let row = state.messages.get(m.channel_id, m.id).await?.ok_or_else(ApiError::unknown_message)?;
            let v = crate::views::messages_json(state, std::slice::from_ref(&row)).await?.remove(0);
            let mut event = v.clone();
            let target = match ix.guild_id {
                Some(g) => {
                    event["guild_id"] = json!(g.to_string());
                    Target::Guild { guild_id: g, channel_id: Some(m.channel_id) }
                }
                None => Target::Users(crate::db::recipients(&state.db, m.channel_id).await?),
            };
            state.dispatch(target.clone(), "MESSAGE_UPDATE", event);
            if content.is_some() {
                crate::unfurl::spawn(state, target, ix.guild_id, m.channel_id, m.id, row.content.clone(), row.flags as i64);
            }
            Ok(v)
        }
    }
}

/// Callback type 7: change the message the component sits on.
async fn edit_source(state: &State, ix: &InteractionRow, d: &Value, files: Vec<super::uploads::InlineFile>) -> ApiResult<Value> {
    let mid = ix.source_message_id.ok_or_else(ApiError::unknown_message)?;
    let eph: Option<sqlx::types::Json<Value>> = sqlx::query_scalar("SELECT data FROM ephemeral_messages WHERE id = $1 AND user_id = $2").bind(mid).bind(ix.user_id).fetch_optional(&state.db).await?;
    let found = match eph {
        Some(e) => Found::Ephemeral(e.0),
        None => {
            let m = state.messages.get(ix.channel_id, mid).await?.ok_or_else(ApiError::unknown_message)?;
            let app = apps::app(state, ix.application_id).await?.ok_or_else(apps::unknown_application)?;
            if m.author_id != app.bot_user_id.unwrap_or(app.id) {
                return Err(ApiError::unknown_message());
            }
            Found::Stored(Box::new(m))
        }
    };
    edit_found(state, ix, found, d, files).await
}

// ---- the interaction webhook (followups, @original) -------------------------------------

/// Whether the token in a webhook route belongs to an interaction.
pub async fn followup(state: &State, application_id: &str, token: &str, body: MessageBody<Value>) -> ApiResult<Response> {
    let ix = by_token(state, application_id, token).await?;
    if ix.callback_type.is_none_or(|t| t < 0) {
        return Err(unknown_interaction());
    }
    let first = ix.response_message_id.is_none() && ix.callback_type == Some(6);
    let m = post_message(state, &ix, &body.payload, body.files, false, first).await?;
    if first {
        sqlx::query("UPDATE interactions SET response_message_id = $2 WHERE id = $1").bind(ix.id).bind(m["id"].as_str().and_then(|s| s.parse::<i64>().ok())).execute(&state.db).await?;
    }
    Ok(Json(m).into_response())
}

pub async fn get_message(state: &State, application_id: &str, token: &str, message_id: &str) -> ApiResult<Json<Value>> {
    let ix = by_token(state, application_id, token).await?;
    Ok(Json(match find_message(state, &ix, message_id).await? {
        Found::Ephemeral(v) => v,
        Found::Stored(m) => crate::views::messages_json(state, std::slice::from_ref(&*m)).await?.remove(0),
    }))
}

pub async fn edit_message(state: &State, application_id: &str, token: &str, message_id: &str, body: MessageBody<Value>) -> ApiResult<Json<Value>> {
    let ix = by_token(state, application_id, token).await?;
    let found = find_message(state, &ix, message_id).await?;
    Ok(Json(edit_found(state, &ix, found, &body.payload, body.files).await?))
}

pub async fn delete_message(state: &State, application_id: &str, token: &str, message_id: &str) -> ApiResult<Response> {
    let ix = by_token(state, application_id, token).await?;
    match find_message(state, &ix, message_id).await? {
        Found::Ephemeral(v) => {
            let id: i64 = v["id"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0);
            sqlx::query("DELETE FROM ephemeral_messages WHERE id = $1").bind(id).execute(&state.db).await?;
            state.dispatch(
                Target::User(ix.user_id),
                "MESSAGE_DELETE",
                json!({"id": id.to_string(), "channel_id": ix.channel_id.to_string(), "guild_id": ix.guild_id.map(|g| g.to_string())}),
            );
        }
        Found::Stored(m) => {
            state.messages.delete(m.channel_id, m.id).await?;
            sqlx::query("DELETE FROM reactions WHERE message_id = $1").bind(m.id).execute(&state.db).await?;
            super::uploads::delete_files(state, m.channel_id, m.attachments.0.as_array().map(|v| v.as_slice()).unwrap_or(&[])).await;
            let target = match ix.guild_id {
                Some(g) => Target::Guild { guild_id: g, channel_id: Some(m.channel_id) },
                None => Target::Users(crate::db::recipients(&state.db, m.channel_id).await?),
            };
            state.dispatch(target, "MESSAGE_DELETE", json!({"id": m.id.to_string(), "channel_id": m.channel_id.to_string(), "guild_id": ix.guild_id.map(|g| g.to_string())}));
        }
    }
    Ok(no_content())
}

/// Housekeeping: interactions whose tokens have run out, with their ephemeral messages.
pub async fn sweep(state: &State) -> ApiResult<u64> {
    let r = sqlx::query("DELETE FROM interactions WHERE created_at < now() - make_interval(secs => $1)").bind(TOKEN_LIFETIME_SECS as f64 + 60.0).execute(&state.db).await?;
    Ok(r.rows_affected())
}
