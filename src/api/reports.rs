//! Reports, in all three of Discord's API versions: the old reason list, staged message
//! reports, and the in-app report menus (including the email-verified flow for people
//! without an account). Reports are stored in the `reports` table for whoever runs the
//! instance to read; nothing reviews them automatically.

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};

use super::channels::channel_access;
use super::{no_content, parse_id, Auth};
use crate::error::{ApiError, ApiResult};
use crate::permissions as perm;
use crate::state::State;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/report", get(reasons).post(create_v1))
        .route("/report/options", get(options))
        .route("/reports", post(create_staged))
        .route("/reports/channels/{channel_id}/messages/{message_id}", post(stage))
        .route("/reporting/menu/{kind}", get(menu))
        .route("/reporting/review", post(review))
        .route("/reporting/unauthenticated/experiment", get(experiment))
        .route("/reporting/unauthenticated/capabilities", get(capabilities))
        .route("/reporting/unauthenticated/menu/{kind}", get(unauth_menu))
        .route("/reporting/unauthenticated/{kind}", post(unauth_submit))
        .route("/reporting/unauthenticated/{kind}/code", post(unauth_code))
        .route("/reporting/unauthenticated/{kind}/verify", post(unauth_verify))
        .route("/reporting/{kind}", post(submit))
}

fn token(n: usize) -> String {
    use base64::Engine;
    use rand::Rng;
    let mut b = vec![0u8; n];
    rand::thread_rng().fill(&mut b[..]);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

async fn save(state: &State, reporter: Option<i64>, email: Option<&str>, kind: &str, data: Value) -> ApiResult<i64> {
    let id = state.next_id();
    sqlx::query("INSERT INTO reports (id, reporter_id, reporter_email, kind, data) VALUES ($1,$2,$3,$4,$5)")
        .bind(id)
        .bind(reporter)
        .bind(email)
        .bind(kind)
        .bind(data)
        .execute(&state.db)
        .await?;
    tracing::info!(report_id = id, kind, "report filed");
    Ok(id)
}

fn opt_id(v: &Value, field: &str) -> ApiResult<Option<i64>> {
    match v.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(x) => {
            let s = x.as_str().map(str::to_string).unwrap_or_else(|| x.to_string());
            parse_id(field, &s).map(Some)
        }
    }
}

fn need(v: Option<i64>, field: &str) -> ApiResult<i64> {
    v.ok_or_else(|| ApiError::field(field, "BASE_TYPE_REQUIRED", "This field is required"))
}

/// Checks the reporter can see the message, returning its JSON for the report snapshot.
async fn reported_message(state: &State, me: i64, channel_id: i64, message_id: i64) -> ApiResult<Value> {
    let a = channel_access(state, &channel_id.to_string(), me).await?;
    a.require(perm::READ_MESSAGE_HISTORY)?;
    let m = state.messages.get(a.ch.id, message_id).await?.ok_or_else(ApiError::unknown_message)?;
    Ok(crate::views::messages_json(state, std::slice::from_ref(&m)).await?.remove(0))
}

// ---- v1 ----

const REASONS: [(i64, &str, &str); 5] = [
    (0, "Illegal Content", "Child abuse material, gore, or other content that breaks the law."),
    (1, "Harassment", "Threats, bullying, hate speech, or targeting someone."),
    (2, "Spam or Phishing Links", "Fake links, invites to a server via bot, malicious links or attachments."),
    (3, "Self-harm", "Someone is at risk of hurting themselves."),
    (4, "NSFW Content", "Sexual or graphic content outside age-restricted channels."),
];

async fn reasons(_: Auth) -> Json<Value> {
    Json(json!(REASONS.iter().map(|(r, l, d)| json!({"reason": r, "label": l, "description": d})).collect::<Vec<_>>()))
}

async fn create_v1(AxState(state): AxState<State>, Auth(me): Auth, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let reason = b.get("reason").and_then(|r| r.as_i64()).ok_or_else(|| ApiError::field("reason", "BASE_TYPE_REQUIRED", "This field is required"))?;
    if !REASONS.iter().any(|r| r.0 == reason) {
        return Err(ApiError::field("reason", "BASE_TYPE_CHOICES", "Value must be one of (0, 1, 2, 3, 4)."));
    }
    let (cid, mid, uid) = (opt_id(&b, "channel_id")?, opt_id(&b, "message_id")?, opt_id(&b, "user_id")?);
    let mut data = json!({"reason": reason});
    match (cid, mid, uid) {
        (Some(c), Some(m), _) => {
            data["channel_id"] = json!(c.to_string());
            data["message_id"] = json!(m.to_string());
            data["message"] = reported_message(&state, me.id, c, m).await?;
        }
        (_, _, Some(u)) => {
            crate::db::user(&state.db, u).await?.ok_or_else(ApiError::unknown_user)?;
            data["user_id"] = json!(u.to_string());
        }
        _ => return Err(ApiError::field("user_id", "BASE_TYPE_REQUIRED", "Either channel_id and message_id, or user_id must be provided")),
    }
    let id = save(&state, Some(me.id), None, "v1", data).await?;
    Ok(Json(json!({"id": id.to_string()})))
}

// ---- v2 ----

fn v2_options() -> Value {
    json!([
        {"value": "illegal", "label": "Illegal content", "description": "Content that breaks the law",
         "sub_question": "What kind of illegal content?", "sub_types": [
            {"value": "sub_csam", "label": "Child sexual abuse material"},
            {"value": "sub_illegal_goods", "label": "Selling or promoting illegal goods"},
            {"value": "sub_other_illegal", "label": "Something else"}]},
        {"value": "harassment", "label": "Harassment", "description": "Bullying, threats or hateful conduct",
         "sub_question": "Who is being harassed?", "sub_types": [
            {"value": "sub_me", "label": "Me"},
            {"value": "sub_someone_else", "label": "Someone else"}]},
        {"value": "spamming", "label": "Spamming", "description": "Unsolicited advertisements",
         "sub_question": "How is this spam?", "sub_types": [
            {"value": "sub_spam", "label": "User is sending spam messages or requests"},
            {"value": "sub_spambot", "label": "This is a spambot account"}]},
        {"value": "self_harm", "label": "Self-harm", "description": "Someone may be at risk"},
        {"value": "nsfw", "label": "NSFW content", "description": "Sexual or graphic content where it isn't allowed"},
        {"value": "other", "label": "Something else", "description": "Anything not listed above"},
    ])
}

async fn options(_: Auth) -> Json<Value> {
    Json(v2_options())
}

async fn stage(AxState(state): AxState<State>, Auth(me): Auth, Path((channel_id, message_id)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let cid = parse_id("channel_id", &channel_id)?;
    let mid = parse_id("message_id", &message_id)?;
    let snapshot = reported_message(&state, me.id, cid, mid).await?;
    let t = token(32);
    sqlx::query("DELETE FROM staged_reports WHERE created_at < now() - interval '1 day'").execute(&state.db).await?;
    sqlx::query("INSERT INTO staged_reports (token, reporter_id, channel_id, message_id, snapshot) VALUES ($1,$2,$3,$4,$5)")
        .bind(&t)
        .bind(me.id)
        .bind(cid)
        .bind(mid)
        .bind(snapshot)
        .execute(&state.db)
        .await?;
    Ok(Json(json!({"token": t})))
}

#[derive(Deserialize)]
struct StagedBody {
    token: String,
    report_type: String,
    report_subtype: Option<String>,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    description: String,
}

async fn create_staged(AxState(state): AxState<State>, Auth(me): Auth, Json(b): Json<StagedBody>) -> ApiResult<Response> {
    let row: Option<(i64, i64, Value)> = sqlx::query_as("SELECT channel_id, message_id, snapshot FROM staged_reports WHERE token = $1 AND reporter_id = $2")
        .bind(&b.token)
        .bind(me.id)
        .fetch_optional(&state.db)
        .await?;
    let (cid, mid, snapshot) = row.ok_or_else(|| ApiError::field("token", "REPORT_TOKEN_INVALID", "Invalid report token"))?;
    let a = channel_access(&state, &cid.to_string(), me.id).await?;
    if a.ch.guild_id.is_some() {
        a.require(perm::MANAGE_MESSAGES)?;
    }
    let opts = v2_options();
    let opt = opts
        .as_array()
        .and_then(|l| l.iter().find(|o| o["value"] == b.report_type.as_str()))
        .ok_or_else(|| ApiError::field("report_type", "BASE_TYPE_CHOICES", "Invalid report type"))?;
    if let Some(sub) = &b.report_subtype {
        let ok = opt["sub_types"].as_array().is_some_and(|s| s.iter().any(|x| x["value"] == sub.as_str()));
        if !ok {
            return Err(ApiError::field("report_subtype", "BASE_TYPE_CHOICES", "Invalid report subtype"));
        }
    }
    if b.subject.chars().count() > 300 {
        return Err(ApiError::field("subject", "BASE_TYPE_MAX_LENGTH", "Must be 300 or fewer in length."));
    }
    if b.description.chars().count() > 800 {
        return Err(ApiError::field("description", "BASE_TYPE_MAX_LENGTH", "Must be 800 or fewer in length."));
    }
    let data = json!({
        "channel_id": cid.to_string(), "message_id": mid.to_string(), "message": snapshot,
        "report_type": b.report_type, "report_subtype": b.report_subtype, "subject": b.subject, "description": b.description,
    });
    save(&state, Some(me.id), None, "v2", data).await?;
    sqlx::query("DELETE FROM staged_reports WHERE token = $1").bind(&b.token).execute(&state.db).await?;
    Ok(no_content())
}

// ---- v3: report menus ----

const MENUS: [&str; 10] = ["guild", "guild_discovery", "guild_directory_entry", "guild_scheduled_event", "message", "stage_channel", "first_dm", "user", "application", "widget"];
const UNAUTH_MENUS: [&str; 6] = ["message", "user", "guild", "guild_discovery", "guild_scheduled_event", "application"];
const SUCCESS_NODE: i64 = 2;
const FAIL_NODE: i64 = 3;

/// Report categories offered in every menu: (node id, label, report type).
const CATEGORIES: [(i64, &str, &str); 8] = [
    (10, "Spam", "spam"),
    (11, "Harassment or bullying", "harassment"),
    (12, "Hateful content", "hate"),
    (13, "Threats or violent content", "violence"),
    (14, "Sexual content", "sexual_content"),
    (15, "Impersonation or scams", "fraud"),
    (16, "Self-harm or suicide", "self_harm"),
    (17, "Something else", "other"),
];

fn element(name: &str, kind: &str, data: Value, submit: bool) -> Value {
    json!({"name": name, "type": kind, "data": data, "should_submit_data": submit, "skip_if_unlocalized": false, "is_localized": true})
}

fn preview_element(kind: &str) -> &'static str {
    match kind {
        "guild" | "stage_channel" => "guild_preview",
        "guild_discovery" => "guild_discovery_preview",
        "guild_directory_entry" => "guild_directory_entry_preview",
        "guild_scheduled_event" => "guild_scheduled_event_preview",
        "user" => "user_preview",
        "application" => "app_preview",
        "widget" => "widget_preview",
        _ => "message_preview",
    }
}

fn node(id: i64, key: &str, header: &str) -> Value {
    json!({"id": id, "key": key, "header": header, "subheader": null, "info": null, "button": null, "elements": [],
           "report_type": null, "children": [], "is_multi_select_required": false, "is_auto_submit": false})
}

fn build_menu(kind: &str, prefix: &str) -> Value {
    let mut nodes = Map::new();
    let mut root = node(1, "REPORT_START", "What's going on?");
    root["subheader"] = json!("Pick the one that fits best.");
    root["children"] = json!(CATEGORIES.iter().map(|(id, label, _)| json!([label, id])).collect::<Vec<_>>());
    let p = preview_element(kind);
    root["elements"] = json!([element(p, p, Value::Null, false)]);
    root["button"] = json!({"type": "cancel", "target": null});
    nodes.insert("1".into(), root);
    for (id, label, rtype) in CATEGORIES {
        let mut n = node(id, &format!("REPORT_{}", rtype.to_uppercase()), "Report Summary");
        n["subheader"] = json!(format!("You're reporting this for: {label}. Review your report before submitting."));
        n["report_type"] = json!(rtype);
        n["elements"] = json!([
            element("breadcrumbs", "breadcrumbs", Value::Null, false),
            element("details", "free_text", json!({"title": "Anything else we should know?", "placeholder": "Optional", "rows": 4, "character_limit": 1000}), true),
        ]);
        n["button"] = json!({"type": "submit", "target": null});
        nodes.insert(id.to_string(), n);
    }
    let mut ok = node(SUCCESS_NODE, "REPORT_SUCCESS", "Thanks for your report");
    ok["subheader"] = json!("The people who run this server will look at it.");
    ok["elements"] = json!([element("success", "success", Value::Null, false)]);
    ok["button"] = json!({"type": "done", "target": null});
    nodes.insert(SUCCESS_NODE.to_string(), ok);
    let mut fail = node(FAIL_NODE, "REPORT_FAIL", "Something went wrong");
    fail["subheader"] = json!("Your report couldn't be sent. Try again later.");
    fail["elements"] = json!([element("fail", "fail", Value::Null, false)]);
    fail["button"] = json!({"type": "done", "target": null});
    nodes.insert(FAIL_NODE.to_string(), fail);
    json!({
        "name": kind, "version": "1.0", "variant": "1", "language": "en",
        "postback_url": format!("/api/{prefix}{kind}"),
        "root_node_id": 1, "success_node_id": SUCCESS_NODE, "fail_node_id": FAIL_NODE,
        "nodes": nodes,
    })
}

fn check_menu(kind: &str, allowed: &[&str]) -> ApiResult<()> {
    if allowed.contains(&kind) {
        Ok(())
    } else {
        Err(ApiError::coded(StatusCode::BAD_REQUEST, 50035, format!("Invalid report menu type \"{kind}\"")))
    }
}

#[derive(Deserialize)]
struct MenuQuery {
    variant: Option<String>,
}

fn check_variant(q: &MenuQuery) -> ApiResult<()> {
    if q.variant.as_deref().is_some_and(|v| v.chars().count() > 256) {
        return Err(ApiError::field("variant", "BASE_TYPE_MAX_LENGTH", "Must be 256 or fewer in length."));
    }
    Ok(())
}

async fn menu(_: Auth, Path(kind): Path<String>, Query(q): Query<MenuQuery>) -> ApiResult<Json<Value>> {
    check_menu(&kind, &MENUS)?;
    check_variant(&q)?;
    Ok(Json(build_menu(&kind, "reporting/")))
}

/// Checks the menu fields every submission carries and returns what goes in the report.
fn menu_fields(kind: &str, b: &Value) -> ApiResult<Value> {
    if b.get("name").and_then(|n| n.as_str()).is_some_and(|n| n != kind) {
        return Err(ApiError::field("name", "BASE_TYPE_CHOICES", "Must match the report menu type"));
    }
    let crumbs = b.get("breadcrumbs").and_then(|c| c.as_array()).ok_or_else(|| ApiError::field("breadcrumbs", "BASE_TYPE_REQUIRED", "This field is required"))?;
    if crumbs.is_empty() || crumbs.len() > 64 || crumbs.iter().any(|c| c.as_i64().is_none()) {
        return Err(ApiError::field("breadcrumbs", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 64 node IDs."));
    }
    let report_type = crumbs.iter().rev().find_map(|c| CATEGORIES.iter().find(|x| Some(x.0) == c.as_i64()).map(|x| x.2));
    let elements = b.get("elements").cloned().unwrap_or(json!({}));
    if !elements.is_object() || elements.to_string().len() > 8192 {
        return Err(ApiError::field("elements", "BASE_TYPE_BAD_TYPE", "Must be a map of element names to values"));
    }
    Ok(json!({
        "menu": kind, "version": b.get("version"), "variant": b.get("variant"), "language": b.get("language"),
        "breadcrumbs": crumbs, "report_type": report_type, "elements": elements,
    }))
}

async fn submit(AxState(state): AxState<State>, Auth(me): Auth, Path(kind): Path<String>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    check_menu(&kind, &MENUS)?;
    let mut data = menu_fields(&kind, &b)?;
    let fields = ["channel_id", "message_id", "guild_id", "stage_instance_id", "guild_scheduled_event_id", "reported_user_id", "application_id", "user_id", "widget_id"];
    let mut got = std::collections::HashMap::new();
    for f in fields {
        if let Some(v) = opt_id(&b, f)? {
            data[f] = json!(v.to_string());
            got.insert(f, v);
        }
    }
    let g = |f: &str| need(got.get(f).copied(), f);
    match kind.as_str() {
        "message" | "first_dm" => data["message"] = reported_message(&state, me.id, g("channel_id")?, g("message_id")?).await?,
        "user" => {
            crate::db::user(&state.db, g("reported_user_id")?).await?.ok_or_else(ApiError::unknown_user)?;
        }
        "widget" => {
            crate::db::user(&state.db, g("user_id")?).await?.ok_or_else(ApiError::unknown_user)?;
            g("widget_id")?;
        }
        "application" => {
            let found: Option<i64> = sqlx::query_scalar("SELECT id FROM applications WHERE id = $1").bind(g("application_id")?).fetch_optional(&state.db).await?;
            found.ok_or_else(|| ApiError::coded(StatusCode::NOT_FOUND, 10002, "Unknown Application"))?;
        }
        "guild_scheduled_event" => {
            let found: Option<i64> = sqlx::query_scalar("SELECT id FROM guild_scheduled_events WHERE id = $1 AND guild_id = $2")
                .bind(g("guild_scheduled_event_id")?)
                .bind(g("guild_id")?)
                .fetch_optional(&state.db)
                .await?;
            found.ok_or_else(|| ApiError::coded(StatusCode::NOT_FOUND, 10070, "Unknown Guild Scheduled Event"))?;
        }
        "stage_channel" | "guild_directory_entry" => {
            crate::db::guild(&state.db, g("guild_id")?).await?.ok_or_else(ApiError::unknown_guild)?;
            channel_access(&state, &g("channel_id")?.to_string(), me.id).await?;
            if kind == "stage_channel" {
                g("stage_instance_id")?;
            }
        }
        _ => {
            crate::db::guild(&state.db, g("guild_id")?).await?.ok_or_else(ApiError::unknown_guild)?;
        }
    }
    let id = save(&state, Some(me.id), None, &kind, data).await?;
    Ok(Json(json!({"report_id": id.to_string()})))
}

async fn review(AxState(state): AxState<State>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let t = b.get("token").and_then(|t| t.as_str()).unwrap_or("");
    if t.is_empty() || t.len() > 1024 {
        return Err(ApiError::field("token", "BASE_TYPE_REQUIRED", "This field is required"));
    }
    save(&state, None, None, "review", json!({"token": t})).await?;
    Ok(Json(json!({})))
}

// ---- v3 without an account (DSA) ----

async fn experiment() -> Json<Value> {
    Json(json!({}))
}

async fn capabilities() -> Json<Value> {
    Json(json!({"capabilities": UNAUTH_MENUS}))
}

async fn unauth_menu(Path(kind): Path<String>, Query(q): Query<MenuQuery>) -> ApiResult<Json<Value>> {
    check_menu(&kind, &UNAUTH_MENUS)?;
    check_variant(&q)?;
    Ok(Json(build_menu(&kind, "reporting/unauthenticated/")))
}

fn email_of(b: &Value) -> ApiResult<String> {
    let e = b.get("email").and_then(|e| e.as_str()).unwrap_or("").trim().to_lowercase();
    if e.is_empty() || e.len() > 320 || !e.contains('@') {
        return Err(ApiError::field("email", "EMAIL_TYPE_INVALID_EMAIL", "Not a well formed email address."));
    }
    Ok(e)
}

/// Starts email verification by mailing a code (written to the log when no mail server is set).
async fn unauth_code(AxState(state): AxState<State>, Path(kind): Path<String>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    use rand::Rng;
    check_menu(&kind, &UNAUTH_MENUS)?;
    let email = email_of(&b)?;
    // Anyone can ask, so at most one code a minute goes to an address.
    let recent: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM report_email_codes WHERE lower(email) = lower($1) AND created_at > now() - interval '60 seconds')")
        .bind(&email)
        .fetch_one(&state.db)
        .await?;
    if recent {
        return Err(ApiError::coded(axum::http::StatusCode::TOO_MANY_REQUESTS, 0, "A code was sent to this address less than a minute ago"));
    }
    // Beyond the per-IP limit on this route, a server-wide budget, so many addresses
    // from many IPs can't turn the instance into a mail cannon.
    if let Err(retry_after) = state.ratelimit.check("report_mail", "all", 300, std::time::Duration::from_secs(3600)).await {
        return Err(ApiError::RateLimited { retry_after, global: false });
    }
    let code = format!("{:06}", rand::thread_rng().gen_range(0..1_000_000));
    sqlx::query(
        "INSERT INTO report_email_codes (email, menu, code) VALUES ($1,$2,$3)
         ON CONFLICT (email, menu) DO UPDATE SET code = EXCLUDED.code, token = NULL, attempts = 0, created_at = now()",
    )
    .bind(&email)
    .bind(&kind)
    .bind(&code)
    .execute(&state.db)
    .await?;
    state.mail.send(
        &email,
        &format!("Your {} report verification code", state.cfg.instance.name),
        format!("Your code to confirm your report is:\n\n{code}\n\nIf you didn't send a report, you can ignore this message.\n"),
    );
    Ok(Json(json!({})))
}

async fn unauth_verify(AxState(state): AxState<State>, Path(kind): Path<String>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    check_menu(&kind, &UNAUTH_MENUS)?;
    let email = email_of(&b)?;
    let code = b.get("code").and_then(|c| c.as_str()).unwrap_or("");
    let bad = || ApiError::field("code", "INVALID_CODE", "Invalid verification code");
    if code.is_empty() || code.len() > 6 {
        return Err(bad());
    }
    let row: Option<(String, i32)> = sqlx::query_as(
        "UPDATE report_email_codes SET attempts = attempts + 1
         WHERE email = $1 AND menu = $2 AND created_at > now() - interval '15 minutes' RETURNING code, attempts",
    )
    .bind(&email)
    .bind(&kind)
    .fetch_optional(&state.db)
    .await?;
    let (want, attempts) = row.ok_or_else(bad)?;
    if attempts > 5 || want != code {
        return Err(bad());
    }
    let t = token(32);
    sqlx::query("UPDATE report_email_codes SET token = $3 WHERE email = $1 AND menu = $2").bind(&email).bind(&kind).bind(&t).execute(&state.db).await?;
    Ok(Json(json!({"token": t})))
}

async fn unauth_submit(AxState(state): AxState<State>, Path(kind): Path<String>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    check_menu(&kind, &UNAUTH_MENUS)?;
    let t = b.get("email_token").and_then(|t| t.as_str()).unwrap_or("");
    let bad = || ApiError::field("email_token", "INVALID_TOKEN", "Invalid email verification token");
    if t.is_empty() {
        return Err(bad());
    }
    let mut data = menu_fields(&kind, &b)?;
    for f in ["channel_id", "message_id", "guild_id", "guild_scheduled_event_id", "reported_user_id", "application_id"] {
        if let Some(v) = opt_id(&b, f)? {
            data[f] = json!(v.to_string());
        }
    }
    let email: Option<String> = sqlx::query_scalar(
        "DELETE FROM report_email_codes WHERE token = $1 AND menu = $2 AND created_at > now() - interval '1 hour' RETURNING email",
    )
    .bind(t)
    .bind(&kind)
    .fetch_optional(&state.db)
    .await?;
    let email = email.ok_or_else(bad)?;
    let id = save(&state, None, Some(&email), &kind, data).await?;
    Ok(Json(json!({"report_id": id.to_string()})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn menus_link_up() {
        for kind in MENUS {
            let m = build_menu(kind, "reporting/");
            let nodes = m["nodes"].as_object().unwrap();
            for key in ["root_node_id", "success_node_id", "fail_node_id"] {
                assert!(nodes.contains_key(&m[key].to_string()), "{kind} {key}");
            }
            for n in nodes.values() {
                for c in n["children"].as_array().unwrap() {
                    assert!(nodes.contains_key(&c[1].to_string()));
                }
            }
        }
    }
}
