//! AutoMod: per-guild rules that block, flag or time out messages by keyword,
//! regular expression or mention count. Discord's built-in word lists
//! (keyword presets) and spam detection have no equivalent here: such rules
//! can be saved but never fire.

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};

use super::guilds::guild_access;
use super::{no_content, parse_id, Auth};
use crate::bus::Target;
use crate::error::{ApiError, ApiResult};
use crate::permissions as perm;
use crate::state::State;
use crate::store::NewMessage;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/guilds/{guild_id}/auto-moderation/rules", get(list).post(create))
        .route("/guilds/{guild_id}/auto-moderation/rules/validate", post(validate))
        .route("/guilds/{guild_id}/auto-moderation/rules/{rule_id}", get(get_one).patch(modify).delete(remove))
}

const KEYWORD: i64 = 1;
const KEYWORD_PRESET: i64 = 4;
const MENTION_SPAM: i64 = 5;

fn rule_json(id: i64, guild_id: i64, creator: i64, d: &Value) -> Value {
    let mut v = d.clone();
    v["id"] = json!(id.to_string());
    v["guild_id"] = json!(guild_id.to_string());
    v["creator_id"] = json!(creator.to_string());
    v
}

async fn managed(state: &State, gid: &str, me: i64) -> ApiResult<i64> {
    let (g, ctx) = guild_access(state, gid, me).await?;
    if !ctx.has(perm::MANAGE_GUILD) {
        return Err(ApiError::missing_permissions());
    }
    Ok(g.id)
}

fn bad(field: &str, msg: &str) -> ApiError {
    ApiError::field(field, "AUTO_MODERATION_INVALID", msg)
}

fn strings(v: Option<&Value>, field: &str, max_items: usize, max_len: usize) -> ApiResult<Vec<String>> {
    let list = v.and_then(|x| x.as_array()).cloned().unwrap_or_default();
    if list.len() > max_items {
        return Err(bad(field, &format!("Must be {max_items} or fewer in length.")));
    }
    list.iter()
        .map(|s| {
            let s = s.as_str().unwrap_or("").to_string();
            if s.is_empty() || s.chars().count() > max_len {
                Err(bad(field, &format!("Each entry must be between 1 and {max_len} in length.")))
            } else {
                Ok(s)
            }
        })
        .collect()
}

/// Checks trigger metadata for a trigger type and returns it cleaned up.
fn check_metadata(trigger: i64, m: Option<&Value>) -> ApiResult<Value> {
    let mut out = json!({});
    match trigger {
        KEYWORD | 6 => {
            out["keyword_filter"] = json!(strings(m.and_then(|m| m.get("keyword_filter")), "trigger_metadata.keyword_filter", 1000, 60)?);
            let patterns = strings(m.and_then(|m| m.get("regex_patterns")), "trigger_metadata.regex_patterns", 10, 260)?;
            for p in &patterns {
                if regex_automata::meta::Regex::new(&format!("(?i){p}")).is_err() {
                    return Err(bad("trigger_metadata.regex_patterns", "Invalid regex pattern"));
                }
            }
            out["regex_patterns"] = json!(patterns);
            out["allow_list"] = json!(strings(m.and_then(|m| m.get("allow_list")), "trigger_metadata.allow_list", 100, 60)?);
        }
        KEYWORD_PRESET => {
            out["presets"] = m.and_then(|m| m.get("presets")).cloned().filter(|p| p.is_array()).unwrap_or(json!([]));
            out["allow_list"] = json!(strings(m.and_then(|m| m.get("allow_list")), "trigger_metadata.allow_list", 1000, 60)?);
        }
        MENTION_SPAM => {
            let limit = m.and_then(|m| m.get("mention_total_limit")).and_then(|l| l.as_i64()).unwrap_or(0);
            if !(1..=50).contains(&limit) {
                return Err(bad("trigger_metadata.mention_total_limit", "Must be between 1 and 50."));
            }
            out["mention_total_limit"] = json!(limit);
            out["mention_raid_protection_enabled"] = json!(m.and_then(|m| m.get("mention_raid_protection_enabled")).and_then(|b| b.as_bool()).unwrap_or(false));
        }
        3 | 7 => {}
        _ => return Err(bad("trigger_type", "Invalid trigger type")),
    }
    Ok(out)
}

fn id_list(v: Option<&Value>, field: &str, max: usize) -> ApiResult<Vec<String>> {
    let list = v.and_then(|x| x.as_array()).cloned().unwrap_or_default();
    if list.len() > max {
        return Err(bad(field, &format!("Must be {max} or fewer in length.")));
    }
    list.iter().map(|x| parse_id(field, x.as_str().unwrap_or("")).map(|i| i.to_string())).collect()
}

/// Builds the stored rule from `cur` (an existing rule, or `{}`) and a body.
fn build(cur: &Value, b: &Value) -> ApiResult<Value> {
    let mut d = cur.clone();
    let get = |k: &str| b.get(k).filter(|v| !v.is_null());
    if let Some(n) = get("name") {
        let n = n.as_str().unwrap_or("");
        if n.is_empty() || n.chars().count() > 100 {
            return Err(ApiError::field("name", "BASE_TYPE_BAD_LENGTH", "Must be between 1 and 100 in length."));
        }
        d["name"] = json!(n);
    }
    if d.get("name").is_none() {
        return Err(ApiError::field("name", "BASE_TYPE_REQUIRED", "This field is required"));
    }
    if let Some(t) = get("trigger_type") {
        d["trigger_type"] = t.clone();
    }
    let trigger = d.get("trigger_type").and_then(|t| t.as_i64()).ok_or_else(|| ApiError::field("trigger_type", "BASE_TYPE_REQUIRED", "This field is required"))?;
    d["event_type"] = get("event_type").cloned().or_else(|| d.get("event_type").cloned()).unwrap_or(json!(if trigger == 6 { 2 } else { 1 }));
    if get("trigger_metadata").is_some() || d.get("trigger_metadata").is_none() {
        d["trigger_metadata"] = check_metadata(trigger, get("trigger_metadata"))?;
    }
    if let Some(a) = get("actions") {
        let list = a.as_array().cloned().unwrap_or_default();
        if list.is_empty() || list.len() > 5 {
            return Err(bad("actions", "Must be between 1 and 5 in length."));
        }
        for (i, act) in list.iter().enumerate() {
            match act.get("type").and_then(|t| t.as_i64()) {
                Some(1) | Some(4) => {}
                Some(2) => {
                    parse_id(&format!("actions.{i}.metadata.channel_id"), act.pointer("/metadata/channel_id").and_then(|c| c.as_str()).unwrap_or(""))?;
                }
                Some(3) => {
                    let s = act.pointer("/metadata/duration_seconds").and_then(|c| c.as_i64()).unwrap_or(0);
                    if !(1..=2_419_200).contains(&s) {
                        return Err(bad(&format!("actions.{i}.metadata.duration_seconds"), "Must be between 1 and 2419200."));
                    }
                }
                _ => return Err(bad(&format!("actions.{i}.type"), "Invalid action type")),
            }
        }
        d["actions"] = Value::Array(list);
    }
    if d.get("actions").is_none() {
        return Err(ApiError::field("actions", "BASE_TYPE_REQUIRED", "This field is required"));
    }
    d["enabled"] = json!(get("enabled").and_then(|e| e.as_bool()).or_else(|| d.get("enabled").and_then(|e| e.as_bool())).unwrap_or(false));
    if b.get("exempt_roles").is_some() || d.get("exempt_roles").is_none() {
        d["exempt_roles"] = json!(id_list(b.get("exempt_roles"), "exempt_roles", 20)?);
    }
    if b.get("exempt_channels").is_some() || d.get("exempt_channels").is_none() {
        d["exempt_channels"] = json!(id_list(b.get("exempt_channels"), "exempt_channels", 50)?);
    }
    Ok(d)
}

type Row = (i64, i64, i64, Value);

async fn rules(state: &State, gid: i64) -> ApiResult<Vec<Row>> {
    Ok(sqlx::query_as("SELECT id, guild_id, creator_id, data FROM automod_rules WHERE guild_id = $1 ORDER BY id").bind(gid).fetch_all(&state.db).await?)
}

async fn list(AxState(state): AxState<State>, Auth(me): Auth, Path(gid): Path<String>) -> ApiResult<Json<Value>> {
    let gid = managed(&state, &gid, me.id).await?;
    Ok(Json(json!(rules(&state, gid).await?.iter().map(|r| rule_json(r.0, r.1, r.2, &r.3)).collect::<Vec<_>>())))
}

async fn find(state: &State, gid: i64, rid: &str) -> ApiResult<Row> {
    let rid = parse_id("rule_id", rid)?;
    let r: Option<Row> = sqlx::query_as("SELECT id, guild_id, creator_id, data FROM automod_rules WHERE guild_id = $1 AND id = $2").bind(gid).bind(rid).fetch_optional(&state.db).await?;
    r.ok_or_else(|| ApiError::coded(StatusCode::NOT_FOUND, 10066, "Unknown auto moderation rule"))
}

async fn get_one(AxState(state): AxState<State>, Auth(me): Auth, Path((gid, rid)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let gid = managed(&state, &gid, me.id).await?;
    let r = find(&state, gid, &rid).await?;
    Ok(Json(rule_json(r.0, r.1, r.2, &r.3)))
}

async fn create(AxState(state): AxState<State>, Auth(me): Auth, Path(gid): Path<String>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let gid = managed(&state, &gid, me.id).await?;
    let d = build(&json!({}), &b)?;
    let trigger = d["trigger_type"].as_i64().unwrap_or(0);
    let same = rules(&state, gid).await?.iter().filter(|r| r.3["trigger_type"].as_i64() == Some(trigger)).count();
    if same >= if trigger == KEYWORD { 6 } else { 1 } {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, 30035, "Maximum number of auto moderation rules reached for this trigger type"));
    }
    let id = state.next_id();
    sqlx::query("INSERT INTO automod_rules (id, guild_id, creator_id, data) VALUES ($1, $2, $3, $4)").bind(id).bind(gid).bind(me.id).bind(&d).execute(&state.db).await?;
    let v = rule_json(id, gid, me.id, &d);
    dispatch_managers(&state, gid, "AUTO_MODERATION_RULE_CREATE", v.clone()).await?;
    Ok(Json(v))
}

async fn validate(AxState(state): AxState<State>, Auth(me): Auth, Path(gid): Path<String>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    managed(&state, &gid, me.id).await?;
    let trigger = b.get("trigger_type").and_then(|t| t.as_i64()).unwrap_or(KEYWORD);
    Ok(Json(json!({"trigger_metadata": check_metadata(trigger, b.get("trigger_metadata"))?})))
}

async fn modify(AxState(state): AxState<State>, Auth(me): Auth, Path((gid, rid)): Path<(String, String)>, Json(b): Json<Value>) -> ApiResult<Json<Value>> {
    let gid = managed(&state, &gid, me.id).await?;
    let r = find(&state, gid, &rid).await?;
    let mut body = b.clone();
    if let Some(o) = body.as_object_mut() {
        o.remove("trigger_type"); // fixed once created
    }
    let d = build(&r.3, &body)?;
    sqlx::query("UPDATE automod_rules SET data = $2 WHERE id = $1").bind(r.0).bind(&d).execute(&state.db).await?;
    let v = rule_json(r.0, gid, r.2, &d);
    dispatch_managers(&state, gid, "AUTO_MODERATION_RULE_UPDATE", v.clone()).await?;
    Ok(Json(v))
}

async fn remove(AxState(state): AxState<State>, Auth(me): Auth, Path((gid, rid)): Path<(String, String)>) -> ApiResult<Response> {
    let gid = managed(&state, &gid, me.id).await?;
    let r = find(&state, gid, &rid).await?;
    sqlx::query("DELETE FROM automod_rules WHERE id = $1").bind(r.0).execute(&state.db).await?;
    dispatch_managers(&state, gid, "AUTO_MODERATION_RULE_DELETE", rule_json(r.0, gid, r.2, &r.3)).await?;
    Ok(no_content())
}

/// Rule events only go to people who can see the rules.
async fn dispatch_managers(state: &State, gid: i64, name: &str, v: Value) -> ApiResult<()> {
    let ids: Vec<i64> = sqlx::query_scalar("SELECT user_id FROM members WHERE guild_id = $1").bind(gid).fetch_all(&state.db).await?;
    let mut to = vec![];
    for u in ids {
        if let Ok((_, ctx)) = guild_access(state, &gid.to_string(), u).await {
            if ctx.has(perm::MANAGE_GUILD) {
                to.push(u);
            }
        }
    }
    if !to.is_empty() {
        state.dispatch(Target::Users(to), name, v);
    }
    Ok(())
}

// ---- enforcement --------------------------------------------------------------------

/// What a message about to be sent looks like to AutoMod.
pub struct Candidate<'a> {
    pub guild_id: i64,
    pub channel_id: i64,
    /// The channel's parent too, so exempting a category covers its channels.
    pub parent_id: Option<i64>,
    pub author_id: i64,
    pub roles: &'a [i64],
    /// Members who can manage the server are never moderated.
    pub exempt: bool,
    pub content: &'a str,
    pub mentions: usize,
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric()
}

/// Finds a keyword in text, following Discord's wildcard rules: `cat` is a
/// whole word, `cat*` starts a word, `*cat` ends one and `*cat*` is anywhere.
fn find_keyword(text: &str, keyword: &str) -> Option<String> {
    let lead = keyword.starts_with('*');
    let trail = keyword.ends_with('*') && keyword.len() > 1;
    let core = keyword.trim_matches('*').to_lowercase();
    if core.is_empty() {
        return None;
    }
    let lower = text.to_lowercase();
    let mut from = 0;
    while let Some(pos) = lower[from..].find(&core) {
        let start = from + pos;
        let end = start + core.len();
        let before_ok = lead || lower[..start].chars().next_back().is_none_or(|c| !is_word(c));
        let after_ok = trail || lower[end..].chars().next().is_none_or(|c| !is_word(c));
        if before_ok && after_ok {
            // The whole word around the match, for the alert and the allow list.
            let ws = lower[..start].rfind(|c: char| !is_word(c)).map(|i| i + lower[i..].chars().next().unwrap().len_utf8()).unwrap_or(0);
            let we = lower[end..].find(|c: char| !is_word(c)).map(|i| end + i).unwrap_or(lower.len());
            return Some(lower[ws..we].to_string());
        }
        from = start + lower[start..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
    }
    None
}

/// The first keyword or pattern of a rule that matches, with the matched text.
fn rule_match(d: &Value, c: &Candidate<'_>) -> Option<(String, String)> {
    let m = &d["trigger_metadata"];
    let allowed = |word: &str| m["allow_list"].as_array().is_some_and(|a| a.iter().filter_map(|x| x.as_str()).any(|x| find_keyword(word, x).is_some()));
    match d["trigger_type"].as_i64() {
        Some(KEYWORD) => {
            for k in m["keyword_filter"].as_array().into_iter().flatten().filter_map(|k| k.as_str()) {
                if let Some(word) = find_keyword(c.content, k) {
                    if !allowed(&word) {
                        return Some((k.to_string(), word));
                    }
                }
            }
            for p in m["regex_patterns"].as_array().into_iter().flatten().filter_map(|k| k.as_str()) {
                let Ok(re) = regex_automata::meta::Regex::new(&format!("(?i){p}")) else { continue };
                if let Some(hit) = re.find(c.content) {
                    let word = c.content[hit.range()].to_string();
                    if !allowed(&word) {
                        return Some((p.to_string(), word));
                    }
                }
            }
            None
        }
        Some(MENTION_SPAM) => {
            let limit = m["mention_total_limit"].as_u64().unwrap_or(u64::MAX) as usize;
            (c.mentions > limit).then(|| (String::new(), String::new()))
        }
        _ => None,
    }
}

/// Runs a guild's message rules. Alerts and timeouts happen here; if any rule
/// blocks the message, the error to return instead of posting it comes back.
pub async fn check_message(state: &State, c: Candidate<'_>) -> ApiResult<()> {
    if c.exempt {
        return Ok(());
    }
    let mut blocked: Option<String> = None;
    for (rule_id, _, _, d) in rules(state, c.guild_id).await? {
        if !d["enabled"].as_bool().unwrap_or(false) || d["event_type"].as_i64() != Some(1) {
            continue;
        }
        let ids = |k: &str| d[k].as_array().map(|a| a.iter().filter_map(|x| x.as_str()?.parse::<i64>().ok()).collect::<Vec<_>>()).unwrap_or_default();
        let ex_ch = ids("exempt_channels");
        if ex_ch.contains(&c.channel_id) || c.parent_id.is_some_and(|p| ex_ch.contains(&p)) || ids("exempt_roles").iter().any(|r| c.roles.contains(r)) {
            continue;
        }
        let Some((keyword, matched)) = rule_match(&d, &c) else { continue };
        let blocks = d["actions"].as_array().is_some_and(|a| a.iter().any(|x| x["type"] == 1));
        for act in d["actions"].as_array().into_iter().flatten() {
            dispatch_managers(
                state,
                c.guild_id,
                "AUTO_MODERATION_ACTION_EXECUTION",
                json!({
                    "guild_id": c.guild_id.to_string(), "action": act, "rule_id": rule_id.to_string(),
                    "rule_trigger_type": d["trigger_type"], "user_id": c.author_id.to_string(),
                    "channel_id": c.channel_id.to_string(), "message_id": null, "alert_system_message_id": null,
                    "content": c.content, "matched_keyword": keyword, "matched_content": matched,
                }),
            )
            .await?;
            match act["type"].as_i64() {
                Some(1) => {
                    if blocked.is_none() {
                        blocked = Some(act.pointer("/metadata/custom_message").and_then(|m| m.as_str()).unwrap_or("").to_string());
                    }
                }
                Some(2) => {
                    if let Some(ch) = act.pointer("/metadata/channel_id").and_then(|x| x.as_str()).and_then(|s| s.parse::<i64>().ok()) {
                        alert(state, &c, ch, d["name"].as_str().unwrap_or(""), &keyword, &matched, blocks).await?;
                    }
                }
                Some(3) => {
                    let secs = act.pointer("/metadata/duration_seconds").and_then(|x| x.as_i64()).unwrap_or(60);
                    sqlx::query("UPDATE members SET communication_disabled_until = now() + make_interval(secs => $3::double precision) WHERE guild_id = $1 AND user_id = $2")
                        .bind(c.guild_id)
                        .bind(c.author_id)
                        .bind(secs as f64)
                        .execute(&state.db)
                        .await?;
                    super::guilds::member_update_dispatch(state, c.guild_id, c.author_id).await?;
                }
                _ => {}
            }
        }
    }
    match blocked {
        None => Ok(()),
        Some(custom) if !custom.is_empty() => Err(ApiError::coded(StatusCode::BAD_REQUEST, 200000, format!("Message was blocked by AutoMod: {custom}"))),
        Some(_) => Err(ApiError::coded(StatusCode::BAD_REQUEST, 200000, "Message was blocked by AutoMod")),
    }
}

/// Posts an AutoMod alert (message type 24) in the rule's log channel.
async fn alert(state: &State, c: &Candidate<'_>, channel_id: i64, rule: &str, keyword: &str, matched: &str, blocked: bool) -> ApiResult<()> {
    let Some(ch) = crate::db::channel(&state.db, channel_id).await? else { return Ok(()) };
    if ch.guild_id != Some(c.guild_id) {
        return Ok(());
    }
    let field = |n: &str, v: String| json!({"name": n, "value": v, "inline": false});
    let embed = json!({
        "type": "auto_moderation_message",
        "description": c.content,
        "fields": [
            field("rule_name", rule.to_string()),
            field("decision_id", state.next_id().to_string()),
            field("decision_outcome", if blocked { "blocked".into() } else { "flagged".into() }),
            field("channel_id", c.channel_id.to_string()),
            field("keyword", keyword.to_string()),
            field("keyword_matched_content", matched.to_string()),
        ],
    });
    let row = state
        .messages
        .insert(NewMessage {
            id: state.next_id(),
            channel_id,
            guild_id: Some(c.guild_id),
            author_id: c.author_id,
            content: String::new(),
            tts: false,
            mention_everyone: false,
            mentions: vec![],
            mention_roles: vec![],
            kind: 24,
            flags: 0,
            nonce: None,
            embeds: json!([embed]),
            attachments: json!([]),
            sticker_items: json!([]),
            message_reference: None,
            webhook_id: None,
            author_override: None,
        })
        .await?;
    let mut v = crate::views::messages_json(state, &[row]).await?.remove(0);
    v["guild_id"] = json!(c.guild_id.to_string());
    state.dispatch(Target::Guild { guild_id: c.guild_id, channel_id: Some(channel_id) }, "MESSAGE_CREATE", v);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::find_keyword;

    #[test]
    fn wildcards_follow_discord() {
        assert_eq!(find_keyword("I like cats", "cat"), None);
        assert_eq!(find_keyword("a cat!", "cat").as_deref(), Some("cat"));
        assert_eq!(find_keyword("Catapult", "cat*").as_deref(), Some("catapult"));
        assert_eq!(find_keyword("wildcat", "*cat").as_deref(), Some("wildcat"));
        assert_eq!(find_keyword("education", "*cat*").as_deref(), Some("education"));
        assert_eq!(find_keyword("education", "cat*"), None);
        assert_eq!(find_keyword("breathe matter", "*the mat*").as_deref(), Some("breathe matter"));
    }
}
