//! AutoMod: per-guild rules that block, flag or time out messages by keyword,
//! regular expression, word list, repeated messages or mention count, and
//! that quarantine members whose names match. The word lists behind keyword
//! presets come from files named in `[automod]`; Discord's own lists are not
//! shipped. Spam and mention-raid detection count messages in memory, so on a
//! cluster each node counts the messages it handles.

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post, put};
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
        .route("/guilds/{guild_id}/auto-moderation/alert-action", post(alert_action))
        .route("/guilds/{guild_id}/incident-actions", put(incident_actions))
        .route("/guilds/{guild_id}/auto-moderation/false-alarm", post(false_alarm))
        .route("/guilds/{guild_id}/auto-moderation/report-raid", post(report_raid))
        .route("/guilds/{guild_id}/auto-moderation/clear-mention-raid", post(clear_mention_raid))
}

const KEYWORD: i64 = 1;
const SPAM: i64 = 3;
const KEYWORD_PRESET: i64 = 4;
const MENTION_SPAM: i64 = 5;
const USER_PROFILE: i64 = 6;

/// Member flag set while AutoMod quarantines someone for their name.
pub const QUARANTINED_NAME: i32 = 1 << 7;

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
                // Checked without caching: a refused or never-saved rule shouldn't take room.
                if compile(p).is_none() {
                    return Err(bad("trigger_metadata.regex_patterns", "Invalid regex pattern"));
                }
            }
            out["regex_patterns"] = json!(patterns);
            out["allow_list"] = json!(strings(m.and_then(|m| m.get("allow_list")), "trigger_metadata.allow_list", 100, 60)?);
        }
        KEYWORD_PRESET => {
            let presets = m.and_then(|m| m.get("presets")).and_then(|p| p.as_array()).cloned().unwrap_or_default();
            let mut list: Vec<i64> = vec![];
            for p in presets {
                match p.as_i64() {
                    Some(n @ 1..=3) if !list.contains(&n) => list.push(n),
                    Some(1..=3) => {}
                    _ => return Err(bad("trigger_metadata.presets", "Value must be one of {1, 2, 3}.")),
                }
            }
            out["presets"] = json!(list);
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
                Some(1) => {}
                Some(4) if trigger == USER_PROFILE => {}
                Some(4) => return Err(bad(&format!("actions.{i}.type"), "Quarantine is only available for member profile rules")),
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
    quarantine_allowed(&state, gid, me.id, &d).await?;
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
    quarantine_allowed(&state, gid, me.id, &d).await?;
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

/// Timeout and quarantine actions take Moderate Members as well as Manage Server.
async fn quarantine_allowed(state: &State, gid: i64, me: i64, d: &Value) -> ApiResult<()> {
    if d["actions"].as_array().is_some_and(|a| a.iter().any(|x| x["type"] == 3 || x["type"] == 4)) {
        let (_, ctx) = guild_access(state, &gid.to_string(), me).await?;
        if !ctx.has(perm::MODERATE_MEMBERS) {
            return Err(ApiError::missing_permissions());
        }
    }
    Ok(())
}

/// Rule events only go to people who can see the rules.
async fn dispatch_managers(state: &State, gid: i64, name: &str, v: Value) -> ApiResult<()> {
    let to = crate::db::members_with_any(&state.db, gid, perm::MANAGE_GUILD | perm::ADMINISTRATOR).await?;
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
    /// The id the message will get if it is posted.
    pub message_id: Option<i64>,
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

/// Builds a rule's regex. Patterns that would build an oversized automaton are refused,
/// so a rule can't make every message slow.
fn compile(pattern: &str) -> Option<regex_automata::meta::Regex> {
    use regex_automata::meta::Regex;
    Regex::builder()
        .configure(Regex::config().nfa_size_limit(Some(1 << 20)).onepass_size_limit(Some(1 << 20)).hybrid_cache_capacity(1 << 21))
        .syntax(regex_automata::util::syntax::Config::new().case_insensitive(true).nest_limit(32))
        .build(pattern)
        .ok()
}

/// Most compiled patterns kept, and most bytes their automata may take together.
const REGEX_CACHE_ENTRIES: usize = 2048;
const REGEX_CACHE_BYTES: usize = 64 << 20;

/// A rule's regex pattern, compiled once and shared. The cache is bounded by count and
/// by the automata's size, so rules being created and edited can't grow it without end.
fn compiled(pattern: &str) -> Option<std::sync::Arc<regex_automata::meta::Regex>> {
    use dashmap::DashMap;
    use regex_automata::meta::Regex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, OnceLock};
    static CACHE: OnceLock<DashMap<String, Option<Arc<Regex>>>> = OnceLock::new();
    static BYTES: AtomicUsize = AtomicUsize::new(0);
    let cache = CACHE.get_or_init(DashMap::new);
    if let Some(hit) = cache.get(pattern) {
        return hit.clone();
    }
    let re = compile(pattern).map(Arc::new);
    let size = pattern.len() + re.as_ref().map(|r| r.memory_usage()).unwrap_or(0);
    if cache.len() >= REGEX_CACHE_ENTRIES || BYTES.load(Ordering::Relaxed) + size > REGEX_CACHE_BYTES {
        cache.clear();
        BYTES.store(0, Ordering::Relaxed);
    }
    BYTES.fetch_add(size, Ordering::Relaxed);
    cache.insert(pattern.to_string(), re.clone());
    re
}

/// The first keyword or pattern of a keyword-style rule that matches some
/// text, with the matched text.
fn keyword_match(m: &Value, text: &str) -> Option<(String, String)> {
    let allowed = |word: &str| m["allow_list"].as_array().is_some_and(|a| a.iter().filter_map(|x| x.as_str()).any(|x| find_keyword(word, x).is_some()));
    for k in m["keyword_filter"].as_array().into_iter().flatten().filter_map(|k| k.as_str()) {
        if let Some(word) = find_keyword(text, k) {
            if !allowed(&word) {
                return Some((k.to_string(), word));
            }
        }
    }
    for p in m["regex_patterns"].as_array().into_iter().flatten().filter_map(|k| k.as_str()) {
        let Some(re) = compiled(p) else { continue };
        if let Some(hit) = re.find(text) {
            let word = text[hit.range()].to_string();
            if !allowed(&word) {
                return Some((p.to_string(), word));
            }
        }
    }
    None
}

/// Whether a message trips a rule, and on what.
async fn rule_match(state: &State, d: &Value, c: &Candidate<'_>) -> ApiResult<Option<(String, String)>> {
    let m = &d["trigger_metadata"];
    Ok(match d["trigger_type"].as_i64() {
        Some(KEYWORD) => keyword_match(m, c.content),
        Some(KEYWORD_PRESET) => preset_match(state, m, c.content),
        Some(SPAM) => is_spam(state, c).then(|| (String::new(), String::new())),
        Some(MENTION_SPAM) => {
            let limit = m["mention_total_limit"].as_u64().unwrap_or(u64::MAX) as usize;
            let over = c.mentions > limit;
            let raid = !over && m["mention_raid_protection_enabled"].as_bool() == Some(true) && c.mentions > 0 && mention_raid(state, c).await?;
            (over || raid).then(|| (String::new(), String::new()))
        }
        _ => None,
    })
}

// ---- built-in detectors ----------------------------------------------------------------

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

type SpamLog = HashMap<(i64, i64), VecDeque<(u64, Instant)>>;
type RaidLog = HashMap<i64, VecDeque<(i64, Instant)>>;
type PresetCache = HashMap<String, (SystemTime, Arc<Vec<String>>)>;

fn spam_log() -> &'static StdMutex<SpamLog> {
    static LOG: OnceLock<StdMutex<SpamLog>> = OnceLock::new();
    LOG.get_or_init(Default::default)
}

fn raid_log() -> &'static StdMutex<RaidLog> {
    static LOG: OnceLock<StdMutex<RaidLog>> = OnceLock::new();
    LOG.get_or_init(Default::default)
}

fn preset_cache() -> &'static StdMutex<PresetCache> {
    static CACHE: OnceLock<StdMutex<PresetCache>> = OnceLock::new();
    CACHE.get_or_init(Default::default)
}

/// Records a message and says whether its author has now sent the same text
/// often enough, recently enough, to count as spam.
fn is_spam(state: &State, c: &Candidate<'_>) -> bool {
    use std::hash::{Hash, Hasher};
    let norm: String = c.content.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
    if norm.is_empty() {
        return false;
    }
    let mut h = std::collections::hash_map::DefaultHasher::new();
    norm.hash(&mut h);
    let hash = h.finish();
    let cfg = &state.cfg.automod;
    let window = Duration::from_secs(cfg.spam_window_secs);
    let now = Instant::now();
    let mut log = spam_log().lock().unwrap();
    // Forget idle authors now and then, so the map doesn't grow forever.
    if log.len() > 10_000 {
        log.retain(|_, q| q.back().is_some_and(|(_, t)| now.duration_since(*t) < window));
    }
    let q = log.entry((c.guild_id, c.author_id)).or_default();
    while q.front().is_some_and(|(_, t)| now.duration_since(*t) >= window) {
        q.pop_front();
    }
    q.push_back((hash, now));
    while q.len() > 64 {
        q.pop_front();
    }
    cfg.spam_duplicates > 0 && q.iter().filter(|(x, _)| *x == hash).count() >= cfg.spam_duplicates
}

/// The keywords of a preset word list, re-read when its file changes.
fn preset_words(path: &str) -> Arc<Vec<String>> {
    let mtime = std::fs::metadata(path).and_then(|m| m.modified()).ok();
    let mut cache = preset_cache().lock().unwrap();
    if let (Some(mt), Some((seen, words))) = (mtime, cache.get(path)) {
        if *seen == mt {
            return words.clone();
        }
    }
    let words: Vec<String> = std::fs::read_to_string(path)
        .map(|s| s.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).map(str::to_string).collect())
        .unwrap_or_else(|e| {
            tracing::warn!("automod preset list {path} unreadable: {e}");
            vec![]
        });
    let words = Arc::new(words);
    if let Some(mt) = mtime {
        cache.insert(path.to_string(), (mt, words.clone()));
    }
    words
}

fn preset_match(state: &State, m: &Value, text: &str) -> Option<(String, String)> {
    let cfg = &state.cfg.automod;
    let allowed = |word: &str| m["allow_list"].as_array().is_some_and(|a| a.iter().filter_map(|x| x.as_str()).any(|x| find_keyword(word, x).is_some()));
    for preset in m["presets"].as_array().into_iter().flatten().filter_map(|p| p.as_i64()) {
        let path = match preset {
            1 => &cfg.preset_profanity,
            2 => &cfg.preset_sexual_content,
            3 => &cfg.preset_slurs,
            _ => &None,
        };
        let Some(path) = path else { continue };
        for k in preset_words(path).iter() {
            if let Some(word) = find_keyword(text, k) {
                if !allowed(&word) {
                    return Some((k.clone(), word));
                }
            }
        }
    }
    None
}

/// Mention raid protection: during a raid every message with mentions is
/// stopped. A raid starts when enough different members send mention-heavy
/// messages close together; managers are told when it does.
async fn mention_raid(state: &State, c: &Candidate<'_>) -> ApiResult<bool> {
    let ongoing: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT mention_raid_until FROM automod_incidents WHERE guild_id = $1 AND mention_raid_until > now()").bind(c.guild_id).fetch_optional(&state.db).await?;
    if ongoing.is_some() {
        return Ok(true);
    }
    let cfg = &state.cfg.automod;
    if cfg.raid_authors == 0 || c.mentions < cfg.raid_min_mentions {
        return Ok(false);
    }
    let window = Duration::from_secs(cfg.raid_window_secs);
    let now = Instant::now();
    let raiders = {
        let mut log = raid_log().lock().unwrap();
        let q = log.entry(c.guild_id).or_default();
        while q.front().is_some_and(|(_, t)| now.duration_since(*t) >= window) {
            q.pop_front();
        }
        q.push_back((c.author_id, now));
        let mut authors: Vec<i64> = q.iter().map(|(a, _)| *a).collect();
        authors.sort_unstable();
        authors.dedup();
        if authors.len() >= cfg.raid_authors {
            q.clear();
            true
        } else {
            false
        }
    };
    if !raiders {
        return Ok(false);
    }
    let until: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
        "INSERT INTO automod_incidents (guild_id, raid_detected_at, mention_raid_until) VALUES ($1, now(), now() + make_interval(secs => $2::double precision))
         ON CONFLICT (guild_id) DO UPDATE SET raid_detected_at = EXCLUDED.raid_detected_at, mention_raid_until = EXCLUDED.mention_raid_until RETURNING mention_raid_until",
    )
    .bind(c.guild_id)
    .bind(cfg.raid_lockdown_secs as f64)
    .fetch_one(&state.db)
    .await?;
    dispatch_managers(
        state,
        c.guild_id,
        "AUTO_MODERATION_MENTION_RAID_DETECTION",
        json!({"guild_id": c.guild_id.to_string(), "decision_id": state.next_id().to_string(), "suspicious_mention_activity_until": crate::models::ts(&until)}),
    )
    .await?;
    Ok(true)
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
        let Some((keyword, matched)) = rule_match(state, &d, &c).await? else { continue };
        let blocks = d["actions"].as_array().is_some_and(|a| a.iter().any(|x| x["type"] == 1));
        for act in d["actions"].as_array().into_iter().flatten() {
            dispatch_managers(
                state,
                c.guild_id,
                "AUTO_MODERATION_ACTION_EXECUTION",
                json!({
                    "guild_id": c.guild_id.to_string(), "action": act, "rule_id": rule_id.to_string(),
                    "rule_trigger_type": d["trigger_type"], "user_id": c.author_id.to_string(),
                    "channel_id": c.channel_id.to_string(),
                    "message_id": if blocks { None } else { c.message_id.map(|m| m.to_string()) }, "alert_system_message_id": null,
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
                        let outcome = if blocks { "blocked" } else { "flagged" };
                        let message_id = if blocks { None } else { c.message_id };
                        let src = Source { guild_id: c.guild_id, author_id: c.author_id, channel_id: Some(c.channel_id), message_id, content: c.content };
                        alert(state, &src, ch, d["name"].as_str().unwrap_or(""), &keyword, &matched, outcome, &[]).await?;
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
                    super::members::member_update_dispatch(state, c.guild_id, c.author_id).await?;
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

/// Where flagged content came from, for alerts.
struct Source<'a> {
    guild_id: i64,
    author_id: i64,
    channel_id: Option<i64>,
    /// The flagged message, when it was posted.
    message_id: Option<i64>,
    content: &'a str,
}

/// Posts an AutoMod alert (message type 24) in the rule's log channel.
#[allow(clippy::too_many_arguments)]
async fn alert(state: &State, c: &Source<'_>, channel_id: i64, rule: &str, keyword: &str, matched: &str, outcome: &str, extra: &[(&str, String)]) -> ApiResult<()> {
    let Some(ch) = crate::db::channel(&state.db, channel_id).await? else { return Ok(()) };
    if ch.guild_id != Some(c.guild_id) {
        return Ok(());
    }
    let field = |n: &str, v: String| json!({"name": n, "value": v, "inline": false});
    let mut fields = vec![
        field("rule_name", rule.to_string()),
        field("decision_id", state.next_id().to_string()),
        field("decision_outcome", outcome.to_string()),
    ];
    if let Some(ch) = c.channel_id {
        fields.push(field("channel_id", ch.to_string()));
    }
    fields.push(field("keyword", keyword.to_string()));
    fields.push(field("keyword_matched_content", matched.to_string()));
    for (k, v) in extra {
        fields.push(field(k, v.clone()));
    }
    let embed = json!({"type": "auto_moderation_message", "description": c.content, "fields": fields});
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
            extra: None,
        })
        .await?;
    if let (Some(src_ch), Some(src_msg)) = (c.channel_id, c.message_id) {
        sqlx::query("INSERT INTO automod_alert_sources (alert_message_id, guild_id, channel_id, message_id) VALUES ($1,$2,$3,$4)")
            .bind(row.id)
            .bind(c.guild_id)
            .bind(src_ch)
            .bind(src_msg)
            .execute(&state.db)
            .await?;
    }
    let mut v = crate::views::messages_json(state, &[row]).await?.remove(0);
    v["guild_id"] = json!(c.guild_id.to_string());
    state.dispatch(Target::Guild { guild_id: c.guild_id, channel_id: Some(channel_id) }, "MESSAGE_CREATE", v);
    Ok(())
}

// ----- alerts and incidents -----

/// Rewrites one named field in an AutoMod system message's embed, then sends MESSAGE_UPDATE.
async fn set_embed_field(state: &State, gid: i64, channel_id: i64, message_id: i64, name: &str, value: Option<String>) -> ApiResult<()> {
    let m = state.messages.get(channel_id, message_id).await?.ok_or_else(ApiError::unknown_message)?;
    let mut embeds = m.embeds.0.clone();
    if let Some(fields) = embeds.pointer_mut("/0/fields").and_then(|f| f.as_array_mut()) {
        fields.retain(|f| f["name"] != name);
        if let Some(v) = value {
            fields.push(json!({"name": name, "value": v, "inline": false}));
        }
    }
    sqlx::query("UPDATE messages SET embeds = $2 WHERE id = $1").bind(message_id).bind(sqlx::types::Json(&embeds)).execute(&state.db).await?;
    let row = state.messages.get(channel_id, message_id).await?.ok_or_else(ApiError::unknown_message)?;
    let mut v = crate::views::messages_json(state, &[row]).await?.remove(0);
    v["guild_id"] = json!(gid.to_string());
    state.dispatch(Target::Guild { guild_id: gid, channel_id: Some(channel_id) }, "MESSAGE_UPDATE", v);
    Ok(())
}

fn embed_field(m: &crate::models::MessageRow, name: &str) -> Option<String> {
    m.embeds.0.pointer("/0/fields")?.as_array()?.iter().find(|f| f["name"] == name)?["value"].as_str().map(str::to_string)
}

#[derive(serde::Deserialize)]
struct AlertAction {
    #[serde(with = "crate::models::id")]
    channel_id: i64,
    #[serde(with = "crate::models::id")]
    message_id: i64,
    alert_action_type: i64,
}

/// POST /guilds/{id}/auto-moderation/alert-action: mark an alert done, delete what it flagged, or give feedback.
async fn alert_action(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, Json(b): Json<AlertAction>) -> ApiResult<Response> {
    let (g, ctx) = guild_access(&state, &guild_id, me.id).await?;
    if !ctx.has(perm::MANAGE_GUILD) {
        return Err(ApiError::missing_permissions());
    }
    let m = state.messages.get(b.channel_id, b.message_id).await?.filter(|m| m.kind == 24 && m.guild_id == Some(g.id)).ok_or_else(ApiError::unknown_message)?;
    if !(1..=4).contains(&b.alert_action_type) {
        return Err(ApiError::field("alert_action_type", "BASE_TYPE_CHOICES", "Value must be one of (1, 2, 3, 4)."));
    }
    if b.alert_action_type == 3 {
        if !ctx.has(perm::MANAGE_MESSAGES) {
            return Err(ApiError::missing_permissions());
        }
        let src: Option<(i64, i64)> = sqlx::query_as("SELECT channel_id, message_id FROM automod_alert_sources WHERE alert_message_id = $1 AND guild_id = $2")
            .bind(m.id)
            .bind(g.id)
            .fetch_optional(&state.db)
            .await?;
        if let Some((cid, mid)) = src {
            if state.messages.delete(cid, mid).await? {
                state.dispatch(
                    Target::Guild { guild_id: g.id, channel_id: Some(cid) },
                    "MESSAGE_DELETE",
                    json!({"id": mid.to_string(), "channel_id": cid.to_string(), "guild_id": g.id.to_string()}),
                );
            }
        }
    }
    let mut exec: Value = embed_field(&m, "alert_actions_execution").and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_else(|| json!({"v": 0, "actions": {}}));
    if !exec["actions"].is_object() {
        exec["actions"] = json!({});
    }
    let actions = exec["actions"].as_object_mut().unwrap();
    if b.alert_action_type == 2 {
        actions.remove("1");
    } else {
        actions.insert(b.alert_action_type.to_string(), json!({"actor": me.id.to_string(), "ts": crate::models::ts(&chrono::Utc::now())}));
    }
    set_embed_field(&state, g.id, m.channel_id, m.id, "alert_actions_execution", Some(exec.to_string())).await?;
    Ok(no_content())
}

#[derive(serde::Deserialize)]
struct IncidentActions {
    #[serde(default, with = "super::users::double_option")]
    invites_disabled_until: Option<Option<chrono::DateTime<chrono::Utc>>>,
    #[serde(default, with = "super::users::double_option")]
    dms_disabled_until: Option<Option<chrono::DateTime<chrono::Utc>>>,
}

async fn save_incidents(state: &State, gid: i64, data: &Value) -> ApiResult<()> {
    sqlx::query("UPDATE guilds SET incidents_data = $2 WHERE id = $1").bind(gid).bind(data).execute(&state.db).await?;
    crate::db::bump_guild_version(&state.db, gid).await?;
    let payload = super::guilds::guild_update_payload(state, gid).await?;
    state.dispatch_guild(gid, "GUILD_UPDATE", payload);
    Ok(())
}

fn incidents(g: &crate::models::GuildRow) -> Value {
    let mut d = g.incidents_data.clone().filter(|v| v.is_object()).unwrap_or_else(|| json!({}));
    for k in ["raid_detected_at", "dm_spam_detected_at", "invites_disabled_until", "dms_disabled_until"] {
        if d.get(k).is_none() {
            d[k] = Value::Null;
        }
    }
    d
}

/// Whether the guild has paused invites, either for good or until a time.
pub fn invites_paused(g: &crate::models::GuildRow) -> bool {
    g.features.iter().any(|f| f == "INVITES_DISABLED")
        || g.incidents_data
            .as_ref()
            .and_then(|d| d["invites_disabled_until"].as_str())
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .is_some_and(|t| t > chrono::Utc::now())
}

/// PUT /guilds/{id}/incident-actions: pause invites and DMs for up to a day.
async fn incident_actions(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, Json(b): Json<IncidentActions>) -> ApiResult<Json<Value>> {
    let gid = managed(&state, &guild_id, me.id).await?;
    let g = crate::db::guild(&state.db, gid).await?.ok_or_else(ApiError::unknown_guild)?;
    let mut d = incidents(&g);
    let limit = chrono::Utc::now() + chrono::Duration::hours(24) + chrono::Duration::minutes(1);
    for (k, v) in [("invites_disabled_until", b.invites_disabled_until), ("dms_disabled_until", b.dms_disabled_until)] {
        let Some(v) = v else { continue };
        if v.is_some_and(|t| t > limit) {
            return Err(ApiError::field(k, "BASE_TYPE_BAD_DATETIME", "Must be at most 24 hours from now."));
        }
        d[k] = v.filter(|t| *t > chrono::Utc::now()).map(|t| json!(crate::models::ts(&t))).unwrap_or(Value::Null);
    }
    save_incidents(&state, gid, &d).await?;
    Ok(Json(json!({"invites_disabled_until": d["invites_disabled_until"], "dms_disabled_until": d["dms_disabled_until"]})))
}

const RESOLUTIONS: [&str; 6] = ["LEGITIMATE_ACTIVITY", "LEGITIMATE_ACCOUNTS", "LEGITIMATE_DMS", "DM_SPAM", "JOIN_RAID", "OTHER"];

#[derive(serde::Deserialize)]
struct FalseAlarm {
    #[serde(with = "crate::models::id")]
    alert_message_id: i64,
    reason: String,
}

/// POST /guilds/{id}/auto-moderation/false-alarm: resolve an incident notification.
async fn false_alarm(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>, Json(b): Json<FalseAlarm>) -> ApiResult<Response> {
    let gid = managed(&state, &guild_id, me.id).await?;
    if !RESOLUTIONS.contains(&b.reason.as_str()) {
        return Err(ApiError::field("reason", "BASE_TYPE_CHOICES", "Value is not a valid resolution reason."));
    }
    let cid: i64 = sqlx::query_scalar("SELECT channel_id FROM messages WHERE id = $1 AND guild_id = $2 AND type = 24")
        .bind(b.alert_message_id)
        .bind(gid)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(ApiError::unknown_message)?;
    set_embed_field(&state, gid, cid, b.alert_message_id, "resolved_reason", Some(b.reason.clone())).await?;
    sqlx::query("UPDATE automod_incidents SET mention_raid_until = now() WHERE guild_id = $1 AND mention_raid_until > now()").bind(gid).execute(&state.db).await?;
    let g = crate::db::guild(&state.db, gid).await?.ok_or_else(ApiError::unknown_guild)?;
    let mut d = incidents(&g);
    if !d["raid_detected_at"].is_null() || !d["dm_spam_detected_at"].is_null() {
        d["raid_detected_at"] = Value::Null;
        d["dm_spam_detected_at"] = Value::Null;
        save_incidents(&state, gid, &d).await?;
    }
    Ok(no_content())
}

/// Posts an incident notification (message type 24) in the safety alerts or system channel.
async fn notify_incident(state: &State, g: &crate::models::GuildRow, author: i64, fields: &[(&str, String)]) -> ApiResult<()> {
    let Some(channel_id) = g.safety_alerts_channel_id.or(g.system_channel_id) else { return Ok(()) };
    let fields: Vec<Value> = fields.iter().map(|(n, v)| json!({"name": n, "value": v, "inline": false})).collect();
    let row = state
        .messages
        .insert(NewMessage {
            id: state.next_id(),
            channel_id,
            guild_id: Some(g.id),
            author_id: author,
            content: String::new(),
            tts: false,
            mention_everyone: false,
            mentions: vec![],
            mention_roles: vec![],
            kind: 24,
            flags: 0,
            nonce: None,
            embeds: json!([{"type": "auto_moderation_notification", "fields": fields}]),
            attachments: json!([]),
            sticker_items: json!([]),
            message_reference: None,
            webhook_id: None,
            author_override: None,
            extra: None,
        })
        .await?;
    let mut v = crate::views::messages_json(state, &[row]).await?.remove(0);
    v["guild_id"] = json!(g.id.to_string());
    state.dispatch(Target::Guild { guild_id: g.id, channel_id: Some(channel_id) }, "MESSAGE_CREATE", v);
    Ok(())
}

/// POST /guilds/{id}/auto-moderation/report-raid: a moderator says a raid is happening.
async fn report_raid(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Response> {
    let gid = managed(&state, &guild_id, me.id).await?;
    let g = crate::db::guild(&state.db, gid).await?.ok_or_else(ApiError::unknown_guild)?;
    let now = crate::models::ts(&chrono::Utc::now());
    notify_incident(
        &state,
        &g,
        me.id,
        &[
            ("notification_type", "raid".to_string()),
            ("decision_id", state.next_id().to_string()),
            ("action_by_user_id", me.id.to_string()),
            ("raid_type", "JOIN_RAID".to_string()),
            ("raid_datetime", now.clone()),
        ],
    )
    .await?;
    let mut d = incidents(&g);
    d["raid_detected_at"] = json!(now);
    save_incidents(&state, gid, &d).await?;
    Ok(no_content())
}

/// POST /guilds/{id}/auto-moderation/clear-mention-raid: lift mention restrictions early.
async fn clear_mention_raid(AxState(state): AxState<State>, Auth(me): Auth, Path(guild_id): Path<String>) -> ApiResult<Response> {
    let gid = managed(&state, &guild_id, me.id).await?;
    sqlx::query("UPDATE automod_incidents SET mention_raid_until = now() WHERE guild_id = $1 AND mention_raid_until > now()").bind(gid).execute(&state.db).await?;
    Ok(no_content())
}

// ---- member profiles ------------------------------------------------------------------

/// The member profile rules that apply to someone, or none when they are exempt.
async fn profile_rules(state: &State, gid: i64, uid: i64, roles: &[i64]) -> ApiResult<Vec<Row>> {
    let list: Vec<Row> = rules(state, gid)
        .await?
        .into_iter()
        .filter(|r| r.3["trigger_type"].as_i64() == Some(USER_PROFILE) && r.3["enabled"].as_bool() == Some(true))
        .filter(|r| {
            let exempt = r.3["exempt_roles"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()?.parse::<i64>().ok()).collect::<Vec<_>>()).unwrap_or_default();
            !exempt.iter().any(|e| roles.contains(e))
        })
        .collect();
    if list.is_empty() {
        return Ok(list);
    }
    // The owner and anyone who can manage the server are never screened.
    match guild_access(state, &gid.to_string(), uid).await {
        Ok((g, ctx)) if g.owner_id != uid && !ctx.has(perm::MANAGE_GUILD) && !ctx.has(perm::ADMINISTRATOR) => Ok(list),
        _ => Ok(vec![]),
    }
}

/// Refuses a nickname that a member profile rule with a block action matches.
pub async fn check_nick(state: &State, gid: i64, uid: i64, nick: &str) -> ApiResult<()> {
    let roles = crate::db::member(&state.db, gid, uid).await?.map(|m| m.roles).unwrap_or_default();
    for (rule_id, _, _, d) in profile_rules(state, gid, uid, &roles).await? {
        if !d["actions"].as_array().is_some_and(|a| a.iter().any(|x| x["type"] == 1)) {
            continue;
        }
        if let Some((keyword, matched)) = keyword_match(&d["trigger_metadata"], nick) {
            dispatch_managers(
                state,
                gid,
                "AUTO_MODERATION_ACTION_EXECUTION",
                json!({
                    "guild_id": gid.to_string(), "action": {"type": 1, "metadata": {}}, "rule_id": rule_id.to_string(),
                    "rule_trigger_type": USER_PROFILE, "user_id": uid.to_string(), "channel_id": null, "message_id": null,
                    "alert_system_message_id": null, "content": nick, "matched_keyword": keyword, "matched_content": matched,
                }),
            )
            .await?;
            return Err(ApiError::coded(StatusCode::BAD_REQUEST, 200000, "Nickname was blocked by AutoMod"));
        }
    }
    Ok(())
}

/// Checks a member's names against the guild's member profile rules after
/// they join or change a name: a match on a rule that quarantines sets the
/// quarantine flag, and a member whose names no longer match is let out.
/// `event` names what happened, as AutoMod reports it.
pub async fn screen_member(state: &State, gid: i64, uid: i64, event: &str) -> ApiResult<()> {
    let Some(m) = crate::db::member(&state.db, gid, uid).await? else { return Ok(()) };
    let Some(u) = crate::db::user(&state.db, uid).await? else { return Ok(()) };
    if u.bot {
        return Ok(());
    }
    let names: Vec<(&str, &str)> = [("username", Some(u.username.as_str())), ("display_name", u.global_name.as_deref()), ("nickname", m.nick.as_deref())]
        .into_iter()
        .filter_map(|(k, v)| v.map(|v| (k, v)))
        .collect();
    let mut quarantine = false;
    for (rule_id, _, _, d) in profile_rules(state, gid, uid, &m.roles).await? {
        let Some((reason, keyword, matched)) = names.iter().find_map(|(k, text)| keyword_match(&d["trigger_metadata"], text).map(|(kw, mt)| (*k, kw, mt))) else { continue };
        let quarantines = d["actions"].as_array().is_some_and(|a| a.iter().any(|x| x["type"] == 4));
        quarantine |= quarantines;
        for act in d["actions"].as_array().into_iter().flatten() {
            dispatch_managers(
                state,
                gid,
                "AUTO_MODERATION_ACTION_EXECUTION",
                json!({
                    "guild_id": gid.to_string(), "action": act, "rule_id": rule_id.to_string(),
                    "rule_trigger_type": USER_PROFILE, "user_id": uid.to_string(), "channel_id": null, "message_id": null,
                    "alert_system_message_id": null, "content": names.iter().find(|(k, _)| *k == reason).map(|(_, t)| *t).unwrap_or(""),
                    "matched_keyword": keyword, "matched_content": matched,
                }),
            )
            .await?;
            if act["type"] == 2 {
                if let Some(ch) = act.pointer("/metadata/channel_id").and_then(|x| x.as_str()).and_then(|s| s.parse::<i64>().ok()) {
                    let content = names.iter().find(|(k, _)| *k == reason).map(|(_, t)| *t).unwrap_or("");
                    let src = Source { guild_id: gid, author_id: uid, channel_id: None, message_id: None, content };
                    let mut extra = vec![("quarantine_user", reason.to_string()), ("quarantine_event", event.to_string())];
                    if quarantines {
                        extra.push(("quarantine_user_action", "quarantine_user".to_string()));
                    }
                    alert(state, &src, ch, d["name"].as_str().unwrap_or(""), &keyword, &matched, "flagged", &extra).await?;
                }
            }
        }
    }
    let flags = if quarantine { m.flags | QUARANTINED_NAME } else { m.flags & !QUARANTINED_NAME };
    if flags != m.flags {
        sqlx::query("UPDATE members SET flags = $3 WHERE guild_id = $1 AND user_id = $2").bind(gid).bind(uid).bind(flags).execute(&state.db).await?;
        if quarantine {
            super::audit::log_with(state, gid, uid, 146, Some(uid), None, json!([]), Some(json!({"auto_moderation_rule_trigger_type": USER_PROFILE.to_string()}))).await;
        }
        super::members::member_update_dispatch(state, gid, uid).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{compiled, find_keyword};

    #[test]
    fn regex_rules_are_compiled_once_and_bounded() {
        let a = compiled("bad+word").unwrap();
        let b = compiled("bad+word").unwrap();
        assert!(std::sync::Arc::ptr_eq(&a, &b));
        assert!(a.is_match("BADDDword"));
        assert!(compiled("(\\w{100}){100}").is_none(), "a pattern this large is refused");
        assert!(compiled("(").is_none());
    }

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
