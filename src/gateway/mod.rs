//! WebSocket gateway: hello, identify, READY, heartbeats, resume, event fan-out,
//! presence, member requests and lazy member lists.

pub mod cluster;
pub mod compress;
pub mod etf;
pub mod memberlist;
pub mod presence;
pub mod ready;

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State as AxState};
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use dashmap::DashMap;
use futures::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::{broadcast, mpsc, Notify};

use crate::bus::{Event, Target};
use crate::state::State;
use compress::Compressor;
use presence::Presences;
use ready::Caps;

pub mod op {
    pub const DISPATCH: u64 = 0;
    pub const HEARTBEAT: u64 = 1;
    pub const IDENTIFY: u64 = 2;
    pub const PRESENCE_UPDATE: u64 = 3;
    pub const VOICE_STATE_UPDATE: u64 = 4;
    pub const RESUME: u64 = 6;
    pub const RECONNECT: u64 = 7;
    pub const REQUEST_GUILD_MEMBERS: u64 = 8;
    pub const INVALID_SESSION: u64 = 9;
    pub const HELLO: u64 = 10;
    pub const HEARTBEAT_ACK: u64 = 11;
    pub const REQUEST_CALL_CONNECT: u64 = 13;
    pub const GUILD_SUBSCRIPTIONS: u64 = 14;
    pub const LOBBY_VOICE_STATES: u64 = 17;
    pub const CREATE_STREAM: u64 = 18;
    pub const DELETE_STREAM: u64 = 19;
    pub const WATCH_STREAM: u64 = 20;
    pub const PING_STREAM: u64 = 21;
    pub const SET_STREAM_PAUSED: u64 = 22;
    pub const REMOTE_COMMAND: u64 = 29;
    pub const REQUEST_DELETED_ENTITY_IDS: u64 = 30;
    pub const REQUEST_SOUNDBOARD_SOUNDS: u64 = 31;
    pub const REQUEST_LAST_MESSAGES: u64 = 34;
    pub const REQUEST_CHANNEL_STATUSES: u64 = 36;
    pub const SEARCH_RECENT_MEMBERS: u64 = 35;
    pub const GUILD_SUBSCRIPTIONS_BULK: u64 = 37;
    pub const GUILD_CHANNELS_RESYNC: u64 = 38;
    pub const REQUEST_CHANNEL_MEMBER_COUNT: u64 = 39;
    pub const QOS_HEARTBEAT: u64 = 40;
    pub const PING_LOBBY_VOICE_SERVER: u64 = 42;
    pub const REQUEST_CHANNEL_INFO: u64 = 43;
}

pub mod close {
    pub const UNKNOWN_ERROR: u16 = 4000;
    pub const UNKNOWN_OPCODE: u16 = 4001;
    pub const DECODE_ERROR: u16 = 4002;
    pub const NOT_AUTHENTICATED: u16 = 4003;
    pub const AUTHENTICATION_FAILED: u16 = 4004;
    pub const ALREADY_AUTHENTICATED: u16 = 4005;
    pub const INVALID_SEQ: u16 = 4007;
    pub const RATE_LIMITED: u16 = 4008;
    pub const SESSION_TIMED_OUT: u16 = 4009;
    pub const INVALID_SHARD: u16 = 4010;
    pub const INVALID_API_VERSION: u16 = 4012;
    pub const INVALID_INTENTS: u16 = 4013;
}

/// Gateway-wide state: live sessions and presences.
#[derive(Default)]
pub struct Hub {
    pub sessions: DashMap<String, Arc<Session>>,
    pub presences: Presences,
    pub cluster_started: std::sync::atomic::AtomicBool,
    /// Resumes waiting for another node to hand over a session, by request id.
    pub resume_waits: DashMap<String, tokio::sync::oneshot::Sender<Value>>,
    /// Lazy member lists shared between sessions.
    pub lists: memberlist::ListCache,
    /// Open gateway sockets, identified or not.
    pub connections: std::sync::atomic::AtomicUsize,
    /// Set on shutdown: new sockets are turned away and `/readyz` fails.
    pub draining: AtomicBool,
}

impl Hub {
    pub fn new() -> Self {
        Self::default()
    }

    /// Tells every connected client to reconnect (opcode 7, then a resumable close),
    /// so a restart or a rolling deploy doesn't look like an outage. Returns how many.
    pub async fn drain(&self) -> usize {
        self.draining.store(true, Ordering::SeqCst);
        let sessions: Vec<Arc<Session>> = self.sessions.iter().map(|s| s.value().clone()).collect();
        let mut told = 0;
        for s in sessions {
            if let Some((_, tx)) = s.inner.lock().await.out.as_ref() {
                let _ = tx.send(Out::Op(op_payload(op::RECONNECT, Value::Null)));
                let _ = tx.send(Out::Close(close::UNKNOWN_ERROR, "Server restarting"));
                told += 1;
            }
        }
        told
    }
}

/// Counts an open gateway socket for as long as it lives.
struct ConnGuard(State);

impl ConnGuard {
    fn new(state: &State) -> Self {
        state.gateway.connections.fetch_add(1, Ordering::Relaxed);
        Self(state.clone())
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.gateway.connections.fetch_sub(1, Ordering::Relaxed);
    }
}

/// What the writer task sends to the socket.
enum Out {
    Dispatch { seq: u64, t: Arc<str>, d: Arc<Value> },
    Op(Value),
    Close(u16, &'static str),
}

/// Outgoing queue of one connection. It is bounded, so a client that stops reading can't
/// make the server hold its events without limit: when the queue is full, sends fail, the
/// session detaches (still resumable) and the writer gives up on the stalled socket.
#[derive(Clone)]
struct OutTx {
    tx: mpsc::Sender<Out>,
    overflow: Arc<Notify>,
}

impl OutTx {
    fn send(&self, out: Out) -> Result<(), ()> {
        match self.tx.try_send(out) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.overflow.notify_one();
                Err(())
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err(()),
        }
    }
}

/// Messages a connection may queue before it counts as stalled.
const OUT_QUEUE: usize = 2048;
/// How long one write to the socket may take before the connection is dropped.
const WRITE_TIMEOUT: Duration = Duration::from_secs(15);

struct Buffered {
    seq: u64,
    t: Arc<str>,
    d: Arc<Value>,
}

struct Inner {
    seq: u64,
    buffer: VecDeque<Buffered>,
    out: Option<(u64, OutTx)>,
    detached_at: Option<Instant>,
}

/// Per-session routing state, used by the event pump.
struct Routing {
    guilds: HashSet<i64>,
    friends: HashSet<i64>,
    visible: HashMap<i64, bool>,
    /// guild -> channel -> requested ranges (lazy member list).
    lists: HashMap<i64, HashMap<i64, Vec<(usize, usize)>>>,
}

pub struct Session {
    pub id: String,
    pub user_id: i64,
    pub caps: Caps,
    inner: tokio::sync::Mutex<Inner>,
    routing: StdMutex<Routing>,
    closed: AtomicBool,
    /// Set when another node took this session over: its presence lives on there.
    handed_off: AtomicBool,
    close_notify: Notify,
    created: Instant,
    /// What SESSIONS_REPLACE shows for this session.
    info: StdMutex<SessionInfo>,
    /// When this session last asked for a guild's whole member list (opcode 8).
    full_member_requests: StdMutex<HashMap<i64, Instant>>,
    /// Reactions by others held back to send together (DEBOUNCE_MESSAGE_REACTIONS),
    /// per (channel, message).
    reactions: StdMutex<HashMap<(String, String), Vec<Value>>>,
    /// The auth session (token) this gateway session logged in with.
    auth_hash: StdMutex<String>,
    /// Guilds whose member lists will be sent again shortly (changes are batched).
    lists_pending: StdMutex<HashSet<i64>>,
    /// The client asked for MICROCORD_E2EE_* events (Identify `microcord.e2ee`).
    pub e2ee: AtomicBool,
}

/// Bus event (never sent to clients) that ends gateway sessions whose auth session was logged out.
pub const AUTH_SESSIONS_REVOKED: &str = "__AUTH_SESSIONS_REVOKED";

#[derive(Clone)]
struct SessionInfo {
    client_info: Value,
    status: String,
    activities: Value,
}

impl Session {
    fn new(id: String, user_id: i64, caps: Caps) -> Self {
        Self {
            id,
            user_id,
            caps,
            inner: tokio::sync::Mutex::new(Inner { seq: 0, buffer: VecDeque::new(), out: None, detached_at: None }),
            routing: StdMutex::new(Routing { guilds: HashSet::new(), friends: HashSet::new(), visible: HashMap::new(), lists: HashMap::new() }),
            closed: AtomicBool::new(false),
            handed_off: AtomicBool::new(false),
            close_notify: Notify::new(),
            created: Instant::now(),
            full_member_requests: StdMutex::new(HashMap::new()),
            reactions: StdMutex::new(HashMap::new()),
            auth_hash: StdMutex::new(String::new()),
            lists_pending: StdMutex::new(HashSet::new()),
            e2ee: AtomicBool::new(false),
            info: StdMutex::new(SessionInfo { client_info: json!({"client": "web", "os": "unknown", "version": 0}), status: "online".into(), activities: json!([]) }),
        }
    }

    async fn attach(&self, conn: u64, tx: OutTx) {
        let mut i = self.inner.lock().await;
        if let Some((_, old)) = i.out.take() {
            let _ = old.send(Out::Close(close::UNKNOWN_ERROR, "Session resumed elsewhere"));
        }
        i.out = Some((conn, tx));
        i.detached_at = None;
    }

    async fn detach(&self, conn: u64) {
        let mut i = self.inner.lock().await;
        if i.out.as_ref().is_some_and(|(c, _)| *c == conn) {
            i.out = None;
            i.detached_at = Some(Instant::now());
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.close_notify.notify_waiters();
    }

    /// Ends the session and closes its socket, if one is attached.
    async fn evict(&self, reason: &'static str) {
        if let Some((_, tx)) = self.inner.lock().await.out.take() {
            let _ = tx.send(Out::Close(close::SESSION_TIMED_OUT, reason));
        }
        self.close();
    }

    /// Assigns a sequence number, buffers the event for resume and sends it if attached.
    /// Events fanned out to many sessions share one `Arc`, so a busy guild doesn't hold
    /// a copy of every message per session in the resume buffers.
    async fn push(&self, t: &str, d: impl Into<Arc<Value>>, buffer_cap: usize) {
        let t: Arc<str> = Arc::from(t);
        let d: Arc<Value> = d.into();
        let mut i = self.inner.lock().await;
        i.seq += 1;
        let seq = i.seq;
        i.buffer.push_back(Buffered { seq, t: t.clone(), d: d.clone() });
        while i.buffer.len() > buffer_cap {
            i.buffer.pop_front();
        }
        let failed = match &i.out {
            Some((_, tx)) => tx.send(Out::Dispatch { seq, t, d }).is_err(),
            None => false,
        };
        if failed {
            i.out = None;
            i.detached_at = Some(Instant::now());
        }
    }

    fn set_info(&self, client_info: Option<Value>, status: &str, activities: Value) {
        let mut i = self.info.lock().unwrap();
        if let Some(c) = client_info {
            i.client_info = c;
        }
        i.status = status.to_string();
        i.activities = activities;
    }

    async fn expired(&self, timeout: Duration) -> bool {
        let i = self.inner.lock().await;
        i.detached_at.is_some_and(|t| t.elapsed() > timeout)
    }
}

pub fn router(state: State) -> Router {
    cluster::start(state.clone());
    memberlist::start(state.clone());
    Router::new()
        .route("/", get(upgrade))
        .route("/remote-auth", get(crate::api::remote_auth::upgrade))
        .route("/remote-auth/", get(crate::api::remote_auth::upgrade))
        .fallback(get(upgrade))
        .with_state(state)
}

#[derive(Deserialize)]
struct ConnectQuery {
    v: Option<u8>,
    encoding: Option<String>,
    compress: Option<String>,
}

#[derive(Clone, Copy, PartialEq)]
enum Encoding {
    Json,
    Etf,
}

async fn upgrade(AxState(state): AxState<State>, Query(q): Query<ConnectQuery>, ws: WebSocketUpgrade) -> Response {
    let max = state.cfg.gateway.max_payload_bytes;
    ws.max_message_size(max).max_frame_size(max).on_upgrade(move |socket| handle(state, socket, q))
}

fn encode(enc: Encoding, out: &Out) -> Option<Vec<u8>> {
    match out {
        Out::Dispatch { seq, t, d } => Some(match enc {
            Encoding::Json => {
                let mut s = format!("{{\"t\":{},\"s\":{},\"op\":0,\"d\":", serde_json::to_string(&**t).ok()?, seq);
                s.push_str(&serde_json::to_string(&**d).ok()?);
                s.push('}');
                s.into_bytes()
            }
            Encoding::Etf => etf::encode(&json!({"t": &**t, "s": seq, "op": 0, "d": &**d})),
        }),
        Out::Op(v) => Some(match enc {
            Encoding::Json => serde_json::to_vec(v).ok()?,
            Encoding::Etf => etf::encode(v),
        }),
        Out::Close(..) => None,
    }
}

fn op_payload(op: u64, d: Value) -> Value {
    json!({"op": op, "d": d, "s": null, "t": null})
}

async fn handle(state: State, socket: WebSocket, q: ConnectQuery) {
    let _counted = ConnGuard::new(&state);
    let (mut sink, mut stream) = socket.split();
    if state.gateway.draining.load(Ordering::SeqCst) {
        let _ = sink.send(Message::Close(Some(CloseFrame { code: close::UNKNOWN_ERROR, reason: "Server restarting".into() }))).await;
        return;
    }
    let version = q.v.unwrap_or(state.cfg.api.default_version);
    let encoding = match q.encoding.as_deref() {
        None | Some("json") => Some(Encoding::Json),
        Some("etf") => Some(Encoding::Etf),
        _ => None,
    };
    let compressor = Compressor::from_query(q.compress.as_deref());
    let (Some(encoding), Ok(mut compressor)) = (encoding, compressor) else {
        let _ = sink.send(Message::Close(Some(CloseFrame { code: close::DECODE_ERROR, reason: "Invalid encoding or compression".into() }))).await;
        return;
    };
    if !(6..=10).contains(&version) {
        let _ = sink
            .send(Message::Close(Some(CloseFrame { code: close::INVALID_API_VERSION, reason: "Invalid API version".into() })))
            .await;
        return;
    }

    let (tx, mut rx) = mpsc::channel::<Out>(OUT_QUEUE);
    let overflow = Arc::new(Notify::new());
    let tx = OutTx { tx, overflow: overflow.clone() };
    let mut writer = tokio::spawn(async move {
        while let Some(out) = rx.recv().await {
            if let Out::Close(code, reason) = out {
                let _ = sink.send(Message::Close(Some(CloseFrame { code, reason: reason.into() }))).await;
                break;
            }
            let Some(bytes) = encode(encoding, &out) else { continue };
            let msg = if compressor.is_none() && encoding == Encoding::Json {
                Message::Text(String::from_utf8(bytes).unwrap_or_default().into())
            } else {
                match compressor.compress(&bytes) {
                    Ok(b) => Message::Binary(b.into()),
                    Err(_) => break,
                }
            };
            if !matches!(tokio::time::timeout(WRITE_TIMEOUT, sink.send(msg)).await, Ok(Ok(()))) {
                break;
            }
        }
        let _ = tokio::time::timeout(WRITE_TIMEOUT, sink.close()).await;
    });

    let hb = state.cfg.gateway.heartbeat_interval_ms;
    let _ = tx.send(Out::Op(op_payload(op::HELLO, json!({"heartbeat_interval": hb, "_trace": [format!("[\"{}\",{{\"micros\":0}}]", state.cfg.instance.name)]}))));

    let conn_id: u64 = rand::random();
    let mut conn = Conn { state: state.clone(), tx: tx.clone(), conn_id, session: None };
    let heartbeat_timeout = Duration::from_millis(hb + hb / 2 + 5000);
    let identify_deadline = Instant::now() + Duration::from_secs(state.cfg.gateway.identify_timeout_secs);
    let mut client_close: Option<u16> = None;
    let mut limiter = MessageLimiter::new(state.cfg.gateway.messages_per_minute);

    loop {
        let wait = if conn.session.is_none() {
            identify_deadline.saturating_duration_since(Instant::now()).min(heartbeat_timeout)
        } else {
            heartbeat_timeout
        };
        let next = tokio::select! {
            r = tokio::time::timeout(wait, stream.next()) => r,
            // The writer only stops when the socket is gone or the client stopped reading.
            _ = &mut writer => break,
            _ = overflow.notified() => break,
        };
        let msg = match next {
            Err(_) => {
                let _ = tx.send(Out::Close(close::SESSION_TIMED_OUT, "Session timed out"));
                break;
            }
            Ok(None) | Ok(Some(Err(_))) => break,
            Ok(Some(Ok(m))) => m,
        };
        if matches!(msg, Message::Text(_) | Message::Binary(_)) && !limiter.allow() {
            let _ = tx.send(Out::Close(close::RATE_LIMITED, "You are being rate limited."));
            break;
        }
        let payload = match msg {
            Message::Text(t) => serde_json::from_str::<Value>(t.as_str()).ok(),
            Message::Binary(b) => match encoding {
                Encoding::Etf => etf::decode(&b).ok(),
                Encoding::Json => serde_json::from_slice::<Value>(&b).ok(),
            },
            Message::Close(f) => {
                client_close = Some(f.map(|f| f.code).unwrap_or(1005));
                break;
            }
            _ => continue,
        };
        let Some(payload) = payload else {
            let _ = tx.send(Out::Close(close::DECODE_ERROR, "Error while decoding payload."));
            break;
        };
        match conn.on_payload(payload).await {
            Ok(()) => {}
            Err((code, reason)) => {
                let _ = tx.send(Out::Close(code, reason));
                break;
            }
        }
    }

    if let Some(sess) = conn.session.take() {
        sess.detach(conn_id).await;
        // A normal close ends the session; anything else leaves it resumable.
        if matches!(client_close, Some(1000) | Some(1001)) {
            sess.close();
        }
    }
    drop(conn);
    drop(tx);
    if !writer.is_finished() && tokio::time::timeout(Duration::from_secs(2), &mut writer).await.is_err() {
        writer.abort();
    }
}

/// Makes room for one more session of this user by ending their oldest ones beyond
/// `gateway.max_sessions_per_user`; dropped (resumable) sessions go first.
async fn evict_oldest_sessions(state: &State, user_id: i64) {
    let max = state.cfg.gateway.max_sessions_per_user.max(1);
    let mine: Vec<Arc<Session>> = state.gateway.sessions.iter().filter(|s| s.user_id == user_id).map(|s| s.value().clone()).collect();
    if mine.len() < max {
        return;
    }
    let excess = mine.len() + 1 - max;
    let mut keyed = Vec::with_capacity(mine.len());
    for s in mine {
        let attached = s.inner.lock().await.out.is_some();
        keyed.push((attached, s.created, s));
    }
    keyed.sort_by_key(|(attached, created, _)| (*attached, *created));
    for (_, _, s) in keyed.into_iter().take(excess) {
        s.evict("Too many sessions").await;
    }
}

/// Counts client messages over a sliding minute, like Discord's 120 per 60 seconds.
struct MessageLimiter {
    limit: usize,
    times: VecDeque<Instant>,
}

impl MessageLimiter {
    fn new(limit: u32) -> Self {
        Self { limit: limit.max(1) as usize, times: VecDeque::new() }
    }

    fn allow(&mut self) -> bool {
        let now = Instant::now();
        while self.times.front().is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60)) {
            self.times.pop_front();
        }
        if self.times.len() >= self.limit {
            return false;
        }
        self.times.push_back(now);
        true
    }
}

struct Conn {
    state: State,
    tx: OutTx,
    conn_id: u64,
    session: Option<Arc<Session>>,
}

type CloseErr = (u16, &'static str);

/// The `client_info.client` Discord gives a session: mobile apps are "mobile",
/// the desktop app "desktop", anything else "web".
fn client_kind(props: &Value) -> &'static str {
    let os = props.get("os").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
    let browser = props.get("browser").and_then(|v| v.as_str()).unwrap_or("");
    if matches!(os.as_str(), "android" | "ios") || browser.starts_with("Discord Android") || browser.starts_with("Discord iOS") {
        "mobile"
    } else if browser == "Discord Client" {
        "desktop"
    } else {
        "web"
    }
}

/// The highest opcode Discord's clients send; anything above it closes with 4001.
const MAX_CLIENT_OPCODE: u64 = 50;

/// Every intent bit Discord defines (bits 0 to 25); other bits close with 4013.
const KNOWN_INTENTS: u64 = (1 << 26) - 1;

/// Checks the optional `shard` and `intents` fields of an Identify the way
/// Discord does: a bad shard pair closes with 4010, unknown intent bits with 4013.
pub(crate) fn check_identify_fields(d: &Value) -> Result<(), CloseErr> {
    if let Some(sh) = d.get("shard").filter(|v| !v.is_null()) {
        let pair = sh.as_array().filter(|a| a.len() == 2).and_then(|a| Some((a[0].as_u64()?, a[1].as_u64()?)));
        match pair {
            Some((id, count)) if count > 0 && id < count => {}
            _ => return Err((close::INVALID_SHARD, "Invalid shard.")),
        }
    }
    if let Some(i) = d.get("intents").filter(|v| !v.is_null()) {
        match i.as_u64() {
            Some(bits) if bits & !KNOWN_INTENTS == 0 => {}
            _ => return Err((close::INVALID_INTENTS, "Invalid intent(s).")),
        }
    }
    Ok(())
}

impl Conn {
    fn session(&self) -> Result<&Arc<Session>, CloseErr> {
        self.session.as_ref().ok_or((close::NOT_AUTHENTICATED, "Not authenticated."))
    }

    async fn on_payload(&mut self, p: Value) -> Result<(), CloseErr> {
        let opcode = p.get("op").and_then(|v| v.as_u64()).ok_or((close::DECODE_ERROR, "Error while decoding payload."))?;
        let d = p.get("d").cloned().unwrap_or(Value::Null);
        match opcode {
            op::HEARTBEAT | op::QOS_HEARTBEAT => {
                let _ = self.tx.send(Out::Op(op_payload(op::HEARTBEAT_ACK, Value::Null)));
            }
            op::IDENTIFY => self.identify(d).await?,
            op::RESUME => self.resume(d).await?,
            op::PRESENCE_UPDATE => {
                let s = self.session()?.clone();
                let status = clean_status(d.get("status")).to_string();
                let activities = clean_activities(d.get("activities"));
                s.set_info(None, &status, activities.clone());
                self.state.gateway.presences.update(s.user_id, &status, activities);
                cluster::publish_presence(&self.state, s.user_id);
                broadcast_presence(&self.state, &s);
                sessions_replace(&self.state, s.user_id);
            }
            op::VOICE_STATE_UPDATE => {
                let s = self.session()?.clone();
                if let Err(e) = crate::api::voice::gateway_update(&self.state, s.user_id, &s.id, &d).await {
                    tracing::debug!("voice state update refused: {e:?}");
                }
            }
            op::LOBBY_VOICE_STATES | op::PING_LOBBY_VOICE_SERVER => {
                let s = self.session()?.clone();
                let r = if opcode == op::LOBBY_VOICE_STATES {
                    crate::api::lobbies::gateway_voice_states(&self.state, s.user_id, &s.id, &d).await
                } else {
                    crate::api::lobbies::gateway_ping_voice(&self.state, s.user_id, &s.id, &d).await
                };
                if let Err(e) = r {
                    tracing::debug!("lobby voice opcode {opcode} refused: {e:?}");
                }
            }
            op::REQUEST_CALL_CONNECT => {
                let s = self.session()?.clone();
                if let Some(cid) = d.get("channel_id").and_then(id_of) {
                    // Only a recipient sees the call.
                    let call = match crate::api::channels::channel_access(&self.state, &cid.to_string(), s.user_id).await {
                        Ok(_) => crate::api::calls::call_json(&self.state, cid).await.ok().flatten(),
                        Err(_) => None,
                    };
                    if let Some(c) = call {
                        s.push("CALL_CREATE", c, self.state.cfg.gateway.resume_buffer).await;
                    }
                }
            }
            op::CREATE_STREAM | op::DELETE_STREAM | op::WATCH_STREAM | op::PING_STREAM | op::SET_STREAM_PAUSED => {
                let s = self.session()?.clone();
                use crate::api::streams;
                let r = match opcode {
                    op::CREATE_STREAM => streams::create(&self.state, s.user_id, &s.id, &d).await,
                    op::DELETE_STREAM => streams::delete(&self.state, s.user_id, &d).await,
                    op::WATCH_STREAM => streams::watch(&self.state, s.user_id, &s.id, &d).await,
                    op::PING_STREAM => streams::ping(&self.state, s.user_id, &s.id, &d).await,
                    _ => streams::set_paused(&self.state, s.user_id, &d).await,
                };
                if let Err(e) = r {
                    tracing::debug!("stream opcode {opcode} refused: {e:?}");
                }
            }
            op::REQUEST_GUILD_MEMBERS => {
                let s = self.session()?.clone();
                request_members(&self.state, &s, &d).await;
            }
            op::GUILD_SUBSCRIPTIONS => {
                let s = self.session()?.clone();
                if let Some(gid) = d.get("guild_id").and_then(id_of) {
                    subscribe(&self.state, &s, gid, &d).await;
                }
            }
            op::REMOTE_COMMAND => {
                // Delivered to the user's session with that ID, on whichever node holds it.
                let s = self.session()?.clone();
                let small = serde_json::to_string(&d).map(|j| j.len() <= 4096).unwrap_or(false);
                if small && d.get("target_session_id").and_then(|v| v.as_str()).is_some() {
                    self.state.dispatch(Target::User(s.user_id), "REMOTE_COMMAND", d);
                }
            }
            op::REQUEST_SOUNDBOARD_SOUNDS
            | op::REQUEST_LAST_MESSAGES
            | op::REQUEST_CHANNEL_STATUSES
            | op::REQUEST_CHANNEL_MEMBER_COUNT
            | op::REQUEST_CHANNEL_INFO
            | op::REQUEST_DELETED_ENTITY_IDS
            | op::SEARCH_RECENT_MEMBERS
            | op::GUILD_CHANNELS_RESYNC => {
                let s = self.session()?.clone();
                match crate::api::extras::gateway_request(&self.state, s.user_id, opcode, &d).await {
                    Ok(events) => {
                        for (name, data) in events {
                            s.push(name, data, self.state.cfg.gateway.resume_buffer).await;
                        }
                    }
                    Err(e) => tracing::debug!("gateway request {opcode} failed: {e:?}"),
                }
            }
            op::GUILD_SUBSCRIPTIONS_BULK => {
                let s = self.session()?.clone();
                if let Some(subs) = d.get("subscriptions").and_then(|v| v.as_object()) {
                    for (gid, sub) in subs.iter().take(MAX_BULK_SUBSCRIPTIONS) {
                        if let Ok(gid) = gid.parse::<i64>() {
                            subscribe(&self.state, &s, gid, sub).await;
                        }
                    }
                }
            }
            op::DISPATCH | op::RECONNECT | op::INVALID_SESSION | op::HELLO | op::HEARTBEAT_ACK => {
                // Opcodes only the server sends.
                return Err((close::UNKNOWN_OPCODE, "Unknown opcode."));
            }
            n if n > MAX_CLIENT_OPCODE => return Err((close::UNKNOWN_OPCODE, "Unknown opcode.")),
            _ => {
                // Discord client opcodes this server doesn't act on are ignored rather than fatal.
                tracing::debug!(target: "dcb::compat", opcode, "unhandled gateway opcode");
            }
        }
        Ok(())
    }

    async fn identify(&mut self, d: Value) -> Result<(), CloseErr> {
        if self.session.is_some() {
            return Err((close::ALREADY_AUTHENTICATED, "You're already authenticated."));
        }
        check_identify_fields(&d)?;
        let token = d.get("token").and_then(|v| v.as_str()).unwrap_or_default();
        let p = d.get("properties");
        let prop = |k: &str| p.and_then(|p| p.get(k)).and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(|s| s.chars().take(64).collect::<String>());
        let user = match crate::api::authenticate_client(&self.state, token, Some((prop("os"), prop("browser")))).await {
            Ok(Some(u)) => u,
            _ => return Err((close::AUTHENTICATION_FAILED, "Authentication failed.")),
        };
        let limit = self.state.cfg.gateway.identifies_per_minute;
        if self.state.ratelimit.check("gateway_identify", &user.id.to_string(), limit, Duration::from_secs(60)).await.is_err() {
            return Err((close::RATE_LIMITED, "You are being rate limited."));
        }
        let auth_hash = if user.bot { String::new() } else { crate::auth::session_hash(token) };
        let caps = Caps(d.get("capabilities").and_then(|v| v.as_u64()).unwrap_or(0));
        let presence = d.get("presence").cloned().unwrap_or(Value::Null);
        let status = clean_status(presence.get("status")).to_string();
        let activities = clean_activities(presence.get("activities"));
        let props = d.get("properties").cloned().unwrap_or(json!({}));
        let client_info = json!({
            "client": client_kind(&props),
            "os": props.get("os").and_then(|v| v.as_str()).unwrap_or("unknown").to_lowercase(),
            "version": 0,
        });

        let session_id = format!("{:032x}", rand::random::<u128>());
        let sess = Arc::new(Session::new(session_id.clone(), user.id, caps));
        let wants_e2ee = self.state.cfg.e2ee.enabled
            && d.get("microcord").and_then(|m| m.get("e2ee")).and_then(|v| v.as_u64()).unwrap_or(0) >= 1;
        sess.e2ee.store(wants_e2ee, Ordering::Relaxed);
        // Subscribe before building READY so nothing that happens meanwhile is lost.
        let bus_rx = self.state.bus.subscribe();
        sess.attach(self.conn_id, self.tx.clone()).await;
        sess.set_info(Some(client_info.clone()), &status, activities.clone());
        let platform = presence::platform_of(&client_info);
        *sess.auth_hash.lock().unwrap() = auth_hash.clone();
        let built = ready::build(&self.state, &user, &session_id, caps, client_info, &status)
            .await
            .map_err(|e| {
                tracing::error!("building READY failed: {e:?}");
                (close::UNKNOWN_ERROR, "Unknown error.")
            })?;
        {
            let mut r = sess.routing.lock().unwrap();
            r.guilds = built.guild_ids;
            r.friends = built.friend_ids.into_iter().collect();
        }
        // Registered before READY goes out: a client may act on READY at once
        // (say, upload a voice key signed for this session id).
        evict_oldest_sessions(&self.state, user.id).await;
        self.state.gateway.sessions.insert(session_id, sess.clone());
        let cap = self.state.cfg.gateway.resume_buffer;
        let mut ready_payload = built.ready;
        ready_payload["auth_session_id_hash"] = json!(auth_hash);
        if wants_e2ee {
            ready_payload["microcord_e2ee"] = crate::e2ee::ready_block(&self.state, user.id).await;
        }
        sess.push("READY", ready_payload, cap).await;
        if let Some(s) = built.supplemental {
            sess.push("READY_SUPPLEMENTAL", s, cap).await;
        }
        if caps.has(Caps::AUTO_CALL_CONNECT) {
            for c in crate::api::calls::calls_for_user(&self.state, user.id).await.unwrap_or_default() {
                sess.push("CALL_CREATE", c, cap).await;
            }
        }
        // Without AUTO_LOBBY_CONNECT the lobbies come as LOBBY_CREATE after READY.
        if !caps.has(Caps::AUTO_LOBBY_CONNECT) {
            for l in crate::api::lobbies::for_user(&self.state, user.id).await.unwrap_or_default() {
                sess.push("LOBBY_CREATE", l, cap).await;
            }
        }
        self.state.gateway.presences.connect_on(user.id, &status, activities, platform);
        cluster::publish_presence(&self.state, user.id);
        broadcast_presence(&self.state, &sess);
        sessions_replace(&self.state, user.id);
        tokio::spawn(pump(self.state.clone(), sess.clone(), bus_rx));
        self.session = Some(sess);
        Ok(())
    }

    async fn resume(&mut self, d: Value) -> Result<(), CloseErr> {
        if self.session.is_some() {
            return Err((close::ALREADY_AUTHENTICATED, "You're already authenticated."));
        }
        let invalid = |tx: &OutTx| {
            let _ = tx.send(Out::Op(op_payload(op::INVALID_SESSION, json!(false))));
        };
        let token = d.get("token").and_then(|v| v.as_str()).unwrap_or_default();
        let sid = d.get("session_id").and_then(|v| v.as_str()).unwrap_or_default();
        let client_seq = d.get("seq").and_then(|v| v.as_u64()).unwrap_or(0);
        let user = crate::api::authenticate(&self.state, token).await.ok().flatten();
        // Discord closes with 4004 when a resume carries a token that no longer works.
        if user.is_none() {
            return Err((close::AUTHENTICATION_FAILED, "Authentication failed."));
        }
        if let Some(u) = &user {
            let limit = self.state.cfg.gateway.identifies_per_minute;
            if self.state.ratelimit.check("gateway_resume", &u.id.to_string(), limit, Duration::from_secs(60)).await.is_err() {
                return Err((close::RATE_LIMITED, "You are being rate limited."));
            }
        }
        let sess = self.state.gateway.sessions.get(sid).map(|s| s.clone());
        if let (Some(user), None) = (&user, &sess) {
            if self.state.bus.shared() {
                return self.resume_remote(user.id, sid, client_seq).await;
            }
        }
        let (Some(user), Some(sess)) = (user, sess) else {
            invalid(&self.tx);
            return Ok(());
        };
        if sess.user_id != user.id || sess.closed.load(Ordering::SeqCst) {
            invalid(&self.tx);
            return Ok(());
        }
        {
            let mut i = sess.inner.lock().await;
            let oldest = i.buffer.front().map(|b| b.seq).unwrap_or(i.seq + 1);
            if client_seq > i.seq {
                // A sequence the server never sent: Discord closes with 4007.
                return Err((close::INVALID_SEQ, "Invalid seq."));
            }
            if client_seq + 1 < oldest {
                drop(i);
                invalid(&self.tx);
                return Ok(());
            }
            if let Some((_, old)) = i.out.take() {
                let _ = old.send(Out::Close(close::UNKNOWN_ERROR, "Session resumed elsewhere"));
            }
            for b in i.buffer.iter().filter(|b| b.seq > client_seq) {
                let _ = self.tx.send(Out::Dispatch { seq: b.seq, t: b.t.clone(), d: b.d.clone() });
            }
            i.out = Some((self.conn_id, self.tx.clone()));
            i.detached_at = None;
        }
        let trace = json!({"_trace": [format!("[\"{}\",{{\"micros\":0}}]", self.state.cfg.instance.name)]});
        sess.push("RESUMED", trace, self.state.cfg.gateway.resume_buffer).await;
        self.session = Some(sess);
        Ok(())
    }
}

impl Conn {
    /// Resumes a session that another gateway node holds: it hands over the
    /// events the client missed, and this node carries the session on.
    async fn resume_remote(&mut self, user_id: i64, sid: &str, client_seq: u64) -> Result<(), CloseErr> {
        // Subscribe first so nothing published during the handover is lost.
        let bus_rx = self.state.bus.subscribe();
        let Some(st) = cluster::fetch_session(&self.state, sid, user_id, client_seq).await else {
            let _ = self.tx.send(Out::Op(op_payload(op::INVALID_SESSION, json!(false))));
            return Ok(());
        };
        let sess = Arc::new(Session::new(sid.to_string(), user_id, Caps(st["caps"].as_u64().unwrap_or(0))));
        sess.e2ee.store(st["e2ee"].as_bool().unwrap_or(false), Ordering::Relaxed);
        {
            let mut r = sess.routing.lock().unwrap();
            let ids = |k: &str| -> HashSet<i64> { st[k].as_array().into_iter().flatten().filter_map(id_of).collect() };
            r.guilds = ids("guilds");
            r.friends = ids("friends");
            r.lists = serde_json::from_value(st["lists"].clone()).unwrap_or_default();
        }
        {
            let cap = self.state.cfg.gateway.resume_buffer;
            let mut i = sess.inner.lock().await;
            i.seq = st["seq"].as_u64().unwrap_or(client_seq);
            for e in st["events"].as_array().into_iter().flatten() {
                let (Some(seq), Some(t)) = (e[0].as_u64(), e[1].as_str()) else { continue };
                let b = Buffered { seq, t: Arc::from(t), d: Arc::new(e[2].clone()) };
                let _ = self.tx.send(Out::Dispatch { seq: b.seq, t: b.t.clone(), d: b.d.clone() });
                i.buffer.push_back(b);
                while i.buffer.len() > cap {
                    i.buffer.pop_front();
                }
            }
            i.out = Some((self.conn_id, self.tx.clone()));
        }
        self.state.gateway.sessions.insert(sid.to_string(), sess.clone());
        let (status, activities) = match st.get("presence").filter(|p| p.is_object()) {
            Some(p) => (p["status"].as_str().unwrap_or("online").to_string(), p["activities"].clone()),
            None => ("online".to_string(), json!([])),
        };
        sess.set_info(st.get("client_info").filter(|c| c.is_object()).cloned(), &status, activities.clone());
        let platform = sess.info.lock().unwrap().client_info.clone();
        let platform = presence::platform_of(&platform);
        self.state.gateway.presences.connect_on(user_id, &status, activities, platform);
        cluster::publish_presence(&self.state, user_id);
        tokio::spawn(pump(self.state.clone(), sess.clone(), bus_rx));
        let trace = json!({"_trace": [format!("[\"{}\",{{\"micros\":0}}]", self.state.cfg.instance.name)]});
        sess.push("RESUMED", trace, self.state.cfg.gateway.resume_buffer).await;
        self.session = Some(sess);
        Ok(())
    }
}

/// Gives a session up to another node that a client is resuming on. Returns
/// what that node needs to carry on, or `None` when the client's sequence is
/// out of range.
pub(crate) async fn hand_off(state: &State, sess: &Arc<Session>, client_seq: u64) -> Option<Value> {
    let mut i = sess.inner.lock().await;
    let oldest = i.buffer.front().map(|b| b.seq).unwrap_or(i.seq + 1);
    if sess.closed.load(Ordering::SeqCst) || client_seq > i.seq || client_seq + 1 < oldest {
        return None;
    }
    if let Some((_, old)) = i.out.take() {
        let _ = old.send(Out::Close(close::UNKNOWN_ERROR, "Session resumed elsewhere"));
    }
    let events: Vec<Value> = i.buffer.iter().filter(|b| b.seq > client_seq).map(|b| json!([b.seq, &*b.t, &*b.d])).collect();
    let seq = i.seq;
    sess.handed_off.store(true, Ordering::SeqCst);
    drop(i);
    let (guilds, friends, lists) = {
        let r = sess.routing.lock().unwrap();
        let s = |v: &HashSet<i64>| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        (s(&r.guilds), s(&r.friends), serde_json::to_value(&r.lists).unwrap_or(json!({})))
    };
    let presence = state.gateway.presences.local(sess.user_id).map(|(s, a)| json!({"status": s, "activities": a}));
    let client_info = sess.info.lock().unwrap().client_info.clone();
    sess.close();
    Some(json!({"seq": seq, "caps": sess.caps.0, "e2ee": sess.e2ee.load(Ordering::Relaxed), "events": events, "guilds": guilds, "friends": friends, "lists": lists, "presence": presence, "client_info": client_info}))
}

fn id_of(v: &Value) -> Option<i64> {
    match v {
        Value::String(s) => s.parse().ok(),
        Value::Number(n) => n.as_i64(),
        _ => None,
    }
}

/// A status a client may set; anything else counts as online.
fn clean_status(v: Option<&Value>) -> &'static str {
    match v.and_then(|v| v.as_str()) {
        Some("idle") => "idle",
        Some("dnd") => "dnd",
        Some("invisible") => "invisible",
        Some("offline") => "invisible",
        _ => "online",
    }
}

/// Most activities a presence may carry, and their largest total size as JSON. Presences
/// go to every guild and friend, so an unbounded one would be copied to thousands of
/// sessions.
const MAX_ACTIVITIES: usize = 5;
const MAX_ACTIVITIES_BYTES: usize = 4096;

/// Keeps the activity objects a client sent, within the limits above.
fn clean_activities(v: Option<&Value>) -> Value {
    let mut out = Vec::new();
    let mut size = 0;
    for a in v.and_then(|v| v.as_array()).into_iter().flatten().filter(|a| a.is_object()).take(MAX_ACTIVITIES) {
        size += serde_json::to_string(a).map(|s| s.len()).unwrap_or(usize::MAX / 2);
        if size > MAX_ACTIVITIES_BYTES {
            break;
        }
        out.push(a.clone());
    }
    Value::Array(out)
}

/// Tells the user's guilds and friends about their current presence.
fn broadcast_presence(state: &State, sess: &Session) {
    let (guilds, friends): (Vec<i64>, Vec<i64>) = {
        let r = sess.routing.lock().unwrap();
        (r.guilds.iter().copied().collect(), r.friends.iter().copied().collect())
    };
    let p = &state.gateway.presences;
    for g in guilds {
        state.dispatch(Target::Guild { guild_id: g, channel_id: None }, "PRESENCE_UPDATE", p.json(sess.user_id, Some(g)));
    }
    if !friends.is_empty() {
        state.dispatch(Target::Users(friends), "PRESENCE_UPDATE", p.json(sess.user_id, None));
    }
}

/// Events that can change who sees which channel.
const VISIBILITY_EVENTS: &[&str] =
    &["GUILD_ROLE_UPDATE", "GUILD_ROLE_DELETE", "GUILD_ROLE_CREATE", "CHANNEL_UPDATE", "CHANNEL_DELETE", "GUILD_MEMBER_UPDATE", "GUILD_UPDATE", "THREAD_CREATE", "THREAD_UPDATE", "THREAD_DELETE", "THREAD_MEMBERS_UPDATE"];

use memberlist::LIST_EVENTS;
/// How long member-list changes are gathered before a session gets the new list.
const LIST_BATCH: Duration = Duration::from_millis(250);

async fn pump(state: State, sess: Arc<Session>, mut rx: broadcast::Receiver<Event>) {
    let timeout = Duration::from_secs(state.cfg.gateway.resume_timeout_secs);
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            ev = rx.recv() => match ev {
                Ok(ev) => route(&state, &sess, ev).await,
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    tracing::warn!(session = %sess.id, lagged = n, "session fell behind the event bus; asking client to reconnect");
                    let i = sess.inner.lock().await;
                    if let Some((_, tx)) = &i.out {
                        let _ = tx.send(Out::Op(op_payload(op::INVALID_SESSION, json!(false))));
                    }
                    drop(i);
                    sess.close();
                    break;
                }
                Err(broadcast::error::RecvError::Closed) => break,
            },
            _ = tick.tick() => {
                if sess.closed.load(Ordering::SeqCst) || sess.expired(timeout).await {
                    break;
                }
            }
            _ = sess.close_notify.notified() => break,
        }
    }
    state.gateway.sessions.remove(&sess.id);
    let platform = sess.info.lock().unwrap().client_info.clone();
    let platform = presence::platform_of(&platform);
    let changed = state.gateway.presences.disconnect_on(sess.user_id, platform);
    cluster::publish_presence(&state, sess.user_id);
    let handed_off = sess.handed_off.load(Ordering::SeqCst);
    if !handed_off {
        if let Err(e) = crate::api::voice::drop_session(&state, &sess.id).await {
            tracing::warn!("clearing voice states of a closed session failed: {e:?}");
        }
    }
    // A handed-off session lives on elsewhere, so its user hasn't gone offline.
    if changed && !handed_off {
        broadcast_presence(&state, &sess);
    }
    if !handed_off {
        sessions_replace(&state, sess.user_id);
    }
}

/// Every live session of a user on this node, as SESSIONS_REPLACE and READY show them.
pub fn session_list(state: &State, user_id: i64) -> Vec<Value> {
    let mut list: Vec<(String, SessionInfo)> = state
        .gateway
        .sessions
        .iter()
        .filter(|e| e.user_id == user_id && !e.closed.load(Ordering::SeqCst))
        .map(|e| (e.id.clone(), e.info.lock().unwrap().clone()))
        .collect();
    list.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out: Vec<Value> = list
        .iter()
        .map(|(id, i)| json!({"session_id": id, "client_info": i.client_info, "status": i.status, "activities": i.activities, "hidden_activities": [], "active": true}))
        .collect();
    if out.len() > 1 {
        // With several sessions the client expects an "all" entry with the combined presence first.
        let st = state.gateway.presences.raw_status(user_id).unwrap_or_else(|| "online".into());
        let acts = list.iter().find(|(_, i)| i.activities.as_array().is_some_and(|a| !a.is_empty())).map(|(_, i)| i.activities.clone()).unwrap_or(json!([]));
        out.insert(0, json!({"session_id": "all", "client_info": {"client": "unknown", "os": "unknown", "version": 0}, "status": st, "activities": acts, "hidden_activities": [], "active": true}));
    }
    out
}

/// Tells a user's sessions that their session list or one session's presence changed.
fn sessions_replace(state: &State, user_id: i64) {
    let list = session_list(state, user_id);
    state.dispatch(Target::User(user_id), "SESSIONS_REPLACE", Value::Array(list));
}

async fn can_view(state: &State, sess: &Session, guild_id: i64, channel_id: i64) -> bool {
    if let Some(v) = sess.routing.lock().unwrap().visible.get(&channel_id) {
        return *v;
    }
    let ch = crate::db::channel(&state.db, channel_id).await.ok().flatten();
    let visible = match ch {
        // Deleted channels: let the delete through.
        None => true,
        Some(ch) => match crate::db::perm_context(&state.db, guild_id, sess.user_id).await.ok().flatten() {
            Some(ctx) => crate::db::channel_perms(&state.db, &ctx, &ch).await.unwrap_or(0) & crate::permissions::VIEW_CHANNEL != 0,
            None => false,
        },
    };
    sess.routing.lock().unwrap().visible.insert(channel_id, visible);
    visible
}

async fn route(state: &State, sess: &Arc<Session>, ev: Event) {
    let uid = sess.user_id;
    let name = ev.name.as_str();
    if name == AUTH_SESSIONS_REVOKED {
        let mine = sess.auth_hash.lock().unwrap().clone();
        let hit = matches!(ev.target, Target::User(u) if u == uid)
            && !mine.is_empty()
            && ev.data["hashes"].as_array().is_some_and(|h| h.iter().any(|x| x.as_str() == Some(mine.as_str())));
        if hit {
            let i = sess.inner.lock().await;
            if let Some((_, tx)) = &i.out {
                let _ = tx.send(Out::Op(op_payload(op::INVALID_SESSION, json!(false))));
            }
            drop(i);
            sess.close();
        }
        return;
    }
    // Only clients that opted in at Identify see the encryption events.
    if name.starts_with("MICROCORD_E2EE_") && !sess.e2ee.load(Ordering::Relaxed) {
        return;
    }
    let mut deliver = match &ev.target {
        Target::User(u) => *u == uid,
        Target::Users(us) => us.contains(&uid),
        Target::Guild { guild_id, .. } => sess.routing.lock().unwrap().guilds.contains(guild_id),
    };

    let mut regained: Option<(i64, Vec<i64>)> = None;
    // Membership and friendship tracking.
    if deliver {
        let gid = ev.data.get("id").and_then(id_of);
        let mut r = sess.routing.lock().unwrap();
        match (name, &ev.target) {
            ("GUILD_CREATE", Target::User(_)) => {
                if let Some(g) = gid {
                    r.guilds.insert(g);
                }
            }
            ("GUILD_DELETE", Target::User(_)) | ("GUILD_DELETE", Target::Users(_)) => {
                if let Some(g) = gid {
                    r.guilds.remove(&g);
                    r.lists.remove(&g);
                }
            }
            ("RELATIONSHIP_ADD", _) => {
                if let Some(f) = gid {
                    if ev.data.get("type").and_then(|t| t.as_i64()) == Some(1) {
                        r.friends.insert(f);
                    } else {
                        r.friends.remove(&f);
                    }
                }
            }
            ("RELATIONSHIP_REMOVE", _) => {
                if let Some(f) = gid {
                    r.friends.remove(&f);
                }
            }
            _ => {}
        }
        // Another member's roles don't change what this user can see.
        let someone_else = name == "GUILD_MEMBER_UPDATE" && ev.data["user"]["id"].as_str().is_some_and(|u| u != uid.to_string());
        if VISIBILITY_EVENTS.contains(&name) && !someone_else {
            if let Target::Guild { guild_id, .. } = &ev.target {
                // Remember what was hidden, to tell the client about threads in channels it can now see.
                let hidden: Vec<i64> = r.visible.iter().filter(|(_, v)| !**v).map(|(c, _)| *c).collect();
                if !hidden.is_empty() {
                    regained = Some((*guild_id, hidden));
                }
            }
            r.visible.clear();
        }
    }

    if let Target::Guild { guild_id, channel_id: Some(cid) } = ev.target {
        if deliver && !can_view(state, sess, guild_id, cid).await {
            deliver = false;
        }
    }
    if !deliver {
        return;
    }
    // The account was disabled or deleted: drop the connection like a bad token.
    if name == "__LOGOUT" {
        let i = sess.inner.lock().await;
        if let Some((_, tx)) = &i.out {
            let _ = tx.send(Out::Close(close::AUTHENTICATION_FAILED, "Authentication failed."));
        }
        drop(i);
        sess.close();
        return;
    }

    if let Some((gid, hidden)) = regained {
        let mut now_visible = vec![];
        for cid in hidden {
            if can_view(state, sess, gid, cid).await {
                now_visible.push(cid);
            }
        }
        if !now_visible.is_empty() {
            if let Some(sync) = thread_list_sync(state, gid, uid, Some(&now_visible)).await {
                if sync["threads"].as_array().is_some_and(|t| !t.is_empty()) {
                    sess.push("THREAD_LIST_SYNC", sync, state.cfg.gateway.resume_buffer).await;
                }
            }
        }
    }

    let cap = state.cfg.gateway.resume_buffer;
    let data = if name == "GUILD_CREATE" && sess.caps.has(Caps::CLIENT_STATE_V2) {
        // Re-render for clients that expect `properties`.
        match ev.data.get("id").and_then(id_of) {
            Some(gid) => match crate::db::guild(&state.db, gid).await {
                Ok(Some(g)) => {
                    let view = crate::views::GuildView { client_state_v2: true, dedupe_users: false };
                    match crate::views::gateway_guild(state, &g, uid, view).await {
                        Ok((mut v, members, _)) => {
                            v["members"] = Value::Array(members);
                            v["presences"] = json!([]);
                            Arc::new(v)
                        }
                        Err(_) => ev.data.clone(),
                    }
                }
                _ => ev.data.clone(),
            },
            None => ev.data.clone(),
        }
    } else {
        ev.data.clone()
    };
    // A remote command is for one session only.
    if name == "REMOTE_COMMAND" && data.get("target_session_id").and_then(|v| v.as_str()) != Some(sess.id.as_str()) {
        return;
    }
    // Others' reactions arrive together once they settle.
    if name == "MESSAGE_REACTION_ADD" && sess.caps.has(Caps::DEBOUNCE_MESSAGE_REACTIONS) && data["user_id"].as_str() != Some(uid.to_string().as_str()) {
        debounce_reaction(state, sess, (*data).clone());
        return;
    }
    if matches!(name, "MESSAGE_REACTION_REMOVE" | "MESSAGE_REACTION_REMOVE_ALL" | "MESSAGE_REACTION_REMOVE_EMOJI") {
        flush_reactions(state, sess, &data).await;
    }
    // Don't echo a user's own presence back as a guild presence update.
    if !(name == "PRESENCE_UPDATE" && data["user"]["id"].as_str() == Some(&uid.to_string())) {
        sess.push(name, data, cap).await;
    }

    if LIST_EVENTS.contains(&name) {
        if let Some(gid) = match ev.target {
            Target::Guild { guild_id, .. } => Some(guild_id),
            _ => None,
        } {
            schedule_lists(state, sess, gid);
        }
    }
}

async fn send_list(state: &State, sess: &Session, gid: i64, cid: i64, ranges: &[(usize, usize)]) {
    let built = match memberlist::get(state, gid, cid).await {
        Ok(Some(b)) => b,
        Ok(None) => return,
        Err(e) => return tracing::warn!("member list failed: {e:?}"),
    };
    if !can_view(state, sess, gid, cid).await {
        return;
    }
    sess.push("GUILD_MEMBER_LIST_UPDATE", built.payload(ranges), state.cfg.gateway.resume_buffer).await;
}

/// Sends a session its subscribed lists of a guild again after a short pause, so a burst
/// of changes (say, many people coming online) becomes one update, and the event pump
/// never waits on building lists.
fn schedule_lists(state: &State, sess: &Arc<Session>, gid: i64) {
    if !sess.routing.lock().unwrap().lists.contains_key(&gid) || !sess.lists_pending.lock().unwrap().insert(gid) {
        return;
    }
    let (state, sess) = (state.clone(), sess.clone());
    tokio::spawn(async move {
        tokio::time::sleep(LIST_BATCH).await;
        sess.lists_pending.lock().unwrap().remove(&gid);
        if sess.closed.load(Ordering::SeqCst) {
            return;
        }
        let subs = sess.routing.lock().unwrap().lists.get(&gid).cloned();
        for (cid, ranges) in subs.unwrap_or_default() {
            send_list(&state, &sess, gid, cid, &ranges).await;
        }
    });
}

/// Channels whose member list one session may follow per guild.
const MAX_LIST_CHANNELS: usize = 5;
/// Guilds one bulk subscription (opcode 37) may name.
const MAX_BULK_SUBSCRIPTIONS: usize = 100;

async fn subscribe(state: &State, sess: &Session, gid: i64, d: &Value) {
    if !sess.routing.lock().unwrap().guilds.contains(&gid) {
        return;
    }
    if let Some(chs) = d.get("channels") {
        let mut parsed: Vec<_> = memberlist::parse_channel_ranges(chs).into_iter().collect();
        parsed.sort_by_key(|(cid, _)| *cid);
        parsed.truncate(MAX_LIST_CHANNELS);
        {
            let mut r = sess.routing.lock().unwrap();
            let entry = r.lists.entry(gid).or_default();
            // Keep subscriptions small, like Discord: only the latest channels.
            if entry.len() + parsed.len() > MAX_LIST_CHANNELS {
                entry.clear();
            }
            for (cid, ranges) in &parsed {
                entry.insert(*cid, ranges.clone());
            }
        }
        for (cid, ranges) in parsed {
            send_list(state, sess, gid, cid, &ranges).await;
        }
    }
    if let Some(ids) = d.get("members").and_then(|v| v.as_array()) {
        let ids: Vec<i64> = ids.iter().filter_map(id_of).take(100).collect();
        if !ids.is_empty() {
            send_chunk(state, sess, gid, &ids, None, true).await;
        }
    }
    // User accounts only get joined threads in READY; the full active list comes on request.
    if d.get("threads").and_then(|v| v.as_bool()) == Some(true) {
        if let Some(sync) = thread_list_sync(state, gid, sess.user_id, None).await {
            sess.push("THREAD_LIST_SYNC", sync, state.cfg.gateway.resume_buffer).await;
        }
    }
}

/// Active threads a user can see in a guild, or in some of its channels.
pub async fn thread_list_sync(state: &State, gid: i64, user_id: i64, channel_ids: Option<&[i64]>) -> Option<Value> {
    let mut threads = crate::db::active_threads(&state.db, gid).await.ok()?;
    if let Some(chs) = channel_ids {
        threads.retain(|t| t.parent_id.is_some_and(|p| chs.contains(&p)));
    }
    let (threads, members) = crate::api::threads::visible_threads(state, gid, user_id, threads).await.ok()?;
    // Each thread's latest message, which the client shows under the thread's starter message.
    let mut latest = vec![];
    for t in &threads {
        let ids = (t["id"].as_str().and_then(|x| x.parse::<i64>().ok()), t["last_message_id"].as_str().and_then(|x| x.parse::<i64>().ok()));
        if let (Some(tid), Some(mid)) = ids {
            if let Ok(Some(m)) = state.messages.get(tid, mid).await {
                latest.push(m);
            }
        }
    }
    let mut most_recent = crate::views::messages_json(state, &latest).await.ok()?;
    for m in &mut most_recent {
        m["guild_id"] = json!(gid.to_string());
    }
    let mut v = json!({"guild_id": gid.to_string(), "threads": threads, "members": members, "most_recent_messages": most_recent});
    if let Some(chs) = channel_ids {
        v["channel_ids"] = json!(chs.iter().map(|c| c.to_string()).collect::<Vec<_>>());
    }
    Some(v)
}

async fn send_chunk(state: &State, sess: &Session, gid: i64, ids: &[i64], nonce: Option<&Value>, presences: bool) {
    let Ok(members) = crate::db::members_by_ids(&state.db, gid, ids).await else { return };
    chunk_from(state, sess, gid, members, ids, nonce, presences).await;
}

fn debounce_reaction(state: &State, sess: &Arc<Session>, d: Value) {
    let key = (d["channel_id"].as_str().unwrap_or_default().to_string(), d["message_id"].as_str().unwrap_or_default().to_string());
    let first = {
        let mut p = sess.reactions.lock().unwrap();
        let list = p.entry(key.clone()).or_default();
        list.push(d);
        list.len() == 1
    };
    if !first {
        return;
    }
    let (state, sess) = (state.clone(), sess.clone());
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(state.cfg.gateway.reaction_debounce_ms)).await;
        let Some(list) = sess.reactions.lock().unwrap().remove(&key) else { return };
        send_held_reactions(&state, &sess, &key, list).await;
    });
}

/// Sends the reactions held back for one message now, so that a removal that
/// follows can never reach the client before the add it undoes.
async fn flush_reactions(state: &State, sess: &Arc<Session>, data: &Value) {
    let key = (data["channel_id"].as_str().unwrap_or_default().to_string(), data["message_id"].as_str().unwrap_or_default().to_string());
    let held = sess.reactions.lock().unwrap().remove(&key);
    if let Some(list) = held {
        send_held_reactions(state, sess, &key, list).await;
    }
}

async fn send_held_reactions(state: &State, sess: &Arc<Session>, key: &(String, String), list: Vec<Value>) {
    let cap = state.cfg.gateway.resume_buffer;
    if list.len() == 1 {
        let one = list.into_iter().next().unwrap();
        sess.push("MESSAGE_REACTION_ADD", one, cap).await;
        return;
    }
    // One entry per emoji, with everyone who used it.
    let mut groups: Vec<(Value, Vec<Value>)> = vec![];
    for r in &list {
        let emoji = json!({"id": r["emoji"]["id"], "name": r["emoji"]["name"]});
        let user = r["user_id"].clone();
        match groups.iter_mut().find(|(e, _)| *e == emoji) {
            Some((_, users)) => users.push(user),
            None => groups.push((emoji, vec![user])),
        }
    }
    let mut v = json!({
        "channel_id": key.0,
        "message_id": key.1,
        "reactions": groups.into_iter().map(|(emoji, users)| json!({"users": users, "emoji": emoji})).collect::<Vec<_>>(),
    });
    if let Some(g) = list[0].get("guild_id") {
        v["guild_id"] = g.clone();
    }
    sess.push("MESSAGE_REACTION_ADD_MANY", v, cap).await;
}

async fn chunk_from(
    state: &State,
    sess: &Session,
    gid: i64,
    members: Vec<crate::models::MemberRow>,
    requested: &[i64],
    nonce: Option<&Value>,
    presences: bool,
) {
    let mids: Vec<i64> = members.iter().map(|m| m.user_id).collect();
    let Ok(users) = crate::db::users(&state.db, &mids).await else { return };
    let not_found: Vec<String> = requested.iter().filter(|i| !mids.contains(i)).map(|i| i.to_string()).collect();
    let mut v = json!({
        "guild_id": gid.to_string(),
        "members": members.iter().map(|m| m.json(users.get(&m.user_id))).collect::<Vec<_>>(),
        "chunk_index": 0,
        "chunk_count": 1,
        "not_found": not_found,
    });
    if presences {
        v["presences"] = Value::Array(mids.iter().map(|u| state.gateway.presences.json(*u, None)).collect());
    }
    if let Some(n) = nonce {
        v["nonce"] = n.clone();
    }
    sess.push("GUILD_MEMBERS_CHUNK", v, state.cfg.gateway.resume_buffer).await;
}

async fn request_members(state: &State, sess: &Session, d: &Value) {
    let gids: Vec<i64> = match d.get("guild_id") {
        Some(Value::Array(a)) => a.iter().filter_map(id_of).take(10).collect(),
        Some(v) => id_of(v).into_iter().collect(),
        None => vec![],
    };
    let nonce = d.get("nonce");
    let presences = d.get("presences").and_then(|v| v.as_bool()).unwrap_or(false);
    for gid in gids {
        if !sess.routing.lock().unwrap().guilds.contains(&gid) {
            continue;
        }
        if let Some(ids) = d.get("user_ids") {
            let ids: Vec<i64> = match ids {
                Value::Array(a) => a.iter().filter_map(id_of).take(100).collect(),
                v => id_of(v).into_iter().collect(),
            };
            send_chunk(state, sess, gid, &ids, nonce, presences).await;
            continue;
        }
        let query: String = d.get("query").and_then(|v| v.as_str()).unwrap_or("").chars().take(100).collect();
        let query = query.as_str();
        let limit = d.get("limit").and_then(|v| v.as_i64()).unwrap_or(0);
        if !query.is_empty() {
            // Prefix searches scan the guild's members, so they get their own budget.
            let key = sess.user_id.to_string();
            if let Err(wait) = state.ratelimit.check("gateway_member_search", &key, 30, Duration::from_secs(30)).await {
                let mut meta = json!({"guild_id": gid.to_string()});
                if let Some(n) = nonce {
                    meta["nonce"] = n.clone();
                }
                let payload = json!({"opcode": op::REQUEST_GUILD_MEMBERS, "retry_after": wait, "meta": meta});
                sess.push("RATE_LIMITED", payload, state.cfg.gateway.resume_buffer).await;
                continue;
            }
        }
        if query.is_empty() {
            // Asking for a whole guild is costly: once per guild per window, then RATE_LIMITED.
            let window = Duration::from_secs(state.cfg.gateway.full_member_request_secs);
            let wait = {
                let mut m = sess.full_member_requests.lock().unwrap();
                match m.get(&gid) {
                    Some(t) if t.elapsed() < window => Some(window - t.elapsed()),
                    _ => {
                        m.insert(gid, Instant::now());
                        None
                    }
                }
            };
            if let Some(w) = wait {
                let mut meta = json!({"guild_id": gid.to_string()});
                if let Some(n) = nonce {
                    meta["nonce"] = n.clone();
                }
                let payload = json!({"opcode": op::REQUEST_GUILD_MEMBERS, "retry_after": (w.as_secs_f64() * 1000.0).round() / 1000.0, "meta": meta});
                sess.push("RATE_LIMITED", payload, state.cfg.gateway.resume_buffer).await;
                continue;
            }
        }
        let cap = if query.is_empty() { 1000 } else { 100 };
        let limit = if limit <= 0 { cap } else { limit.min(cap) };
        let pattern = format!("{}%", query.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
        let members = sqlx::query_as::<_, crate::models::MemberRow>(&format!(
            "SELECT {} FROM members m JOIN users u ON u.id = m.user_id
             WHERE m.guild_id = $1 AND (u.username ILIKE $2 OR m.nick ILIKE $2 OR u.global_name ILIKE $2)
             ORDER BY m.user_id LIMIT $3",
            crate::models::MEMBER_COLUMNS.split(", ").map(|c| format!("m.{c}")).collect::<Vec<_>>().join(", ")
        ))
        .bind(gid)
        .bind(&pattern)
        .bind(limit)
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();
        chunk_from(state, sess, gid, members, &[], nonce, presences).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identify_fields_close_like_discord() {
        assert!(check_identify_fields(&json!({})).is_ok());
        assert!(check_identify_fields(&json!({"shard": [0, 1], "intents": 3276799})).is_ok());
        assert_eq!(check_identify_fields(&json!({"shard": [2, 2]})).unwrap_err().0, close::INVALID_SHARD);
        assert_eq!(check_identify_fields(&json!({"shard": [0, 0]})).unwrap_err().0, close::INVALID_SHARD);
        assert_eq!(check_identify_fields(&json!({"shard": "x"})).unwrap_err().0, close::INVALID_SHARD);
        assert_eq!(check_identify_fields(&json!({"intents": 1u64 << 30})).unwrap_err().0, close::INVALID_INTENTS);
        assert_eq!(check_identify_fields(&json!({"intents": -1})).unwrap_err().0, close::INVALID_INTENTS);
    }

    #[test]
    fn client_kinds() {
        assert_eq!(client_kind(&json!({"os": "Android", "browser": "Discord Android"})), "mobile");
        assert_eq!(client_kind(&json!({"os": "iOS"})), "mobile");
        assert_eq!(client_kind(&json!({"os": "Windows", "browser": "Discord Client"})), "desktop");
        assert_eq!(client_kind(&json!({"os": "Linux", "browser": "Chrome"})), "web");
    }

    #[test]
    fn presences_are_trimmed() {
        assert_eq!(clean_status(Some(&json!("dnd"))), "dnd");
        assert_eq!(clean_status(Some(&json!("x".repeat(9000)))), "online");
        let many: Vec<Value> = (0..50).map(|i| json!({"name": format!("game {i}"), "type": 0})).collect();
        assert_eq!(clean_activities(Some(&Value::Array(many))).as_array().unwrap().len(), MAX_ACTIVITIES);
        let huge = json!([{"name": "x".repeat(10_000)}]);
        assert_eq!(clean_activities(Some(&huge)), json!([]));
        assert_eq!(clean_activities(Some(&json!("nope"))), json!([]));
    }

    #[test]
    fn message_limiter_counts_a_minute() {
        let mut l = MessageLimiter::new(3);
        assert!(l.allow() && l.allow() && l.allow());
        assert!(!l.allow());
    }

    #[test]
    fn json_dispatch_encoding() {
        let out = Out::Dispatch { seq: 3, t: Arc::from("READY"), d: Arc::new(json!({"a": 1})) };
        let b = encode(Encoding::Json, &out).unwrap();
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v, json!({"t": "READY", "s": 3, "op": 0, "d": {"a": 1}}));
        let e = encode(Encoding::Etf, &out).unwrap();
        assert_eq!(etf::decode(&e).unwrap(), v);
    }
}
