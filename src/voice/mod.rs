//! The voice server: Discord's voice WebSocket (signalling, v4 to v8) and a UDP
//! relay for audio and video.
//!
//! It is a selective forwarding unit. Each participant gets their own secret
//! key; a packet from one is decrypted with the sender's key and encrypted again
//! for every other participant in the channel, with that listener's key and its
//! own nonce counter. Media is never mixed or decoded.
//!
//! Supported modes are the two `rtpsize` AEAD ones Discord clients offer today.
//! On top of that, clients that support DAVE encrypt media end to end; the
//! server only runs their key exchange (see `dave`).

pub mod crypto;
pub mod dave;
pub mod media;
pub mod rtcp;
pub mod srtp;
pub mod udp;
pub mod webrtc;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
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
use tokio::sync::mpsc;

use crate::state::State;
pub use crypto::Mode;

/// How long a dropped voice connection can come back with op 7.
const RESUME_GRACE: Duration = Duration::from_secs(30);

pub mod op {
    pub const IDENTIFY: u64 = 0;
    pub const SELECT_PROTOCOL: u64 = 1;
    pub const READY: u64 = 2;
    pub const HEARTBEAT: u64 = 3;
    pub const SESSION_DESCRIPTION: u64 = 4;
    pub const SPEAKING: u64 = 5;
    pub const HEARTBEAT_ACK: u64 = 6;
    pub const RESUME: u64 = 7;
    pub const HELLO: u64 = 8;
    pub const RESUMED: u64 = 9;
    pub const CLIENTS_CONNECT: u64 = 11;
    pub const VIDEO: u64 = 12;
    pub const CLIENT_DISCONNECT: u64 = 13;
    pub const SESSION_UPDATE: u64 = 14;
    pub const MEDIA_SINK_WANTS: u64 = 15;
    pub const VOICE_BACKEND_VERSION: u64 = 16;
    pub const CLIENT_FLAGS: u64 = 18;
    pub const CLIENT_PLATFORM: u64 = 20;
    pub const NO_ROUTE: u64 = 32;
}

pub mod close {
    pub const UNKNOWN_OPCODE: u16 = 4001;
    pub const DECODE_ERROR: u16 = 4002;
    pub const NOT_AUTHENTICATED: u16 = 4003;
    pub const AUTHENTICATION_FAILED: u16 = 4004;
    pub const ALREADY_AUTHENTICATED: u16 = 4005;
    pub const SESSION_INVALID: u16 = 4006;
    pub const SESSION_TIMEOUT: u16 = 4009;
    pub const DISCONNECTED: u16 = 4014;
    pub const SERVER_NOT_FOUND: u16 = 4011;
    pub const UNKNOWN_PROTOCOL: u16 = 4012;
    pub const UNKNOWN_ENCRYPTION_MODE: u16 = 4016;
    pub const RATE_LIMITED: u16 = 4021;
}

/// One participant in a voice channel.
pub struct Peer {
    pub user_id: i64,
    pub guild_id: i64,
    pub channel_id: i64,
    pub session_id: String,
    /// The address the client's voice WebSocket came from (behind trusted
    /// proxies, the real one), when it is public. UDP may only claim this
    /// peer's SSRC from it, so nobody else can redirect the room's media.
    pub client_ip: Option<IpAddr>,
    /// Audio SSRC; the next `media::SSRC_BLOCK - 1` belong to this peer's video
    /// streams (primary and RTX pairs, as assigned in Ready).
    pub ssrc: u32,
    /// The voice gateway version the client connected with.
    pub version: u8,
    pub key: Mutex<Option<([u8; 32], Mode)>>,
    pub addr: Mutex<Option<SocketAddr>>,
    /// Nonce counter for packets this server sends to the peer.
    pub out_nonce: AtomicU32,
    speaking: AtomicU64,
    video: Mutex<Option<Value>>,
    /// The streams assigned in Ready, then as announced with op 12.
    pub(crate) assigned: Vec<media::Layer>,
    pub(crate) layers: Mutex<Vec<media::Layer>>,
    /// What this peer wants to receive (op 15).
    pub(crate) wants: Mutex<media::Wants>,
    /// The layer of each sender's video this peer currently gets, by sender.
    pub(crate) picked: Mutex<HashMap<i64, u32>>,
    /// The op 15 last sent to this peer about its own streams.
    sent_wants: Mutex<Option<Value>>,
    /// Codecs it can send and receive, and the video codec it was told to send.
    pub(crate) codecs: Mutex<Vec<media::Codec>>,
    video_codec: Mutex<String>,
    out: Mutex<Option<mpsc::UnboundedSender<Out>>>,
    conn: AtomicU64,
    /// The client supports DAVE (end-to-end encryption).
    pub dave: bool,
    /// Receive statistics for the streams this peer sends, for RTCP reports.
    pub rx: Mutex<rtcp::RxTable>,
    /// Set for a browser that selected the WebRTC protocol.
    pub rtc: Mutex<Option<Arc<webrtc::Rtc>>>,
    /// In a lobby's call (whose id, like a DM call's channel, stands in for the guild).
    pub lobby: bool,
}

impl Peer {
    /// It selected a protocol, so media can go to it.
    pub fn connected(&self) -> bool {
        self.key.lock().unwrap().is_some() || self.rtc.lock().unwrap().is_some()
    }

    pub fn rtc(&self) -> Option<Arc<webrtc::Rtc>> {
        self.rtc.lock().unwrap().clone()
    }

    fn send(&self, op: u64, d: Value) {
        if let Some(tx) = self.out.lock().unwrap().as_ref() {
            let _ = tx.send(Out::Op(op, d));
        }
    }

    /// A binary message: the opcode byte, then its payload.
    fn send_bin(&self, m: Vec<u8>) {
        if let Some(tx) = self.out.lock().unwrap().as_ref() {
            let _ = tx.send(Out::Bin(m));
        }
    }
}

enum Out {
    Op(u64, Value),
    Bin(Vec<u8>),
    Close(u16, &'static str),
}

pub struct VoiceServer {
    pub state: State,
    /// channel -> user -> peer
    pub rooms: DashMap<i64, HashMap<i64, Arc<Peer>>>,
    /// Any SSRC a peer sends with -> that peer.
    pub by_ssrc: DashMap<u32, Arc<Peer>>,
    next_ssrc: AtomicU32,
    next_conn: AtomicU64,
    pub public_ip: String,
    pub public_port: u16,
    pub udp: Arc<tokio::net::UdpSocket>,
    /// The server's DAVE identity and each room's MLS group.
    pub dave_sender: dave::ExternalSender,
    pub groups: DashMap<i64, Arc<Mutex<dave::Group>>>,
    /// WebRTC: the DTLS certificate, and browsers by ICE username and by address.
    pub cert: webrtc::Cert,
    pub rtc_by_ufrag: DashMap<String, Arc<Peer>>,
    pub rtc_by_addr: DashMap<SocketAddr, Arc<Peer>>,
    pub native_ext: HashMap<u8, String>,
}

impl VoiceServer {
    pub(crate) fn others(&self, p: &Peer) -> Vec<Arc<Peer>> {
        self.rooms.get(&p.channel_id).map(|r| r.values().filter(|o| o.user_id != p.user_id).cloned().collect()).unwrap_or_default()
    }

    fn add(&self, p: Arc<Peer>) -> Option<Arc<Peer>> {
        for s in p.ssrc..p.ssrc + media::SSRC_BLOCK {
            self.by_ssrc.insert(s, p.clone());
        }
        self.rooms.entry(p.channel_id).or_default().insert(p.user_id, p)
    }

    fn forget_rtc(&self, p: &Peer) {
        if let Some(rtc) = p.rtc() {
            self.rtc_by_ufrag.remove_if(&rtc.ufrag, |_, v| std::ptr::eq(&**v, p));
            if let Some(a) = rtc.state.lock().unwrap().addr {
                self.rtc_by_addr.remove_if(&a, |_, v| std::ptr::eq(&**v, p));
            }
        }
    }

    /// Removes the peer; true if it was still the user's entry in its room.
    fn remove(&self, p: &Peer) -> bool {
        self.forget_rtc(p);
        for s in p.ssrc..p.ssrc + media::SSRC_BLOCK {
            self.by_ssrc.remove_if(&s, |_, v| std::ptr::eq(&**v, p));
        }
        let mut empty = false;
        let mut removed = false;
        if let Some(mut r) = self.rooms.get_mut(&p.channel_id) {
            if r.get(&p.user_id).is_some_and(|x| std::ptr::eq(&**x, p)) {
                r.remove(&p.user_id);
                removed = true;
            }
            empty = r.is_empty();
        }
        if empty {
            self.rooms.remove_if(&p.channel_id, |_, r| r.is_empty());
        }
        removed
    }

    /// Drops this user's connections in this guild that no longer match their
    /// voice state (they left, moved, or joined from another session), telling
    /// the others in the room.
    /// `guild_id` None means a DM or group DM call, whose peers carry the
    /// channel id in place of a guild id.
    pub fn kick_stale(self: &Arc<Self>, guild_id: Option<i64>, user_id: i64, channel_id: Option<i64>, session_id: Option<&str>) {
        let scope = |p: &Peer| match guild_id {
            Some(g) => p.guild_id == g,
            None => p.guild_id == p.channel_id && !p.lobby,
        };
        let peers: Vec<Arc<Peer>> = self
            .rooms
            .iter()
            .filter_map(|r| r.get(&user_id).filter(|p| scope(p) && (Some(p.channel_id) != channel_id || Some(p.session_id.as_str()) != session_id)).cloned())
            .collect();
        for p in peers {
            p.conn.store(0, Ordering::SeqCst);
            if let Some(tx) = p.out.lock().unwrap().take() {
                let _ = tx.send(Out::Close(close::DISCONNECTED, "Disconnected"));
            }
            if self.remove(&p) {
                for o in self.others(&p) {
                    o.send(op::CLIENT_DISCONNECT, json!({"user_id": p.user_id.to_string()}));
                }
                self.dave_leave(&p);
                self.room_changed(p.channel_id);
            }
        }
    }

    /// Drops the user's connection to a lobby's call unless it is the session that
    /// holds their lobby voice state (`None`: they left the call).
    pub fn kick_lobby(self: &Arc<Self>, lobby_id: i64, user_id: i64, session_id: Option<&str>) {
        let stale = self.rooms.get(&lobby_id).and_then(|r| r.get(&user_id).map(|p| p.lobby && Some(p.session_id.as_str()) != session_id)).unwrap_or(false);
        if stale {
            self.leave_room(lobby_id, user_id);
        }
    }

    /// Disconnects this user's connection to one room, if there is one.
    pub fn leave_room(self: &Arc<Self>, channel_id: i64, user_id: i64) {
        let Some(p) = self.rooms.get(&channel_id).and_then(|r| r.get(&user_id).cloned()) else { return };
        p.conn.store(0, Ordering::SeqCst);
        if let Some(tx) = p.out.lock().unwrap().take() {
            let _ = tx.send(Out::Close(close::DISCONNECTED, "Disconnected"));
        }
        if self.remove(&p) {
            for o in self.others(&p) {
                o.send(op::CLIENT_DISCONNECT, json!({"user_id": p.user_id.to_string()}));
            }
            self.dave_leave(&p);
            self.room_changed(channel_id);
        }
    }

    /// After someone joins, leaves, or changes what they send, want or decode:
    /// tells each client which video codec to send (op 14) and which of its own
    /// layers anyone is watching (op 15), when that changed.
    pub(crate) fn room_changed(&self, channel_id: i64) {
        let peers: Vec<Arc<Peer>> = self.rooms.get(&channel_id).map(|r| r.values().filter(|p| p.connected()).cloned().collect()).unwrap_or_default();
        let codecs: Vec<Vec<media::Codec>> = peers.iter().map(|p| p.codecs.lock().unwrap().clone()).collect();
        let wants: Vec<media::Wants> = peers.iter().map(|p| p.wants.lock().unwrap().clone()).collect();
        for (i, p) in peers.iter().enumerate() {
            let others: Vec<&[media::Codec]> = codecs.iter().enumerate().filter(|(j, _)| *j != i).map(|(_, c)| c.as_slice()).collect();
            let codec = media::send_codec(&codecs[i], &others);
            let changed = {
                let mut cur = p.video_codec.lock().unwrap();
                let changed = !cur.is_empty() && *cur != codec;
                *cur = codec.clone();
                changed
            };
            if changed {
                p.send(op::SESSION_UPDATE, json!({"video_codec": codec}));
            }
            let layers = p.layers.lock().unwrap().clone();
            if p.version < 5 || layers.is_empty() {
                continue;
            }
            let listeners: Vec<media::Wants> = wants.iter().enumerate().filter(|(j, _)| *j != i).map(|(_, w)| w.clone()).collect();
            let sw = media::sender_wants(&layers, &listeners);
            let mut sent = p.sent_wants.lock().unwrap();
            if sent.as_ref() != Some(&sw) {
                *sent = Some(sw.clone());
                p.send(op::MEDIA_SINK_WANTS, sw);
            }
        }
    }

    fn find_session(&self, session_id: &str) -> Option<Arc<Peer>> {
        self.rooms.iter().find_map(|r| r.values().find(|p| p.session_id == session_id).cloned())
    }
}

/// Binds the UDP socket, starts the relay, and returns the WebSocket router.
pub async fn start(state: State) -> anyhow::Result<(Router, Arc<VoiceServer>)> {
    let cfg = &state.cfg.voice;
    let udp = Arc::new(tokio::net::UdpSocket::bind(&cfg.udp_bind).await.map_err(|e| anyhow::anyhow!("binding voice udp to {}: {e}", cfg.udp_bind))?);
    let port = if cfg.udp_public_port == 0 { udp.local_addr()?.port() } else { cfg.udp_public_port };
    let server = Arc::new(VoiceServer {
        public_ip: cfg.udp_public_ip.clone(),
        public_port: port,
        udp,
        state: state.clone(),
        rooms: DashMap::new(),
        by_ssrc: DashMap::new(),
        next_ssrc: AtomicU32::new(rand::random::<u32>() % 1_000_000 * media::SSRC_BLOCK + media::SSRC_BLOCK),
        next_conn: AtomicU64::new(1),
        dave_sender: dave::ExternalSender::new(),
        groups: DashMap::new(),
        cert: webrtc::Cert::generate()?,
        rtc_by_ufrag: DashMap::new(),
        rtc_by_addr: DashMap::new(),
        native_ext: webrtc::native_extmap(),
    });
    tokio::spawn(udp::run(server.clone()));
    tokio::spawn(udp::send_reports(server.clone()));
    tokio::spawn(udp::dtls_timers(server.clone()));
    tokio::spawn(watch_states(server.clone()));
    let app = Router::new().route("/", get(upgrade)).fallback(get(upgrade)).with_state(server.clone());
    Ok((app, server))
}

/// Follows voice state changes from every process on the bus, so a user who
/// leaves or is moved or disconnected stops receiving media here at once.
async fn watch_states(server: Arc<VoiceServer>) {
    let mut rx = server.state.bus.subscribe();
    loop {
        let ev = match rx.recv().await {
            Ok(ev) => ev,
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
            Err(_) => return,
        };
        let d = &ev.data;
        if ev.name == crate::api::streams::LEFT_STREAM {
            // People who stopped watching (or whose stream ended) leave its room.
            let room = d.get("rtc_channel_id").and_then(id_of).unwrap_or(0);
            let users: Vec<i64> = d.get("user_ids").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(id_of).collect()).unwrap_or_default();
            for u in users {
                server.leave_room(room, u);
            }
            continue;
        }
        if ev.name == "LOBBY_VOICE_STATE_UPDATE" {
            // A null channel_id means the user left the lobby's call.
            if let (Some(lobby_id), Some(user_id)) = (d.get("lobby_id").and_then(id_of), d.get("user_id").and_then(id_of)) {
                let session = d.get("channel_id").and_then(id_of).and(d.get("session_id").and_then(|v| v.as_str()));
                server.kick_lobby(lobby_id, user_id, session);
            }
            continue;
        }
        if ev.name != "VOICE_STATE_UPDATE" {
            continue;
        }
        let Some(user_id) = d.get("user_id").and_then(id_of) else { continue };
        server.kick_stale(d.get("guild_id").and_then(id_of), user_id, d.get("channel_id").and_then(id_of), d.get("session_id").and_then(|v| v.as_str()));
    }
}

#[derive(Deserialize)]
struct ConnectQuery {
    v: Option<u8>,
}

/// Largest voice gateway message a client may send.
const MAX_PAYLOAD: usize = 64 * 1024;
/// How long a connection may go without identifying or resuming. The web client
/// heartbeats but holds its Identify until its media code has loaded, which can take
/// well over ten seconds on a slow machine, so this matches the main gateway's 30.
const IDENTIFY_DEADLINE: Duration = Duration::from_secs(30);
/// Messages a client may send per minute; well above what clients need.
const MESSAGES_PER_MINUTE: u32 = 600;
/// A send to a client that stops reading gives up after this long.
const WRITE_TIMEOUT: Duration = Duration::from_secs(15);

async fn upgrade(
    AxState(server): AxState<Arc<VoiceServer>>,
    Query(q): Query<ConnectQuery>,
    headers: axum::http::HeaderMap,
    ext: axum::http::Extensions,
    ws: WebSocketUpgrade,
) -> Response {
    let ip = crate::client_ip::resolve(&headers, crate::client_ip::peer(&ext), &server.state.trusted_proxies);
    let client_ip = public_ip(ip);
    ws.max_message_size(MAX_PAYLOAD).max_frame_size(MAX_PAYLOAD).on_upgrade(move |socket| handle(server, socket, q.v.unwrap_or(4), client_ip))
}

/// A client address worth binding UDP to: only a public one, since a private or
/// loopback address usually means an untrusted proxy sits in front of us.
fn public_ip(ip: Option<IpAddr>) -> Option<IpAddr> {
    let ip = ip?.to_canonical();
    let local = match ip {
        IpAddr::V4(v) => v.is_loopback() || v.is_private() || v.is_link_local() || v.is_unspecified(),
        IpAddr::V6(v) => v.is_loopback() || v.is_unspecified() || v.is_unique_local() || v.is_unicast_link_local(),
    };
    (!local).then_some(ip)
}

/// Whether UDP from `from` may speak for a peer whose WebSocket came from
/// `client`. A client of the other address family (WebSocket over IPv6, UDP over
/// IPv4) can't be checked, so it gets the benefit of the doubt.
pub(crate) fn ip_matches(client: Option<IpAddr>, from: IpAddr) -> bool {
    let from = from.to_canonical();
    match client {
        None => true,
        Some(c) => c == from || c.is_ipv4() != from.is_ipv4(),
    }
}

struct Conn {
    server: Arc<VoiceServer>,
    client_ip: Option<IpAddr>,
    tx: mpsc::UnboundedSender<Out>,
    id: u64,
    version: u8,
    peer: Option<Arc<Peer>>,
}

type CloseErr = (u16, &'static str);

async fn handle(server: Arc<VoiceServer>, socket: WebSocket, version: u8, client_ip: Option<IpAddr>) {
    let (mut sink, mut stream) = socket.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<Out>();
    let interval = server.state.cfg.voice.heartbeat_interval_ms;
    // Writer: v8 numbers the messages it sends so clients can ack them on resume.
    let writer = tokio::spawn(async move {
        let mut seq: u64 = 0;
        while let Some(o) = rx.recv().await {
            let msg = match o {
                Out::Op(op, d) => {
                    let mut v = json!({"op": op, "d": d});
                    if version >= 8 && !matches!(op, op::HELLO | op::HEARTBEAT_ACK) {
                        seq += 1;
                        v["seq"] = json!(seq);
                    }
                    Message::Text(v.to_string().into())
                }
                // Binary messages carry a 16-bit sequence number before the opcode.
                Out::Bin(m) => {
                    seq += 1;
                    let mut b = (seq as u16).to_be_bytes().to_vec();
                    b.extend_from_slice(&m);
                    Message::Binary(b.into())
                }
                Out::Close(code, reason) => {
                    let _ = tokio::time::timeout(WRITE_TIMEOUT, sink.send(Message::Close(Some(CloseFrame { code, reason: reason.into() })))).await;
                    break;
                }
            };
            if !matches!(tokio::time::timeout(WRITE_TIMEOUT, sink.send(msg)).await, Ok(Ok(()))) {
                break;
            }
        }
    });
    let _ = tx.send(Out::Op(op::HELLO, json!({"v": version, "heartbeat_interval": interval})));
    let mut conn = Conn { id: server.next_conn.fetch_add(1, Ordering::SeqCst), server, client_ip, tx, version, peer: None };
    let timeout = Duration::from_millis(interval * 2 + 5_000);
    let started = Instant::now();
    let (mut window, mut count) = (Instant::now(), 0u32);
    let mut leaving = false;
    loop {
        let wait = if conn.peer.is_none() { IDENTIFY_DEADLINE.saturating_sub(started.elapsed()).min(timeout) } else { timeout };
        let msg = match tokio::time::timeout(wait, stream.next()).await {
            Err(_) => {
                let _ = conn.tx.send(Out::Close(close::SESSION_TIMEOUT, "Session timed out"));
                break;
            }
            Ok(None) | Ok(Some(Err(_))) => break,
            Ok(Some(Ok(m))) => m,
        };
        if window.elapsed() >= Duration::from_secs(60) {
            (window, count) = (Instant::now(), 0);
        }
        count += 1;
        if count > MESSAGES_PER_MINUTE {
            let _ = conn.tx.send(Out::Close(close::RATE_LIMITED, "Rate limited"));
            break;
        }
        let v: Value = match msg {
            Message::Text(t) => match serde_json::from_str(&t) {
                Ok(v) => v,
                Err(_) => {
                    let _ = conn.tx.send(Out::Close(close::DECODE_ERROR, "Failed to decode payload"));
                    break;
                }
            },
            // Binary frames carry DAVE key exchange messages.
            Message::Binary(b) => {
                match conn.peer.clone() {
                    Some(p) => conn.server.dave_binary(&p, &b),
                    None => {
                        let _ = conn.tx.send(Out::Close(close::NOT_AUTHENTICATED, "Not authenticated"));
                        break;
                    }
                }
                continue;
            }
            // A normal close means the client left: no resume to wait for.
            Message::Close(f) => {
                leaving = f.is_some_and(|f| f.code == 1000 || f.code == 1001);
                break;
            }
            _ => continue,
        };
        if let Err((code, reason)) = conn.on_payload(v).await {
            let _ = conn.tx.send(Out::Close(code, reason));
            break;
        }
    }
    if let Some(p) = conn.peer.take() {
        // Keep the peer a while so the client can resume; only the connection that
        // still holds it may remove it (a resume moves it to a new connection).
        if p.conn.load(Ordering::SeqCst) == conn.id {
            *p.out.lock().unwrap() = None;
            let server = conn.server.clone();
            let id = conn.id;
            tokio::spawn(async move {
                if !leaving {
                    tokio::time::sleep(RESUME_GRACE).await;
                }
                if p.conn.load(Ordering::SeqCst) == id && server.remove(&p) {
                    for o in server.others(&p) {
                        o.send(op::CLIENT_DISCONNECT, json!({"user_id": p.user_id.to_string()}));
                    }
                    server.dave_leave(&p);
                    server.room_changed(p.channel_id);
                }
            });
        }
    }
    drop(conn);
    let _ = writer.await;
}

/// Whether the user still holds the voice state (or watches the stream) a
/// voice token was issued for.
async fn still_joined(state: &State, g: &crate::api::voice::VoiceGrant) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM voice_states WHERE guild_id = $1 AND user_id = $2 AND channel_id = $3 AND session_id = $4)
             OR EXISTS (SELECT 1 FROM private_voice_states WHERE user_id = $2 AND channel_id = $3 AND session_id = $4)
             OR EXISTS (SELECT 1 FROM lobby_voice_states WHERE lobby_id = $1 AND lobby_id = $3 AND user_id = $2 AND session_id = $4)
             OR EXISTS (SELECT 1 FROM streams WHERE rtc_server_id = $1 AND rtc_channel_id = $3 AND (owner_id = $2 OR $2 = ANY(viewer_ids)))",
    )
    .bind(g.guild_id)
    .bind(g.user_id)
    .bind(g.channel_id)
    .bind(&g.session_id)
    .fetch_one(&state.db)
    .await
    .unwrap_or(false)
}

/// Whether a voice token is for a lobby's call (rather than a DM call).
async fn in_lobby_call(state: &State, g: &crate::api::voice::VoiceGrant) -> bool {
    sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM lobby_voice_states WHERE lobby_id = $1 AND user_id = $2 AND session_id = $3)")
        .bind(g.channel_id)
        .bind(g.user_id)
        .bind(&g.session_id)
        .fetch_one(&state.db)
        .await
        .unwrap_or(false)
}

fn id_of(v: &Value) -> Option<i64> {
    match v {
        Value::String(s) => s.parse().ok(),
        Value::Number(n) => n.as_i64(),
        _ => None,
    }
}

impl Conn {
    fn send(&self, op: u64, d: Value) {
        let _ = self.tx.send(Out::Op(op, d));
    }

    fn peer(&self) -> Result<&Arc<Peer>, CloseErr> {
        self.peer.as_ref().ok_or((close::NOT_AUTHENTICATED, "Not authenticated"))
    }

    async fn on_payload(&mut self, p: Value) -> Result<(), CloseErr> {
        let opcode = p.get("op").and_then(|v| v.as_u64()).ok_or((close::DECODE_ERROR, "Failed to decode payload"))?;
        let d = p.get("d").cloned().unwrap_or(Value::Null);
        match opcode {
            op::HEARTBEAT => {
                // v8 sends {t, seq_ack}; older versions a bare nonce.
                let ack = match &d {
                    Value::Object(o) => json!({"t": o.get("t").cloned().unwrap_or(Value::Null)}),
                    other => other.clone(),
                };
                self.send(op::HEARTBEAT_ACK, ack);
            }
            op::IDENTIFY => self.identify(&d).await?,
            op::RESUME => self.resume(&d)?,
            op::SELECT_PROTOCOL => self.select_protocol(&d)?,
            op::SPEAKING => {
                let p = self.peer()?.clone();
                let speaking = d.get("speaking").and_then(|v| v.as_u64()).unwrap_or(0);
                // A browser speaks with its own SSRC; it stands for the assigned one.
                if let (Some(rtc), Some(own)) = (p.rtc(), d.get("ssrc").and_then(|v| v.as_u64()).filter(|s| *s != 0)) {
                    let mut st = rtc.state.lock().unwrap();
                    if st.ssrc_in.len() < 64 || st.ssrc_in.contains_key(&(own as u32)) {
                        st.ssrc_in.insert(own as u32, p.ssrc);
                    }
                }
                p.speaking.store(speaking, Ordering::SeqCst);
                let out = json!({"user_id": p.user_id.to_string(), "ssrc": p.ssrc, "speaking": speaking});
                for o in self.server.others(&p) {
                    o.send(op::SPEAKING, out.clone());
                }
            }
            op::VIDEO => {
                let p = self.peer()?.clone();
                // A browser that didn't offer streams in Identify still gets the default one.
                let assigned = match p.rtc() {
                    Some(_) if p.assigned.is_empty() => media::assign_streams(p.ssrc, &json!({"video": true})),
                    _ => p.assigned.clone(),
                };
                let d = match p.rtc() {
                    Some(rtc) => webrtc::translate_video(&d, p.ssrc, &assigned, &mut rtc.state.lock().unwrap().ssrc_in),
                    None => d,
                };
                let (v, layers) = media::video_state(p.user_id, p.ssrc, &assigned, &d);
                *p.layers.lock().unwrap() = if layers.is_empty() { assigned } else { layers };
                *p.video.lock().unwrap() = Some(v.clone());
                for o in self.server.others(&p) {
                    o.send(op::VIDEO, v.clone());
                }
                self.server.room_changed(p.channel_id);
            }
            op::MEDIA_SINK_WANTS => {
                let p = self.peer()?.clone();
                *p.wants.lock().unwrap() = media::Wants::parse(&d);
                self.server.room_changed(p.channel_id);
            }
            op::SESSION_UPDATE => {
                let p = self.peer()?.clone();
                if d.get("codecs").is_some() {
                    *p.codecs.lock().unwrap() = media::parse_codecs(d.get("codecs"));
                    self.server.room_changed(p.channel_id);
                }
            }
            op::VOICE_BACKEND_VERSION => {
                let v = env!("CARGO_PKG_VERSION");
                self.send(op::VOICE_BACKEND_VERSION, json!({"voice": v, "rtc_worker": v}));
            }
            dave::op::READY_FOR_TRANSITION | dave::op::INVALID_COMMIT_WELCOME => {
                let p = self.peer()?.clone();
                self.server.dave_json(&p, opcode, &d);
            }
            // Client-side notices Discord's server simply accepts.
            10 | 17 | 18 | 19 | 20 | 21 | 22 | 24 | 25 | 26 | 27 | 28 | 29 | 30 | op::NO_ROUTE => {}
            _ => return Err((close::UNKNOWN_OPCODE, "Unknown opcode")),
        }
        Ok(())
    }

    async fn identify(&mut self, d: &Value) -> Result<(), CloseErr> {
        if self.peer.is_some() {
            return Err((close::ALREADY_AUTHENTICATED, "Already authenticated"));
        }
        let token = d.get("token").and_then(|v| v.as_str()).unwrap_or_default();
        let grant = crate::api::voice::verify_token(&self.server.state.cfg.security.token_secret, token).ok_or((close::AUTHENTICATION_FAILED, "Authentication failed"))?;
        let server_id = d.get("server_id").and_then(id_of);
        let user_id = d.get("user_id").and_then(id_of);
        let session_id = d.get("session_id").and_then(|v| v.as_str());
        if server_id != Some(grant.guild_id) || user_id != Some(grant.user_id) || session_id != Some(grant.session_id.as_str()) {
            return Err((close::AUTHENTICATION_FAILED, "Authentication failed"));
        }
        let this = &self.server.state.cfg.voice.this_endpoint;
        if !this.is_empty() && crate::api::voice::endpoint_for(&self.server.state, grant.channel_id) != *this {
            return Err((close::SERVER_NOT_FOUND, "Voice server not found"));
        }
        // A token outlives the voice state it was issued for: someone kicked or
        // moved out of the channel must not get back in with it.
        if !still_joined(&self.server.state, &grant).await {
            return Err((close::AUTHENTICATION_FAILED, "Authentication failed"));
        }
        let lobby = grant.guild_id == grant.channel_id && in_lobby_call(&self.server.state, &grant).await;
        let ssrc = self.server.next_ssrc.fetch_add(media::SSRC_BLOCK, Ordering::SeqCst);
        let assigned = media::assign_streams(ssrc, d);
        let peer = Arc::new(Peer {
            user_id: grant.user_id,
            guild_id: grant.guild_id,
            channel_id: grant.channel_id,
            session_id: grant.session_id,
            client_ip: self.client_ip,
            ssrc,
            version: self.version,
            key: Mutex::new(None),
            addr: Mutex::new(None),
            out_nonce: AtomicU32::new(0),
            speaking: AtomicU64::new(0),
            video: Mutex::new(None),
            layers: Mutex::new(assigned.clone()),
            assigned: assigned.clone(),
            wants: Mutex::new(Default::default()),
            picked: Mutex::new(HashMap::new()),
            sent_wants: Mutex::new(None),
            codecs: Mutex::new(vec![]),
            video_codec: Mutex::new(String::new()),
            out: Mutex::new(Some(self.tx.clone())),
            conn: AtomicU64::new(self.id),
            dave: d.get("max_dave_protocol_version").and_then(|v| v.as_u64()).unwrap_or(0) >= dave::VERSION as u64,
            rx: Mutex::new(Default::default()),
            rtc: Mutex::new(None),
            lobby,
        });
        if let Some(old) = self.server.add(peer.clone()) {
            // The same user connecting again replaces the old connection.
            old.conn.store(0, Ordering::SeqCst);
            if let Some(tx) = old.out.lock().unwrap().take() {
                let _ = tx.send(Out::Close(close::SESSION_INVALID, "Session no longer valid"));
            }
            for s in old.ssrc..old.ssrc + media::SSRC_BLOCK {
                self.server.by_ssrc.remove_if(&s, |_, v| Arc::ptr_eq(v, &old));
            }
            self.server.forget_rtc(&old);
            self.server.dave_leave(&old);
        }
        let modes: Vec<&str> = Mode::ALL.iter().map(|m| m.name()).collect();
        let streams = media::ready_streams(&assigned);
        self.send(
            op::READY,
            json!({
                "ssrc": ssrc,
                "ip": self.server.public_ip,
                "port": self.server.public_port,
                "modes": modes,
                "experiments": [],
                "streams": streams,
                "heartbeat_interval": self.server.state.cfg.voice.heartbeat_interval_ms,
            }),
        );
        self.peer = Some(peer);
        Ok(())
    }

    fn select_protocol(&mut self, d: &Value) -> Result<(), CloseErr> {
        let p = self.peer()?.clone();
        let protocol = d.get("protocol").and_then(|v| v.as_str()).unwrap_or("udp");
        let mut transport = json!({});
        match protocol {
            "udp" => {
                let mode_name = d.pointer("/data/mode").or_else(|| d.get("mode")).and_then(|v| v.as_str()).unwrap_or_default();
                let mode = Mode::from_name(mode_name).ok_or((close::UNKNOWN_ENCRYPTION_MODE, "Unknown encryption mode"))?;
                // Until the client's first packet arrives, believe the address it
                // reports, but only when it is the client's own: otherwise anyone
                // could point a room's media at someone else.
                if let (Some(ip), Some(port)) = (d.pointer("/data/address").and_then(|v| v.as_str()), d.pointer("/data/port").and_then(|v| v.as_u64())) {
                    if let Ok(a) = format!("{ip}:{port}").parse::<SocketAddr>() {
                        if p.client_ip.is_none_or(|c| c == a.ip().to_canonical()) {
                            p.addr.lock().unwrap().get_or_insert(a);
                        }
                    }
                }
                let key: [u8; 32] = rand::random();
                self.server.forget_rtc(&p);
                *p.rtc.lock().unwrap() = None;
                *p.key.lock().unwrap() = Some((key, mode));
                transport = json!({"mode": mode.name(), "secret_key": key.to_vec()});
            }
            "webrtc" => {
                let sdp = d.get("data").and_then(|v| v.as_str()).or_else(|| d.get("sdp").and_then(|v| v.as_str())).unwrap_or_default();
                let offer = webrtc::Offer::parse(sdp).ok_or((close::DECODE_ERROR, "Invalid SDP"))?;
                let rtc = Arc::new(webrtc::Rtc::new(&self.server.cert, offer));
                transport["sdp"] = webrtc::answer_sdp(&self.server.public_ip, self.server.public_port, &rtc.ufrag, &rtc.pwd, &self.server.cert.fingerprint).into();
                self.server.forget_rtc(&p);
                *p.key.lock().unwrap() = None;
                self.server.rtc_by_ufrag.insert(rtc.ufrag.clone(), p.clone());
                *p.rtc.lock().unwrap() = Some(rtc);
            }
            _ => return Err((close::UNKNOWN_PROTOCOL, "Unknown protocol")),
        }
        *p.codecs.lock().unwrap() = media::parse_codecs(d.get("codecs"));
        let dave_version = self.server.dave_join(&p);
        let others = self.server.others(&p);
        let video_codec = {
            let theirs: Vec<Vec<media::Codec>> = others.iter().filter(|o| o.connected()).map(|o| o.codecs.lock().unwrap().clone()).collect();
            let refs: Vec<&[media::Codec]> = theirs.iter().map(|c| c.as_slice()).collect();
            media::send_codec(&p.codecs.lock().unwrap(), &refs)
        };
        *p.video_codec.lock().unwrap() = video_codec.clone();
        let mut desc = transport;
        desc["audio_codec"] = "opus".into();
        desc["video_codec"] = video_codec.into();
        desc["media_session_id"] = format!("{:032x}", rand::random::<u128>()).into();
        desc["dave_protocol_version"] = dave_version.into();
        self.send(op::SESSION_DESCRIPTION, desc);
        if dave_version != 0 {
            self.server.dave_external_sender(&p);
        }
        // Introduce everyone already here, and announce the newcomer to them.
        if !others.is_empty() {
            let ids: Vec<String> = others.iter().map(|o| o.user_id.to_string()).collect();
            self.send(op::CLIENTS_CONNECT, json!({"user_ids": ids}));
        }
        for o in &others {
            self.send(op::SPEAKING, json!({"user_id": o.user_id.to_string(), "ssrc": o.ssrc, "speaking": o.speaking.load(Ordering::SeqCst)}));
            self.send(op::CLIENT_FLAGS, json!({"user_id": o.user_id.to_string(), "flags": null}));
            self.send(op::CLIENT_PLATFORM, json!({"user_id": o.user_id.to_string(), "platform": null}));
            if let Some(v) = o.video.lock().unwrap().clone() {
                self.send(op::VIDEO, v);
            }
            o.send(op::CLIENTS_CONNECT, json!({"user_ids": [p.user_id.to_string()]}));
            o.send(op::CLIENT_FLAGS, json!({"user_id": p.user_id.to_string(), "flags": null}));
            o.send(op::CLIENT_PLATFORM, json!({"user_id": p.user_id.to_string(), "platform": null}));
        }
        self.server.room_changed(p.channel_id);
        Ok(())
    }

    fn resume(&mut self, d: &Value) -> Result<(), CloseErr> {
        if self.peer.is_some() {
            return Err((close::ALREADY_AUTHENTICATED, "Already authenticated"));
        }
        let token = d.get("token").and_then(|v| v.as_str()).unwrap_or_default();
        let grant = crate::api::voice::verify_token(&self.server.state.cfg.security.token_secret, token).ok_or((close::AUTHENTICATION_FAILED, "Authentication failed"))?;
        let sid = d.get("session_id").and_then(|v| v.as_str()).unwrap_or_default();
        let p = self.server.find_session(sid).filter(|p| p.session_id == grant.session_id && p.user_id == grant.user_id).ok_or((close::SESSION_INVALID, "Session no longer valid"))?;
        if let Some(old) = p.out.lock().unwrap().replace(self.tx.clone()) {
            let _ = old.send(Out::Close(close::SESSION_INVALID, "Session resumed elsewhere"));
        }
        p.conn.store(self.id, Ordering::SeqCst);
        self.send(op::RESUMED, Value::Null);
        self.peer = Some(p);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_binds_only_from_the_clients_address() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(public_ip(Some(ip("127.0.0.1"))), None);
        assert_eq!(public_ip(Some(ip("10.1.2.3"))), None);
        assert_eq!(public_ip(Some(ip("fd00::1"))), None);
        assert_eq!(public_ip(Some(ip("::ffff:8.8.8.8"))), Some(ip("8.8.8.8")));
        let c = public_ip(Some(ip("8.8.8.8")));
        assert!(ip_matches(c, ip("8.8.8.8")));
        assert!(ip_matches(c, ip("::ffff:8.8.8.8")));
        assert!(!ip_matches(c, ip("1.1.1.1")));
        // Another address family can't be compared.
        assert!(ip_matches(c, ip("2001:db8::1")));
        assert!(ip_matches(None, ip("1.1.1.1")));
    }
}
