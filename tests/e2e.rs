//! End-to-end tests: real HTTP and WebSocket against an in-process server and Postgres.
//!
//! Needs a database: DCB_TEST_DATABASE_URL (default postgres://dcb@127.0.0.1/dcb_test).
//! Tests are skipped, not failed, when it can't be reached.

use std::sync::Arc;

use base64::Engine;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use reqwest::{Client, StatusCode};
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::Message;

struct Server {
    api: String,
    gw: String,
    cdn: String,
    voice: String,
    http: Client,
    state: Arc<dcb::state::AppState>,
}

async fn server() -> Option<Server> {
    server_with(|_| {}).await
}

async fn server_with(tweak: impl FnOnce(&mut dcb::config::Config)) -> Option<Server> {
    // DCB_TEST_LOG=error shows server-side errors next to a failing test.
    if let Ok(f) = std::env::var("DCB_TEST_LOG") {
        let _ = tracing_subscriber::fmt().with_env_filter(f).with_test_writer().try_init();
    }
    let url = std::env::var("DCB_TEST_DATABASE_URL").unwrap_or_else(|_| "postgres://dcb@127.0.0.1/dcb_test".into());
    let db = match sqlx::postgres::PgPoolOptions::new().max_connections(10).acquire_timeout(Duration::from_secs(3)).connect(&url).await {
        Ok(db) => db,
        Err(e) => {
            eprintln!("skipping: no test database ({e})");
            return None;
        }
    };
    sqlx::migrate!("./migrations").run(&db).await.expect("migrations");

    let api_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cdn_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let voice_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let voice = voice_l.local_addr().unwrap().to_string();
    let cdn = format!("http://{}", cdn_l.local_addr().unwrap());
    let api = format!("http://{}", api_l.local_addr().unwrap());
    let gw = format!("ws://{}", gw_l.local_addr().unwrap());

    let mut cfg = dcb::config::Config::default();
    cfg.security.token_secret = "test-secret-that-is-long-enough-to-pass".into();
    cfg.api.public_url = api.clone();
    cfg.gateway.public_url = gw.clone();
    cfg.gateway.heartbeat_interval_ms = 5000;
    cfg.rate_limits.enabled = false;
    cfg.embeds.allow_private_networks = true;
    cfg.features.guild_features = vec!["VANITY_URL".into()];
    cfg.cdn.public_url = cdn.clone();
    cfg.cdn.local_path = std::env::temp_dir().join(format!("dcb-e2e-{}", rand_suffix())).to_string_lossy().into_owned();
    // Each in-process server is a separate "node", so give each its own snowflake worker id,
    // exactly as a multi-node deployment must.
    static WORKER: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
    let n = WORKER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    cfg.snowflake.worker_id = n % 32;
    cfg.snowflake.process_id = ((std::process::id() as u8) ^ (n / 32)) % 32;
    cfg.voice.endpoints = vec![voice.clone()];
    cfg.voice.udp_bind = "127.0.0.1:0".into();
    // Tests read the logged verification mail, so accounts still verify by link.
    cfg.mail.verify_without_smtp = true;
    tweak(&mut cfg);
    let state = Arc::new(dcb::state::AppState::new(cfg, db).unwrap());

    let api_app = dcb::api::router(state.clone());
    tokio::spawn(async move { axum::serve(api_l, api_app.into_make_service_with_connect_info::<std::net::SocketAddr>()).await.unwrap() });
    let gw_app = dcb::gateway::router(state.clone());
    tokio::spawn(async move { axum::serve(gw_l, gw_app.into_make_service_with_connect_info::<std::net::SocketAddr>()).await.unwrap() });
    let cdn_app = dcb::cdn::router(state.clone());
    tokio::spawn(async move { axum::serve(cdn_l, cdn_app).await.unwrap() });
    let (voice_app, _) = dcb::voice::start(state.clone()).await.unwrap();
    tokio::spawn(async move { axum::serve(voice_l, voice_app).await.unwrap() });
    Some(Server { api, gw, cdn, voice, http: Client::new(), state })
}

fn unique(prefix: &str) -> String {
    format!("{prefix}{}", rand_suffix())
}

fn rand_suffix() -> String {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_micros() % 1_000_000_000;
    format!("{t}{}", N.fetch_add(1, Ordering::SeqCst))
}

impl Server {
    async fn req(&self, method: reqwest::Method, path: &str, token: Option<&str>, body: Option<Value>) -> (StatusCode, Value) {
        let mut r = self.http.request(method, format!("{}/api/v9{}", self.api, path));
        if let Some(t) = token {
            r = r.header("authorization", t);
        }
        if let Some(b) = body {
            r = r.json(&b);
        }
        let res = r.send().await.unwrap();
        let status = res.status();
        let text = res.text().await.unwrap();
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }
    async fn get(&self, path: &str, t: &str) -> (StatusCode, Value) {
        self.req(reqwest::Method::GET, path, Some(t), None).await
    }
    async fn post(&self, path: &str, t: &str, b: Value) -> (StatusCode, Value) {
        self.req(reqwest::Method::POST, path, Some(t), Some(b)).await
    }

    /// Registers a user and returns (token, user id).
    async fn user(&self, name: &str) -> (String, String) {
        let username = unique(name);
        let (s, v) = self
            .req(
                reqwest::Method::POST,
                "/auth/register",
                None,
                Some(json!({"username": username, "password": "correct horse battery", "email": format!("{username}@example.com"), "date_of_birth": "1999-01-01", "consent": true})),
            )
            .await;
        assert_eq!(s, 200, "register: {v}");
        let token = v["token"].as_str().unwrap().to_string();
        let (_, me) = self.get("/users/@me", &token).await;
        (token, me["id"].as_str().unwrap().to_string())
    }

    /// Makes an application for `owner` and returns (its bot's "Bot ..." token, app id).
    async fn app_bot(&self, owner: &str, name: &str) -> (String, String) {
        let (_, app) = self.post("/applications", owner, json!({"name": name})).await;
        let app_id = app["id"].as_str().unwrap().to_string();
        let (_, t) = self.post(&format!("/applications/{app_id}/bot/reset"), owner, json!({})).await;
        (format!("Bot {}", t["token"].as_str().unwrap()), app_id)
    }

    /// Creates a guild and returns (guild id, general channel id).
    async fn guild(&self, token: &str) -> (String, String) {
        let (s, g) = self.post("/guilds", token, json!({"name": "Test Guild"})).await;
        assert_eq!(s, 200, "{g}");
        (g["id"].as_str().unwrap().into(), g["system_channel_id"].as_str().unwrap().into())
    }

    async fn join(&self, owner: &str, channel: &str, joiner: &str) {
        let (s, inv) = self.post(&format!("/channels/{channel}/invites"), owner, json!({})).await;
        assert_eq!(s, 200, "{inv}");
        let (s, v) = self.post(&format!("/invites/{}", inv["code"].as_str().unwrap()), joiner, json!({})).await;
        assert_eq!(s, 200, "{v}");
        assert_eq!(v["new_member"], true);
    }
}

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

struct Gw {
    ws: Ws,
    zlib: Option<flate2::Decompress>,
    zstd: Option<zstd::stream::raw::Decoder<'static>>,
    etf: bool,
    seq: u64,
}

impl Gw {
    async fn connect(server: &Server, query: &str) -> Gw {
        let (ws, _) = tokio_tungstenite::connect_async(format!("{}/?{query}", server.gw)).await.unwrap();
        let zlib = query.contains("zlib-stream").then(|| flate2::Decompress::new(true));
        let zstd = query.contains("zstd-stream").then(|| zstd::stream::raw::Decoder::new().unwrap());
        let mut g = Gw { ws, zlib, zstd, etf: query.contains("etf"), seq: 0 };
        let hello = g.recv().await;
        assert_eq!(hello["op"], 10);
        assert!(hello["d"]["heartbeat_interval"].as_u64().unwrap() > 0);
        g
    }

    async fn send(&mut self, v: Value) {
        let msg = if self.etf { Message::Binary(dcb::gateway::etf::encode(&v).into()) } else { Message::Text(v.to_string().into()) };
        self.ws.send(msg).await.unwrap();
    }

    async fn recv(&mut self) -> Value {
        loop {
            let m = tokio::time::timeout(Duration::from_secs(10), self.ws.next()).await.expect("gateway timed out").expect("closed").unwrap();
            let bytes = match m {
                Message::Text(t) => t.as_bytes().to_vec(),
                Message::Binary(b) => b.to_vec(),
                Message::Close(f) => panic!("gateway closed: {f:?}"),
                _ => continue,
            };
            let plain = match &mut self.zlib {
                Some(z) => {
                    let mut out = Vec::new();
                    let mut buf = vec![0u8; 64 * 1024];
                    let mut pos = 0usize;
                    loop {
                        let (i0, o0) = (z.total_in(), z.total_out());
                        z.decompress(&bytes[pos..], &mut buf, flate2::FlushDecompress::Sync).unwrap();
                        let (read, wrote) = ((z.total_in() - i0) as usize, (z.total_out() - o0) as usize);
                        pos += read;
                        out.extend_from_slice(&buf[..wrote]);
                        if pos >= bytes.len() && wrote < buf.len() {
                            break;
                        }
                    }
                    out
                }
                None => match &mut self.zstd {
                    Some(d) => {
                        use zstd::stream::raw::{InBuffer, Operation, OutBuffer};
                        let mut out = Vec::new();
                        let mut buf = vec![0u8; 64 * 1024];
                        let mut input = InBuffer::around(&bytes);
                        loop {
                            let mut o = OutBuffer::around(&mut buf[..]);
                            d.run(&mut input, &mut o).unwrap();
                            let wrote = o.pos();
                            out.extend_from_slice(&buf[..wrote]);
                            if input.pos() >= bytes.len() && wrote < buf.len() {
                                break;
                            }
                        }
                        out
                    }
                    None => bytes,
                },
            };
            let v: Value = if self.etf { dcb::gateway::etf::decode(&plain).unwrap() } else { serde_json::from_slice(&plain).unwrap() };
            if let Some(s) = v["s"].as_u64() {
                self.seq = s;
            }
            return v;
        }
    }

    /// Reads until the server closes the connection and returns the close code.
    async fn close_code(&mut self) -> u16 {
        loop {
            match tokio::time::timeout(Duration::from_secs(10), self.ws.next()).await.expect("gateway timed out") {
                Some(Ok(Message::Close(Some(f)))) => return u16::from(f.code),
                Some(Ok(_)) => continue,
                other => panic!("expected a close frame, got {other:?}"),
            }
        }
    }

    /// Waits for a dispatch with this name, skipping others.
    async fn wait(&mut self, t: &str) -> Value {
        loop {
            let v = self.recv().await;
            if v["t"] == t {
                return v["d"].clone();
            }
        }
    }

    /// Returns the next dispatch matching `pred` or None if none arrives in `ms`.
    async fn none_within(&mut self, ms: u64, t: &str) -> bool {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(ms);
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return true;
            }
            match tokio::time::timeout(left, self.recv()).await {
                Err(_) => return true,
                Ok(v) if v["t"] == t => return false,
                Ok(_) => {}
            }
        }
    }

    async fn identify(&mut self, token: &str, caps: u64) -> Value {
        self.send(json!({"op": 2, "d": {"token": token, "capabilities": caps, "properties": {"os": "Linux", "browser": "Chrome"}, "presence": {"status": "online", "activities": []}}})).await;
        self.wait("READY").await
    }
}

const MODERN_CAPS: u64 = 1734653;

#[tokio::test]
async fn instance_discovery_from_the_address_alone() {
    let Some(s) = server().await else { return };
    let get = |url: String| {
        let http = s.http.clone();
        async move {
            let res = http.get(&url).send().await.unwrap();
            let status = res.status();
            (status, res.json::<Value>().await.unwrap_or(Value::Null))
        }
    };

    // The client's discovery, step by step: the well-known document names the API root,
    // and the API root's domains policy names the CDN and the gateway.
    let (st, wk) = get(format!("{}/.well-known/spacebar", s.api)).await;
    assert_eq!(st, 200, "{wk}");
    let api_root = wk["api"].as_str().unwrap().to_string();
    assert_eq!(api_root, format!("{}/api", s.api));
    let (st, d) = get(format!("{api_root}/policies/instance/domains")).await;
    assert_eq!(st, 200, "{d}");
    assert_eq!(d["cdn"], s.cdn.as_str());
    assert_eq!(d["gateway"], s.gw.as_str());
    assert_eq!(d["apiEndpoint"], api_root.as_str());
    assert_eq!(d["defaultApiVersion"], "9");

    // Versioned prefixes answer the same, and need no token.
    for v in ["v9", "v10"] {
        let (st, dv) = get(format!("{}/api/{v}/policies/instance/domains", s.api)).await;
        assert_eq!((st, &dv), (StatusCode::OK, &d));
    }

    // The older instance document is unchanged.
    let (st, i) = get(format!("{}/api/v9/instance", s.api)).await;
    assert_eq!(st, 200);
    assert_eq!(i["api_endpoint"], api_root.as_str());
    assert_eq!(i["cdn"], s.cdn.as_str());
    assert_eq!(i["gateway"], s.gw.as_str());
}

#[tokio::test]
async fn auth_errors_look_like_discord() {
    let Some(s) = server().await else { return };
    let (t, _) = s.user("errs").await;
    let (st, v) = s.req(reqwest::Method::POST, "/auth/login", None, Some(json!({"login": "nobody@example.com", "password": "nope"}))).await;
    assert_eq!(st, 400);
    assert_eq!(v["code"], 50035);
    assert_eq!(v["errors"]["login"]["_errors"][0]["code"], "INVALID_LOGIN");
    let (st, v) = s.req(reqwest::Method::GET, "/users/@me", Some("garbage"), None).await;
    assert_eq!(st, 401);
    assert_eq!(v["code"], 0);
    let (_, ch) = s.guild(&t).await;
    let (st, v) = s.post(&format!("/channels/{ch}/messages"), &t, json!({"content": "   "})).await;
    assert_eq!((st, v["code"].clone()), (StatusCode::BAD_REQUEST, json!(50006)));
    let (st, v) = s.post(&format!("/channels/{ch}/messages"), &t, json!({"content": "x".repeat(2001)})).await;
    assert_eq!(st, 400);
    assert_eq!(v["errors"]["content"]["_errors"][0]["code"], "BASE_TYPE_MAX_LENGTH");
    let (st, app) = s.get("/oauth2/applications/@me", &t).await;
    assert_eq!(st, 200);
    assert_eq!(app["bot"]["id"], app["id"]);
    let (st, v) = s.req(reqwest::Method::GET, "/channels/notanid", Some(&t), None).await;
    assert_eq!(st, 400, "{v}");
}

#[tokio::test]
async fn ready_and_message_fanout() {
    let Some(s) = server().await else { return };
    let (a, a_id) = s.user("alice").await;
    let (b, b_id) = s.user("bob").await;
    let (gid, ch) = s.guild(&a).await;
    s.join(&a, &ch, &b).await;

    // Modern client: compressed, deduped, client state v2.
    let mut ga = Gw::connect(&s, "v=9&encoding=json&compress=zlib-stream").await;
    let ready = ga.identify(&a, MODERN_CAPS).await;
    assert_eq!(ready["user"]["id"], a_id);
    let g = ready["guilds"].as_array().unwrap().iter().find(|g| g["id"] == gid).expect("guild in READY").clone();
    assert_eq!(g["properties"]["name"], "Test Guild");
    assert!(g.get("members").is_none());
    assert!(ready["merged_members"].is_array());
    assert!(ready["user_settings_proto"].is_string());
    assert!(ready["read_state"]["entries"].is_array());
    let supp = ga.wait("READY_SUPPLEMENTAL").await;
    assert!(supp["merged_presences"]["guilds"].is_array());

    // Older client: plain JSON, no capabilities.
    let mut gb = Gw::connect(&s, "v=9").await;
    let ready_b = gb.identify(&b, 0).await;
    let g = ready_b["guilds"].as_array().unwrap().iter().find(|g| g["id"] == gid).unwrap().clone();
    assert_eq!(g["name"], "Test Guild");
    assert_eq!(g["members"][0]["user"]["id"], b_id);
    assert!(ready_b["user_settings"].is_object());

    // A message from Alice reaches Bob with guild_id and member.
    let (st, sent) = s.post(&format!("/channels/{ch}/messages"), &a, json!({"content": format!("hi <@{b_id}>"), "nonce": "42"})).await;
    assert_eq!(st, 200, "{sent}");
    assert_eq!(sent["mentions"][0]["id"], b_id);
    let ev = gb.wait("MESSAGE_CREATE").await;
    assert_eq!(ev["id"], sent["id"]);
    assert_eq!(ev["guild_id"], gid);
    assert_eq!(ev["nonce"], "42");
    assert!(ev["member"]["roles"].is_array());
    let ev = ga.wait("MESSAGE_CREATE").await;
    assert_eq!(ev["id"], sent["id"]);

    // Edit and delete are fanned out too.
    let (st, _) = s.req(reqwest::Method::PATCH, &format!("/channels/{ch}/messages/{}", sent["id"].as_str().unwrap()), Some(&a), Some(json!({"content": "edited"}))).await;
    assert_eq!(st, 200);
    assert_eq!(gb.wait("MESSAGE_UPDATE").await["content"], "edited");
    let (st, _) = s.req(reqwest::Method::DELETE, &format!("/channels/{ch}/messages/{}", sent["id"].as_str().unwrap()), Some(&b), None).await;
    assert_eq!(st, 403, "bob cannot delete alice's message");
    let (st, _) = s.req(reqwest::Method::DELETE, &format!("/channels/{ch}/messages/{}", sent["id"].as_str().unwrap()), Some(&a), None).await;
    assert_eq!(st, 204);
    assert_eq!(gb.wait("MESSAGE_DELETE").await["id"], sent["id"]);

    // Lazy member list for the channel.
    gb.send(json!({"op": 37, "d": {"subscriptions": {gid.clone(): {"typing": true, "channels": {ch.clone(): [[0, 99]]}}}}})).await;
    let list = gb.wait("GUILD_MEMBER_LIST_UPDATE").await;
    assert_eq!(list["id"], "everyone");
    assert_eq!(list["member_count"], 2);
    assert_eq!(list["ops"][0]["op"], "SYNC");

    // Member requests.
    gb.send(json!({"op": 8, "d": {"guild_id": [gid.clone()], "user_ids": [a_id.clone()], "presences": true, "nonce": "n1"}})).await;
    let chunk = gb.wait("GUILD_MEMBERS_CHUNK").await;
    assert_eq!(chunk["nonce"], "n1");
    assert_eq!(chunk["members"][0]["user"]["id"], a_id);
    assert_eq!(chunk["presences"][0]["status"], "online");
}

/// Rebuilds READY and READY_SUPPLEMENTAL the way Discord's web and mobile clients do
/// (ReadyPayloadUtils): every user_id and recipient id must resolve against READY's
/// `users`, or the client throws "Missing user[...] in compressed ready payload" and
/// resets the socket. Returns the problems found.
fn hydrate_like_discord_client(ready: &Value, supp: Option<&Value>) -> Vec<String> {
    let mut problems = vec![];
    let users: std::collections::HashMap<String, &Value> =
        ready["users"].as_array().map(|a| a.iter().map(|u| (u["id"].as_str().unwrap_or("").to_string(), u)).collect()).unwrap_or_default();
    let look = |problems: &mut Vec<String>, where_: &str, list: &Value| {
        for item in list.as_array().into_iter().flatten() {
            if let Some(id) = item.get("user_id").and_then(|v| v.as_str()) {
                if !users.contains_key(id) {
                    problems.push(format!("{where_}: missing user[{id}]"));
                }
            }
            // PresenceStore picks a user's newest presence by this at READY_SUPPLEMENTAL
            // and throws "reading 'status'" when none has it.
            if item.get("status").is_some() && !item["processed_at_timestamp"].is_number() {
                problems.push(format!("{where_}: presence without processed_at_timestamp"));
            }
        }
    };
    look(&mut problems, "relationships", &ready["relationships"]);
    for ch in ready["private_channels"].as_array().into_iter().flatten() {
        for id in ch["recipient_ids"].as_array().into_iter().flatten() {
            if !users.contains_key(id.as_str().unwrap_or("")) {
                problems.push(format!("private_channels {}: missing user {id}", ch["id"]));
            }
        }
    }
    let guilds = ready["guilds"].as_array().cloned().unwrap_or_default();
    for (i, g) in guilds.iter().enumerate() {
        if g["unavailable"] == true {
            continue;
        }
        if g["channels"].as_array().is_none() {
            problems.push(format!("guild {}: no channels array", g["id"]));
        }
        look(&mut problems, &format!("READY merged_members[{i}]"), &ready["merged_members"][i]);
        look(&mut problems, &format!("READY merged_presences.guilds[{i}]"), &ready["merged_presences"]["guilds"][i]);
    }
    look(&mut problems, "READY merged_presences.friends", &ready["merged_presences"]["friends"]);
    if !ready["notification_settings"]["flags"].is_number() {
        problems.push("notification_settings.flags".into());
    }
    if let Some(supp) = supp {
        // The supplemental payload is resolved against READY's users too.
        look(&mut problems, "SUPPLEMENTAL merged_presences.friends", &supp["merged_presences"]["friends"]);
        for (i, g) in supp["guilds"].as_array().into_iter().flatten().enumerate() {
            look(&mut problems, &format!("SUPPLEMENTAL merged_members[{i}]"), &supp["merged_members"][i]);
            look(&mut problems, &format!("SUPPLEMENTAL merged_presences.guilds[{i}]"), &supp["merged_presences"]["guilds"][i]);
            if g["voice_states"].as_array().is_none() {
                problems.push(format!("SUPPLEMENTAL guild {}: no voice_states array", g["id"]));
            }
            if guilds.get(i).map(|r| &r["id"]) != Some(&g["id"]) {
                problems.push(format!("SUPPLEMENTAL guild {i} is not READY guild {i}"));
            }
        }
    }
    problems
}

#[tokio::test]
async fn deduplicated_ready_resolves_every_user() {
    let Some(s) = server().await else { return };
    let (a, a_id) = s.user("dd_alice").await;
    let (b, b_id) = s.user("dd_bob").await;
    let (c, c_id) = s.user("dd_carol").await;
    let (d, _) = s.user("dd_dave").await;
    let (gid, ch) = s.guild(&a).await;
    s.join(&a, &ch, &b).await;
    s.join(&a, &ch, &c).await;
    // A guild Alice joined but doesn't own.
    let (_, bch) = s.guild(&b).await;
    s.join(&b, &bch, &a).await;

    // Carol is a friend, Dave's request is pending.
    let (_, me_a) = s.get("/users/@me", &a).await;
    let (st, _) = s.post("/users/@me/relationships", &c, json!({"username": me_a["username"], "discriminator": null})).await;
    assert_eq!(st, 204);
    let (st, _) = s.req(reqwest::Method::PUT, &format!("/users/@me/relationships/{c_id}"), Some(&a), Some(json!({}))).await;
    assert_eq!(st, 204);
    let (st, _) = s.post("/users/@me/relationships", &d, json!({"username": me_a["username"], "discriminator": null})).await;
    assert_eq!(st, 204);

    // A DM and a group DM.
    let (st, dm) = s.post("/users/@me/channels", &a, json!({"recipient_id": b_id})).await;
    assert_eq!(st, 200, "{dm}");
    let (st, group) = s.post("/users/@me/channels", &a, json!({"recipients": [b_id, c_id]})).await;
    assert_eq!(st, 200, "{group}");

    // Bob and Carol are online, so their presences are in the payload.
    let mut gb = Gw::connect(&s, "v=9&encoding=json").await;
    gb.identify(&b, MODERN_CAPS).await;
    let mut gc = Gw::connect(&s, "v=9&encoding=json").await;
    gc.identify(&c, MODERN_CAPS).await;

    // The web client's capabilities (prioritized: READY then READY_SUPPLEMENTAL),
    // then deduped without prioritizing (everything in READY).
    for caps in [MODERN_CAPS, MODERN_CAPS & !(1 << 5)] {
        let mut ga = Gw::connect(&s, "v=9&encoding=json&compress=zlib-stream").await;
        let ready = ga.identify(&a, caps).await;
        let supp = if caps & (1 << 5) != 0 { Some(ga.wait("READY_SUPPLEMENTAL").await) } else { None };
        let problems = hydrate_like_discord_client(&ready, supp.as_ref());
        assert!(problems.is_empty(), "caps {caps}: {problems:?}");

        // Alice's own user is in users, as her full private user.
        let users = ready["users"].as_array().unwrap();
        let me = users.iter().find(|u| u["id"] == a_id).expect("own user in users");
        assert_eq!(me, &ready["user"]);
        // Her own member is in each guild's merged_members, by id only.
        assert_eq!(ready["merged_members"].as_array().unwrap().len(), ready["guilds"].as_array().unwrap().len());
        let i = ready["guilds"].as_array().unwrap().iter().position(|g| g["id"] == gid).unwrap();
        let mine = &ready["merged_members"][i][0];
        assert_eq!(mine["user_id"], a_id);
        assert!(mine.get("user").is_none());
        // DMs carry recipient ids, not users.
        let pcs = ready["private_channels"].as_array().unwrap();
        let g = pcs.iter().find(|p| p["id"] == group["id"]).expect("group DM in READY");
        assert_eq!(g["recipient_ids"].as_array().unwrap().len(), 2);
        assert!(g.get("recipients").is_none());
        assert!(pcs.iter().any(|p| p["id"] == dm["id"]));
        // Friend and pending request by id.
        let rels = ready["relationships"].as_array().unwrap();
        assert_eq!(rels.len(), 2, "{rels:?}");
        assert!(rels.iter().all(|r| r["user_id"].is_string() && r.get("user").is_none()));
        // Bob's online presence comes through for the shared guild.
        let pres = supp.as_ref().map(|s| &s["merged_presences"]).unwrap_or(&ready["merged_presences"]);
        assert!(pres["guilds"][i].as_array().unwrap().iter().any(|p| p["user"]["id"] == b_id || p["user_id"] == b_id), "{pres}");
        assert!(pres["friends"].as_array().unwrap().iter().any(|p| p["user"]["id"] == c_id || p["user_id"] == c_id), "{pres}");
    }
}

#[tokio::test]
async fn hidden_channels_stay_hidden() {
    let Some(s) = server().await else { return };
    let (a, _) = s.user("owner").await;
    let (b, _) = s.user("member").await;
    let (gid, general) = s.guild(&a).await;
    s.join(&a, &general, &b).await;
    let (st, secret) = s
        .post(
            &format!("/guilds/{gid}/channels"),
            &a,
            json!({"name": "Staff Only", "type": 0, "permission_overwrites": [{"id": gid, "type": 0, "allow": "0", "deny": "1024"}]}),
        )
        .await;
    assert_eq!(st, 200, "{secret}");
    assert_eq!(secret["name"], "staff-only");
    let sid = secret["id"].as_str().unwrap();

    let mut gb = Gw::connect(&s, "v=9&encoding=etf").await;
    gb.identify(&b, MODERN_CAPS).await;

    let (st, v) = s.get(&format!("/channels/{sid}/messages"), &b).await;
    assert_eq!((st, v["code"].clone()), (StatusCode::FORBIDDEN, json!(50001)));
    let (st, _) = s.post(&format!("/channels/{sid}/messages"), &b, json!({"content": "let me in"})).await;
    assert_eq!(st, 403);
    let (st, _) = s.post(&format!("/channels/{sid}/messages"), &a, json!({"content": "secret plans"})).await;
    assert_eq!(st, 200);
    assert!(gb.none_within(800, "MESSAGE_CREATE").await, "bob must not see the hidden channel's message");

    // Bob cannot manage the guild.
    let (st, v) = s.req(reqwest::Method::PATCH, &format!("/guilds/{gid}"), Some(&b), Some(json!({"name": "pwned"}))).await;
    assert_eq!((st, v["code"].clone()), (StatusCode::FORBIDDEN, json!(50013)));

    // Give Bob a role that can see it.
    let (st, role) = s.post(&format!("/guilds/{gid}/roles"), &a, json!({"name": "Staff", "permissions": "1024"})).await;
    assert_eq!(st, 200, "{role}");
    let rid = role["id"].as_str().unwrap();
    let (st, _) = s.req(reqwest::Method::PUT, &format!("/channels/{sid}/permissions/{rid}"), Some(&a), Some(json!({"type": 0, "allow": "1024", "deny": "0"}))).await;
    assert_eq!(st, 204);
    let (_, me_b) = s.get("/users/@me", &b).await;
    let (st, _) = s.req(reqwest::Method::PUT, &format!("/guilds/{gid}/members/{}/roles/{rid}", me_b["id"].as_str().unwrap()), Some(&a), None).await;
    assert_eq!(st, 204);
    let (st, _) = s.get(&format!("/channels/{sid}/messages"), &b).await;
    assert_eq!(st, 200);
    let (st, _) = s.post(&format!("/channels/{sid}/messages"), &a, json!({"content": "welcome, staff"})).await;
    assert_eq!(st, 200);
    assert_eq!(gb.wait("MESSAGE_CREATE").await["content"], "welcome, staff");
}

#[tokio::test]
async fn resume_replays_missed_events() {
    let Some(s) = server().await else { return };
    let (a, _) = s.user("resumer").await;
    let (_, ch) = s.guild(&a).await;
    let mut g = Gw::connect(&s, "v=9&encoding=json&compress=zstd-stream").await;
    let ready = g.identify(&a, MODERN_CAPS).await;
    let session_id = ready["session_id"].as_str().unwrap().to_string();
    let _ = g.wait("READY_SUPPLEMENTAL").await;
    let seq = g.seq;
    // Drop the connection without a clean close so the session stays resumable.
    drop(g);
    tokio::time::sleep(Duration::from_millis(200)).await;

    let (st, sent) = s.post(&format!("/channels/{ch}/messages"), &a, json!({"content": "while you were away"})).await;
    assert_eq!(st, 200);
    tokio::time::sleep(Duration::from_millis(200)).await;

    let mut g2 = Gw::connect(&s, "v=9&encoding=etf&compress=zlib-stream").await;
    g2.send(json!({"op": 6, "d": {"token": a, "session_id": session_id, "seq": seq}})).await;
    let ev = g2.wait("MESSAGE_CREATE").await;
    assert_eq!(ev["id"], sent["id"]);
    g2.wait("RESUMED").await;

    // A bad session id is refused with op 9.
    let mut g3 = Gw::connect(&s, "v=9").await;
    g3.send(json!({"op": 6, "d": {"token": a, "session_id": "nope", "seq": 1}})).await;
    let v = g3.recv().await;
    assert_eq!(v["op"], 9);
    assert_eq!(v["d"], false);
}

#[tokio::test]
async fn bad_token_closes_with_4004() {
    let Some(s) = server().await else { return };
    let (ws, _) = tokio_tungstenite::connect_async(format!("{}/?v=9&encoding=json", s.gw)).await.unwrap();
    let mut ws = ws;
    let _hello = ws.next().await.unwrap().unwrap();
    ws.send(Message::Text(json!({"op": 2, "d": {"token": "bad", "properties": {}}}).to_string().into())).await.unwrap();
    loop {
        match tokio::time::timeout(Duration::from_secs(5), ws.next()).await.unwrap() {
            Some(Ok(Message::Close(Some(f)))) => {
                assert_eq!(u16::from(f.code), 4004);
                break;
            }
            Some(Ok(_)) => continue,
            other => panic!("expected close, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn gateway_limits_floods_and_bad_frames() {
    let Some(s) = server_with(|c| {
        c.gateway.messages_per_minute = 6;
        c.gateway.max_sessions_per_user = 2;
        c.gateway.max_payload_bytes = 8 * 1024;
    })
    .await
    else {
        return;
    };
    let (tok, _) = s.user("flood").await;

    // Too many messages in a minute closes the connection with 4008.
    let mut g = Gw::connect(&s, "v=9&encoding=json").await;
    g.identify(&tok, MODERN_CAPS).await;
    for _ in 0..8 {
        g.send(json!({"op": 1, "d": null})).await;
    }
    assert_eq!(g.close_code().await, 4008);

    // A frame over the size limit is refused.
    let mut g = Gw::connect(&s, "v=9&encoding=json").await;
    g.send(json!({"op": 2, "d": {"token": "x".repeat(16 * 1024)}})).await;
    let closed = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match g.ws.next().await {
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return,
                _ => {}
            }
        }
    })
    .await;
    assert!(closed.is_ok(), "oversized frame was accepted");

    // Deeply nested ETF is a decode error, not a crash.
    let mut g = Gw::connect(&s, "v=9&encoding=etf").await;
    let mut b = vec![131u8];
    for _ in 0..4000 {
        b.extend([104u8, 1]);
    }
    b.push(106);
    g.ws.send(Message::Binary(b.into())).await.unwrap();
    assert_eq!(g.close_code().await, 4002);

    // Identifying past max_sessions_per_user ends the oldest session.
    let mut a = Gw::connect(&s, "v=9&encoding=json").await;
    a.identify(&tok, MODERN_CAPS).await;
    let mut b = Gw::connect(&s, "v=9&encoding=json").await;
    b.identify(&tok, MODERN_CAPS).await;
    let mut c = Gw::connect(&s, "v=9&encoding=json").await;
    c.identify(&tok, MODERN_CAPS).await;
    assert_eq!(a.close_code().await, 4009);
}

#[tokio::test]
async fn login_limits_ignore_spoofed_forwarded_for() {
    let Some(s) = server_with(|c| {
        c.rate_limits.enabled = true;
        c.rate_limits.auth_per_minute = 3;
    })
    .await
    else {
        return;
    };
    let mut codes = vec![];
    for i in 0..4 {
        let res = s
            .http
            .post(format!("{}/api/v9/auth/login", s.api))
            .header("x-forwarded-for", format!("10.0.0.{i}"))
            .json(&json!({"login": "nobody@example.com", "password": "wrong"}))
            .send()
            .await
            .unwrap();
        codes.push(res.status().as_u16());
    }
    assert_eq!(codes, vec![400, 400, 400, 429], "a made-up X-Forwarded-For must not reset the limit");
}

#[tokio::test]
async fn login_attempts_per_account_are_limited() {
    let Some(s) = server_with(|c| {
        c.rate_limits.enabled = true;
        c.rate_limits.auth_per_minute = 1000;
        c.rate_limits.login_per_account = 2;
    })
    .await
    else {
        return;
    };
    let login = format!("{}@example.com", unique("victim"));
    let mut codes = vec![];
    for _ in 0..3 {
        let (st, _) = s.req(reqwest::Method::POST, "/auth/login", None, Some(json!({"login": login, "password": "guess"}))).await;
        codes.push(st.as_u16());
    }
    assert_eq!(codes, vec![400, 400, 429]);
}

#[tokio::test]
async fn dms_and_friends() {
    let Some(s) = server().await else { return };
    let (a, a_id) = s.user("dm_a").await;
    let (b, b_id) = s.user("dm_b").await;
    let mut ga = Gw::connect(&s, "v=9").await;
    ga.identify(&a, MODERN_CAPS).await;

    // Friend request by username, then accept.
    let (_, me_a) = s.get("/users/@me", &a).await;
    let (st, v) = s.post("/users/@me/relationships", &b, json!({"username": me_a["username"], "discriminator": null})).await;
    assert_eq!(st, 204, "{v}");
    let rel = ga.wait("RELATIONSHIP_ADD").await;
    assert_eq!((rel["id"].clone(), rel["type"].clone()), (json!(b_id), json!(3)));
    let (st, _) = s.req(reqwest::Method::PUT, &format!("/users/@me/relationships/{b_id}"), Some(&a), Some(json!({}))).await;
    assert_eq!(st, 204);
    assert_eq!(ga.wait("RELATIONSHIP_ADD").await["type"], 1);
    let (_, rels) = s.get("/users/@me/relationships", &b).await;
    assert_eq!(rels[0]["type"], 1);

    // DM from B to A.
    let (st, dm) = s.post("/users/@me/channels", &b, json!({"recipient_id": a_id})).await;
    assert_eq!(st, 200, "{dm}");
    assert_eq!(dm["type"], 1);
    let (st, again) = s.post("/users/@me/channels", &b, json!({"recipients": [a_id]})).await;
    assert_eq!(st, 200);
    assert_eq!(again["id"], dm["id"], "the same DM is reused");
    let dm_id = dm["id"].as_str().unwrap();
    let (st, _) = s.post(&format!("/channels/{dm_id}/messages"), &b, json!({"content": "psst"})).await;
    assert_eq!(st, 200);
    let ev = ga.wait("MESSAGE_CREATE").await;
    assert_eq!(ev["content"], "psst");
    assert!(ev.get("guild_id").is_none() || ev["guild_id"].is_null());

    // Ack updates read state.
    let (st, _) = s.post(&format!("/channels/{dm_id}/messages/{}/ack", ev["id"].as_str().unwrap()), &a, json!({"token": null})).await;
    assert_eq!(st, 200);
    assert_eq!(ga.wait("MESSAGE_ACK").await["channel_id"], dm_id);

    // A third user cannot read it.
    let (c, _) = s.user("dm_c").await;
    let (st, _) = s.get(&format!("/channels/{dm_id}/messages"), &c).await;
    assert_eq!(st, 404);
}

#[tokio::test]
async fn moderation() {
    let Some(s) = server().await else { return };
    let (a, _) = s.user("mod_owner").await;
    let (b, b_id) = s.user("mod_target").await;
    let (gid, ch) = s.guild(&a).await;
    s.join(&a, &ch, &b).await;
    let mut gb = Gw::connect(&s, "v=9").await;
    gb.identify(&b, 0).await;

    let (st, _) = s.req(reqwest::Method::PUT, &format!("/guilds/{gid}/bans/{b_id}"), Some(&a), Some(json!({"delete_message_seconds": 0}))).await;
    assert_eq!(st, 204);
    assert_eq!(gb.wait("GUILD_DELETE").await["id"], gid);
    let (st, _) = s.get(&format!("/guilds/{gid}"), &b).await;
    assert_eq!(st, 404);
    // Banned users can't rejoin.
    let (_, inv) = s.post(&format!("/channels/{ch}/invites"), &a, json!({"unique": true})).await;
    let (st, v) = s.post(&format!("/invites/{}", inv["code"].as_str().unwrap()), &b, json!({})).await;
    assert_eq!((st, v["code"].clone()), (StatusCode::FORBIDDEN, json!(40007)));
    let (st, bans) = s.get(&format!("/guilds/{gid}/bans"), &a).await;
    assert_eq!(st, 200);
    assert_eq!(bans[0]["user"]["id"], b_id);
    // After unbanning they can.
    let (st, _) = s.req(reqwest::Method::DELETE, &format!("/guilds/{gid}/bans/{b_id}"), Some(&a), None).await;
    assert_eq!(st, 204);
    let (st, _) = s.post(&format!("/invites/{}", inv["code"].as_str().unwrap()), &b, json!({})).await;
    assert_eq!(st, 200);
    assert_eq!(gb.wait("GUILD_CREATE").await["id"], gid);
}

const PNG_1X1: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";

#[tokio::test]
async fn avatars_and_icons() {
    let Some(s) = server().await else { return };
    let (a, a_id) = s.user("pic").await;
    let (b, _) = s.user("viewer").await;
    let (gid, ch) = s.guild(&a).await;
    s.join(&a, &ch, &b).await;
    let mut gb = Gw::connect(&s, "v=9").await;
    gb.identify(&b, 0).await;

    let uri = format!("data:image/png;base64,{PNG_1X1}");
    let (st, me) = s.req(reqwest::Method::PATCH, "/users/@me", Some(&a), Some(json!({"avatar": uri}))).await;
    assert_eq!(st, 200, "{me}");
    let hash = me["avatar"].as_str().unwrap().to_string();
    assert_eq!(hash.len(), 32);
    // Guild members hear about it.
    let upd = gb.wait("GUILD_MEMBER_UPDATE").await;
    assert_eq!(upd["user"]["avatar"], hash.as_str());
    // The CDN serves it under any extension.
    for ext in ["png", "webp"] {
        let res = s.http.get(format!("{}/avatars/{a_id}/{hash}.{ext}?size=80", s.cdn)).send().await.unwrap();
        assert_eq!(res.status(), 200);
        assert_eq!(res.headers()["content-type"], "image/png");
    }
    assert_eq!(s.http.get(format!("{}/avatars/{a_id}/nothere.png", s.cdn)).send().await.unwrap().status(), 404);
    assert_eq!(s.http.get(format!("{}/avatars/..%2F..%2Fetc/passwd.png", s.cdn)).send().await.unwrap().status(), 404);

    let (st, v) = s.req(reqwest::Method::PATCH, "/users/@me", Some(&a), Some(json!({"avatar": "data:image/png;base64,aGVsbG8="}))).await;
    assert_eq!((st, v["errors"]["avatar"]["_errors"][0]["code"].clone()), (StatusCode::BAD_REQUEST, json!("IMAGE_INVALID")));
    let (st, me) = s.req(reqwest::Method::PATCH, "/users/@me", Some(&a), Some(json!({"avatar": null}))).await;
    assert_eq!(st, 200);
    assert!(me["avatar"].is_null());

    // A per-guild avatar.
    let (st, m) = s.req(reqwest::Method::PATCH, &format!("/guilds/{gid}/members/@me"), Some(&a), Some(json!({"avatar": uri, "bio": "hi"}))).await;
    assert_eq!(st, 200, "{m}");
    let mh = m["avatar"].as_str().unwrap();
    assert_eq!(s.http.get(format!("{}/guilds/{gid}/users/{a_id}/avatars/{mh}.png", s.cdn)).send().await.unwrap().status(), 200);
    let (st, _) = s.req(reqwest::Method::PATCH, &format!("/guilds/{gid}/members/{a_id}"), Some(&b), Some(json!({"avatar": uri}))).await;
    assert_eq!(st, 403);

    let (st, g) = s.req(reqwest::Method::PATCH, &format!("/guilds/{gid}"), Some(&a), Some(json!({"icon": uri}))).await;
    assert_eq!(st, 200, "{g}");
    let icon = g["icon"].as_str().unwrap();
    assert_eq!(s.http.get(format!("{}/icons/{gid}/{icon}.png", s.cdn)).send().await.unwrap().status(), 200);
    assert_eq!(gb.wait("GUILD_UPDATE").await["icon"], icon);
}

#[tokio::test]
async fn attachments_both_ways() {
    let Some(s) = server().await else { return };
    let (a, _) = s.user("att").await;
    let (_, ch) = s.guild(&a).await;
    let png = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, PNG_1X1).unwrap();

    // Multipart, as bots send it.
    let form = reqwest::multipart::Form::new()
        .text("payload_json", json!({"content": "see pic", "attachments": [{"id": 0, "description": "a dot"}]}).to_string())
        .part("files[0]", reqwest::multipart::Part::bytes(png.clone()).file_name("dot.png"));
    let res = s.http.post(format!("{}/api/v9/channels/{ch}/messages", s.api)).header("authorization", &a).multipart(form).send().await.unwrap();
    let st = res.status();
    let m: Value = res.json().await.unwrap();
    assert_eq!(st, 200, "{m}");
    let att = &m["attachments"][0];
    assert_eq!(att["filename"], "dot.png");
    assert_eq!((att["width"].clone(), att["height"].clone(), att["size"].clone()), (json!(1), json!(1), json!(png.len())));
    assert_eq!(att["description"], "a dot");
    let got = s.http.get(att["url"].as_str().unwrap()).send().await.unwrap();
    assert_eq!(got.status(), 200);
    assert_eq!(got.bytes().await.unwrap().to_vec(), png);
    // Editing the attachment away removes the file.
    let url = att["url"].as_str().unwrap().to_string();
    let (st, edited) = s.req(reqwest::Method::PATCH, &format!("/channels/{ch}/messages/{}", m["id"].as_str().unwrap()), Some(&a), Some(json!({"attachments": []}))).await;
    assert_eq!(st, 200, "{edited}");
    assert_eq!(edited["attachments"], json!([]));
    assert_eq!(s.http.get(&url).send().await.unwrap().status(), 404);

    // Upload slot, then PUT, then the message, as the desktop client does.
    let (st, slots) = s.post(&format!("/channels/{ch}/attachments"), &a, json!({"files": [{"id": "7", "filename": "notes v2.txt", "file_size": 11}]})).await;
    assert_eq!(st, 200, "{slots}");
    let slot = &slots["attachments"][0];
    assert_eq!(slot["id"], "7");
    let put = s.http.put(slot["upload_url"].as_str().unwrap()).body("hello world").send().await.unwrap();
    assert_eq!(put.status(), 200);
    // A tampered upload URL is refused.
    let bad = slot["upload_url"].as_str().unwrap().replace(".11.", ".99.");
    assert_eq!(s.http.put(bad).body("x").send().await.unwrap().status(), 403);
    let (st, m) = s
        .post(&format!("/channels/{ch}/messages"), &a, json!({"content": "", "attachments": [{"id": "7", "filename": "notes v2.txt", "uploaded_filename": slot["upload_filename"]}]}))
        .await;
    assert_eq!(st, 200, "{m}");
    let att = &m["attachments"][0];
    assert_eq!(att["filename"], "notes_v2.txt");
    assert_eq!(att["content_type"], "text/plain");
    assert_eq!(s.http.get(att["url"].as_str().unwrap()).send().await.unwrap().text().await.unwrap(), "hello world");
    // The slot is used up.
    let (st, _) = s
        .post(&format!("/channels/{ch}/messages"), &a, json!({"attachments": [{"id": "7", "uploaded_filename": slot["upload_filename"]}]}))
        .await;
    assert_eq!(st, 400);
}

#[tokio::test]
async fn reactions_flow() {
    let Some(s) = server().await else { return };
    let (a, _) = s.user("reacter").await;
    let (b, b_id) = s.user("reactee").await;
    let (_, ch) = s.guild(&a).await;
    s.join(&a, &ch, &b).await;
    let mut ga = Gw::connect(&s, "v=9").await;
    ga.identify(&a, 0).await;
    let (_, m) = s.post(&format!("/channels/{ch}/messages"), &a, json!({"content": "react to me"})).await;
    let mid = m["id"].as_str().unwrap();
    let thumbs = "%F0%9F%91%8D";

    let (st, _) = s.req(reqwest::Method::PUT, &format!("/channels/{ch}/messages/{mid}/reactions/{thumbs}/@me"), Some(&b), None).await;
    assert_eq!(st, 204);
    let ev = ga.wait("MESSAGE_REACTION_ADD").await;
    assert_eq!((ev["user_id"].clone(), ev["emoji"]["name"].clone()), (json!(b_id), json!("👍")));
    let (st, _) = s.req(reqwest::Method::PUT, &format!("/channels/{ch}/messages/{mid}/reactions/{thumbs}/@me"), Some(&a), None).await;
    assert_eq!(st, 204);

    let (_, got) = s.get(&format!("/channels/{ch}/messages/{mid}"), &b).await;
    assert_eq!(got["reactions"][0]["count"], 2);
    assert_eq!(got["reactions"][0]["me"], true);
    let (_, users) = s.get(&format!("/channels/{ch}/messages/{mid}/reactions/{thumbs}"), &a).await;
    assert_eq!(users.as_array().unwrap().len(), 2);

    // Bob can't remove Alice's reaction, Alice (owner) can remove Bob's.
    let (_, me_a) = s.get("/users/@me", &a).await;
    let (st, _) = s.req(reqwest::Method::DELETE, &format!("/channels/{ch}/messages/{mid}/reactions/{thumbs}/{}", me_a["id"].as_str().unwrap()), Some(&b), None).await;
    assert_eq!(st, 403);
    let (st, _) = s.req(reqwest::Method::DELETE, &format!("/channels/{ch}/messages/{mid}/reactions/{thumbs}/{b_id}"), Some(&a), None).await;
    assert_eq!(st, 204);
    assert_eq!(ga.wait("MESSAGE_REACTION_REMOVE").await["user_id"], b_id);
    let (st, v) = s.req(reqwest::Method::PUT, &format!("/channels/{ch}/messages/{mid}/reactions/blob:123/@me"), Some(&a), None).await;
    assert_eq!((st, v["code"].clone()), (StatusCode::BAD_REQUEST, json!(10014)));
    let (st, _) = s.req(reqwest::Method::DELETE, &format!("/channels/{ch}/messages/{mid}/reactions"), Some(&a), None).await;
    assert_eq!(st, 204);
    ga.wait("MESSAGE_REACTION_REMOVE_ALL").await;
    let (_, got) = s.get(&format!("/channels/{ch}/messages/{mid}"), &a).await;
    assert!(got.get("reactions").is_none());
}

/// Requests exactly as the official web client sends them: `%40me` for `@me`, the hover
/// bar's query string, and the start-up calls that used to 404 or crash a store.
#[tokio::test]
async fn web_client_request_shapes() {
    // No smtp_url: nothing can deliver a verification link, so accounts start verified
    // (the web client otherwise shows "check your email" forever).
    let Some(s) = server_with(|c| c.mail.verify_without_smtp = false).await else { return };
    let (a, a_id) = s.user("webby").await;
    let (_, me) = s.get("/users/@me", &a).await;
    assert_eq!(me["verified"], true);
    let (_, ch) = s.guild(&a).await;
    let (_, m) = s.post(&format!("/channels/{ch}/messages"), &a, json!({"content": "hover me"})).await;
    let mid = m["id"].as_str().unwrap();

    let laugh = "/reactions/%F0%9F%98%86/%40me";
    let (st, v) = s.req(reqwest::Method::PUT, &format!("/channels/{ch}/messages/{mid}{laugh}?location=Message%20Hover%20Bar&type=0"), Some(&a), None).await;
    assert_eq!(st, 204, "{v}");
    let (_, got) = s.get(&format!("/channels/{ch}/messages/{mid}"), &a).await;
    assert_eq!((got["reactions"][0]["emoji"]["name"].clone(), got["reactions"][0]["me"].clone()), (json!("😆"), json!(true)));
    let (st, _) = s.req(reqwest::Method::DELETE, &format!("/channels/{ch}/messages/{mid}{laugh}?location=Message%20Hover%20Bar&burst=false"), Some(&a), None).await;
    assert_eq!(st, 204);

    let (st, v) = s.get("/users/%40me/badges", &a).await;
    assert_eq!((st, v), (StatusCode::OK, json!({"badges": []})));

    let (st, feed) = s.get("/content-inventory/users/@me?for_game_profile=false&feature=inbox", &a).await;
    assert_eq!(st, 200);
    assert!(feed["entries"].as_array().unwrap().is_empty());
    assert!(feed["expired_at"].is_string() && feed["refresh_stale_inbox_after_ms"].is_u64());
    let (st, v) = s.get(&format!("/content-inventory/users/{a_id}/outbox"), &a).await;
    assert_eq!((st, v), (StatusCode::OK, json!({"entries": []})));

    let (st, v) = s.get("/widget-configs/featured", &a).await;
    assert_eq!(st, 200);
    assert!(v["applications"].is_array() && v["configs"].is_object(), "{v}");

    // Discord's own app id (Nitro): unknown here, so no entitlements rather than a 404.
    let (st, v) = s.get("/users/@me/applications/521842831262875670/entitlements?exclude_consumed=true", &a).await;
    assert_eq!((st, v), (StatusCode::OK, json!([])));

    // The Nitro settings page looks Nitro's plans up by id and crashes ("Plan not found")
    // without them; every purchase type needs a price.
    let (_, plans) = s.get("/store/published-listings/skus/521847234246082599/subscription-plans?revenue_surface=0", &a).await;
    let monthly = plans.as_array().unwrap().iter().find(|p| p["id"] == "511651880837840896").expect("Nitro Monthly");
    assert_eq!((monthly["interval"].clone(), monthly["interval_count"].clone()), (json!(1), json!(1)));
    assert_eq!(monthly["prices"]["0"]["country_prices"]["prices"][0]["currency"], "usd");
    assert!(monthly["prices"]["0"]["payment_source_prices"].is_object());
    let (_, none) = s.get("/store/published-listings/skus/123/subscription-plans", &a).await;
    assert_eq!(none, json!([]));
    let (_, offer) = s.post("/users/@me/billing/user-offer", &a, json!({"allow_triggers": true})).await;
    assert_eq!((offer["user_trial_offer"].clone(), offer["user_discount_offer"].clone()), (Value::Null, Value::Null));
    let (_, seq) = s.get("/collectibles-collection-sequenced-offers", &a).await;
    assert_eq!(seq["promotions"], json!([]));

    // Profile badges, telemetry and the empty lists the client fetches in the background.
    let (_, b) = s.get(&format!("/users/{a_id}/badges/17?with_progress=false"), &a).await;
    assert_eq!((b["badge_id"].clone(), b["owned"].clone()), (json!(17), json!(false)));
    let (st, _) = s.req(reqwest::Method::POST, "/users/@me/badges/17/acknowledge", Some(&a), None).await;
    assert_eq!(st, 204);
    let (st, _) = s.post("/beaker", &a, json!({"events": []})).await;
    assert_eq!(st, 204);
    for (path, want) in [
        ("/soundboard-sounds/catalog", json!({"default_sounds": [], "premium_sounds": []})),
        ("/users/@me/gift-intent-dismissals", json!({"dismissals": []})),
        ("/users/@me/program-rewards", json!({"rewards": []})),
        ("/users/@me/virtual-currency/total-redeemed", json!({"total_redeemed": 0})),
        ("/users/@me/scheduled-messages", json!([])),
        ("/emoji-packs", json!([])),
    ] {
        let (st, v) = s.get(path, &a).await;
        assert_eq!((st, v), (StatusCode::OK, want), "{path}");
    }
    let (gid, _) = s.guild(&a).await;
    let (_, top) = s.get(&format!("/guilds/{gid}/top-soundboard-sounds"), &a).await;
    assert_eq!(top, json!({"items": []}));

    // Saved messages: the web client reads reminders and bookmark ids at start-up and
    // pages through bookmarks separately.
    let (st, _) = s.req(reqwest::Method::PUT, &format!("/users/@me/saved-messages/{ch}/{mid}"), Some(&a), None).await;
    assert_eq!(st, 200);
    let (_, v) = s.get("/users/@me/saved-messages?bookmark_ids=true", &a).await;
    assert_eq!((v["reminders"].clone(), v["bookmark_ids"].clone()), (json!([]), json!([mid])));
    let (_, v) = s.get("/users/@me/saved-messages/bookmarks?limit=25", &a).await;
    assert_eq!((v["results"][0]["save_data"]["message_id"].clone(), v["has_more"].clone()), (json!(mid), json!(false)));
    let due = "2030-01-01T00:00:00+00:00";
    s.req(reqwest::Method::PUT, &format!("/users/@me/saved-messages/{ch}/{mid}"), Some(&a), Some(json!({"due_at": due}))).await;
    let (_, v) = s.get("/users/@me/saved-messages?bookmark_ids=true", &a).await;
    assert_eq!((v["reminders"].as_array().unwrap().len(), v["bookmark_ids"].clone()), (1, json!([])));

    let mut ga = Gw::connect(&s, "v=9&encoding=json&compress=zlib-stream").await;
    let ready = ga.identify(&a, MODERN_CAPS).await;
    assert!(ready["auth"]["authenticator_types"].is_array(), "AuthenticationStore.hasTOTPEnabled reads it");
}

#[tokio::test]
async fn custom_emojis() {
    let Some(s) = server().await else { return };
    let (a, _) = s.user("emo_owner").await;
    let (b, _) = s.user("emo_member").await;
    let (gid, ch) = s.guild(&a).await;
    s.join(&a, &ch, &b).await;
    let mut gb = Gw::connect(&s, "v=9").await;
    gb.identify(&b, 0).await;

    let uri = format!("data:image/png;base64,{PNG_1X1}");
    let (st, e) = s.post(&format!("/guilds/{gid}/emojis"), &a, json!({"name": "dot", "image": uri})).await;
    assert_eq!(st, 200, "{e}");
    let eid = e["id"].as_str().unwrap().to_string();
    assert!(e["user"]["username"].as_str().unwrap().starts_with("emo_owner"));
    let upd = gb.wait("GUILD_EMOJIS_UPDATE").await;
    assert_eq!(upd["emojis"][0]["name"], "dot");
    assert_eq!(s.http.get(format!("{}/emojis/{eid}.webp?size=48", s.cdn)).send().await.unwrap().status(), 200);
    let (st, bad) = s.post(&format!("/guilds/{gid}/emojis"), &a, json!({"name": "no spaces", "image": uri})).await;
    assert_eq!(st, 400, "{bad}");
    // Members may add their own (CREATE_GUILD_EXPRESSIONS is in @everyone's defaults)
    // but not edit or delete other people's.
    let (st, mine) = s.post(&format!("/guilds/{gid}/emojis"), &b, json!({"name": "bdot", "image": uri})).await;
    assert_eq!(st, 200, "{mine}");
    let (st, _) = s.req(reqwest::Method::DELETE, &format!("/guilds/{gid}/emojis/{eid}"), Some(&b), None).await;
    assert_eq!(st, 403);
    let (st, _) = s.req(reqwest::Method::DELETE, &format!("/guilds/{gid}/emojis/{}", mine["id"].as_str().unwrap()), Some(&b), None).await;
    assert_eq!(st, 204);

    // New sessions see it in READY.
    let mut gb2 = Gw::connect(&s, "v=9").await;
    let ready = gb2.identify(&b, 0).await;
    let g = ready["guilds"].as_array().unwrap().iter().find(|g| g["id"] == gid).unwrap().clone();
    assert_eq!(g["emojis"][0]["id"], eid);

    // React with it.
    let (_, m) = s.post(&format!("/channels/{ch}/messages"), &a, json!({"content": "nice"})).await;
    let mid = m["id"].as_str().unwrap();
    let (st, _) = s.req(reqwest::Method::PUT, &format!("/channels/{ch}/messages/{mid}/reactions/dot:{eid}/@me"), Some(&b), None).await;
    assert_eq!(st, 204);
    let ev = gb.wait("MESSAGE_REACTION_ADD").await;
    assert_eq!(ev["emoji"], json!({"id": eid, "name": "dot"}));
    let (_, got) = s.get(&format!("/channels/{ch}/messages/{mid}"), &a).await;
    assert_eq!(got["reactions"][0]["emoji"]["id"], eid);

    let (st, e2) = s.req(reqwest::Method::PATCH, &format!("/guilds/{gid}/emojis/{eid}"), Some(&a), Some(json!({"name": "dotty"}))).await;
    assert_eq!((st, e2["name"].clone()), (StatusCode::OK, json!("dotty")));
    let (st, _) = s.req(reqwest::Method::DELETE, &format!("/guilds/{gid}/emojis/{eid}"), Some(&a), None).await;
    assert_eq!(st, 204);
    let (_, list) = s.get(&format!("/guilds/{gid}/emojis"), &b).await;
    assert_eq!(list, json!([]));
}

#[tokio::test]
async fn stickers_flow() {
    use base64::Engine;
    let Some(s) = server().await else { return };
    let (a, _) = s.user("stk_owner").await;
    let (b, _) = s.user("stk_member").await;
    let (gid, ch) = s.guild(&a).await;
    s.join(&a, &ch, &b).await;
    let mut gb = Gw::connect(&s, "v=9").await;
    gb.identify(&b, 0).await;

    let png = base64::engine::general_purpose::STANDARD.decode(PNG_1X1).unwrap();
    let form = reqwest::multipart::Form::new()
        .text("name", "wave")
        .text("description", "hi")
        .text("tags", "wave")
        .part("file", reqwest::multipart::Part::bytes(png.clone()).file_name("wave.png").mime_str("image/png").unwrap());
    let r = s.http.post(format!("{}/api/v9/guilds/{gid}/stickers", s.api)).header("Authorization", &a).multipart(form).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let st: Value = r.json().await.unwrap();
    assert_eq!(st["format_type"], 1);
    let sid = st["id"].as_str().unwrap().to_string();
    let upd = gb.wait("GUILD_STICKERS_UPDATE").await;
    assert_eq!(upd["stickers"][0]["id"], sid);
    assert_eq!(s.http.get(format!("{}/stickers/{sid}.png", s.cdn)).send().await.unwrap().status(), 200);

    // Not an image or Lottie: refused.
    let form = reqwest::multipart::Form::new().text("name", "bad").text("tags", "x").part("file", reqwest::multipart::Part::bytes(b"hello".to_vec()));
    let r = s.http.post(format!("{}/api/v9/guilds/{gid}/stickers", s.api)).header("Authorization", &a).multipart(form).send().await.unwrap();
    assert_eq!(r.status(), 400);

    // Send it in a message.
    let (code, m) = s.post(&format!("/channels/{ch}/messages"), &b, json!({"sticker_ids": [sid]})).await;
    assert_eq!(code, 200, "{m}");
    assert_eq!(m["sticker_items"], json!([{"id": sid, "name": "wave", "format_type": 1}]));
    let ev = gb.wait("MESSAGE_CREATE").await;
    assert_eq!(ev["sticker_items"][0]["id"], sid);
    let (code, _) = s.post(&format!("/channels/{ch}/messages"), &b, json!({"sticker_ids": ["1", "2", "3", "4"]})).await;
    assert_eq!(code, 400);

    // Owner edits, member can't delete it, READY carries it.
    let (code, e) = s.req(reqwest::Method::PATCH, &format!("/guilds/{gid}/stickers/{sid}"), Some(&a), Some(json!({"name": "waves"}))).await;
    assert_eq!((code, e["name"].clone()), (StatusCode::OK, json!("waves")));
    let (code, _) = s.req(reqwest::Method::DELETE, &format!("/guilds/{gid}/stickers/{sid}"), Some(&b), None).await;
    assert_eq!(code, 403);
    let mut gb2 = Gw::connect(&s, "v=9").await;
    let ready = gb2.identify(&b, 0).await;
    let g = ready["guilds"].as_array().unwrap().iter().find(|g| g["id"] == gid).unwrap().clone();
    assert_eq!(g["stickers"][0]["name"], "waves");
    let (code, _) = s.req(reqwest::Method::DELETE, &format!("/guilds/{gid}/stickers/{sid}"), Some(&a), None).await;
    assert_eq!(code, 204);
    let (_, list) = s.get(&format!("/guilds/{gid}/stickers"), &b).await;
    assert_eq!(list, json!([]));
}

#[tokio::test]
async fn link_previews() {
    use base64::Engine;
    let Some(s) = server().await else { return };
    // A tiny site to preview.
    let site_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let site = format!("http://{}", site_l.local_addr().unwrap());
    let png = base64::engine::general_purpose::STANDARD.decode(PNG_1X1).unwrap();
    let app = axum::Router::new()
        .route(
            "/page",
            axum::routing::get(|| async {
                axum::response::Html(r#"<html><head><meta property="og:title" content="A page"><meta property="og:description" content="About things"><meta property="og:site_name" content="Site"><meta property="og:image" content="/pic.png"></head></html>"#)
            }),
        )
        .route("/pic.png", axum::routing::get(move || { let png = png.clone(); async move { ([("content-type", "image/png")], png) } }))
        .route("/moved", axum::routing::get(|| async { axum::response::Redirect::temporary("/page") }));
    tokio::spawn(async move { axum::serve(site_l, app).await.unwrap() });

    let (a, _) = s.user("unfurl_a").await;
    let (gid, ch) = s.guild(&a).await;
    let _ = gid;
    let mut ga = Gw::connect(&s, "v=9").await;
    ga.identify(&a, 0).await;

    let (_, m) = s.post(&format!("/channels/{ch}/messages"), &a, json!({"content": format!("look {site}/moved and {site}/pic.png and <{site}/page>")})).await;
    let mid = m["id"].as_str().unwrap().to_string();
    ga.wait("MESSAGE_CREATE").await;
    let up = ga.wait("MESSAGE_UPDATE").await;
    assert_eq!(up["id"], mid);
    let embeds = up["embeds"].as_array().unwrap();
    assert_eq!(embeds.len(), 2, "{up}");
    assert_eq!(embeds[0]["title"], "A page");
    assert_eq!(embeds[0]["provider"]["name"], "Site");
    assert_eq!(embeds[0]["thumbnail"]["url"], format!("{site}/pic.png"));
    assert_eq!(embeds[1]["type"], "image");
    assert_eq!(embeds[1]["thumbnail"]["width"], 1);
    // Images go through the CDN's media proxy; a tampered link is refused.
    let proxied = embeds[0]["thumbnail"]["proxy_url"].as_str().unwrap().to_string();
    assert!(proxied.starts_with(&format!("{}/external/", s.cdn)), "{proxied}");
    let r = s.http.get(format!("{proxied}?width=100&height=100")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["content-type"], "image/png");
    let bad = proxied.replacen("/external/", "/external/0", 1);
    assert_eq!(s.http.get(bad).send().await.unwrap().status(), 404);
    let (_, got) = s.get(&format!("/channels/{ch}/messages/{mid}"), &a).await;
    assert_eq!(got["embeds"].as_array().unwrap().len(), 2);

    // Editing the links away drops the previews; suppressing them does too.
    let (st, _) = s.req(reqwest::Method::PATCH, &format!("/channels/{ch}/messages/{mid}"), Some(&a), Some(json!({"content": format!("only {site}/page now")}))).await;
    assert_eq!(st, 200);
    ga.wait("MESSAGE_UPDATE").await;
    let up = ga.wait("MESSAGE_UPDATE").await;
    assert_eq!(up["embeds"].as_array().unwrap().len(), 1, "{up}");
    let (st, _) = s.req(reqwest::Method::PATCH, &format!("/channels/{ch}/messages/{mid}"), Some(&a), Some(json!({"flags": 4}))).await;
    assert_eq!(st, 200);
    ga.wait("MESSAGE_UPDATE").await;
    let up = ga.wait("MESSAGE_UPDATE").await;
    assert_eq!(up["embeds"], json!([]));
}

#[tokio::test]
async fn webhooks_and_audit_log() {
    let Some(s) = server().await else { return };
    let (a, _) = s.user("hook_owner").await;
    let (b, b_id) = s.user("hook_member").await;
    let (gid, ch) = s.guild(&a).await;
    s.join(&a, &ch, &b).await;
    let mut ga = Gw::connect(&s, "v=9").await;
    ga.identify(&a, 0).await;
    let mut gb = Gw::connect(&s, "v=9").await;
    gb.identify(&b, 0).await;

    // Members can't make webhooks; the owner can.
    let (st, _) = s.post(&format!("/channels/{ch}/webhooks"), &b, json!({"name": "nope"})).await;
    assert_eq!(st, 403);
    let (st, bad) = s.post(&format!("/channels/{ch}/webhooks"), &a, json!({"name": "my discord bot"})).await;
    assert_eq!(st, 400, "{bad}");
    let (st, h) = s.post(&format!("/channels/{ch}/webhooks"), &a, json!({"name": "Hooky", "avatar": format!("data:image/png;base64,{PNG_1X1}")})).await;
    assert_eq!(st, 200, "{h}");
    let (hid, token) = (h["id"].as_str().unwrap().to_string(), h["token"].as_str().unwrap().to_string());
    assert!(h["avatar"].is_string());
    assert!(h["user"]["username"].as_str().unwrap().starts_with("hook_owner"));
    ga.wait("WEBHOOKS_UPDATE").await;
    let (_, list) = s.get(&format!("/guilds/{gid}/webhooks"), &a).await;
    assert_eq!(list.as_array().unwrap().len(), 1);

    // Execute without auth, by token.
    let url = format!("{}/api/v9/webhooks/{hid}/{token}", s.api);
    let r = s.http.post(&url).json(&json!({"content": "from a hook"})).send().await.unwrap();
    assert_eq!(r.status(), 204);
    let ev = gb.wait("MESSAGE_CREATE").await;
    assert_eq!(ev["webhook_id"], hid);
    assert_eq!(ev["author"]["username"], "Hooky");
    assert_eq!(ev["author"]["bot"], true);
    let r = s.http.post(format!("{url}?wait=true")).json(&json!({"content": format!("hey <@{b_id}> @everyone"), "username": "Renamed"})).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let m: Value = r.json().await.unwrap();
    assert_eq!(m["author"]["username"], "Renamed");
    assert_eq!(m["mention_everyone"], true);
    assert_eq!(m["mentions"][0]["id"], b_id);
    let mid = m["id"].as_str().unwrap().to_string();
    // wait=1 works too (discord.py sends it), and posting into a thread of the hook's channel.
    let (st, t) = s.post(&format!("/channels/{ch}/threads"), &a, json!({"name": "hook thread", "type": 11})).await;
    assert_eq!(st, 200, "{t}");
    let tid = t["id"].as_str().unwrap().to_string();
    let r = s.http.post(format!("{url}?wait=1&thread_id={tid}")).json(&json!({"content": "in the thread"})).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let tm: Value = r.json().await.unwrap();
    assert_eq!(tm["channel_id"], tid);
    let r = s.http.get(format!("{url}/messages/{}?thread_id={tid}", tm["id"].as_str().unwrap())).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let r = s.http.get(format!("{url}/messages/{}", tm["id"].as_str().unwrap())).send().await.unwrap();
    assert_eq!(r.status(), 404);
    let (_, t2) = s.get(&format!("/channels/{tid}"), &a).await;
    assert_eq!(t2["message_count"], 1, "{t2}");
    // A thread that isn't under the hook's channel is unknown; bad flags get Discord's error shape.
    let r = s.http.post(format!("{url}?thread_id={ch}")).json(&json!({"content": "x"})).send().await.unwrap();
    assert_eq!(r.status(), 404);
    let r = s.http.post(format!("{url}?wait=maybe")).json(&json!({"content": "x"})).send().await.unwrap();
    assert_eq!(r.status(), 400);
    let e: Value = r.json().await.unwrap();
    assert_eq!(e["code"], 50035);
    // Wrong token.
    let r = s.http.post(format!("{}/api/v9/webhooks/{hid}/nottoken", s.api)).json(&json!({"content": "x"})).send().await.unwrap();
    assert_eq!(r.status(), 401);
    // Multipart file.
    let form = reqwest::multipart::Form::new()
        .text("payload_json", r#"{"content":"file"}"#)
        .part("files[0]", reqwest::multipart::Part::bytes(b"hello".to_vec()).file_name("a.txt"));
    let r = s.http.post(format!("{url}?wait=true")).multipart(form).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let fm: Value = r.json().await.unwrap();
    assert_eq!(fm["attachments"][0]["filename"], "a.txt");

    // Edit and delete its own message by token.
    let r = s.http.patch(format!("{url}/messages/{mid}")).json(&json!({"content": "edited"})).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let em: Value = r.json().await.unwrap();
    assert_eq!(em["content"], "edited");
    let r = s.http.delete(format!("{url}/messages/{mid}")).send().await.unwrap();
    assert_eq!(r.status(), 204);
    let (st, _) = s.get(&format!("/channels/{ch}/messages/{mid}"), &a).await;
    assert_eq!(st, 404);

    // Token-only GET hides the creator.
    let r: Value = s.http.get(&url).send().await.unwrap().json().await.unwrap();
    assert_eq!(r["name"], "Hooky");
    assert!(r.get("user").is_none());

    // Audit log: only the owner can read it, and it records what happened, with reasons.
    let r = s.http.delete(format!("{}/api/v9/guilds/{gid}/members/{b_id}", s.api)).header("authorization", &a).header("x-audit-log-reason", "too%20loud").send().await.unwrap();
    assert_eq!(r.status(), 204);
    // The webhook's creation was logged first, then the kick.
    assert_eq!(ga.wait("GUILD_AUDIT_LOG_ENTRY_CREATE").await["action_type"], 50);
    let entry = ga.wait("GUILD_AUDIT_LOG_ENTRY_CREATE").await;
    assert_eq!((entry["action_type"].clone(), entry["reason"].clone()), (json!(20), json!("too loud")));
    let (st, _) = s.get(&format!("/guilds/{gid}/audit-logs"), &b).await;
    assert_ne!(st, 200);
    let (st, log) = s.get(&format!("/guilds/{gid}/audit-logs"), &a).await;
    assert_eq!(st, 200, "{log}");
    let entries = log["audit_log_entries"].as_array().unwrap();
    assert_eq!(entries[0]["action_type"], 20);
    assert_eq!(entries[0]["reason"], "too loud");
    assert_eq!(entries[0]["target_id"], b_id);
    assert!(entries.iter().any(|e| e["action_type"] == 50 && e["target_id"] == hid));
    assert!(log["users"].as_array().unwrap().iter().any(|u| u["id"] == b_id));
    assert_eq!(log["webhooks"][0]["id"], hid);
    let (_, only) = s.get(&format!("/guilds/{gid}/audit-logs?action_type=50"), &a).await;
    assert_eq!(only["audit_log_entries"].as_array().unwrap().len(), 1);

    // Deleting the webhook stops execution.
    let (st, _) = s.req(reqwest::Method::DELETE, &format!("/webhooks/{hid}"), Some(&a), None).await;
    assert_eq!(st, 204);
    let r = s.http.post(&url).json(&json!({"content": "x"})).send().await.unwrap();
    assert_eq!(r.status(), 404);
}

#[tokio::test]
async fn threads_and_forums() {
    let Some(s) = server().await else { return };
    let (a, a_id) = s.user("thread_owner").await;
    let (b, b_id) = s.user("thread_member").await;
    let (c, _) = s.user("thread_bystander").await;
    let (gid, ch) = s.guild(&a).await;
    s.join(&a, &ch, &b).await;
    s.join(&a, &ch, &c).await;
    let mut gb = Gw::connect(&s, "v=9").await;
    gb.identify(&b, 0).await;
    let mut gc = Gw::connect(&s, "v=9").await;
    gc.identify(&c, 0).await;

    // A public thread from a message.
    let (_, m) = s.post(&format!("/channels/{ch}/messages"), &a, json!({"content": "start here"})).await;
    let mid = m["id"].as_str().unwrap().to_string();
    let (st, t) = s.post(&format!("/channels/{ch}/messages/{mid}/threads"), &a, json!({"name": "Side talk"})).await;
    assert_eq!(st, 200, "{t}");
    assert_eq!(t["id"], mid);
    assert_eq!(t["type"], 11);
    assert_eq!(t["parent_id"], ch);
    assert_eq!(t["thread_metadata"]["archived"], false);
    assert_eq!(t["member"]["user_id"], a_id);
    let ev = gb.wait("THREAD_CREATE").await;
    assert_eq!((ev["id"].clone(), ev["newly_created"].clone()), (json!(mid), json!(true)));
    let up = gb.wait("MESSAGE_UPDATE").await;
    assert_eq!(up["thread"]["id"], mid);
    assert_eq!(up["flags"].as_i64().unwrap() & 32, 32);
    let (st, _) = s.post(&format!("/channels/{ch}/messages/{mid}/threads"), &a, json!({"name": "again"})).await;
    assert_eq!(st, 400);

    // Posting joins the thread and counts the message.
    let (st, tm) = s.post(&format!("/channels/{mid}/messages"), &b, json!({"content": "in the thread"})).await;
    assert_eq!(st, 200, "{tm}");
    assert_eq!(gb.wait("MESSAGE_CREATE").await["channel_id"], mid);
    let (_, members) = s.get(&format!("/channels/{mid}/thread-members"), &a).await;
    assert_eq!(members.as_array().unwrap().len(), 2);
    let (_, msgs) = s.get(&format!("/channels/{mid}/messages"), &a).await;
    let starter = msgs.as_array().unwrap().iter().find(|m| m["type"] == 21).expect("starter message");
    assert_eq!(starter["referenced_message"]["content"], "start here");
    let (_, active) = s.get(&format!("/guilds/{gid}/threads/active"), &c).await;
    let found = active["threads"].as_array().unwrap().iter().find(|t| t["id"] == mid).expect("active thread").clone();
    assert_eq!(found["message_count"], 1);
    assert_eq!(found["member_count"], 2);

    // A fresh READY lists the active thread with the viewer's membership.
    let mut gb2 = Gw::connect(&s, "v=9").await;
    let ready = gb2.identify(&b, 0).await;
    let g = ready["guilds"].as_array().unwrap().iter().find(|g| g["id"] == gid).unwrap().clone();
    let rt = g["threads"].as_array().unwrap().iter().find(|t| t["id"] == mid).expect("thread in READY").clone();
    assert_eq!(rt["member"]["user_id"], b_id);

    // Members can't lock it; the owner can archive and anyone can't post in a locked one.
    let (st, _) = s.req(reqwest::Method::PATCH, &format!("/channels/{mid}"), Some(&b), Some(json!({"locked": true}))).await;
    assert_eq!(st, 403);
    let (st, p) = s.req(reqwest::Method::PATCH, &format!("/channels/{mid}"), Some(&a), Some(json!({"archived": true, "locked": true}))).await;
    assert_eq!(st, 200, "{p}");
    assert_eq!(p["thread_metadata"]["locked"], true);
    assert_eq!(gc.wait("THREAD_UPDATE").await["thread_metadata"]["archived"], true);
    let (st, _) = s.post(&format!("/channels/{mid}/messages"), &b, json!({"content": "nope"})).await;
    assert_eq!(st, 403);
    let (_, arch) = s.get(&format!("/channels/{ch}/threads/archived/public"), &c).await;
    assert!(arch["threads"].as_array().unwrap().iter().any(|t| t["id"] == mid));

    // Private threads stay hidden from people who aren't in them.
    let (st, pt) = s.post(&format!("/channels/{ch}/threads"), &b, json!({"name": "secret", "type": 12})).await;
    assert_eq!(st, 200, "{pt}");
    let pid = pt["id"].as_str().unwrap().to_string();
    assert_eq!(pt["type"], 12);
    assert!(gc.none_within(500, "THREAD_CREATE").await);
    let (st, _) = s.get(&format!("/channels/{pid}/messages"), &c).await;
    assert_eq!(st, 403);
    let (st, _) = s.req(reqwest::Method::PUT, &format!("/channels/{pid}/thread-members/@me"), Some(&c), None).await;
    assert_eq!(st, 403);
    // b invites c, who then sees it.
    let c_id = s.get("/users/@me", &c).await.1["id"].as_str().unwrap().to_string();
    let (st, _) = s.req(reqwest::Method::PUT, &format!("/channels/{pid}/thread-members/{c_id}"), Some(&b), None).await;
    assert_eq!(st, 204);
    assert_eq!(gc.wait("THREAD_CREATE").await["id"], pid);
    let (st, _) = s.post(&format!("/channels/{pid}/messages"), &c, json!({"content": "thanks"})).await;
    assert_eq!(st, 200);
    // c leaves, and the private thread disappears for them.
    let (st, _) = s.req(reqwest::Method::DELETE, &format!("/channels/{pid}/thread-members/@me"), Some(&c), None).await;
    assert_eq!(st, 204);
    assert_eq!(gc.wait("THREAD_DELETE").await["id"], pid);
    let (st, _) = s.get(&format!("/channels/{pid}/messages"), &c).await;
    assert_eq!(st, 403);

    // Forums: posts carry their first message and tags.
    let (st, forum) = s.post(&format!("/guilds/{gid}/channels"), &a, json!({"name": "Help Forum", "type": 15, "available_tags": [{"name": "bug"}, {"name": "staff", "moderated": true}], "default_auto_archive_duration": 1440})).await;
    assert_eq!(st, 200, "{forum}");
    let fid = forum["id"].as_str().unwrap().to_string();
    assert_eq!(forum["name"], "help-forum");
    let tags = forum["available_tags"].as_array().unwrap().clone();
    assert_eq!(tags.len(), 2);
    let bug = tags.iter().find(|t| t["name"] == "bug").unwrap()["id"].as_str().unwrap().to_string();
    let staff = tags.iter().find(|t| t["name"] == "staff").unwrap()["id"].as_str().unwrap().to_string();
    let (st, _) = s.post(&format!("/channels/{fid}/messages"), &b, json!({"content": "not here"})).await;
    assert_eq!(st, 400);
    let (st, _) = s.post(&format!("/channels/{fid}/threads"), &b, json!({"name": "No body"})).await;
    assert_eq!(st, 400);
    let (st, _) = s.post(&format!("/channels/{fid}/threads"), &b, json!({"name": "Mod tag", "applied_tags": [staff], "message": {"content": "x"}})).await;
    assert_eq!(st, 403);
    let (st, post) = s.post(&format!("/channels/{fid}/threads"), &b, json!({"name": "App crashes", "applied_tags": [bug], "message": {"content": "It crashes on start"}})).await;
    assert_eq!(st, 200, "{post}");
    let post_id = post["id"].as_str().unwrap().to_string();
    assert_eq!(post["message"]["id"], post_id);
    assert_eq!(post["message"]["content"], "It crashes on start");
    assert_eq!(post["applied_tags"][0], bug);
    assert_eq!(post["thread_metadata"]["auto_archive_duration"], 1440);
    let (st, found) = s.get(&format!("/channels/{fid}/threads/search?archived=false&sort_by=last_message_time&sort_order=desc&limit=25&tag={bug}"), &c).await;
    assert_eq!(st, 200, "{found}");
    assert_eq!(found["threads"][0]["id"], post_id);
    assert_eq!(found["first_messages"][0]["content"], "It crashes on start");
    let (_, none) = s.get(&format!("/channels/{fid}/threads/search?tag={staff}"), &c).await;
    assert_eq!(none["threads"].as_array().unwrap().len(), 0);

    // A webhook on the forum starts posts with thread_name.
    let (st, hook) = s.post(&format!("/channels/{fid}/webhooks"), &a, json!({"name": "Reporter"})).await;
    assert_eq!(st, 200, "{hook}");
    let url = format!("{}/api/v9/webhooks/{}/{}", s.api, hook["id"].as_str().unwrap(), hook["token"].as_str().unwrap());
    let r = s.http.post(&url).json(&json!({"content": "no title"})).send().await.unwrap();
    assert_eq!(r.status(), 400);
    assert_eq!(r.json::<Value>().await.unwrap()["code"], 220001);
    let r = s.http.post(format!("{url}?wait=true")).json(&json!({"content": "Build 42 failed", "thread_name": "CI failure", "applied_tags": [bug]})).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let wm: Value = r.json().await.unwrap();
    let wpost = wm["channel_id"].as_str().unwrap().to_string();
    assert_eq!(wm["id"], wpost.as_str(), "the first message shares the post's id");
    let created = loop {
        let t = gc.wait("THREAD_CREATE").await;
        if t["id"] == wpost.as_str() {
            break t;
        }
    };
    assert_eq!((created["id"].clone(), created["name"].clone(), created["applied_tags"][0].clone()), (json!(wpost), json!("CI failure"), json!(bug)));
    let (_, msgs) = s.get(&format!("/channels/{wpost}/messages"), &b).await;
    assert_eq!(msgs[0]["content"], "Build 42 failed");

    // Deleting a thread needs Manage Threads.
    let (st, _) = s.req(reqwest::Method::DELETE, &format!("/channels/{post_id}"), Some(&b), None).await;
    assert_eq!(st, 403);
    let (st, _) = s.req(reqwest::Method::DELETE, &format!("/channels/{post_id}"), Some(&a), None).await;
    assert_eq!(st, 200);
    assert_eq!(gc.wait("THREAD_DELETE").await["id"], post_id);
    let (st, _) = s.get(&format!("/channels/{post_id}"), &a).await;
    assert_eq!(st, 404);
}

#[tokio::test]
async fn message_search() {
    let Some(s) = server().await else { return };
    let (a, a_id) = s.user("search_owner").await;
    let (b, b_id) = s.user("search_member").await;
    let (gid, ch) = s.guild(&a).await;
    s.join(&a, &ch, &b).await;
    // A channel b can't see.
    let (_, hidden) = s.post(&format!("/guilds/{gid}/channels"), &a, json!({"name": "staff", "permission_overwrites": [{"id": gid, "type": 0, "deny": "1024"}]})).await;
    let hid = hidden["id"].as_str().unwrap().to_string();
    s.post(&format!("/channels/{hid}/messages"), &a, json!({"content": "secret banana plans"})).await;
    s.post(&format!("/channels/{ch}/messages"), &a, json!({"content": "I like Bananas a lot"})).await;
    s.post(&format!("/channels/{ch}/messages"), &b, json!({"content": format!("banana bread for <@{a_id}>? see https://example.com")})).await;
    s.post(&format!("/channels/{ch}/messages"), &b, json!({"content": "nothing to see"})).await;

    let (st, r) = s.get(&format!("/guilds/{gid}/messages/search?content=banana"), &b).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["total_results"], 2);
    let first = &r["messages"][0][0];
    assert!(first["content"].as_str().unwrap().starts_with("banana bread"), "newest first: {first}");
    assert_eq!(first["hit"], true);
    assert_eq!(first["guild_id"], gid);
    // The owner sees the hidden channel's message too.
    let (_, r) = s.get(&format!("/guilds/{gid}/messages/search?content=banana"), &a).await;
    assert_eq!(r["total_results"], 3);
    // Filters.
    let (_, r) = s.get(&format!("/guilds/{gid}/messages/search?author_id={b_id}"), &b).await;
    assert_eq!(r["total_results"], 2);
    let (_, r) = s.get(&format!("/guilds/{gid}/messages/search?mentions={a_id}"), &b).await;
    assert_eq!(r["total_results"], 1);
    let (_, r) = s.get(&format!("/guilds/{gid}/messages/search?has=link"), &b).await;
    assert_eq!(r["total_results"], 1);
    let (_, r) = s.get(&format!("/guilds/{gid}/messages/search?has=-link&author_id={b_id}"), &b).await;
    assert_eq!(r["messages"][0][0]["content"], "nothing to see");
    let (_, r) = s.get(&format!("/guilds/{gid}/messages/search?content=banana&sort_order=asc"), &b).await;
    assert_eq!(r["messages"][0][0]["content"], "I like Bananas a lot");
    let (_, r) = s.get(&format!("/guilds/{gid}/messages/search?content=banana&limit=1&offset=1"), &b).await;
    assert_eq!((r["total_results"].clone(), r["messages"].as_array().unwrap().len()), (json!(2), 1));
    // Channel search and access checks.
    let (_, r) = s.get(&format!("/channels/{ch}/messages/search?content=bread"), &b).await;
    assert_eq!(r["total_results"], 1);
    let (st, _) = s.get(&format!("/channels/{hid}/messages/search?content=banana"), &b).await;
    assert_eq!(st, 403);
    let (st, _) = s.get(&format!("/guilds/{gid}/messages/search?offset=99999"), &b).await;
    assert_eq!(st, 400);
}

#[tokio::test]
async fn two_nodes_share_events() {
    // Two full servers on one database, joined by the postgres event bus.
    let channel = format!("dcb_test_{}", rand_suffix());
    let c1 = channel.clone();
    let Some(n1) = server_with(move |c| {
        c.bus.kind = "postgres".into();
        c.bus.channel = c1;
        c.gateway.resume_timeout_secs = 1;
    })
    .await
    else {
        return;
    };
    let c2 = channel.clone();
    let n2 = server_with(move |c| {
        c.bus.kind = "postgres".into();
        c.bus.channel = c2;
        c.gateway.resume_timeout_secs = 1;
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    let (a, a_id) = n1.user("node_a").await;
    let (b, b_id) = n2.user("node_b").await;
    let (_, ch) = n1.guild(&a).await;
    n2.join(&a, &ch, &b).await;

    let mut ga = Gw::connect(&n1, "v=9").await;
    ga.identify(&a, 0).await;
    let mut gb = Gw::connect(&n2, "v=9").await;
    gb.identify(&b, 0).await;
    // b coming online on node 2 reaches a on node 1.
    loop {
        let p = ga.wait("PRESENCE_UPDATE").await;
        if p["user"]["id"] == b_id && p["status"] == "online" {
            break;
        }
    }

    // A message sent through node 1's API reaches node 2's gateway, and back.
    let (st, _) = n1.post(&format!("/channels/{ch}/messages"), &a, json!({"content": "hello from node 1"})).await;
    assert_eq!(st, 200);
    assert_eq!(gb.wait("MESSAGE_CREATE").await["content"], "hello from node 1");
    n2.post(&format!("/channels/{ch}/messages"), &b, json!({"content": "hi from node 2"})).await;
    while ga.wait("MESSAGE_CREATE").await["content"] != "hi from node 2" {}

    // Events bigger than a NOTIFY payload go through the side table.
    let embeds: Vec<Value> = (0..10).map(|i| json!({"title": format!("e{i}"), "description": "x".repeat(2000)})).collect();
    let (st, m) = n1.post(&format!("/channels/{ch}/messages"), &a, json!({"content": "big", "embeds": embeds})).await;
    assert_eq!(st, 200, "{m}");
    let big = loop {
        let m = gb.wait("MESSAGE_CREATE").await;
        if m["content"] == "big" {
            break m;
        }
    };
    assert_eq!(big["embeds"].as_array().unwrap().len(), 10);

    // Node 1 knows b is online through node 2: a fresh READY there lists b.
    let mut ga2 = Gw::connect(&n1, "v=9").await;
    let ready = ga2.identify(&a, 0).await;
    let pres = ready["guilds"][0]["presences"].as_array().cloned().unwrap_or_default();
    assert!(pres.iter().any(|p| p["user"]["id"] == b_id && p["status"] == "online"), "presences: {pres:?}");

    // b leaves node 2: node 1 hears it.
    drop(gb);
    loop {
        let p = ga.wait("PRESENCE_UPDATE").await;
        if p["user"]["id"] == b_id && p["status"] == "offline" {
            break;
        }
    }
    let _ = a_id;
}

#[tokio::test]
async fn snowflake_ids_are_claimed_once() {
    let url = std::env::var("DCB_TEST_DATABASE_URL").unwrap_or_else(|_| "postgres://dcb@127.0.0.1/dcb_test".into());
    let Ok(db) = sqlx::postgres::PgPoolOptions::new().max_connections(4).acquire_timeout(Duration::from_secs(3)).connect(&url).await else { return };
    let (w1, p1, c1) = dcb::snowflake::claim_ids(&db).await.unwrap();
    let (w2, p2, _c2) = dcb::snowflake::claim_ids(&db).await.unwrap();
    assert_ne!((w1, p1), (w2, p2));
    // Released when the holding connection goes away.
    sqlx::Connection::close(c1.detach()).await.unwrap();
    let (w3, p3, _c3) = dcb::snowflake::claim_ids(&db).await.unwrap();
    assert_eq!((w3, p3), (w1, p1));
}

#[tokio::test]
async fn scheduled_events() {
    let Some(s) = server().await else { return };
    let (a, a_id) = s.user("event_owner").await;
    let (b, b_id) = s.user("event_member").await;
    let (gid, ch) = s.guild(&a).await;
    s.join(&a, &ch, &b).await;
    let mut gb = Gw::connect(&s, "v=9").await;
    gb.identify(&b, 0).await;

    let start = (chrono::Utc::now() + chrono::Duration::hours(2)).to_rfc3339();
    let end = (chrono::Utc::now() + chrono::Duration::hours(3)).to_rfc3339();
    // Members without Manage Events can't create; bad bodies are refused.
    let (_, roles) = s.get(&format!("/guilds/{gid}/roles"), &a).await;
    let everyone = roles.as_array().unwrap().iter().find(|r| r["id"] == gid).unwrap().clone();
    let perms: u64 = everyone["permissions"].as_str().unwrap().parse().unwrap();
    s.req(reqwest::Method::PATCH, &format!("/guilds/{gid}/roles/{gid}"), Some(&a), Some(json!({"permissions": (perms & !(1u64 << 44)).to_string()}))).await;
    let body = json!({"name": "Game night", "entity_type": 3, "privacy_level": 2, "scheduled_start_time": start, "scheduled_end_time": end, "entity_metadata": {"location": "The park"}, "description": "Bring snacks"});
    let (st, _) = s.post(&format!("/guilds/{gid}/scheduled-events"), &b, body.clone()).await;
    assert_eq!(st, 403);
    let (st, err) = s.post(&format!("/guilds/{gid}/scheduled-events"), &a, json!({"name": "x", "entity_type": 3, "privacy_level": 2, "scheduled_start_time": start})).await;
    assert_eq!(st, 400, "{err}");
    assert!(err["errors"]["scheduled_end_time"].is_object(), "{err}");

    let (st, ev) = s.post(&format!("/guilds/{gid}/scheduled-events"), &a, body).await;
    assert_eq!(st, 200, "{ev}");
    let eid = ev["id"].as_str().unwrap().to_string();
    assert_eq!(ev["entity_metadata"]["location"], "The park");
    assert_eq!(ev["status"], 1);
    assert_eq!(ev["creator"]["id"], a_id);
    assert_eq!(ev["user_count"], 1);
    assert_eq!(gb.wait("GUILD_SCHEDULED_EVENT_CREATE").await["id"], eid);

    // Interest.
    let (st, _) = s.req(reqwest::Method::PUT, &format!("/guilds/{gid}/scheduled-events/{eid}/users/@me"), Some(&b), None).await;
    assert_eq!(st, 204);
    let add = gb.wait("GUILD_SCHEDULED_EVENT_USER_ADD").await;
    assert_eq!((add["user_id"].clone(), add["guild_scheduled_event_id"].clone()), (json!(b_id), json!(eid)));
    let (_, users) = s.get(&format!("/guilds/{gid}/scheduled-events/{eid}/users?with_member=true"), &b).await;
    assert_eq!(users.as_array().unwrap().len(), 2);
    let (_, list) = s.get(&format!("/guilds/{gid}/scheduled-events?with_user_count=true"), &b).await;
    assert_eq!(list[0]["user_count"], 2);

    // READY carries it.
    let mut gb2 = Gw::connect(&s, "v=9").await;
    let ready = gb2.identify(&b, 0).await;
    let g = ready["guilds"].as_array().unwrap().iter().find(|g| g["id"] == gid).unwrap().clone();
    assert_eq!(g["guild_scheduled_events"][0]["id"], eid);

    // Start, then a bad transition, then finish.
    let (st, up) = s.req(reqwest::Method::PATCH, &format!("/guilds/{gid}/scheduled-events/{eid}"), Some(&a), Some(json!({"status": 2}))).await;
    assert_eq!(st, 200, "{up}");
    assert_eq!(gb.wait("GUILD_SCHEDULED_EVENT_UPDATE").await["status"], 2);
    let (st, _) = s.req(reqwest::Method::PATCH, &format!("/guilds/{gid}/scheduled-events/{eid}"), Some(&a), Some(json!({"status": 4}))).await;
    assert_eq!(st, 400);
    let (st, _) = s.req(reqwest::Method::PATCH, &format!("/guilds/{gid}/scheduled-events/{eid}"), Some(&a), Some(json!({"status": 3}))).await;
    assert_eq!(st, 200);
    let (_, list) = s.get(&format!("/guilds/{gid}/scheduled-events"), &b).await;
    assert_eq!(list.as_array().unwrap().len(), 0);
    let (st, _) = s.req(reqwest::Method::DELETE, &format!("/guilds/{gid}/scheduled-events/{eid}"), Some(&b), None).await;
    assert_eq!(st, 403);
    let (st, _) = s.req(reqwest::Method::DELETE, &format!("/guilds/{gid}/scheduled-events/{eid}"), Some(&a), None).await;
    assert_eq!(st, 204);
    let (st, _) = s.get(&format!("/guilds/{gid}/scheduled-events/{eid}"), &a).await;
    assert_eq!(st, 404);
}

#[tokio::test]
async fn rate_limits_shared_between_nodes() {
    let tweak = |c: &mut dcb::config::Config| {
        c.rate_limits.enabled = true;
        c.rate_limits.store = "postgres".into();
        c.rate_limits.message_limit = 2;
        c.rate_limits.message_window_ms = 60_000;
    };
    let Some(n1) = server_with(tweak).await else { return };
    let Some(n2) = server_with(tweak).await else { return };
    let (a, _) = n1.user("rl_shared").await;
    let (_, ch) = n1.guild(&a).await;
    let (st, _) = n1.post(&format!("/channels/{ch}/messages"), &a, json!({"content": "one"})).await;
    assert_eq!(st, 200);
    let (st, _) = n2.post(&format!("/channels/{ch}/messages"), &a, json!({"content": "two"})).await;
    assert_eq!(st, 200);
    // The third send is over the limit on either node, because both count in the same bucket.
    let r = n1.http.post(format!("{}/api/v9/channels/{ch}/messages", n1.api)).header("authorization", &a).json(&json!({"content": "three"})).send().await.unwrap();
    assert_eq!(r.status(), 429);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["global"], false);
    assert!(body["retry_after"].as_f64().unwrap() > 50.0, "{body}");
    let r = n2.http.post(format!("{}/api/v9/channels/{ch}/messages", n2.api)).header("authorization", &a).json(&json!({"content": "four"})).send().await.unwrap();
    assert_eq!(r.status(), 429);
    assert!(r.headers().get("retry-after").is_some());
    // Other routes still have their own buckets.
    let r = n2.http.get(format!("{}/api/v9/users/@me", n2.api)).header("authorization", &a).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert!(r.headers().get("x-ratelimit-bucket").is_some());
}

#[tokio::test]
async fn resume_on_another_node() {
    let channel = format!("dcb_test_{}", rand_suffix());
    let c1 = channel.clone();
    let Some(n1) = server_with(move |c| {
        c.bus.kind = "postgres".into();
        c.bus.channel = c1;
    })
    .await
    else {
        return;
    };
    let Some(n2) = server_with(move |c| {
        c.bus.kind = "postgres".into();
        c.bus.channel = channel;
    })
    .await
    else {
        return;
    };
    let (a, _) = n1.user("roamer").await;
    let (b, _) = n1.user("roam_friend").await;
    let (_, ch) = n1.guild(&a).await;
    n1.join(&a, &ch, &b).await;
    let mut gb = Gw::connect(&n1, "v=9").await;
    gb.identify(&b, 0).await;
    let mut g = Gw::connect(&n1, "v=9").await;
    let ready = g.identify(&a, MODERN_CAPS).await;
    let session_id = ready["session_id"].as_str().unwrap().to_string();
    let _ = g.wait("READY_SUPPLEMENTAL").await;
    let online = gb.wait("PRESENCE_UPDATE").await;
    assert_eq!(online["status"], "online");
    let seq = g.seq;
    drop(g);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (st, sent) = n1.post(&format!("/channels/{ch}/messages"), &b, json!({"content": "missed this"})).await;
    assert_eq!(st, 200);
    tokio::time::sleep(Duration::from_millis(300)).await;

    // The client comes back through a different process.
    let mut g2 = Gw::connect(&n2, "v=9").await;
    g2.send(json!({"op": 6, "d": {"token": a, "session_id": session_id, "seq": seq}})).await;
    let ev = g2.wait("MESSAGE_CREATE").await;
    assert_eq!(ev["id"], sent["id"]);
    g2.wait("RESUMED").await;
    // New events now reach it on the new process, with sequence numbers carrying on.
    let before = g2.seq;
    n2.post(&format!("/channels/{ch}/messages"), &b, json!({"content": "after resume"})).await;
    loop {
        let ev = g2.wait("MESSAGE_CREATE").await;
        if ev["content"] == "after resume" {
            break;
        }
    }
    assert!(g2.seq > before);
    // The friend never saw the user go offline during the move.
    assert!(gb.none_within(1500, "PRESENCE_UPDATE").await);
    // The old session is gone: resuming it again on the first process fails.
    let mut g3 = Gw::connect(&n1, "v=9").await;
    g3.send(json!({"op": 6, "d": {"token": a, "session_id": "not-a-session", "seq": 1}})).await;
    let v = g3.recv().await;
    assert_eq!(v["op"], 9);
}

/// A tiny in-memory S3 (path style): enough of PUT, GET, DELETE, copy and ListObjectsV2.
async fn fake_s3() -> (String, Arc<std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>>) {
    use axum::extract::{Path, Query, State};
    use axum::http::HeaderMap;
    use axum::response::IntoResponse;
    type Store = Arc<std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>>;
    let store: Store = Default::default();
    fn signed(h: &HeaderMap) -> bool {
        h.get("authorization").and_then(|v| v.to_str().ok()).is_some_and(|v| v.starts_with("AWS4-HMAC-SHA256 Credential=test-key/") && v.contains("Signature="))
            && h.contains_key("x-amz-date")
    }
    async fn object(State(s): State<Store>, method: axum::http::Method, Path((bucket, key)): Path<(String, String)>, h: HeaderMap, body: axum::body::Bytes) -> axum::response::Response {
        if !signed(&h) || bucket != "media" {
            return StatusCode::FORBIDDEN.into_response();
        }
        let mut m = s.lock().unwrap();
        match method.as_str() {
            "PUT" => {
                if let Some(src) = h.get("x-amz-copy-source").and_then(|v| v.to_str().ok()) {
                    let src = src.trim_start_matches("/media/").replace("%20", " ");
                    let Some(d) = m.get(&src).cloned() else { return StatusCode::NOT_FOUND.into_response() };
                    m.insert(key, d);
                } else {
                    m.insert(key, body.to_vec());
                }
                StatusCode::OK.into_response()
            }
            "GET" => match m.get(&key) {
                Some(d) => d.clone().into_response(),
                None => StatusCode::NOT_FOUND.into_response(),
            },
            "DELETE" => {
                m.remove(&key);
                StatusCode::NO_CONTENT.into_response()
            }
            _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
        }
    }
    async fn list(State(s): State<Store>, Path(bucket): Path<String>, Query(q): Query<std::collections::HashMap<String, String>>, h: HeaderMap) -> axum::response::Response {
        if !signed(&h) || bucket != "media" {
            return StatusCode::FORBIDDEN.into_response();
        }
        let prefix = q.get("prefix").cloned().unwrap_or_default();
        let m = s.lock().unwrap();
        let items: String = m
            .keys()
            .filter(|k| k.starts_with(&prefix) && !k[prefix.len()..].contains('/'))
            .map(|k| format!("<Contents><Key>{k}</Key><LastModified>2020-01-01T00:00:00.000Z</LastModified></Contents>"))
            .collect();
        format!("<ListBucketResult><IsTruncated>false</IsTruncated>{items}</ListBucketResult>").into_response()
    }
    let app = axum::Router::new()
        .route("/{bucket}", axum::routing::get(list))
        .route("/{bucket}/{*key}", axum::routing::any(object))
        .with_state(store.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (url, store)
}

#[tokio::test]
async fn s3_storage() {
    let (endpoint, store) = fake_s3().await;
    let s3cfg = dcb::config::S3Config {
        endpoint: endpoint.clone(),
        bucket: "media".into(),
        access_key: "test-key".into(),
        secret_key: "test-secret".into(),
        prefix: "dcb/".into(),
        ..Default::default()
    };
    let c = s3cfg.clone();
    let Some(s) = server_with(move |cfg| {
        cfg.cdn.storage = "s3".into();
        cfg.cdn.s3 = c;
    })
    .await
    else {
        return;
    };
    let (a, _) = s.user("s3user").await;
    let (_, ch) = s.guild(&a).await;
    // An avatar lands in the bucket and the CDN serves it from there.
    let (st, me) = s.req(reqwest::Method::PATCH, "/users/@me", Some(&a), Some(json!({"avatar": format!("data:image/png;base64,{PNG_1X1}")}))).await;
    assert_eq!(st, 200, "{me}");
    let hash = me["avatar"].as_str().unwrap();
    assert!(store.lock().unwrap().keys().any(|k| k.starts_with("dcb/avatars/") && k.ends_with(hash)));
    let got = s.http.get(format!("{}/avatars/{}/{hash}.png", s.cdn, me["id"].as_str().unwrap())).send().await.unwrap();
    assert_eq!(got.status(), 200);
    // Attachment upload slot with a space in the name, then the message.
    let (_, slots) = s.post(&format!("/channels/{ch}/attachments"), &a, json!({"files": [{"id": "1", "filename": "my notes.txt", "file_size": 5}]})).await;
    let slot = &slots["attachments"][0];
    assert_eq!(s.http.put(slot["upload_url"].as_str().unwrap()).body("hello").send().await.unwrap().status(), 200);
    let (st, m) = s.post(&format!("/channels/{ch}/messages"), &a, json!({"attachments": [{"id": "1", "filename": "my notes.txt", "uploaded_filename": slot["upload_filename"]}]})).await;
    assert_eq!(st, 200, "{m}");
    let url = m["attachments"][0]["url"].as_str().unwrap().to_string();
    let got = s.http.get(&url).send().await.unwrap();
    assert_eq!(got.status(), 200);
    assert_eq!(got.text().await.unwrap(), "hello");

    // Rename and sweep straight on the storage.
    let st3 = dcb::s3::S3Storage::new(&s3cfg).unwrap();
    use dcb::storage::Storage;
    st3.put("pending/old one", b"x").await.unwrap();
    st3.rename("pending/old one", "kept/new").await.unwrap();
    assert_eq!(st3.get("kept/new").await.unwrap().as_deref(), Some(&b"x"[..]));
    assert_eq!(st3.get("pending/old one").await.unwrap(), None);
    st3.put("pending/stale", b"y").await.unwrap();
    assert_eq!(st3.sweep("pending", Duration::from_secs(60)).await.unwrap(), 1);
    assert_eq!(st3.get("pending/stale").await.unwrap(), None);
}

// ---- voice -----------------------------------------------------------------

/// Waits for both VOICE_STATE_UPDATE (for this user) and VOICE_SERVER_UPDATE.
async fn voice_join(g: &mut Gw, uid: &str, gid: &str, ch: Option<&str>) -> (Value, Option<Value>) {
    g.send(json!({"op": 4, "d": {"guild_id": gid, "channel_id": ch, "self_mute": false, "self_deaf": false}})).await;
    let (mut st, mut sv) = (None, None);
    while st.is_none() || (ch.is_some() && sv.is_none()) {
        let v = g.recv().await;
        if v["t"] == "VOICE_STATE_UPDATE" && v["d"]["user_id"] == uid {
            st = Some(v["d"].clone());
        } else if v["t"] == "VOICE_SERVER_UPDATE" {
            sv = Some(v["d"].clone());
        }
    }
    (st.unwrap(), sv)
}

struct Vc {
    ws: Ws,
    udp: tokio::net::UdpSocket,
    ssrc: u32,
    key: [u8; 32],
    mode: dcb::voice::Mode,
}

impl Vc {
    async fn recv(ws: &mut Ws, op: u64) -> Value {
        loop {
            let m = tokio::time::timeout(Duration::from_secs(5), ws.next()).await.expect("voice timed out").expect("closed").unwrap();
            if let Message::Text(t) = m {
                let v: Value = serde_json::from_str(&t).unwrap();
                if v["op"] == op {
                    return v["d"].clone();
                }
            } else if let Message::Close(f) = m {
                panic!("voice closed: {f:?}");
            }
        }
    }

    async fn connect(s: &Server, server_update: &Value, gid: &str, uid: &str, session: &str, mode: dcb::voice::Mode) -> Vc {
        Vc::connect_dave(s, server_update, gid, uid, session, mode, 0).await
    }

    /// Like `connect`, offering DAVE up to `dave` (the room's version must match).
    async fn connect_dave(s: &Server, server_update: &Value, gid: &str, uid: &str, session: &str, mode: dcb::voice::Mode, dave: u64) -> Vc {
        Vc::connect_with(s, server_update, gid, uid, session, mode, json!({"max_dave_protocol_version": dave}), json!([])).await.0
    }

    /// Connects with extra Identify fields and these codecs; also returns Ready
    /// and the Session Description.
    #[allow(clippy::too_many_arguments)]
    async fn connect_with(s: &Server, server_update: &Value, gid: &str, uid: &str, session: &str, mode: dcb::voice::Mode, extra: Value, codecs: Value) -> (Vc, Value, Value) {
        assert_eq!(server_update["endpoint"], s.voice);
        let dave = extra["max_dave_protocol_version"].as_u64().unwrap_or(0);
        let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{}/?v=8", s.voice)).await.unwrap();
        let hello = Vc::recv(&mut ws, 8).await;
        assert!(hello["heartbeat_interval"].as_u64().unwrap() > 0);
        let mut ident = json!({"op": 0, "d": {"server_id": gid, "user_id": uid, "session_id": session, "token": server_update["token"], "max_dave_protocol_version": dave}});
        for (k, v) in extra.as_object().unwrap() {
            ident["d"][k] = v.clone();
        }
        ws.send(Message::Text(ident.to_string().into())).await.unwrap();
        let ready = Vc::recv(&mut ws, 2).await;
        let ssrc = ready["ssrc"].as_u64().unwrap() as u32;
        assert!(ready["modes"].as_array().unwrap().contains(&json!(mode.name())));

        // IP discovery, exactly as clients do it.
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = format!("{}:{}", ready["ip"].as_str().unwrap(), ready["port"]);
        let mut req = [0u8; 74];
        req[0..4].copy_from_slice(&[0, 1, 0, 70]);
        req[4..8].copy_from_slice(&ssrc.to_be_bytes());
        udp.send_to(&req, &target).await.unwrap();
        let mut buf = [0u8; 100];
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), udp.recv_from(&mut buf)).await.expect("no discovery reply").unwrap();
        assert_eq!(n, 74);
        assert_eq!(&buf[0..2], &[0, 2]);
        let ip_end = buf[8..72].iter().position(|&b| b == 0).unwrap() + 8;
        let ip = std::str::from_utf8(&buf[8..ip_end]).unwrap().to_string();
        let port = u16::from_be_bytes([buf[72], buf[73]]);
        assert_eq!((ip.as_str(), port), ("127.0.0.1", udp.local_addr().unwrap().port()));
        udp.connect(&target).await.unwrap();

        let select = json!({"op": 1, "d": {"protocol": "udp", "data": {"address": ip, "port": port, "mode": mode.name()}, "codecs": codecs}});
        ws.send(Message::Text(select.to_string().into())).await.unwrap();
        let desc = Vc::recv(&mut ws, 4).await;
        assert_eq!(desc["mode"], mode.name());
        assert_eq!(desc["dave_protocol_version"], dave);
        let key: Vec<u8> = desc["secret_key"].as_array().unwrap().iter().map(|b| b.as_u64().unwrap() as u8).collect();
        (Vc { ws, udp, ssrc, key: key.try_into().unwrap(), mode }, ready, desc)
    }

    /// An RTP packet on any SSRC with any payload type.
    async fn send_rtp(&self, ssrc: u32, pt: u8, seq: u16, payload: &[u8], counter: u32) {
        let mut h = vec![0x80, 0x80 | pt];
        h.extend_from_slice(&seq.to_be_bytes());
        h.extend_from_slice(&(seq as u32 * 3000).to_be_bytes());
        h.extend_from_slice(&ssrc.to_be_bytes());
        let pkt = dcb::voice::crypto::seal(self.mode, &self.key, &h, payload, counter).unwrap();
        self.udp.send(&pkt).await.unwrap();
    }

    /// The next media packet: (ssrc, payload type, payload).
    async fn recv_rtp(&self, ms: u64) -> Option<(u32, u8, Vec<u8>)> {
        let mut buf = [0u8; 2000];
        let until = tokio::time::Instant::now() + Duration::from_millis(ms);
        loop {
            let n = tokio::time::timeout_at(until, self.udp.recv(&mut buf)).await.ok()?.unwrap();
            if dcb::voice::rtcp::is_rtcp(&buf[..n]) {
                continue;
            }
            let (_, plain) = dcb::voice::crypto::open(self.mode, &self.key, &buf[..n]).expect("packet decrypts with my key");
            return Some((u32::from_be_bytes(buf[8..12].try_into().unwrap()), buf[1] & 0x7f, plain));
        }
    }

    async fn send_op(&mut self, op: u64, d: Value) {
        self.ws.send(Message::Text(json!({"op": op, "d": d}).to_string().into())).await.unwrap();
    }

    async fn send_audio(&self, seq: u16, payload: &[u8], counter: u32) {
        let mut h = vec![0x80, 0x78];
        h.extend_from_slice(&seq.to_be_bytes());
        h.extend_from_slice(&(seq as u32 * 960).to_be_bytes());
        h.extend_from_slice(&self.ssrc.to_be_bytes());
        let pkt = dcb::voice::crypto::seal(self.mode, &self.key, &h, payload, counter).unwrap();
        self.udp.send(&pkt).await.unwrap();
    }

    /// The next media packet, decrypted: (ssrc, payload), or None after `ms`.
    /// RTCP in between is skipped.
    async fn recv_audio(&self, ms: u64) -> Option<(u32, Vec<u8>)> {
        let mut buf = [0u8; 2000];
        let until = tokio::time::Instant::now() + Duration::from_millis(ms);
        loop {
            let n = tokio::time::timeout_at(until, self.udp.recv(&mut buf)).await.ok()?.unwrap();
            if dcb::voice::rtcp::is_rtcp(&buf[..n]) {
                continue;
            }
            let (_, plain) = dcb::voice::crypto::open(self.mode, &self.key, &buf[..n]).expect("packet decrypts with my key");
            return Some((u32::from_be_bytes(buf[8..12].try_into().unwrap()), plain));
        }
    }

    /// The next RTCP packet, decrypted whole, skipping media.
    async fn recv_rtcp(&self, ms: u64) -> Option<Vec<u8>> {
        let mut buf = [0u8; 2000];
        let until = tokio::time::Instant::now() + Duration::from_millis(ms);
        loop {
            let n = tokio::time::timeout_at(until, self.udp.recv(&mut buf)).await.ok()?.unwrap();
            if dcb::voice::rtcp::is_rtcp(&buf[..n]) {
                return Some(dcb::voice::crypto::open_rtcp(self.mode, &self.key, &buf[..n]).expect("RTCP decrypts with my key"));
            }
        }
    }
}

#[tokio::test]
async fn voice_camera_video_simulcast_and_codecs() {
    let Some(s) = server_with(|c| c.voice.rtcp_report_interval_ms = 0).await else { return };
    let (a, aid) = s.user("cam_a").await;
    let (b, bid) = s.user("cam_b").await;
    let (gid, general) = s.guild(&a).await;
    s.join(&a, &general, &b).await;
    let (_, vc) = s.post(&format!("/guilds/{gid}/channels"), &a, json!({"name": "Cams", "type": 2})).await;
    let vch = vc["id"].as_str().unwrap().to_string();
    let mut ga = Gw::connect(&s, "v=9&encoding=json").await;
    let sa = ga.identify(&a, MODERN_CAPS).await["session_id"].as_str().unwrap().to_string();
    let mut gb = Gw::connect(&s, "v=9&encoding=json").await;
    let sb = gb.identify(&b, MODERN_CAPS).await["session_id"].as_str().unwrap().to_string();
    let (_, server_a) = voice_join(&mut ga, &aid, &gid, Some(&vch)).await;
    let (_, server_b) = voice_join(&mut gb, &bid, &gid, Some(&vch)).await;

    let codecs_a = json!([
        {"name": "opus", "type": "audio", "priority": 1000, "payload_type": 120},
        {"name": "H264", "type": "video", "priority": 1000, "payload_type": 103, "rtx_payload_type": 104},
        {"name": "VP8", "type": "video", "priority": 2000, "payload_type": 107, "rtx_payload_type": 108}]);
    let codecs_b = json!([
        {"name": "opus", "type": "audio", "priority": 1000, "payload_type": 111},
        {"name": "H264", "type": "video", "priority": 1000, "payload_type": 105, "rtx_payload_type": 106},
        {"name": "VP8", "type": "video", "priority": 2000, "payload_type": 109, "rtx_payload_type": 110}]);
    let simulcast = json!({"video": true, "streams": [{"type": "video", "rid": "100", "quality": 100}, {"type": "video", "rid": "50", "quality": 50}]});
    let (mut va, ready, desc) = Vc::connect_with(&s, &server_a.unwrap(), &gid, &aid, &sa, dcb::voice::Mode::Aes256Gcm, simulcast, codecs_a).await;
    let (hi, lo) = (va.ssrc + 1, va.ssrc + 3);
    // Ready assigns a primary and an RTX SSRC to each offered layer.
    assert_eq!(ready["streams"], json!([
        {"type": "video", "rid": "100", "quality": 100, "ssrc": hi, "rtx_ssrc": hi + 1, "active": false},
        {"type": "video", "rid": "50", "quality": 50, "ssrc": lo, "rtx_ssrc": lo + 1, "active": false}]));
    assert_eq!(desc["video_codec"], "H264");
    let (mut vb, _, desc_b) = Vc::connect_with(&s, &server_b.unwrap(), &gid, &bid, &sb, dcb::voice::Mode::XChaCha20Poly1305, json!({"video": true}), codecs_b).await;
    assert_eq!(desc_b["video_codec"], "H264");
    assert_eq!(Vc::recv(&mut vb.ws, 18).await, json!({"user_id": aid, "flags": null}));
    assert_eq!(Vc::recv(&mut vb.ws, 20).await, json!({"user_id": aid, "platform": null}));
    vb.send_op(16, json!({})).await;
    assert!(Vc::recv(&mut vb.ws, 16).await["voice"].is_string());
    // No Route is accepted, not a reason to close.
    vb.send_op(32, json!({})).await;

    // A turns its camera on; B learns A's layers, cleaned of send-only fields.
    va.send_op(12, json!({"audio_ssrc": va.ssrc, "video_ssrc": hi, "rtx_ssrc": hi + 1, "streams": [
        {"type": "video", "rid": "100", "ssrc": hi, "rtx_ssrc": hi + 1, "active": true, "quality": 100, "max_bitrate": 2500000, "max_framerate": 30, "max_resolution": {"type": "fixed", "width": 1280, "height": 720}},
        {"type": "video", "rid": "50", "ssrc": lo, "rtx_ssrc": lo + 1, "active": true, "quality": 50, "max_bitrate": 600000, "max_framerate": 30, "max_resolution": {"type": "fixed", "width": 640, "height": 360}}]})).await;
    let v = Vc::recv(&mut vb.ws, 12).await;
    assert_eq!((v["user_id"].clone(), v["audio_ssrc"].clone(), v["video_ssrc"].clone()), (json!(aid), json!(va.ssrc), json!(hi)));
    assert!(v.get("rtx_ssrc").is_none() && v["streams"][0].get("max_bitrate").is_none());
    assert_eq!(v["streams"][1]["max_resolution"]["width"], 640);
    // A is told to send the full layer (B wants everything by default), not the small one.
    let want = loop {
        let w = Vc::recv(&mut va.ws, 15).await;
        if w[hi.to_string()] == 100 {
            break w;
        }
    };
    assert_eq!(want[lo.to_string()], 0);

    // Both layers come in; B gets only the full one, with its own H264 payload type.
    va.send_rtp(lo, 103, 1, b"small frame", 0).await;
    va.send_rtp(hi, 103, 1, b"big frame", 1).await;
    assert_eq!(vb.recv_rtp(2000).await.unwrap(), (hi, 105, b"big frame".to_vec()));
    va.send_rtp(hi + 1, 104, 2, b"big retransmit", 2).await;
    assert_eq!(vb.recv_rtp(2000).await.unwrap(), (hi + 1, 106, b"big retransmit".to_vec()));
    va.send_rtp(va.ssrc, 120, 1, b"voice", 3).await;
    assert_eq!(vb.recv_rtp(2000).await.unwrap(), (va.ssrc, 111, b"voice".to_vec()));

    // B shrinks A's tile: A is told to send only the small layer, and asked for a keyframe on it.
    vb.send_op(15, json!({hi.to_string(): 50, "pixelCounts": {hi.to_string(): 230400.0}})).await;
    let w = Vc::recv(&mut va.ws, 15).await;
    assert_eq!((w[hi.to_string()].clone(), w[lo.to_string()].clone()), (json!(0), json!(50)));
    va.send_rtp(hi, 103, 3, b"big again", 4).await;
    va.send_rtp(lo, 103, 2, b"small again", 5).await;
    assert_eq!(vb.recv_rtp(2000).await.unwrap(), (lo, 105, b"small again".to_vec()));
    loop {
        let p = va.recv_rtcp(2000).await.expect("keyframe request for the small layer");
        if p[1] == 206 && p[8..12] == lo.to_be_bytes() {
            break;
        }
    }
    // Quality 0 turns A's video off for B, audio still flows.
    vb.send_op(15, json!({"any": 0})).await;
    let w = Vc::recv(&mut va.ws, 15).await;
    assert_eq!((w[hi.to_string()].clone(), w[lo.to_string()].clone()), (json!(0), json!(0)));
    va.send_rtp(lo, 103, 3, b"nobody", 6).await;
    va.send_rtp(va.ssrc, 120, 2, b"still talking", 7).await;
    assert_eq!(vb.recv_rtp(2000).await.unwrap().2, b"still talking");

    // B stops decoding H264: A switches to VP8, which both handle.
    vb.send_op(14, json!({"codecs": [
        {"name": "opus", "type": "audio", "priority": 1000, "payload_type": 111},
        {"name": "VP8", "type": "video", "priority": 1000, "payload_type": 109, "rtx_payload_type": 110}]})).await;
    assert_eq!(Vc::recv(&mut va.ws, 14).await, json!({"video_codec": "VP8"}));

    // A turns the camera off: B sees an empty video state.
    va.send_op(12, json!({"audio_ssrc": va.ssrc, "video_ssrc": 0, "rtx_ssrc": 0, "streams": []})).await;
    let v = Vc::recv(&mut vb.ws, 12).await;
    assert_eq!((v["video_ssrc"].clone(), v["streams"].clone()), (json!(0), json!([])));
}

#[tokio::test]
async fn voice_token_dies_with_the_voice_state() {
    let Some(s) = server().await else { return };
    let (a, aid) = s.user("vleave").await;
    let (gid, _) = s.guild(&a).await;
    let (_, vc) = s.post(&format!("/guilds/{gid}/channels"), &a, json!({"name": "Lounge", "type": 2})).await;
    let vch = vc["id"].as_str().unwrap().to_string();
    let mut ga = Gw::connect(&s, "v=9&encoding=json").await;
    let ra = ga.identify(&a, MODERN_CAPS).await;
    let sa = ra["session_id"].as_str().unwrap().to_string();
    voice_join(&mut ga, &aid, &gid, Some(&vch)).await;
    // The web client's Disconnect button sends no guild id at all; that leaves too.
    let (left, _) = voice_join(&mut ga, &aid, "", None).await;
    assert_eq!(left["channel_id"], Value::Null);
    let (_, server_a) = voice_join(&mut ga, &aid, &gid, Some(&vch)).await;
    let token = server_a.unwrap()["token"].clone();
    // Leaving (or being kicked) removes the voice state; the token is still unexpired.
    voice_join(&mut ga, &aid, &gid, None).await;
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{}/?v=8", s.voice)).await.unwrap();
    Vc::recv(&mut ws, 8).await;
    let ident = json!({"op": 0, "d": {"server_id": gid, "user_id": aid, "session_id": sa, "token": token}});
    ws.send(Message::Text(ident.to_string().into())).await.unwrap();
    let code = loop {
        match tokio::time::timeout(Duration::from_secs(5), ws.next()).await.expect("voice timed out") {
            Some(Ok(Message::Close(f))) => break f.map(|f| u16::from(f.code)),
            Some(Ok(_)) => continue,
            _ => break None,
        }
    };
    assert_eq!(code, Some(4004));
    // Oversized frames are refused.
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{}/?v=8", s.voice)).await.unwrap();
    Vc::recv(&mut ws, 8).await;
    let _ = ws.send(Message::Text("x".repeat(100 * 1024).into())).await;
    let closed = loop {
        match tokio::time::timeout(Duration::from_secs(5), ws.next()).await.expect("voice timed out") {
            Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break true,
            Some(Ok(_)) => continue,
        }
    };
    assert!(closed);
}

#[tokio::test]
async fn voice_channels_carry_audio() {
    let Some(s) = server_with(|c| c.voice.rtcp_report_interval_ms = 200).await else { return };
    let (a, aid) = s.user("va").await;
    let (b, bid) = s.user("vb").await;
    let (gid, general) = s.guild(&a).await;
    s.join(&a, &general, &b).await;
    let (st, vc) = s.post(&format!("/guilds/{gid}/channels"), &a, json!({"name": "Lounge", "type": 2, "bitrate": 64000})).await;
    assert_eq!(st, 200, "{vc}");
    let vch = vc["id"].as_str().unwrap().to_string();

    let mut ga = Gw::connect(&s, "v=9&encoding=json").await;
    let ra = ga.identify(&a, MODERN_CAPS).await;
    let mut gb = Gw::connect(&s, "v=9&encoding=json").await;
    let rb = gb.identify(&b, MODERN_CAPS).await;
    let (sa, sb) = (ra["session_id"].as_str().unwrap().to_string(), rb["session_id"].as_str().unwrap().to_string());

    let (state_a, server_a) = voice_join(&mut ga, &aid, &gid, Some(&vch)).await;
    assert_eq!(state_a["channel_id"], vch.as_str());
    assert_eq!(state_a["session_id"], sa.as_str());
    let seen_by_b = gb.wait("VOICE_STATE_UPDATE").await;
    assert_eq!(seen_by_b["user_id"], aid.as_str());
    let (_, server_b) = voice_join(&mut gb, &bid, &gid, Some(&vch)).await;

    let (st, vs) = s.get(&format!("/guilds/{gid}/voice-states/{aid}"), &b).await;
    assert_eq!((st, vs["channel_id"].clone()), (StatusCode::OK, json!(vch)));

    let mut va = Vc::connect(&s, &server_a.unwrap(), &gid, &aid, &sa, dcb::voice::Mode::Aes256Gcm).await;
    let mut vb = Vc::connect(&s, &server_b.unwrap(), &gid, &bid, &sb, dcb::voice::Mode::XChaCha20Poly1305).await;
    // B is introduced to A, and A to B.
    assert_eq!(Vc::recv(&mut va.ws, 11).await["user_ids"], json!([bid]));
    let intro = Vc::recv(&mut vb.ws, 5).await;
    assert_eq!((intro["user_id"].clone(), intro["ssrc"].clone()), (json!(aid), json!(va.ssrc)));

    va.send_op(5, json!({"speaking": 1, "delay": 0, "ssrc": va.ssrc})).await;
    let sp = Vc::recv(&mut vb.ws, 5).await;
    assert_eq!((sp["user_id"].clone(), sp["speaking"].clone()), (json!(aid), json!(1)));

    // Audio from A reaches B, re-encrypted with B's own key and mode.
    va.send_audio(1, b"opus frame one", 0).await;
    let (ssrc, payload) = vb.recv_audio(3000).await.expect("B hears A");
    assert_eq!((ssrc, payload.as_slice()), (va.ssrc, &b"opus frame one"[..]));
    vb.send_audio(1, b"reply", 0).await;
    assert_eq!(va.recv_audio(3000).await.expect("A hears B").1, b"reply");
    // A packet sealed with the wrong key goes nowhere.
    let mut h = vec![0x80, 0x78, 0, 2, 0, 0, 0, 0];
    h.extend_from_slice(&va.ssrc.to_be_bytes());
    va.udp.send(&dcb::voice::crypto::seal(va.mode, &[9; 32], &h, b"forged", 1).unwrap()).await.unwrap();
    assert!(vb.recv_audio(300).await.is_none());

    // UDP pings are answered with the same sequence number.
    va.udp.send(&[0x13, 0x37, 0xca, 0xfe, 0, 0, 0, 7]).await.unwrap();
    let mut buf = [0u8; 64];
    let n = loop {
        let n = tokio::time::timeout(Duration::from_secs(2), va.udp.recv(&mut buf)).await.expect("no pong").unwrap();
        if n == 8 {
            break n;
        }
    };
    assert_eq!(&buf[..n], &[0x13, 0x37, 0xf0, 0x0d, 0, 0, 0, 7]);

    // The server reports on what it received from A: one packet, nothing lost.
    let rr = va.recv_rtcp(2000).await.expect("receiver report");
    assert_eq!(rr[1], 201, "{rr:?}");
    let block = rr[8..].chunks(24).find(|b| b[0..4] == va.ssrc.to_be_bytes()).expect("a block for A's audio");
    assert_eq!(&block[4..8], &[0, 0, 0, 0]);
    // B asks for a keyframe of A's video: the request reaches A, and only A.
    let mut pli = vec![0x81, 206, 0, 2];
    pli.extend_from_slice(&vb.ssrc.to_be_bytes());
    pli.extend_from_slice(&(va.ssrc + 1).to_be_bytes());
    vb.udp.send(&dcb::voice::crypto::seal_rtcp(vb.mode, &vb.key, &pli, 9).unwrap()).await.unwrap();
    let got = loop {
        let p = va.recv_rtcp(2000).await.expect("PLI forwarded to A");
        if p[1] == 206 {
            break p;
        }
    };
    assert_eq!(got, pli);

    // The owner disconnects B: B's state clears and A's voice connection is told.
    let (st, v) = s.req(reqwest::Method::PATCH, &format!("/guilds/{gid}/members/{bid}"), Some(&a), Some(json!({"channel_id": null}))).await;
    assert!(st.is_success(), "{st} {v}");
    let left = gb.wait("VOICE_STATE_UPDATE").await;
    assert_eq!((left["user_id"].clone(), left["channel_id"].clone()), (json!(bid), Value::Null));
    assert_eq!(Vc::recv(&mut va.ws, 13).await["user_id"], json!(bid));
    // Drop whatever reached B before it left; after that nothing arrives, reports included.
    let mut buf = [0u8; 2000];
    while tokio::time::timeout(Duration::from_millis(50), vb.udp.recv(&mut buf)).await.is_ok() {}
    va.send_audio(3, b"anyone?", 2).await;
    assert!(tokio::time::timeout(Duration::from_millis(600), vb.udp.recv(&mut buf)).await.is_err(), "B no longer receives");
    let (st, err) = s.get(&format!("/guilds/{gid}/voice-states/{bid}"), &a).await;
    assert_eq!((st, err["code"].clone()), (StatusCode::NOT_FOUND, json!(10065)));

    // A leaves on its own; a bad token is refused.
    let (left, _) = voice_join(&mut ga, &aid, &gid, None).await;
    assert_eq!(left["channel_id"], Value::Null);
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{}/?v=8", s.voice)).await.unwrap();
    Vc::recv(&mut ws, 8).await;
    ws.send(Message::Text(json!({"op": 0, "d": {"server_id": gid, "user_id": aid, "session_id": sa, "token": "nope"}}).to_string().into())).await.unwrap();
    loop {
        match tokio::time::timeout(Duration::from_secs(5), ws.next()).await.unwrap() {
            Some(Ok(Message::Close(Some(f)))) => {
                assert_eq!(u16::from(f.code), 4004);
                break;
            }
            Some(Ok(_)) => continue,
            other => panic!("expected close, got {other:?}"),
        }
    }
}

/// Opcode 4 for a DM call; returns my voice state and the voice server, skipping other events.
async fn dm_voice(g: &mut Gw, uid: &str, ch: Option<&str>) -> (Value, Option<Value>) {
    g.send(json!({"op": 4, "d": {"guild_id": null, "channel_id": ch, "self_mute": false, "self_deaf": false}})).await;
    let (mut st, mut sv) = (None, None);
    while st.is_none() || (ch.is_some() && sv.is_none()) {
        let v = g.recv().await;
        if v["t"] == "VOICE_STATE_UPDATE" && v["d"]["user_id"] == uid {
            st = Some(v["d"].clone());
        } else if v["t"] == "VOICE_SERVER_UPDATE" {
            sv = Some(v["d"].clone());
        }
    }
    (st.unwrap(), sv)
}

#[tokio::test]
async fn dm_calls_ring_connect_and_end() {
    let Some(s) = server().await else { return };
    let (a, aid) = s.user("ca").await;
    let (b, bid) = s.user("cb").await;
    let (st, dm) = s.post("/users/@me/channels", &a, json!({"recipient_id": bid})).await;
    assert_eq!(st, 200, "{dm}");
    let dm = dm["id"].as_str().unwrap().to_string();

    let mut ga = Gw::connect(&s, "v=9&encoding=json").await;
    let ra = ga.identify(&a, MODERN_CAPS).await;
    let mut gb = Gw::connect(&s, "v=9&encoding=json").await;
    let rb = gb.identify(&b, MODERN_CAPS).await;
    let (sa, sb) = (ra["session_id"].as_str().unwrap().to_string(), rb["session_id"].as_str().unwrap().to_string());

    let (st, el) = s.get(&format!("/channels/{dm}/call"), &a).await;
    assert_eq!((st, el["ringable"].clone()), (StatusCode::OK, json!(true)));

    // A starts the call: a call message is posted and B is rung.
    let (state_a, server_a) = dm_voice(&mut ga, &aid, Some(&dm)).await;
    assert_eq!((state_a["channel_id"].clone(), state_a.get("guild_id").cloned().unwrap_or(Value::Null)), (json!(dm), Value::Null));
    let server_a = server_a.unwrap();
    assert_eq!(server_a["guild_id"], Value::Null);
    assert_eq!(server_a["channel_id"], dm.as_str());
    let msg = gb.wait("MESSAGE_CREATE").await;
    assert_eq!((msg["type"].clone(), msg["call"]["participants"].clone()), (json!(3), json!([aid])));
    assert_eq!(msg["call"]["ended_timestamp"], Value::Null);
    let call = gb.wait("CALL_CREATE").await;
    assert_eq!(call["channel_id"], dm.as_str());
    assert_eq!(call["message_id"], msg["id"]);
    assert_eq!(call["ringing"], json!([bid]));
    assert_eq!(call["ongoing_rings"].as_object().map(|o| o.keys().cloned().collect::<Vec<_>>()), Some(vec![bid.to_string()]));
    assert_eq!(call["voice_states"][0]["user_id"], aid.as_str());

    // B declines the ring, A rings again.
    let (st, _) = s.req(reqwest::Method::POST, &format!("/channels/{dm}/call/stop-ringing"), Some(&b), Some(json!({}))).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let upd = gb.wait("CALL_UPDATE").await;
    assert_eq!((upd["ringing"].clone(), upd["ongoing_rings"].clone()), (json!([]), json!({})));
    assert_eq!(ga.wait("CALL_UPDATE").await["ringing"], json!([]));
    let (st, _) = s.req(reqwest::Method::POST, &format!("/channels/{dm}/call/ring"), Some(&a), Some(json!({"recipients": null}))).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_eq!(gb.wait("CALL_UPDATE").await["ringing"], json!([bid]));
    assert_eq!(ga.wait("CALL_UPDATE").await["ringing"], json!([bid]));

    // Asking for the call over the gateway (opcode 13) gets CALL_CREATE again.
    gb.send(json!({"op": 13, "d": {"channel_id": dm}})).await;
    assert_eq!(gb.wait("CALL_CREATE").await["ringing"], json!([bid]));
    // A client that connects with AUTO_CALL_CONNECT is told about the call right after READY.
    let mut gb2 = Gw::connect(&s, "v=9&encoding=json").await;
    gb2.identify(&b, MODERN_CAPS | 1 << 12).await;
    assert_eq!(gb2.wait("CALL_CREATE").await["channel_id"], dm.as_str());
    drop(gb2);

    // B picks up: the ring stops and both connect to the voice server.
    let (_, server_b) = dm_voice(&mut gb, &bid, Some(&dm)).await;
    assert_eq!(ga.wait("CALL_UPDATE").await["ringing"], json!([]));
    let mut va = Vc::connect(&s, &server_a, &dm, &aid, &sa, dcb::voice::Mode::Aes256Gcm).await;
    let mut vb = Vc::connect(&s, &server_b.unwrap(), &dm, &bid, &sb, dcb::voice::Mode::XChaCha20Poly1305).await;
    assert_eq!(Vc::recv(&mut va.ws, 11).await["user_ids"], json!([bid]));
    va.send_audio(1, b"hello in a dm", 0).await;
    assert_eq!(vb.recv_audio(3000).await.expect("B hears A").1, b"hello in a dm");

    // Go Live works in a call too, and ends when its owner hangs up.
    ga.send(json!({"op": 18, "d": {"type": "call", "guild_id": null, "channel_id": dm}})).await;
    let st_key = format!("call:{dm}:{aid}");
    assert_eq!(ga.wait("STREAM_CREATE").await["stream_key"], st_key.as_str());
    gb.send(json!({"op": 20, "d": {"stream_key": st_key}})).await;
    assert_eq!(gb.wait("STREAM_SERVER_UPDATE").await["guild_id"], Value::Null);

    // Both hang up; the call ends and its message says who took part.
    let (left, _) = dm_voice(&mut ga, &aid, None).await;
    assert_eq!(left["channel_id"], Value::Null);
    assert_eq!(Vc::recv(&mut vb.ws, 13).await["user_id"], json!(aid));
    assert_eq!(gb.wait("STREAM_DELETE").await["reason"], "stream_ended");
    dm_voice(&mut gb, &bid, None).await;
    let ended = ga.wait("MESSAGE_UPDATE").await;
    assert_eq!(ended["id"], msg["id"]);
    assert_eq!(ended["call"]["participants"], json!([aid, bid]));
    assert!(ended["call"]["ended_timestamp"].is_string());
    assert_eq!(ga.wait("CALL_DELETE").await["channel_id"], dm.as_str());
    let (st, _) = s.req(reqwest::Method::POST, &format!("/channels/{dm}/call/ring"), Some(&a), None).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (_, msgs) = s.get(&format!("/channels/{dm}/messages"), &b).await;
    assert_eq!(msgs[0]["type"], 3);
    assert!(msgs[0]["call"]["ended_timestamp"].is_string());
}

#[tokio::test]
async fn go_live_streams() {
    let Some(s) = server().await else { return };
    let (a, aid) = s.user("sa").await;
    let (b, bid) = s.user("sb").await;
    let (gid, general) = s.guild(&a).await;
    s.join(&a, &general, &b).await;
    let (_, vc) = s.post(&format!("/guilds/{gid}/channels"), &a, json!({"name": "Stage left", "type": 2})).await;
    let vch = vc["id"].as_str().unwrap().to_string();
    let mut ga = Gw::connect(&s, "v=9&encoding=json").await;
    let ra = ga.identify(&a, MODERN_CAPS).await;
    let mut gb = Gw::connect(&s, "v=9&encoding=json").await;
    let rb = gb.identify(&b, MODERN_CAPS).await;
    let (sa, sb) = (ra["session_id"].as_str().unwrap().to_string(), rb["session_id"].as_str().unwrap().to_string());

    // Streaming needs you to be in the channel.
    let key = format!("guild:{gid}:{vch}:{aid}");
    ga.send(json!({"op": 18, "d": {"type": "guild", "guild_id": gid, "channel_id": vch, "preferred_region": null}})).await;
    let no = ga.wait("STREAM_DELETE").await;
    assert_eq!((no["stream_key"].clone(), no["reason"].clone()), (json!(key), json!("invalid_channel")));

    voice_join(&mut ga, &aid, &gid, Some(&vch)).await;
    voice_join(&mut gb, &bid, &gid, Some(&vch)).await;
    ga.send(json!({"op": 18, "d": {"type": "guild", "guild_id": gid, "channel_id": vch, "preferred_region": null}})).await;
    let created = ga.wait("STREAM_CREATE").await;
    assert_eq!(created["stream_key"], key.as_str());
    assert_eq!((created["viewer_ids"].clone(), created["paused"].clone()), (json!([]), json!(false)));
    let rtc = created["rtc_server_id"].as_str().unwrap().to_string();
    let srv_a = ga.wait("STREAM_SERVER_UPDATE").await;
    assert_eq!(srv_a["stream_key"], key.as_str());
    assert_eq!(srv_a["guild_id"], gid.as_str());
    let va = Vc::connect(&s, &srv_a, &rtc, &aid, &sa, dcb::voice::Mode::Aes256Gcm).await;

    // B watches: B gets the same room, A sees a viewer.
    gb.send(json!({"op": 20, "d": {"stream_key": key}})).await;
    let seen = gb.wait("STREAM_CREATE").await;
    assert_eq!((seen["rtc_server_id"].clone(), seen["viewer_ids"].clone()), (json!(rtc), json!([bid])));
    let srv_b = gb.wait("STREAM_SERVER_UPDATE").await;
    assert_eq!(gb.wait("STREAM_UPDATE").await["viewer_ids"], json!([bid]));
    assert_eq!(ga.wait("STREAM_UPDATE").await["viewer_ids"], json!([bid]));
    let vb = Vc::connect(&s, &srv_b, &rtc, &bid, &sb, dcb::voice::Mode::XChaCha20Poly1305).await;
    va.send_audio(1, b"screen frame", 0).await;
    assert_eq!(vb.recv_audio(3000).await.expect("B sees A's screen").1, b"screen frame");

    // Pause, preview, region.
    ga.send(json!({"op": 22, "d": {"stream_key": key, "paused": true}})).await;
    assert_eq!(gb.wait("STREAM_UPDATE").await["paused"], true);
    let enc = key.replace(':', "%3A");
    let (st, _) = s.req(reqwest::Method::POST, &format!("/streams/{enc}/preview"), Some(&a), Some(json!({"thumbnail": format!("data:image/png;base64,{PNG_1X1}")}))).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, p) = s.get(&format!("/streams/{enc}/preview"), &b).await;
    assert_eq!(st, StatusCode::OK, "{p}");
    let url = p["url"].as_str().unwrap();
    assert!(url.contains(&format!("/stream-previews/{rtc}/")));
    let (st, _) = s.req(reqwest::Method::POST, &format!("/streams/{enc}/preview"), Some(&b), Some(json!({"thumbnail": format!("data:image/png;base64,{PNG_1X1}")}))).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = s.req(reqwest::Method::PATCH, &format!("/streams/{enc}/stream"), Some(&a), Some(json!({"region": "rotterdam"}))).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_eq!(gb.wait("STREAM_UPDATE").await["region"], "rotterdam");

    // B stops watching, then watches again; A leaving the channel ends the stream.
    gb.send(json!({"op": 19, "d": {"stream_key": key}})).await;
    assert_eq!(gb.wait("STREAM_DELETE").await["reason"], "user_requested");
    loop {
        if ga.wait("STREAM_UPDATE").await["viewer_ids"] == json!([]) {
            break;
        }
    }
    gb.send(json!({"op": 20, "d": {"stream_key": key}})).await;
    gb.wait("STREAM_SERVER_UPDATE").await;
    voice_join(&mut ga, &aid, &gid, None).await;
    let end = gb.wait("STREAM_DELETE").await;
    assert_eq!((end["stream_key"].clone(), end["reason"].clone()), (json!(key), json!("stream_ended")));
    gb.send(json!({"op": 20, "d": {"stream_key": key}})).await;
    assert_eq!(gb.wait("STREAM_DELETE").await["reason"], "stream_ended");
    gb.send(json!({"op": 20, "d": {"stream_key": "nonsense"}})).await;
    assert_eq!(gb.wait("STREAM_DELETE").await["reason"], "parse_failed");
    drop((va, vb));
}

#[tokio::test]
async fn settings_pages_and_tools() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, aid) = s.user("sa").await;
    let (b, bid) = s.user("sb").await;
    let (gid, general) = s.guild(&a).await;
    s.join(&a, &general, &b).await;

    // Notification settings: stored, sent back, and in the next READY.
    let mut ga = Gw::connect(&s, "v=9&encoding=json").await;
    ga.identify(&a, MODERN_CAPS).await;
    let (st, v) = s.req(M::PATCH, &format!("/users/@me/guilds/{gid}/settings"), Some(&a), Some(json!({"muted": true, "channel_overrides": {general.clone(): {"muted": true}}}))).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!((v["muted"].clone(), v["channel_overrides"][0]["channel_id"].clone(), v["guild_id"].clone()), (json!(true), json!(general), json!(gid)));
    assert_eq!(ga.wait("USER_GUILD_SETTINGS_UPDATE").await["muted"], true);
    let (st, v) = s.req(M::PATCH, "/users/@me/guilds/settings", Some(&a), Some(json!({"guilds": {"@me": {"message_notifications": 2}}}))).await;
    assert_eq!((st, v[0]["guild_id"].clone(), v[0]["message_notifications"].clone()), (StatusCode::OK, Value::Null, json!(2)));
    let mut ga2 = Gw::connect(&s, "v=9&encoding=json").await;
    let ready = ga2.identify(&a, MODERN_CAPS).await;
    let entries = ready["user_guild_settings"]["entries"].as_array().cloned().unwrap_or_default();
    assert!(entries.iter().any(|e| e["guild_id"] == gid.as_str() && e["muted"] == true), "{entries:?}");

    // Welcome screen and onboarding need Manage Server to change.
    let (st, _) = s.req(M::PATCH, &format!("/guilds/{gid}/welcome-screen"), Some(&b), Some(json!({"description": "hi"}))).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, v) = s.req(M::PATCH, &format!("/guilds/{gid}/welcome-screen"), Some(&a), Some(json!({"description": "Welcome!", "welcome_channels": [{"channel_id": general, "description": "Say hi"}]}))).await;
    assert_eq!((st, v["description"].clone()), (StatusCode::OK, json!("Welcome!")));
    let (_, v) = s.get(&format!("/guilds/{gid}/welcome-screen"), &b).await;
    assert_eq!(v["welcome_channels"][0]["description"], "Say hi");
    let (_, v) = s.get(&format!("/guilds/{gid}/onboarding"), &b).await;
    assert_eq!(v["enabled"], false);

    // Widget is off until turned on.
    let (st, _) = s.req(M::GET, &format!("/guilds/{gid}/widget.json"), None, None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    s.req(M::PATCH, &format!("/guilds/{gid}/widget"), Some(&a), Some(json!({"enabled": true}))).await;
    let (_, open_vc) = s.post(&format!("/guilds/{gid}/channels"), &a, json!({"name": "Open VC", "type": 2})).await;
    let (_, staff_vc) = s.post(&format!("/guilds/{gid}/channels"), &a, json!({"name": "Staff VC", "type": 2,
        "permission_overwrites": [{"id": gid, "type": 0, "allow": "0", "deny": "1024"}]})).await;
    let (st, v) = s.req(M::GET, &format!("/guilds/{gid}/widget.json"), None, None).await;
    assert_eq!((st, v["id"].clone()), (StatusCode::OK, json!(gid)));
    let listed: Vec<&str> = v["channels"].as_array().unwrap().iter().map(|c| c["id"].as_str().unwrap()).collect();
    assert!(listed.contains(&open_vc["id"].as_str().unwrap()) && !listed.contains(&staff_vc["id"].as_str().unwrap()), "{v}");

    // Roles: add a member in bulk, count and list.
    let (_, role) = s.post(&format!("/guilds/{gid}/roles"), &a, json!({"name": "helper"})).await;
    let rid = role["id"].as_str().unwrap().to_string();
    let (st, v) = s.req(M::PATCH, &format!("/guilds/{gid}/roles/{rid}/members"), Some(&a), Some(json!({"member_ids": [bid]}))).await;
    assert_eq!(st, 200, "{v}");
    assert!(v[bid.as_str()]["roles"].as_array().unwrap().contains(&json!(rid)));
    let (_, v) = s.get(&format!("/guilds/{gid}/roles/member-counts"), &a).await;
    assert_eq!(v[rid.as_str()], 1);
    let (_, v) = s.get(&format!("/guilds/{gid}/roles/{rid}/member-ids"), &a).await;
    assert_eq!(v, json!([bid]));
    let (_, v) = s.get(&format!("/users/@me/guilds/{gid}/member"), &b).await;
    assert_eq!(v["user"]["id"], bid.as_str());

    // Forum tags.
    let (_, forum) = s.post(&format!("/guilds/{gid}/channels"), &a, json!({"name": "forum", "type": 15})).await;
    let fid = forum["id"].as_str().unwrap().to_string();
    let (st, v) = s.post(&format!("/channels/{fid}/tags"), &a, json!({"name": "bug"})).await;
    assert_eq!(st, 200, "{v}");
    let tag = v["available_tags"][0]["id"].as_str().unwrap().to_string();
    let (_, v) = s.req(M::PUT, &format!("/channels/{fid}/tags/{tag}"), Some(&a), Some(json!({"name": "bugs", "moderated": true}))).await;
    assert_eq!((v["available_tags"][0]["name"].clone(), v["available_tags"][0]["moderated"].clone()), (json!("bugs"), json!(true)));
    let (st, _) = s.post(&format!("/channels/{fid}/tags"), &b, json!({"name": "nope"})).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (_, v) = s.req(M::DELETE, &format!("/channels/{fid}/tags/{tag}"), Some(&a), None).await;
    assert_eq!(v["available_tags"], json!([]));

    // Saved messages.
    let (_, m) = s.post(&format!("/channels/{general}/messages"), &b, json!({"content": "remember me"})).await;
    let mid = m["id"].as_str().unwrap().to_string();
    let (st, saved) = s.req(M::PUT, &format!("/users/@me/saved-messages/{general}/{mid}"), Some(&a), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(saved["message"]["content"], "remember me");
    assert_eq!(saved["save_data"]["message_id"], mid.as_str());
    assert_eq!(saved["save_data"]["guild_id"], gid.as_str());
    assert_eq!(saved["save_data"]["author_id"], saved["message"]["author"]["id"]);
    assert_eq!(saved["save_data"]["message_summary"], "remember me");
    let (_, v) = s.get("/users/@me/saved-messages", &a).await;
    assert_eq!(v["saved_messages"][0]["message"]["content"], "remember me");
    assert_eq!(v["results"][0]["save_data"]["channel_id"], general.as_str());
    s.req(M::DELETE, &format!("/users/@me/saved-messages/{general}/{mid}"), Some(&a), None).await;
    let (_, v) = s.get("/users/@me/saved-messages", &a).await;
    assert_eq!(v["saved_messages"], json!([]));

    // Friend nickname and the DM lookup.
    s.req(M::PUT, &format!("/users/@me/relationships/{bid}"), Some(&a), Some(json!({}))).await;
    s.req(M::PUT, &format!("/users/@me/relationships/{aid}"), Some(&b), Some(json!({}))).await;
    let (st, _) = s.req(M::PATCH, &format!("/users/@me/relationships/{bid}"), Some(&a), Some(json!({"nickname": "Bee"}))).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (_, rels) = s.get("/users/@me/relationships", &a).await;
    assert_eq!(rels.as_array().unwrap().iter().find(|r| r["id"] == bid.as_str()).unwrap()["nickname"], "Bee");
    let (st, _) = s.get(&format!("/users/@me/dms/{bid}"), &a).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (_, dm) = s.post("/users/@me/channels", &a, json!({"recipient_id": bid})).await;
    let (_, v) = s.get(&format!("/users/@me/dms/{bid}"), &a).await;
    assert_eq!(v["id"], dm["id"]);

    // Prune counts offline members without roles; B has a role and just joined.
    let (_, v) = s.get(&format!("/guilds/{gid}/prune?days=1"), &a).await;
    assert_eq!(v["pruned"], 0);
    let (_, v) = s.get(&format!("/guilds/{gid}/preview"), &b).await;
    assert_eq!(v["approximate_member_count"], 2);
}

#[tokio::test]
async fn polls_vote_and_close() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, _) = s.user("pa").await;
    let (b, bid) = s.user("pb").await;
    let (_gid, ch) = s.guild(&a).await;
    s.join(&a, &ch, &b).await;
    let mut ga = Gw::connect(&s, "v=9&encoding=json").await;
    ga.identify(&a, MODERN_CAPS).await;

    let (st, _) = s.post(&format!("/channels/{ch}/messages"), &a, json!({"poll": {"question": {"text": ""}, "answers": [{"poll_media": {"text": "x"}}]}})).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, m) = s
        .post(&format!("/channels/{ch}/messages"), &a, json!({"poll": {"question": {"text": "Lunch?"}, "answers": [{"poll_media": {"text": "Pizza", "emoji": {"name": "🍕"}}}, {"poll_media": {"text": "Sushi"}}], "duration": 2}}))
        .await;
    assert_eq!(st, 200, "{m}");
    assert_eq!(m["poll"]["question"]["text"], "Lunch?");
    assert_eq!(m["poll"]["answers"][1]["answer_id"], 2);
    assert_eq!(m["poll"]["results"]["is_finalized"], false);
    let mid = m["id"].as_str().unwrap().to_string();
    assert!(ga.wait("MESSAGE_CREATE").await["poll"].is_object());

    // One answer unless multiselect is on.
    let (st, _) = s.req(M::PUT, &format!("/channels/{ch}/polls/{mid}/answers/@me"), Some(&b), Some(json!({"answer_ids": ["1", "2"]}))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = s.req(M::PUT, &format!("/channels/{ch}/polls/{mid}/answers/@me"), Some(&b), Some(json!({"answer_ids": ["1"]}))).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let ev = ga.wait("MESSAGE_POLL_VOTE_ADD").await;
    assert_eq!((ev["user_id"].clone(), ev["answer_id"].clone()), (json!(bid), json!(1)));
    // Changing the vote removes the old one.
    s.req(M::PUT, &format!("/channels/{ch}/polls/{mid}/answers/@me"), Some(&b), Some(json!({"answer_ids": [2]}))).await;
    assert_eq!(ga.wait("MESSAGE_POLL_VOTE_REMOVE").await["answer_id"], 1);
    assert_eq!(ga.wait("MESSAGE_POLL_VOTE_ADD").await["answer_id"], 2);
    let (_, list) = s.get(&format!("/channels/{ch}/messages?limit=1"), &b).await;
    let counts = &list[0]["poll"]["results"]["answer_counts"];
    assert_eq!((counts[1]["count"].clone(), counts[1]["me_voted"].clone(), counts[0]["count"].clone()), (json!(1), json!(true), json!(0)));
    let (_, v) = s.get(&format!("/channels/{ch}/polls/{mid}/answers/2"), &a).await;
    assert_eq!(v["users"][0]["id"], bid.as_str());

    // Only the author ends it; a result message follows.
    let (st, _) = s.post(&format!("/channels/{ch}/polls/{mid}/expire"), &b, json!({})).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, v) = s.post(&format!("/channels/{ch}/polls/{mid}/expire"), &a, json!({})).await;
    assert_eq!((st, v["poll"]["results"]["is_finalized"].clone()), (StatusCode::OK, json!(true)));
    let upd = ga.wait("MESSAGE_UPDATE").await;
    assert_eq!(upd["poll"]["results"]["is_finalized"], true);
    let res = ga.wait("MESSAGE_CREATE").await;
    assert_eq!(res["type"], 46);
    assert_eq!(res["embeds"][0]["type"], "poll_result");
    let fields = res["embeds"][0]["fields"].as_array().unwrap();
    assert!(fields.iter().any(|f| f["name"] == "victor_answer_text" && f["value"] == "Sushi"), "{fields:?}");
    let (st, _) = s.req(M::PUT, &format!("/channels/{ch}/polls/{mid}/answers/@me"), Some(&b), Some(json!({"answer_ids": [1]}))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (_, found) = s.get(&format!("/channels/{ch}/messages/search?has=poll"), &a).await;
    assert_eq!(found["total_results"], 1, "{found}");
}

#[tokio::test]
async fn soundboard_stages_and_gateway_requests() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, aid) = s.user("sba").await;
    let (b, _bid) = s.user("sbb").await;
    let (gid, general) = s.guild(&a).await;
    s.join(&a, &general, &b).await;
    let mut ga = Gw::connect(&s, "v=9&encoding=json").await;
    ga.identify(&a, MODERN_CAPS).await;

    // QoS heartbeat is acknowledged like a plain one.
    ga.send(json!({"op": 40, "d": {"seq": null, "qos": {"ver": 31, "active": true, "reasons": ["foregrounded"]}}})).await;
    loop {
        if ga.recv().await["op"] == 11 {
            break;
        }
    }

    // A sound: MP3 frame bytes.
    let mp3 = format!("data:audio/mpeg;base64,{}", base64::engine::general_purpose::STANDARD.encode([0xff, 0xfb, 0x90, 0x64, 0, 0, 0, 0]));
    let (st, _) = s.post(&format!("/guilds/{gid}/soundboard-sounds"), &a, json!({"name": "x", "sound": mp3})).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, snd) = s.post(&format!("/guilds/{gid}/soundboard-sounds"), &a, json!({"name": "airhorn", "sound": mp3, "volume": 0.5, "emoji_name": "📯"})).await;
    assert_eq!(st, 200, "{snd}");
    let sid = snd["sound_id"].as_str().unwrap().to_string();
    assert_eq!(ga.wait("GUILD_SOUNDBOARD_SOUND_CREATE").await["sound_id"], sid.as_str());
    let (_, list) = s.get(&format!("/guilds/{gid}/soundboard-sounds"), &b).await;
    assert_eq!((list["items"][0]["name"].clone(), list["items"][0].get("user").is_some()), (json!("airhorn"), true));
    let (st, _) = s.req(M::PATCH, &format!("/guilds/{gid}/soundboard-sounds/{sid}"), Some(&b), Some(json!({"name": "nope"}))).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (_, v) = s.req(M::PATCH, &format!("/guilds/{gid}/soundboard-sounds/{sid}"), Some(&a), Some(json!({"name": "horn"}))).await;
    assert_eq!(v["name"], "horn");
    let file = reqwest::get(format!("{}/soundboard-sounds/{sid}", s.cdn)).await.unwrap();
    assert_eq!(file.headers()["content-type"], "audio/mpeg");
    ga.send(json!({"op": 31, "d": {"guild_ids": [gid]}})).await;
    assert_eq!(ga.wait("SOUNDBOARD_SOUNDS").await["soundboard_sounds"][0]["name"], "horn");

    // Playing it needs you in the voice channel.
    let (_, vc) = s.post(&format!("/guilds/{gid}/channels"), &a, json!({"name": "Lounge", "type": 2})).await;
    let vc = vc["id"].as_str().unwrap().to_string();
    let (st, _) = s.post(&format!("/channels/{vc}/send-soundboard-sound"), &a, json!({"sound_id": sid})).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    voice_join(&mut ga, &aid, &gid, Some(&vc)).await;
    let (st, _) = s.post(&format!("/channels/{vc}/send-soundboard-sound"), &a, json!({"sound_id": sid})).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let fx = ga.wait("VOICE_CHANNEL_EFFECT_SEND").await;
    assert_eq!((fx["sound_id"].clone(), fx["sound_volume"].clone()), (json!(sid), json!(0.5)));

    // Voice channel status, and the gateway requests that read it.
    let (st, _) = s.req(M::PUT, &format!("/channels/{vc}/voice-status"), Some(&a), Some(json!({"status": "chilling"}))).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_eq!(ga.wait("VOICE_CHANNEL_STATUS_UPDATE").await["status"], "chilling");
    ga.send(json!({"op": 36, "d": {"guild_id": gid}})).await;
    assert_eq!(ga.wait("CHANNEL_STATUSES").await["channels"], json!([{"id": vc, "status": "chilling"}]));
    ga.send(json!({"op": 43, "d": {"guild_id": gid, "fields": ["status", "voice_start_time"]}})).await;
    let info = ga.wait("CHANNEL_INFO").await;
    let c = info["channels"].as_array().unwrap().iter().find(|c| c["id"] == vc.as_str()).unwrap().clone();
    assert!(c["voice_start_time"].as_i64().is_some(), "{c}");
    let (_, m) = s.post(&format!("/channels/{general}/messages"), &b, json!({"content": "latest"})).await;
    ga.send(json!({"op": 34, "d": {"guild_id": gid, "channel_ids": [general]}})).await;
    assert_eq!(ga.wait("LAST_MESSAGES").await["messages"][0]["id"], m["id"]);
    ga.send(json!({"op": 39, "d": {"guild_id": gid, "channel_id": general}})).await;
    assert_eq!(ga.wait("CHANNEL_MEMBER_COUNT_UPDATE").await["member_count"], 2);

    // Stages: a moderator opens one; it closes when everyone leaves.
    let (_, stage) = s.post(&format!("/guilds/{gid}/channels"), &a, json!({"name": "Town Hall", "type": 13})).await;
    let stage = stage["id"].as_str().unwrap().to_string();
    let (st, _) = s.post("/stage-instances", &b, json!({"channel_id": stage, "topic": "Q&A"})).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, inst) = s.post("/stage-instances", &a, json!({"channel_id": stage, "topic": "Q&A"})).await;
    assert_eq!(st, 200, "{inst}");
    assert_eq!(ga.wait("STAGE_INSTANCE_CREATE").await["topic"], "Q&A");
    let (st, _) = s.post("/stage-instances", &a, json!({"channel_id": stage, "topic": "again"})).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (_, v) = s.req(M::PATCH, &format!("/stage-instances/{stage}"), Some(&a), Some(json!({"topic": "AMA"}))).await;
    assert_eq!(v["topic"], "AMA");
    let mut ga2 = Gw::connect(&s, "v=9&encoding=json").await;
    let ready = ga2.identify(&a, 0).await;
    let g = ready["guilds"].as_array().unwrap().iter().find(|g| g["id"] == gid.as_str()).unwrap().clone();
    assert_eq!(g["stage_instances"][0]["topic"], "AMA");
    voice_join(&mut ga, &aid, &gid, Some(&stage)).await;
    voice_join(&mut ga, &aid, &gid, None).await;
    assert_eq!(ga.wait("STAGE_INSTANCE_DELETE").await["channel_id"], stage.as_str());
    let (st, _) = s.get(&format!("/stage-instances/{stage}"), &a).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let (st, _) = s.req(M::DELETE, &format!("/guilds/{gid}/soundboard-sounds/{sid}"), Some(&a), None).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_eq!(ga.wait("GUILD_SOUNDBOARD_SOUND_DELETE").await["sound_id"], sid.as_str());
}

#[tokio::test]
async fn automod_rules_block_and_alert() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, _) = s.user("ama").await;
    let (b, bid) = s.user("amb").await;
    let (gid, general) = s.guild(&a).await;
    s.join(&a, &general, &b).await;
    let (_, logs) = s.post(&format!("/guilds/{gid}/channels"), &a, json!({"name": "mod-log"})).await;
    let logs = logs["id"].as_str().unwrap().to_string();
    let mut ga = Gw::connect(&s, "v=9&encoding=json").await;
    ga.identify(&a, MODERN_CAPS).await;

    let rule = json!({"name": "No spoilers", "event_type": 1, "trigger_type": 1, "enabled": true,
        "trigger_metadata": {"keyword_filter": ["spoiler*"], "regex_patterns": ["ending\\s+is"], "allow_list": ["spoilerfree"]},
        "actions": [{"type": 1, "metadata": {"custom_message": "No spoilers please"}}, {"type": 2, "metadata": {"channel_id": logs}}]});
    let (st, _) = s.post(&format!("/guilds/{gid}/auto-moderation/rules"), &b, rule.clone()).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, r) = s.post(&format!("/guilds/{gid}/auto-moderation/rules"), &a, rule).await;
    assert_eq!(st, 200, "{r}");
    let rid = r["id"].as_str().unwrap().to_string();
    assert_eq!(ga.wait("AUTO_MODERATION_RULE_CREATE").await["name"], "No spoilers");
    let (st, _) = s.post(&format!("/guilds/{gid}/auto-moderation/rules"), &a, json!({"name": "bad", "trigger_type": 1, "trigger_metadata": {"regex_patterns": ["("]}, "actions": [{"type": 1}]})).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Blocked, with an alert in the log channel.
    let (st, e) = s.post(&format!("/channels/{general}/messages"), &b, json!({"content": "SPOILERS: he dies"})).await;
    assert_eq!((st, e["code"].clone()), (StatusCode::BAD_REQUEST, json!(200000)));
    let al = ga.wait("MESSAGE_CREATE").await;
    assert_eq!((al["type"].clone(), al["channel_id"].clone(), al["author"]["id"].clone()), (json!(24), json!(logs), json!(bid)));
    assert_eq!(al["embeds"][0]["description"], "SPOILERS: he dies");
    let (st, _) = s.post(&format!("/channels/{general}/messages"), &b, json!({"content": "the ending   is sad"})).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    // Allowed words, other words, and the owner pass.
    for text in ["this chat is spoilerfree", "no spoil here"] {
        let (st, v) = s.post(&format!("/channels/{general}/messages"), &b, json!({"content": text})).await;
        assert_eq!(st, 200, "{text}: {v}");
    }
    let (st, _) = s.post(&format!("/channels/{general}/messages"), &a, json!({"content": "spoiler from the owner"})).await;
    assert_eq!(st, 200);

    // Exempting the channel lets it through; disabling the rule too.
    let (_, v) = s.req(M::PATCH, &format!("/guilds/{gid}/auto-moderation/rules/{rid}"), Some(&a), Some(json!({"exempt_channels": [general]}))).await;
    assert_eq!(v["exempt_channels"], json!([general]));
    let (st, _) = s.post(&format!("/channels/{general}/messages"), &b, json!({"content": "spoiler"})).await;
    assert_eq!(st, 200);

    // Mention spam times the sender out.
    let (st, _) = s.post(&format!("/guilds/{gid}/auto-moderation/rules"), &a, json!({"name": "Mentions", "trigger_type": 5, "enabled": true,
        "trigger_metadata": {"mention_total_limit": 1}, "actions": [{"type": 3, "metadata": {"duration_seconds": 60}}]})).await;
    assert_eq!(st, 200);
    let (_, me_a) = s.get("/users/@me", &a).await;
    let (st, _) = s.post(&format!("/channels/{general}/messages"), &b, json!({"content": format!("<@{}> <@{}> hi", me_a["id"].as_str().unwrap(), bid)})).await;
    assert_eq!(st, 200);
    let upd = ga.wait("GUILD_MEMBER_UPDATE").await;
    assert!(upd["communication_disabled_until"].is_string(), "{upd}");
    let (st, _) = s.post(&format!("/channels/{general}/messages"), &b, json!({"content": "hello?"})).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (_, list) = s.get(&format!("/guilds/{gid}/auto-moderation/rules"), &a).await;
    assert_eq!(list.as_array().unwrap().len(), 2);
    let (st, _) = s.req(M::DELETE, &format!("/guilds/{gid}/auto-moderation/rules/{rid}"), Some(&a), None).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn templates_and_client_lookups() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, _) = s.user("ta").await;
    let (b, bid) = s.user("tb").await;

    // POST /guilds with roles and channels, the way the client's server templates send them.
    let (st, g) = s
        .post(
            "/guilds",
            &a,
            json!({
                "name": "Study Group",
                "roles": [{"id": 0, "permissions": null}, {"id": 1, "name": "Teachers", "color": 3447003, "hoist": true}],
                "channels": [
                    {"id": 10, "type": 4, "name": "Info"},
                    {"id": 11, "type": 0, "name": "Welcome And Rules", "parent_id": 10,
                     "permission_overwrites": [{"id": 0, "type": 0, "allow": "0", "deny": "2048"}, {"id": 1, "type": 0, "allow": "2048", "deny": "0"}]},
                    {"id": 12, "type": 2, "name": "Lounge"}
                ],
                "system_channel_id": 11,
                "guild_template_code": "2TffvPucqHkN"
            }),
        )
        .await;
    assert_eq!(st, 200, "{g}");
    let gid = g["id"].as_str().unwrap().to_string();
    assert_eq!(g["roles"].as_array().unwrap().len(), 2);
    let (_, chans) = s.get(&format!("/guilds/{gid}/channels"), &a).await;
    let welcome = chans.as_array().unwrap().iter().find(|c| c["name"] == "welcome-and-rules").expect("text names are slugged").clone();
    let info = chans.as_array().unwrap().iter().find(|c| c["name"] == "Info").unwrap();
    assert_eq!(welcome["parent_id"], info["id"]);
    assert_eq!(g["system_channel_id"], welcome["id"]);
    let teachers = g["roles"].as_array().unwrap().iter().find(|r| r["name"] == "Teachers").unwrap()["id"].as_str().unwrap().to_string();
    let ow = welcome["permission_overwrites"].as_array().unwrap();
    assert!(ow.iter().any(|o| o["id"] == teachers.as_str() && o["allow"] == "2048"));
    assert!(ow.iter().any(|o| o["id"] == gid.as_str() && o["deny"] == "2048"));

    // Single role lookup.
    let (st, r) = s.get(&format!("/guilds/{gid}/roles/{teachers}"), &a).await;
    assert_eq!((st, r["name"].clone()), (StatusCode::OK, json!("Teachers")));

    // Template: create, fetch without a token, use it, see it marked dirty after a change.
    let (st, t) = s.post(&format!("/guilds/{gid}/templates"), &a, json!({"name": "Study", "description": "For classes"})).await;
    assert_eq!(st, 200, "{t}");
    let code = t["code"].as_str().unwrap().to_string();
    assert_eq!(t["serialized_source_guild"]["roles"][1]["name"], "Teachers");
    let (st, _) = s.post(&format!("/guilds/{gid}/templates"), &a, json!({"name": "Again"})).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, pub_t) = s.req(M::GET, &format!("/guilds/templates/{code}"), None, None).await;
    assert_eq!((st, pub_t["name"].clone()), (StatusCode::OK, json!("Study")));
    let (st, copy) = s.post(&format!("/guilds/templates/{code}"), &b, json!({"name": "My Copy"})).await;
    assert_eq!(st, 200, "{copy}");
    assert_eq!(copy["owner_id"], bid.as_str());
    let (_, copy_chans) = s.get(&format!("/guilds/{}/channels", copy["id"].as_str().unwrap()), &b).await;
    assert_eq!(copy_chans.as_array().unwrap().len(), 3);
    s.post(&format!("/guilds/{gid}/channels"), &a, json!({"name": "extra"})).await;
    let (_, list) = s.get(&format!("/guilds/{gid}/templates"), &a).await;
    assert_eq!((list[0]["is_dirty"].clone(), list[0]["usage_count"].clone()), (json!(true), json!(1)));
    let (st, synced) = s.req(M::PUT, &format!("/guilds/{gid}/templates/{code}"), Some(&a), None).await;
    assert_eq!((st, synced["is_dirty"].clone()), (StatusCode::OK, Value::Null));
    let (st, _) = s.req(M::GET, &format!("/guilds/{gid}/templates"), Some(&b), None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, blank) = s.req(M::GET, "/guilds/templates/2TffvPucqHkN", None, None).await;
    assert_eq!((st, blank["serialized_source_guild"]["channels"].as_array().unwrap().len()), (StatusCode::OK, 4));
    let (st, _) = s.req(M::DELETE, &format!("/guilds/{gid}/templates/{code}"), Some(&a), None).await;
    assert_eq!(st, StatusCode::OK);

    // Tabbed search over the guild.
    let ch = welcome["id"].as_str().unwrap().to_string();
    for text in ["first apple", "second apple", "nothing here"] {
        s.post(&format!("/channels/{ch}/messages"), &a, json!({"content": text})).await;
    }
    let (st, res) = s
        .post(&format!("/guilds/{gid}/messages/search/tabs"), &a, json!({"tabs": {"messages": {"content": "apple", "limit": 1}, "pins": {"pinned": true}}}))
        .await;
    assert_eq!(st, 200, "{res}");
    let tab = &res["tabs"]["messages"];
    assert_eq!((tab["total_results"].clone(), tab["messages"][0][0]["content"].clone()), (json!(2), json!("second apple")));
    assert_eq!(tab["channels"][0]["id"], ch.as_str());
    let (_, more) = s
        .post(&format!("/guilds/{gid}/messages/search/tabs"), &a, json!({"tabs": {"messages": {"content": "apple", "limit": 1, "cursor": tab["cursor"].clone()}}}))
        .await;
    assert_eq!(more["tabs"]["messages"]["messages"][0][0]["content"], "first apple");
    assert_eq!(res["tabs"]["pins"]["total_results"], 0);
    let (st, _) = s.post(&format!("/guilds/{gid}/messages/search/tabs"), &a, json!({"tabs": {"bogus": {}}})).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Member search for the settings page.
    let inv_ch = ch.clone();
    s.join(&a, &inv_ch, &b).await;
    let (_, me_b) = s.get("/users/@me", &b).await;
    let prefix = &me_b["username"].as_str().unwrap()[..4];
    let (st, found) = s.post(&format!("/guilds/{gid}/members-search"), &a, json!({"or_query": {"usernames": {"or_query": [prefix]}}, "limit": 10})).await;
    assert_eq!(st, 200, "{found}");
    assert!(found["members"].as_array().unwrap().iter().any(|m| m["member"]["user"]["id"] == bid.as_str()));
    let (_, all) = s.post(&format!("/guilds/{gid}/members-search"), &a, json!({"limit": 1})).await;
    assert_eq!((all["total_result_count"].clone(), all["page_result_count"].clone()), (json!(2), json!(1)));
    assert_eq!(all["members"][0]["member"]["user"]["id"], bid.as_str(), "newest joiner first");
    let (st, _) = s.post(&format!("/guilds/{gid}/members-search"), &b, json!({})).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // DM previews, username check, mutual friends, app command index, GIFs.
    let (_, dm) = s.post("/users/@me/channels", &a, json!({"recipient_id": bid})).await;
    let dm_id = dm["id"].as_str().unwrap().to_string();
    s.post(&format!("/channels/{dm_id}/messages"), &a, json!({"content": "hey"})).await;
    let (st, pre) = s.post("/channels/preload-messages", &b, json!({"channel_ids": [dm_id, ch]})).await;
    assert_eq!(st, 200, "{pre}");
    assert_eq!(pre.as_array().unwrap().len(), 2);
    let (_, p) = s.post("/users/@me/pomelo-attempt", &b, json!({"username": me_b["username"]})).await;
    assert_eq!(p["taken"], false);
    let (st, _) = s.post("/users/@me/pomelo-attempt", &b, json!({"username": "Bad Name"})).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, mutual) = s.get(&format!("/users/{bid}/relationships"), &a).await;
    assert_eq!((st, mutual), (StatusCode::OK, json!([])));
    let (_, idx) = s.get(&format!("/guilds/{gid}/application-command-index"), &a).await;
    assert_eq!(idx["application_commands"], json!([]));
    let (st, _) = s.get("/gifs/trending?provider=tenor", &a).await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn announcement_follow_and_publish() {
    let Some(s) = server().await else { return };
    let (a, _) = s.user("an").await;
    let (src_gid, _) = s.guild(&a).await;
    let (_dst_gid, dst) = s.guild(&a).await;
    let (st, news) = s.post(&format!("/guilds/{src_gid}/channels"), &a, json!({"name": "news", "type": 5})).await;
    assert_eq!(st, 200, "{news}");
    let news = news["id"].as_str().unwrap().to_string();
    let mut ga = Gw::connect(&s, "v=9&encoding=json").await;
    ga.identify(&a, MODERN_CAPS).await;

    // Only announcement channels can be followed.
    let (st, _) = s.post(&format!("/channels/{dst}/followers"), &a, json!({"webhook_channel_id": dst})).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, f) = s.post(&format!("/channels/{news}/followers"), &a, json!({"webhook_channel_id": dst})).await;
    assert_eq!(st, 200, "{f}");
    assert_eq!(f["channel_id"], news.as_str());
    assert_eq!(ga.wait("MESSAGE_CREATE").await["type"], 12);
    let (_, hooks) = s.get(&format!("/channels/{dst}/webhooks"), &a).await;
    let hook = hooks.as_array().unwrap().iter().find(|h| h["type"] == 2).expect("follower webhook").clone();
    assert_eq!(hook["source_channel"]["id"], news.as_str());
    assert!(hook.get("token").is_none());

    let (_, m) = s.post(&format!("/channels/{news}/messages"), &a, json!({"content": "Version 2 is out"})).await;
    let mid = m["id"].as_str().unwrap().to_string();
    ga.wait("MESSAGE_CREATE").await;
    let (st, p) = s.post(&format!("/channels/{news}/messages/{mid}/crosspost"), &a, json!({})).await;
    assert_eq!(st, 200, "{p}");
    assert_eq!(p["flags"], 1);
    assert_eq!(ga.wait("MESSAGE_UPDATE").await["flags"], 1);
    let copy = ga.wait("MESSAGE_CREATE").await;
    assert_eq!((copy["channel_id"].clone(), copy["content"].clone(), copy["flags"].clone()), (json!(dst), json!("Version 2 is out"), json!(2)));
    assert_eq!(copy["message_reference"]["message_id"], mid.as_str());
    assert_eq!(copy["webhook_id"], hook["id"]);
    let (st, again) = s.post(&format!("/channels/{news}/messages/{mid}/crosspost"), &a, json!({})).await;
    assert_eq!((st, again["code"].clone()), (StatusCode::BAD_REQUEST, json!(40033)));
}

#[tokio::test]
async fn user_notes_round_trip() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, _) = s.user("na").await;
    let (_b, bid) = s.user("nb").await;
    let mut ga = Gw::connect(&s, "v=9&encoding=json").await;
    ga.identify(&a, MODERN_CAPS).await;
    let (st, _) = s.get(&format!("/users/@me/notes/{bid}"), &a).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) = s.req(M::PUT, &format!("/users/@me/notes/{bid}"), Some(&a), Some(json!({"note": "met at the meetup"}))).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_eq!(ga.wait("USER_NOTE_UPDATE").await["note"], "met at the meetup");
    let (_, n) = s.get(&format!("/users/@me/notes/{bid}"), &a).await;
    assert_eq!(n["note"], "met at the meetup");
    let (_, all) = s.get("/users/@me/notes", &a).await;
    assert_eq!(all[bid.as_str()], "met at the meetup");
    s.req(M::PUT, &format!("/users/@me/notes/{bid}"), Some(&a), Some(json!({"note": ""}))).await;
    let (st, _) = s.get(&format!("/users/@me/notes/{bid}"), &a).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

fn totp_now(secret: &str, ahead: i64) -> String {
    let key = dcb::mfa::base32_decode(secret).unwrap();
    let step = (chrono::Utc::now().timestamp() / 30 + ahead) as u64;
    format!("{:06}", dcb::mfa::totp_at(&key, step))
}

#[tokio::test]
async fn two_factor_login_and_reprompts() {
    use reqwest::Method as M;
    let Some(s) = server_with(|c| c.security.webauthn_origins = vec!["https://chat.test".into()]).await else { return };
    let (a, aid) = s.user("mfa").await;
    let (_, me) = s.get("/users/@me", &a).await;
    let email = me["email"].as_str().unwrap().to_string();
    let pw = "correct horse battery";
    let mut ga = Gw::connect(&s, "v=9&encoding=json").await;
    ga.identify(&a, MODERN_CAPS).await;

    // Turning TOTP on: password first, then the secret and a code.
    let (st, v) = s.post("/users/@me/mfa/totp/enable", &a, json!({"password": "nope"})).await;
    assert_eq!((st, v["code"].as_u64()), (StatusCode::BAD_REQUEST, Some(50035)), "{v}");
    let (st, v) = s.post("/users/@me/mfa/totp/enable", &a, json!({"password": pw})).await;
    assert_eq!(v["code"], 60005, "{st} {v}");
    let secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let (st, v) = s.post("/users/@me/mfa/totp/enable", &a, json!({"password": pw, "secret": secret, "code": "000000"})).await;
    assert_eq!(v["code"], 60008, "{st} {v}");
    let (st, v) = s.post("/users/@me/mfa/totp/enable", &a, json!({"password": pw, "secret": secret, "code": totp_now(secret, 0)})).await;
    assert_eq!(st, 200, "{v}");
    let codes: Vec<String> = v["backup_codes"].as_array().unwrap().iter().map(|c| c["code"].as_str().unwrap().to_string()).collect();
    assert_eq!(codes.len(), 10);
    let upd = ga.wait("USER_UPDATE").await;
    assert_eq!((upd["mfa_enabled"].as_bool(), upd["authenticator_types"].clone()), (Some(true), json!([2])));
    let (st, _) = s.get("/users/@me", &a).await;
    assert_eq!(st, 401, "turning two-factor on replaces the token");
    let a = v["token"].as_str().unwrap().to_string();

    // Logging in now takes a second step.
    let login = |body: Value| s.req(M::POST, "/auth/login", None, Some(body));
    let (_, l) = login(json!({"login": email, "password": pw})).await;
    assert_eq!((l["mfa"].as_bool(), l["totp"].as_bool(), l["token"].is_null()), (Some(true), Some(true), true), "{l}");
    let ticket = l["ticket"].as_str().unwrap();
    let (_, v) = s.req(M::POST, "/auth/mfa/totp", None, Some(json!({"ticket": ticket, "code": "123456"}))).await;
    assert_eq!(v["code"], 60008);
    let dashed = format!("{}-{}", &codes[0][..4], &codes[0][4..]);
    let (st, v) = s.req(M::POST, "/auth/mfa/totp", None, Some(json!({"ticket": ticket, "code": dashed}))).await;
    assert_eq!(st, 200, "a backup code works in the TOTP box: {v}");
    let (st, _) = s.get("/users/@me", v["token"].as_str().unwrap()).await;
    assert_eq!(st, 200);
    let (_, v) = s.req(M::POST, "/auth/mfa/totp", None, Some(json!({"ticket": ticket, "code": codes[1]}))).await;
    assert_eq!(v["code"], 60006, "a ticket works once");

    // Sensitive routes ask again, and a passed check opens them for a few minutes.
    let (st, v) = s.post("/users/@me/mfa/webauthn/credentials", &a, json!({})).await;
    assert_eq!((st, v["code"].as_u64()), (StatusCode::UNAUTHORIZED, Some(60003)), "{v}");
    let types: Vec<&str> = v["mfa"]["methods"].as_array().unwrap().iter().map(|m| m["type"].as_str().unwrap()).collect();
    assert_eq!(types, ["totp", "backup"]);
    let (st, f) = s.post("/mfa/finish", &a, json!({"ticket": v["mfa"]["ticket"], "mfa_type": "backup", "data": codes[0]})).await;
    assert_eq!(f["code"], 60008, "a used backup code is spent: {st} {f}");
    let (st, f) = s.post("/mfa/finish", &a, json!({"ticket": v["mfa"]["ticket"], "mfa_type": "backup", "data": codes[1]})).await;
    assert_eq!(st, 200, "{f}");
    let elevated = f["token"].as_str().unwrap().to_string();
    let with_mfa = |m: M, path: &str, body: Value| {
        s.http.request(m, format!("{}/api/v9{path}", s.api)).header("authorization", &a).header("x-discord-mfa-authorization", &elevated).json(&body).send()
    };

    // A security key, through a software authenticator.
    let r: Value = with_mfa(M::POST, "/users/@me/mfa/webauthn/credentials", json!({})).await.unwrap().json().await.unwrap();
    let mut key = dcb::mfa::soft::Authenticator::new("https://chat.test");
    let cred = key.create(r["challenge"].as_str().unwrap());
    let (st, k) = s.post("/users/@me/mfa/webauthn/credentials", &a, json!({"name": "Desk key", "ticket": r["ticket"], "credential": cred})).await;
    assert_eq!(st, 200, "{k}");
    assert_eq!((k["type"].as_i64(), k["name"].as_str()), (Some(1), Some("Desk key")));
    assert_eq!(ga.wait("AUTHENTICATOR_CREATE").await["name"], "Desk key");
    let (_, list) = s.get("/users/@me/mfa/webauthn/credentials", &a).await;
    assert_eq!(list.as_array().unwrap().len(), 1);

    let (_, l) = login(json!({"login": email, "password": pw})).await;
    let assertion = key.get(l["webauthn"].as_str().expect("a webauthn challenge"));
    let (st, v) = s.req(M::POST, "/auth/mfa/webauthn", None, Some(json!({"ticket": l["ticket"], "code": assertion}))).await;
    assert_eq!(st, 200, "{v}");
    let (_, l2) = login(json!({"login": email, "password": pw})).await;
    let (_, v) = s.req(M::POST, "/auth/mfa/webauthn", None, Some(json!({"ticket": l2["ticket"], "code": assertion}))).await;
    assert_eq!(v["code"], 60008, "an assertion for another ticket fails");

    let r = with_mfa(M::PATCH, &format!("/users/@me/mfa/webauthn/credentials/{}", k["id"].as_str().unwrap()), json!({"name": "Spare key"})).await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(ga.wait("AUTHENTICATOR_UPDATE").await["name"], "Spare key");

    // Backup codes: view, then regenerate.
    let (_, n) = s.post("/auth/verify/view-backup-codes-challenge", &a, json!({"password": pw})).await;
    let (st, b) = s.post("/users/@me/mfa/codes-verification", &a, json!({"key": "ignored", "nonce": n["nonce"], "regenerate": false})).await;
    assert_eq!(st, 200, "{b}");
    let used = b["backup_codes"].as_array().unwrap().iter().filter(|c| c["consumed"] == true).count();
    assert_eq!(used, 2);
    let (_, b) = s.post("/users/@me/mfa/codes-verification", &a, json!({"key": "ignored", "nonce": n["regenerate_nonce"], "regenerate": true})).await;
    let fresh: Vec<String> = b["backup_codes"].as_array().unwrap().iter().map(|c| c["code"].as_str().unwrap().to_string()).collect();
    assert_eq!(fresh.len(), 10);
    assert!(!fresh.contains(&codes[2]));
    let (st, _) = s.post("/users/@me/mfa/codes-verification", &a, json!({"key": "ignored", "nonce": n["nonce"]})).await;
    assert_eq!(st, 400, "a nonce works once");

    // Removing both factors turns two-factor off.
    let r = with_mfa(M::DELETE, &format!("/users/@me/mfa/webauthn/credentials/{}", k["id"].as_str().unwrap()), json!({})).await.unwrap();
    assert_eq!(r.status(), 204);
    let r: Value = with_mfa(M::POST, "/users/@me/mfa/totp/disable", json!({})).await.unwrap().json().await.unwrap();
    let a = r["token"].as_str().expect("a new token").to_string();
    let (_, me) = s.get("/users/@me", &a).await;
    assert_eq!((me["mfa_enabled"].as_bool(), me["authenticator_types"].clone()), (Some(false), json!([])), "{me}");
    let (_, l) = login(json!({"login": email, "password": pw})).await;
    assert!(l["token"].is_string(), "{l}");
    let _ = aid;
}

#[tokio::test]
async fn disable_and_delete_accounts() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let pw = "correct horse battery";
    let (a, _) = s.user("dis").await;
    let (_, me) = s.get("/users/@me", &a).await;
    let email = me["email"].as_str().unwrap().to_string();
    let mut ga = Gw::connect(&s, "v=9&encoding=json").await;
    ga.identify(&a, MODERN_CAPS).await;

    let (st, _) = s.post("/users/@me/disable", &a, json!({"password": "wrong"})).await;
    assert_eq!(st, 400);
    let (st, _) = s.post("/users/@me/disable", &a, json!({"password": pw})).await;
    assert_eq!(st, 204);
    assert_eq!(ga.close_code().await, 4004);
    let (st, _) = s.get("/users/@me", &a).await;
    assert_eq!(st, 401);
    let login = |body: Value| s.req(M::POST, "/auth/login", None, Some(body));
    let (_, v) = login(json!({"login": email, "password": pw})).await;
    assert_eq!(v["code"], 20013, "{v}");
    let (_, v) = login(json!({"login": email, "password": pw, "undelete": true})).await;
    let a = v["token"].as_str().expect("restored").to_string();
    let (st, _) = s.get("/users/@me", &a).await;
    assert_eq!(st, 200);

    // Owners must hand their servers over first.
    let (gid, _) = s.guild(&a).await;
    let (_, v) = s.post("/users/@me/delete", &a, json!({"password": pw})).await;
    assert_eq!(v["code"], 40011);
    let (st, _) = s.req(M::POST, &format!("/guilds/{gid}/delete"), Some(&a), Some(json!({}))).await;
    assert_eq!(st, 204);

    // A friend, to see the friendship go when the account is erased.
    let (b, bid) = s.user("disf").await;
    let (_, me) = s.get("/users/@me", &a).await;
    let aid = me["id"].as_str().unwrap().to_string();
    s.req(M::PUT, &format!("/users/@me/relationships/{bid}"), Some(&a), Some(json!({}))).await;
    s.req(M::PUT, &format!("/users/@me/relationships/{aid}"), Some(&b), Some(json!({}))).await;
    let mut gb = Gw::connect(&s, "v=9&encoding=json").await;
    gb.identify(&b, MODERN_CAPS).await;

    let (st, _) = s.post("/users/@me/delete", &a, json!({"password": pw})).await;
    assert_eq!(st, 204);
    let (_, v) = login(json!({"login": email, "password": pw})).await;
    assert_eq!(v["code"], 20011, "{v}");

    // Once the grace period is over the account is erased.
    sqlx::query("UPDATE users SET deletion_scheduled_at = now() - interval '1 day' WHERE id = $1")
        .bind(aid.parse::<i64>().unwrap())
        .execute(&s.state.db)
        .await
        .unwrap();
    assert!(dcb::api::mfa::purge_deleted(&s.state).await.unwrap() >= 1);
    assert_eq!(gb.wait("RELATIONSHIP_REMOVE").await["id"], aid.as_str());
    let (_, u) = s.get(&format!("/users/{aid}"), &b).await;
    assert!(u["username"].as_str().unwrap().starts_with("deleted_user_"), "{u}");
    let (_, v) = login(json!({"login": email, "password": pw})).await;
    assert_eq!(v["code"], 50035, "the login is gone: {v}");
}

#[tokio::test]
async fn member_verification_and_join_requests() {
    let Some(s) = server().await else { return };
    let (a, _) = s.user("jr_owner").await;
    let (b, b_id) = s.user("jr_joiner").await;
    let (c, _) = s.user("jr_applicant").await;
    let (gid, ch) = s.guild(&a).await;
    let vpath = format!("/guilds/{gid}/member-verification");
    let patch = |body: Value| s.req(reqwest::Method::PATCH, &vpath, Some(&a), Some(body));
    // A rules-only form: turning it on flags the guild.
    let (st, _) = patch(json!({"enabled": true, "form_fields": [{"field_type": "TERMS", "label": "Read the rules", "values": ["Be nice"], "required": true}]})).await;
    assert_eq!(st, 200);
    let (_, g) = s.get(&format!("/guilds/{gid}"), &a).await;
    assert!(g["features"].as_array().unwrap().contains(&json!("MEMBER_VERIFICATION_GATE_ENABLED")), "{g}");

    let mut gb = Gw::connect(&s, "v=9").await;
    gb.identify(&b, 0).await;
    s.join(&a, &ch, &b).await;
    let created = gb.wait("GUILD_JOIN_REQUEST_CREATE").await;
    assert_eq!(created["request"]["application_status"], "STARTED");
    let (_, m) = s.get(&format!("/guilds/{gid}/members/{b_id}"), &a).await;
    assert_eq!(m["pending"], true);
    // Pending members can read but not talk.
    let (st, _) = s.get(&format!("/channels/{ch}/messages"), &b).await;
    assert_eq!(st, 200);
    let (st, _) = s.post(&format!("/channels/{ch}/messages"), &b, json!({"content": "hi"})).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    // A missing answer is refused, agreeing approves at once.
    let (st, _) = s.req(reqwest::Method::PUT, &format!("/guilds/{gid}/requests/@me"), Some(&b), Some(json!({"form_fields": [{"field_type": "TERMS", "label": "Read the rules", "response": false}]}))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, r) = s.req(reqwest::Method::PUT, &format!("/guilds/{gid}/requests/@me"), Some(&b), Some(json!({"form_fields": [{"field_type": "TERMS", "label": "Read the rules", "response": true}]}))).await;
    assert_eq!((st, r["application_status"].clone()), (StatusCode::OK, json!("APPROVED")), "{r}");
    let upd = gb.wait("GUILD_MEMBER_UPDATE").await;
    assert_eq!(upd["pending"], false);
    let (st, _) = s.post(&format!("/channels/{ch}/messages"), &b, json!({"content": "hi"})).await;
    assert_eq!(st, 200);
    let (st, _) = s.post(&format!("/guilds/{gid}/requests/@me/ack"), &b, json!({})).await;
    assert_eq!(st, 204);

    // A form with a question waits for a moderator.
    let (st, _) = patch(json!({"form_fields": [{"field_type": "PARAGRAPH", "label": "Why join?", "required": true}]})).await;
    assert_eq!(st, 200);
    let mut ga = Gw::connect(&s, "v=9").await;
    ga.identify(&a, 0).await;
    let (_, inv) = s.post(&format!("/channels/{ch}/invites"), &a, json!({})).await;
    let (st, _) = s.post(&format!("/invites/{}", inv["code"].as_str().unwrap()), &c, json!({})).await;
    assert_eq!(st, 200);
    let (st, r) = s.req(reqwest::Method::PUT, &format!("/guilds/{gid}/requests/@me"), Some(&c), Some(json!({"form_fields": [{"field_type": "PARAGRAPH", "label": "Why join?", "response": "I like it"}]}))).await;
    assert_eq!((st, r["application_status"].clone()), (StatusCode::OK, json!("SUBMITTED")), "{r}");
    let seen = ga.wait("GUILD_JOIN_REQUEST_UPDATE").await;
    assert_eq!(seen["request"]["form_responses"][0]["response"], "I like it");
    let (st, list) = s.get(&format!("/guilds/{gid}/requests?status=SUBMITTED"), &a).await;
    assert_eq!((st, list["total"].clone()), (StatusCode::OK, json!(1)), "{list}");
    let rid = list["guild_join_requests"][0]["id"].as_str().unwrap().to_string();
    // Only moderators can list or act.
    let (st, _) = s.get(&format!("/guilds/{gid}/requests"), &b).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, chan) = s.post(&format!("/join-requests/{rid}/interview"), &a, json!({})).await;
    assert_eq!((st, chan["id"].clone()), (StatusCode::OK, json!(rid)), "{chan}");
    let (st, r) = s.req(reqwest::Method::PATCH, &format!("/guilds/{gid}/requests/id/{rid}"), Some(&a), Some(json!({"action": "REJECTED", "rejection_reason": "Not now"}))).await;
    assert_eq!((st, r["application_status"].clone()), (StatusCode::OK, json!("REJECTED")), "{r}");
    let (st, _) = s.get(&format!("/guilds/{gid}"), &c).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Turning the gate off clears the feature.
    let (st, _) = patch(json!({"enabled": false})).await;
    assert_eq!(st, 200);
    let (_, g) = s.get(&format!("/guilds/{gid}"), &a).await;
    assert!(!g["features"].as_array().unwrap().contains(&json!("MEMBER_VERIFICATION_GATE_ENABLED")));
}

/// A tiny interactions endpoint: checks Discord's signature scheme and answers.
async fn interactions_endpoint(verify_key: String) -> String {
    use axum::http::HeaderMap;
    async fn handle(axum::extract::State(key): axum::extract::State<String>, h: HeaderMap, body: axum::body::Bytes) -> axum::response::Response {
        use axum::response::IntoResponse;
        use ed25519_dalek::Verifier;
        let hex = |s: &str| (0..s.len()).step_by(2).filter_map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect::<Vec<u8>>();
        let pk: [u8; 32] = hex(&key).try_into().unwrap();
        let pk = ed25519_dalek::VerifyingKey::from_bytes(&pk).unwrap();
        let sig = hex(h.get("x-signature-ed25519").and_then(|v| v.to_str().ok()).unwrap_or(""));
        let ts = h.get("x-signature-timestamp").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        let mut msg = ts.into_bytes();
        msg.extend_from_slice(&body);
        let ok = sig.len() == 64 && pk.verify(&msg, &ed25519_dalek::Signature::from_slice(&sig).unwrap()).is_ok();
        if !ok {
            return (axum::http::StatusCode::UNAUTHORIZED, "invalid request signature").into_response();
        }
        let v: Value = serde_json::from_slice(&body).unwrap();
        if v["type"] == 1 {
            return axum::Json(json!({"type": 1})).into_response();
        }
        axum::Json(json!({"type": 4, "data": {"content": format!("from http: {}", v["data"]["options"][0]["value"].as_str().unwrap_or(""))}})).into_response()
    }
    let app = axum::Router::new().route("/", axum::routing::post(handle)).with_state(verify_key);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    format!("http://{addr}/")
}

#[tokio::test]
async fn first_security_key_needs_the_password_and_guesses_are_limited() {
    let Some(s) = server().await else { return };
    let (a, _) = s.user("mfa_nopw").await;
    // Without two-factor, adding a key (which turns it on) asks for the password.
    let (st, v) = s.post("/users/@me/mfa/webauthn/credentials", &a, json!({})).await;
    assert_eq!((st, v["code"].as_u64()), (StatusCode::UNAUTHORIZED, Some(60003)), "{v}");
    assert_eq!(v["mfa"]["methods"], json!([{"type": "password"}]));
    let (st, _) = s.post("/mfa/finish", &a, json!({"ticket": v["mfa"]["ticket"], "mfa_type": "password", "data": "wrong"})).await;
    assert_eq!(st, 400);
    let (st, f) = s.post("/mfa/finish", &a, json!({"ticket": v["mfa"]["ticket"], "mfa_type": "password", "data": "correct horse battery"})).await;
    assert_eq!(st, 200, "{f}");
    let r = s.http.post(format!("{}/api/v9/users/@me/mfa/webauthn/credentials", s.api)).header("authorization", &a)
        .header("x-discord-mfa-authorization", f["token"].as_str().unwrap()).json(&json!({})).send().await.unwrap();
    assert_eq!(r.status(), 200);
    // Fresh tickets don't buy more guesses.
    let mut last = StatusCode::OK;
    for _ in 0..21 {
        let (_, v) = s.post("/users/@me/mfa/webauthn/credentials", &a, json!({})).await;
        let (st, _) = s.post("/mfa/finish", &a, json!({"ticket": v["mfa"]["ticket"], "mfa_type": "password", "data": "wrong"})).await;
        last = st;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn user_installed_apps_speak_with_the_members_permissions() {
    use reqwest::Method as M;
    let Some(s) = server_with(|c| c.applications.interaction_timeout_ms = 3000).await else { return };
    let (dev, _) = s.user("ui_dev").await;
    let (owner, _) = s.user("ui_owner").await;
    let (c, _) = s.user("ui_member").await;
    let (gid, general) = s.guild(&owner).await;
    s.join(&owner, &general, &c).await;
    // A channel where members can read but not talk.
    let (_, quiet) = s.post(&format!("/guilds/{gid}/channels"), &owner, json!({"name": "announcements",
        "permission_overwrites": [{"id": gid, "type": 0, "allow": "0", "deny": "2048"}]})).await;
    let quiet = quiet["id"].as_str().unwrap().to_string();

    let (_, app) = s.post("/applications", &dev, json!({"name": "Pocket App"})).await;
    let app_id = app["id"].as_str().unwrap().to_string();
    let (st, v) = s.req(M::PATCH, &format!("/applications/{app_id}"), Some(&dev), Some(json!({"integration_types_config": {"0": {}, "1": {}}}))).await;
    assert_eq!(st, 200, "{v}");
    let (_, t) = s.post(&format!("/applications/{app_id}/bot/reset"), &dev, json!({})).await;
    let bot = format!("Bot {}", t["token"].as_str().unwrap());
    let (st, cmd) = s.post(&format!("/applications/{app_id}/commands"), &bot, json!({"name": "say", "description": "Says", "integration_types": [1], "contexts": [0, 1, 2]})).await;
    assert_eq!(st, 201, "{cmd}");
    let cmd_id = cmd["id"].as_str().unwrap().to_string();
    let (st, r) = s.post(&format!("/oauth2/authorize?client_id={app_id}&scope=applications.commands&integration_type=1"), &c, json!({"authorize": true, "integration_type": 1})).await;
    assert_eq!(st, 200, "{r}");

    let mut gbot = Gw::connect(&s, "v=10").await;
    gbot.identify(&bot, 0).await;
    let mut gc = Gw::connect(&s, "v=9").await;
    gc.identify(&c, 0).await;
    let mut answer = async |ch: &str, content: &str| -> Value {
        let (st, e) = s.post("/interactions", &c, json!({"type": 2, "application_id": app_id, "guild_id": gid, "channel_id": ch, "nonce": "x",
            "data": {"id": cmd_id, "name": "say", "type": 1, "options": []}})).await;
        assert_eq!(st, 204, "{e}");
        let ix = gbot.wait("INTERACTION_CREATE").await;
        let cb = format!("/interactions/{}/{}/callback", ix["id"].as_str().unwrap(), ix["token"].as_str().unwrap());
        let (st, _) = s.req(M::POST, &cb, None, Some(json!({"type": 4, "data": {"content": content}}))).await;
        assert_eq!(st, 204);
        gc.wait("MESSAGE_CREATE").await
    };
    // Where the member can't talk, the reply is theirs alone.
    let m = answer(&quiet, "loud news").await;
    assert_eq!(m["flags"].as_i64().unwrap() & 64, 64, "{m}");
    let (_, hist) = s.get(&format!("/channels/{quiet}/messages?limit=5"), &owner).await;
    assert!(hist.as_array().unwrap().is_empty(), "{hist}");
    // Elsewhere it posts, but can't ping everyone without Mention Everyone.
    let m = answer(&general, "@everyone wake up").await;
    assert_eq!(m["flags"].as_i64().unwrap_or(0) & 64, 0, "{m}");
    assert_eq!(m["mention_everyone"], false, "{m}");
}

#[tokio::test]
async fn applications_commands_and_interactions() {
    use reqwest::Method as M;
    let Some(s) = server_with(|c| {
        c.applications.interaction_timeout_ms = 1500;
        c.applications.allow_private_endpoints = true;
    })
    .await
    else {
        return;
    };
    let (a, _) = s.user("app_owner").await;
    let (b, b_id) = s.user("app_user").await;
    let (gid, ch) = s.guild(&a).await;
    s.join(&a, &ch, &b).await;

    // An application comes with a bot user and a signing key.
    let (st, app) = s.post("/applications", &a, json!({"name": "Echo App"})).await;
    assert_eq!(st, 201, "{app}");
    let app_id = app["id"].as_str().unwrap().to_string();
    assert_eq!(app["bot"]["bot"], true);
    assert_eq!(app["verify_key"].as_str().unwrap().len(), 64);
    let (st, t) = s.post(&format!("/applications/{app_id}/bot/reset"), &a, json!({})).await;
    assert_eq!(st, 200, "{t}");
    let bot = format!("Bot {}", t["token"].as_str().unwrap());
    let mut gbot = Gw::connect(&s, "v=10").await;
    let ready = gbot.identify(&bot, 0).await;
    let mut ga = Gw::connect(&s, "v=9").await;
    ga.identify(&a, 0).await;
    assert_eq!(ready["application"]["id"], json!(app_id));
    // Someone else can't see or change it.
    let (st, _) = s.get(&format!("/applications/{app_id}"), &b).await;
    assert_eq!(st, 404);

    // Installing in a guild needs Manage Server and adds the bot with a managed role.
    let auth = format!("/oauth2/authorize?client_id={app_id}&scope=bot+applications.commands");
    let (st, _) = s.post(&auth, &b, json!({"authorize": true, "guild_id": gid, "permissions": "2048"})).await;
    assert_eq!(st, 403);
    let (_, preview) = s.get(&auth, &a).await;
    assert_eq!(preview["guilds"][0]["id"], json!(gid), "{preview}");
    let (st, r) = s.post(&auth, &a, json!({"authorize": true, "guild_id": gid, "permissions": "2048"})).await;
    assert_eq!(st, 200, "{r}");
    assert!(r["location"].as_str().unwrap().contains(&gid));
    let gc = gbot.wait("GUILD_CREATE").await;
    assert_eq!(gc["id"], json!(gid));
    let ic = ga.wait("INTEGRATION_CREATE").await;
    assert_eq!((ic["guild_id"].clone(), ic["application"]["id"].clone()), (json!(gid), json!(app_id)), "{ic}");
    let (_, roles) = s.get(&format!("/guilds/{gid}/roles"), &a).await;
    assert!(roles.as_array().unwrap().iter().any(|r| r["managed"] == true && r["tags"]["bot_id"] == json!(app["bot"]["id"])), "{roles}");
    let (_, ints) = s.get(&format!("/guilds/{gid}/integrations"), &a).await;
    assert_eq!(ints[0]["application"]["id"], json!(app_id));

    // Commands: checked, upserted by name, listed in the index.
    let echo = json!({"name": "echo", "description": "Says it back", "options": [{"type": 3, "name": "text", "description": "What to say", "required": true}]});
    let (st, e) = s.post(&format!("/applications/{app_id}/commands"), &bot, json!({"name": "Bad Name", "description": "x"})).await;
    assert_eq!((st, e["code"].clone()), (StatusCode::BAD_REQUEST, json!(50035)), "{e}");
    let (st, cmd) = s.post(&format!("/applications/{app_id}/commands"), &bot, echo.clone()).await;
    assert_eq!(st, 201, "{cmd}");
    let (st, cmd2) = s.post(&format!("/applications/{app_id}/commands"), &bot, echo.clone()).await;
    assert_eq!((st, cmd2["id"].clone()), (StatusCode::OK, cmd["id"].clone()));
    let cmd_id = cmd["id"].as_str().unwrap().to_string();
    let (_, idx) = s.get(&format!("/channels/{ch}/application-command-index"), &b).await;
    assert_eq!(idx["application_commands"][0]["name"], "echo", "{idx}");
    assert_eq!(idx["applications"][0]["id"], json!(app_id));
    let version = idx["application_commands"][0]["version"].clone();

    // Running the command: the user hears the id, the bot gets the whole interaction.
    let mut gb = Gw::connect(&s, "v=9").await;
    gb.identify(&b, 0).await;
    let run = |nonce: &str, text: &str| {
        json!({"type": 2, "application_id": app_id, "guild_id": gid, "channel_id": ch, "nonce": nonce,
               "data": {"id": cmd_id, "version": version, "name": "echo", "type": 1, "options": [{"type": 3, "name": "text", "value": text}]}})
    };
    let (st, e0) = s.post("/interactions", &b, json!({"type": 2, "channel_id": ch, "data": {"id": cmd_id, "type": 1, "options": []}})).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "a required option is missing: {e0}");
    let (st, e) = s.post("/interactions", &b, run("n1", "hello")).await;
    assert_eq!(st, 204, "{e}");
    let mine = gb.wait("INTERACTION_CREATE").await;
    assert_eq!(mine["nonce"], "n1");
    let ix = gbot.wait("INTERACTION_CREATE").await;
    assert_eq!((ix["id"].clone(), ix["data"]["options"][0]["value"].clone()), (mine["id"].clone(), json!("hello")));
    assert_eq!(ix["member"]["user"]["id"], json!(b_id));
    let tok = ix["token"].as_str().unwrap().to_string();
    assert!(tok.starts_with("aW50ZXJhY3Rpb246"));
    let cb = format!("/interactions/{}/{tok}/callback", ix["id"].as_str().unwrap());
    let (st, _) = s.req(M::POST, &cb, None, Some(json!({"type": 4, "data": {"content": "hello back",
        "components": [{"type": 1, "components": [{"type": 2, "style": 1, "custom_id": "btn", "label": "Press"}]}]}}))).await;
    assert_eq!(st, 204);
    let ok = gb.wait("INTERACTION_SUCCESS").await;
    assert_eq!(ok["nonce"], "n1");
    let reply = gb.wait("MESSAGE_CREATE").await;
    assert_eq!((reply["type"].clone(), reply["content"].clone()), (json!(20), json!("hello back")), "{reply}");
    assert_eq!(reply["interaction_metadata"]["user"]["id"], json!(b_id));
    assert_eq!(reply["author"]["id"], app["bot"]["id"]);
    let reply_id = reply["id"].as_str().unwrap().to_string();
    let (st, idata) = s.get(&format!("/channels/{ch}/messages/{reply_id}/interaction-data"), &a).await;
    assert_eq!(st, 200, "{idata}");
    assert_eq!((idata["name"].clone(), idata["application_command"]["id"].clone()), (json!("echo"), json!(cmd_id)));
    assert_eq!(idata["options"][0]["value"], "hello");
    let (st, _) = s.get(&format!("/channels/{ch}/messages/{}/interaction-data", ch), &a).await;
    assert_eq!(st, 404);
    let (st, e) = s.req(M::POST, &cb, None, Some(json!({"type": 4, "data": {"content": "again"}}))).await;
    assert_eq!((st, e["code"].clone()), (StatusCode::BAD_REQUEST, json!(40060)));

    // Followups: an ephemeral one reaches only the user; @original can be edited.
    let (st, eph) = s.req(M::POST, &format!("/webhooks/{app_id}/{tok}"), None, Some(json!({"content": "just you", "flags": 64}))).await;
    assert_eq!(st, 200, "{eph}");
    let got = gb.wait("MESSAGE_CREATE").await;
    assert_eq!((got["content"].clone(), got["flags"].clone()), (json!("just you"), json!(64)));
    let (_, hist) = s.get(&format!("/channels/{ch}/messages?limit=5"), &a).await;
    assert!(!hist.as_array().unwrap().iter().any(|m| m["content"] == "just you"));
    let (st, ed) = s.req(M::PATCH, &format!("/webhooks/{app_id}/{tok}/messages/@original"), None, Some(json!({"content": "edited"}))).await;
    assert_eq!((st, ed["content"].clone()), (StatusCode::OK, json!("edited")), "{ed}");
    let up = gb.wait("MESSAGE_UPDATE").await;
    assert_eq!(up["id"], json!(reply_id));

    // A button nobody answers fails after the timeout.
    let press = json!({"type": 3, "application_id": app_id, "guild_id": gid, "channel_id": ch, "message_id": reply_id, "nonce": "n2",
                       "data": {"component_type": 2, "custom_id": "btn"}});
    let (st, e) = s.post("/interactions", &b, press.clone()).await;
    assert_eq!(st, 204, "{e}");
    let pressed = gbot.wait("INTERACTION_CREATE").await;
    assert_eq!((pressed["type"].clone(), pressed["data"]["custom_id"].clone()), (json!(3), json!("btn")));
    let fail = gb.wait("INTERACTION_FAILURE").await;
    assert_eq!(fail["nonce"], "n2");
    let late = format!("/interactions/{}/{}/callback", pressed["id"].as_str().unwrap(), pressed["token"].as_str().unwrap());
    let (st, e) = s.req(M::POST, &late, None, Some(json!({"type": 6}))).await;
    assert_eq!((st, e["code"].clone()), (StatusCode::NOT_FOUND, json!(10062)));

    // A modal: opened from the button, submitted, then the message is updated.
    s.post("/interactions", &b, press.clone()).await;
    let pressed = gbot.wait("INTERACTION_CREATE").await;
    let cb = format!("/interactions/{}/{}/callback", pressed["id"].as_str().unwrap(), pressed["token"].as_str().unwrap());
    let (st, e) = s.req(M::POST, &cb, None, Some(json!({"type": 9, "data": {"custom_id": "form", "title": "Tell me",
        "components": [{"type": 1, "components": [{"type": 4, "custom_id": "answer", "style": 1, "label": "Answer"}]}]}}))).await;
    assert_eq!(st, 204, "{e}");
    let modal = gb.wait("INTERACTION_MODAL_CREATE").await;
    assert_eq!(modal["custom_id"], "form");
    let (st, e) = s.post("/interactions", &b, json!({"type": 5, "application_id": app_id, "guild_id": gid, "channel_id": ch, "nonce": "n3",
        "data": {"id": modal["id"], "custom_id": "form", "components": [{"type": 1, "components": [{"type": 4, "custom_id": "answer", "value": "forty-two"}]}]}})).await;
    assert_eq!(st, 204, "{e}");
    let submit = gbot.wait("INTERACTION_CREATE").await;
    assert_eq!(submit["data"]["components"][0]["components"][0]["value"], "forty-two", "{submit}");
    let cb = format!("/interactions/{}/{}/callback", submit["id"].as_str().unwrap(), submit["token"].as_str().unwrap());
    let (st, _) = s.req(M::POST, &cb, None, Some(json!({"type": 7, "data": {"content": "thanks", "components": []}}))).await;
    assert_eq!(st, 204);
    let up = gb.wait("MESSAGE_UPDATE").await;
    assert_eq!((up["id"].clone(), up["content"].clone(), up["components"].clone()), (json!(reply_id), json!("thanks"), json!([])));

    // Command permissions: the owner turns the command off for this user.
    let pp = format!("/applications/{app_id}/guilds/{gid}/commands/{cmd_id}/permissions");
    let (st, _) = s.req(M::PUT, &pp, Some(&bot), Some(json!({"permissions": []}))).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "bots can't change their own command permissions");
    let (st, p) = s.req(M::PUT, &pp, Some(&a), Some(json!({"permissions": [{"id": b_id, "type": 2, "permission": false}]}))).await;
    assert_eq!(st, 200, "{p}");
    gb.wait("GUILD_APPLICATION_COMMAND_INDEX_UPDATE").await;
    let (_, idx) = s.get(&format!("/guilds/{gid}/application-command-index"), &b).await;
    assert_eq!(idx["application_commands"], json!([]), "{idx}");
    let (st, _) = s.post("/interactions", &b, run("n4", "x")).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    s.req(M::PUT, &pp, Some(&a), Some(json!({"permissions": []}))).await;

    // An HTTP interactions endpoint gets a signed request and answers in its response.
    let url = interactions_endpoint(app["verify_key"].as_str().unwrap().to_string()).await;
    let (st, e) = s.req(M::PATCH, &format!("/applications/{app_id}"), Some(&a), Some(json!({"interactions_endpoint_url": url}))).await;
    assert_eq!(st, 200, "{e}");
    let (st, _) = s.post("/interactions", &b, run("n5", "over http")).await;
    assert_eq!(st, 204);
    gb.wait("INTERACTION_SUCCESS").await;
    let got = gb.wait("MESSAGE_CREATE").await;
    assert_eq!(got["content"], "from http: over http", "{got}");

    // OAuth2: authorization code, token exchange, and a Bearer token limited to its scopes.
    let redirect = "https://example.com/callback";
    s.req(M::PATCH, &format!("/applications/{app_id}"), Some(&a), Some(json!({"redirect_uris": [redirect]}))).await;
    let (_, sec) = s.post(&format!("/applications/{app_id}/reset"), &a, json!({})).await;
    let secret = sec["secret"].as_str().unwrap().to_string();
    let (st, r) = s.post(&format!("/oauth2/authorize?client_id={app_id}&scope=identify&response_type=code&redirect_uri={redirect}&state=xyz"), &b, json!({"authorize": true})).await;
    assert_eq!(st, 200, "{r}");
    let loc = url::Url::parse(r["location"].as_str().unwrap()).unwrap();
    let code = loc.query_pairs().find(|(k, _)| k == "code").unwrap().1.to_string();
    assert!(loc.query_pairs().any(|(k, v)| k == "state" && v == "xyz"));
    let tokres: Value = s
        .http
        .post(format!("{}/api/v9/oauth2/token", s.api))
        .basic_auth(&app_id, Some(&secret))
        .form(&[("grant_type", "authorization_code"), ("code", code.as_str()), ("redirect_uri", redirect)])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bearer = format!("Bearer {}", tokres["access_token"].as_str().unwrap());
    let tc = gb.wait("OAUTH2_TOKEN_CREATE").await;
    assert_eq!(tc["application"]["id"], json!(app_id), "{tc}");
    let (st, me) = s.get("/users/@me", &bearer).await;
    assert_eq!((st, me["id"].clone()), (StatusCode::OK, json!(b_id)), "{me}");
    assert!(me.get("email").is_none());
    let (st, _) = s.get(&format!("/guilds/{gid}"), &bearer).await;
    assert_eq!(st, 401);
    let (st, _) = s.get("/users/@me/guilds", &bearer).await;
    assert_eq!(st, 403, "no guilds scope");
    let (_, info) = s.get("/oauth2/@me", &bearer).await;
    assert_eq!(info["user"]["id"], json!(b_id));
    // The same code can't be used twice.
    let again = s.http.post(format!("{}/api/v9/oauth2/token", s.api)).basic_auth(&app_id, Some(&secret))
        .form(&[("grant_type", "authorization_code"), ("code", code.as_str()), ("redirect_uri", redirect)]).send().await.unwrap();
    assert_eq!(again.status(), 400);

    // Removing the integration takes the bot and the guild's commands with it.
    let (st, _) = s.req(M::DELETE, &format!("/guilds/{gid}/integrations/{app_id}"), Some(&a), None).await;
    assert_eq!(st, 204);
    let gone = gbot.wait("GUILD_DELETE").await;
    assert_eq!(gone["id"], json!(gid));
    let id = ga.wait("INTEGRATION_DELETE").await;
    assert_eq!((id["guild_id"].clone(), id["application_id"].clone()), (json!(gid), json!(app_id)));
    let (_, idx) = s.get(&format!("/guilds/{gid}/application-command-index"), &b).await;
    assert_eq!(idx["applications"], json!([]), "{idx}");
}

#[tokio::test]
async fn session_list_and_gateway_rate_limits() {
    let Some(s) = server_with(|c| {
        c.gateway.full_member_request_secs = 60;
        c.gateway.resume_timeout_secs = 1;
    }).await else { return };
    let (a, _) = s.user("sessions").await;
    let (gid, _) = s.guild(&a).await;

    let mut g1 = Gw::connect(&s, "v=9").await;
    let r1 = g1.identify(&a, MODERN_CAPS).await;
    let sid1 = r1["session_id"].as_str().unwrap().to_string();
    let first = g1.wait("SESSIONS_REPLACE").await;
    assert_eq!(first.as_array().unwrap().len(), 1, "{first}");
    assert_eq!(first[0]["session_id"], json!(sid1));

    // A second session: both see the list, with the combined "all" entry first.
    let mut g2 = Gw::connect(&s, "v=9").await;
    let r2 = g2.identify(&a, MODERN_CAPS).await;
    let sid2 = r2["session_id"].as_str().unwrap().to_string();
    let list = g1.wait("SESSIONS_REPLACE").await;
    let ids: Vec<&str> = list.as_array().unwrap().iter().map(|x| x["session_id"].as_str().unwrap()).collect();
    assert_eq!(ids.len(), 3, "{list}");
    assert_eq!(ids[0], "all");
    assert!(ids.contains(&sid1.as_str()) && ids.contains(&sid2.as_str()));
    assert_eq!(list[1]["client_info"]["os"], "linux");

    // One session going idle shows on the other.
    g2.send(json!({"op": 3, "d": {"status": "idle", "since": 0, "activities": [], "afk": true}})).await;
    let list = loop {
        let l = g1.wait("SESSIONS_REPLACE").await;
        if l.as_array().unwrap().iter().any(|x| x["session_id"] == json!(sid2) && x["status"] == "idle") {
            break l;
        }
    };
    assert_eq!(list.as_array().unwrap().len(), 3);

    // Closing it leaves one session.
    g2.ws.close(None).await.ok();
    drop(g2);
    // Once it can no longer be resumed, the list shrinks back to one.
    let list = loop {
        let l = tokio::time::timeout(Duration::from_secs(15), g1.wait("SESSIONS_REPLACE")).await.expect("list after close");
        if l.as_array().unwrap().len() == 1 {
            break l;
        }
    };
    assert_eq!(list[0]["session_id"], json!(sid1));

    // Asking for the whole member list twice: the second is rate limited.
    g1.send(json!({"op": 8, "d": {"guild_id": [gid], "query": "", "limit": 0, "nonce": "first"}})).await;
    let chunk = g1.wait("GUILD_MEMBERS_CHUNK").await;
    assert_eq!(chunk["nonce"], "first");
    g1.send(json!({"op": 8, "d": {"guild_id": [gid], "query": "", "limit": 0, "nonce": "second"}})).await;
    let rl = g1.wait("RATE_LIMITED").await;
    assert_eq!(rl["opcode"], 8);
    assert_eq!(rl["meta"]["guild_id"], json!(gid));
    assert_eq!(rl["meta"]["nonce"], "second");
    assert!(rl["retry_after"].as_f64().unwrap() > 50.0, "{rl}");
    // Searching by name is not limited.
    g1.send(json!({"op": 8, "d": {"guild_id": [gid], "query": "sess", "limit": 10, "nonce": "third"}})).await;
    let chunk = g1.wait("GUILD_MEMBERS_CHUNK").await;
    assert_eq!(chunk["nonce"], "third");
}

#[tokio::test]
async fn feature_read_states() {
    let Some(s) = server().await else { return };
    let (a, a_id) = s.user("readstates").await;
    let (b, _) = s.user("outsider").await;
    let (gid, _) = s.guild(&a).await;
    let mut g = Gw::connect(&s, "v=9").await;
    g.identify(&a, MODERN_CAPS).await;

    // Notification center: a user feature.
    let (st, r) = s.post(&format!("/users/@me/2/{a_id}/ack"), &a, json!({"token": null})).await;
    assert_eq!(st, 200, "{r}");
    let ev = g.wait("USER_NON_CHANNEL_ACK").await;
    assert_eq!((ev["ack_type"].clone(), ev["entity_id"].clone(), ev["resource_id"].clone()), (json!(2), json!(a_id), json!(a_id)));
    // A guild type on the user route is refused.
    let (st, _) = s.post(&format!("/users/@me/1/{a_id}/ack"), &a, json!({})).await;
    assert_eq!(st, 400);

    // Scheduled events: a guild feature, only for members.
    let (st, _) = s.post(&format!("/guilds/{gid}/ack/1/1234567890"), &a, json!({})).await;
    assert_eq!(st, 200);
    let ev = g.wait("GUILD_FEATURE_ACK").await;
    assert_eq!((ev["ack_type"].clone(), ev["resource_id"].clone(), ev["entity_id"].clone()), (json!(1), json!(gid), json!("1234567890")));
    let (st, _) = s.post(&format!("/guilds/{gid}/ack/1/1234567890"), &b, json!({})).await;
    assert_eq!(st, 404);

    // Bulk acks take feature types too, and acks never move backwards.
    let (st, _) = s.post("/read-states/ack-bulk", &a, json!({"read_states": [
        {"read_state_type": 1, "channel_id": gid, "message_id": "999"},
        {"read_state_type": 3, "channel_id": gid, "message_id": "555"},
    ]})).await;
    assert_eq!(st, 204);

    // A new session sees them in READY.
    let mut g2 = Gw::connect(&s, "v=9").await;
    let ready = g2.identify(&a, MODERN_CAPS).await;
    let entries = ready["read_state"]["entries"].as_array().unwrap();
    let find = |t: i64, id: &str| entries.iter().find(|e| e["read_state_type"] == json!(t) && e["id"] == json!(id)).cloned();
    assert_eq!(find(1, &gid).unwrap()["last_acked_id"], "1234567890");
    assert_eq!(find(3, &gid).unwrap()["last_acked_id"], "555");
    assert_eq!(find(2, &a_id).unwrap()["last_acked_id"], json!(a_id));

    // Deleting one.
    let (st, _) = s.req(reqwest::Method::DELETE, &format!("/channels/{gid}/messages/ack"), Some(&a), Some(json!({"read_state_type": 3, "version": 2}))).await;
    assert_eq!(st, 204);
    let mut g3 = Gw::connect(&s, "v=9").await;
    let ready = g3.identify(&a, MODERN_CAPS).await;
    assert!(!ready["read_state"]["entries"].as_array().unwrap().iter().any(|e| e["read_state_type"] == json!(3)));
}

#[tokio::test]
async fn thread_list_sync() {
    let Some(s) = server().await else { return };
    let (a, _) = s.user("tls_owner").await;
    let (b, _) = s.user("tls_member").await;
    let (gid, general) = s.guild(&a).await;
    s.join(&a, &general, &b).await;
    let (_, secret) = s
        .post(&format!("/guilds/{gid}/channels"), &a, json!({"name": "staff", "type": 0, "permission_overwrites": [{"id": gid, "type": 0, "allow": "0", "deny": "1024"}]}))
        .await;
    let sid = secret["id"].as_str().unwrap().to_string();
    let (_, open_t) = s.post(&format!("/channels/{general}/threads"), &a, json!({"name": "open talk", "type": 11})).await;
    let (_, hidden_t) = s.post(&format!("/channels/{sid}/threads"), &a, json!({"name": "staff talk", "type": 11})).await;
    let open_id = open_t["id"].as_str().unwrap();
    let (_, latest) = s.post(&format!("/channels/{open_id}/messages"), &a, json!({"content": "latest in thread"})).await;

    let mut gb = Gw::connect(&s, "v=9").await;
    gb.identify(&b, MODERN_CAPS).await;

    // Asking for threads lists the ones Bob can see.
    gb.send(json!({"op": 14, "d": {"guild_id": gid, "threads": true}})).await;
    let sync = gb.wait("THREAD_LIST_SYNC").await;
    let ids: Vec<&str> = sync["threads"].as_array().unwrap().iter().map(|t| t["id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec![open_t["id"].as_str().unwrap()], "{sync}");
    assert!(sync.get("channel_ids").is_none());
    // With each thread's latest message, which the client shows under the starter message.
    let recent = sync["most_recent_messages"].as_array().unwrap();
    assert_eq!((recent.len(), recent[0]["id"].clone(), recent[0]["channel_id"].clone()), (1, latest["id"].clone(), json!(open_id)), "{sync}");

    // A message in the hidden channel doesn't reach Bob; then he's let in and gets its threads.
    s.post(&format!("/channels/{sid}/messages"), &a, json!({"content": "plans"})).await;
    assert!(gb.none_within(500, "MESSAGE_CREATE").await);
    let (st, _) = s.req(reqwest::Method::PUT, &format!("/channels/{sid}/permissions/{gid}"), Some(&a), Some(json!({"type": 0, "allow": "1024", "deny": "0"}))).await;
    assert_eq!(st, 204);
    let sync = gb.wait("THREAD_LIST_SYNC").await;
    assert_eq!(sync["channel_ids"], json!([sid]), "{sync}");
    assert_eq!(sync["threads"][0]["id"], hidden_t["id"]);
}

#[tokio::test]
async fn recurring_scheduled_events() {
    use chrono::{Datelike, Duration, Timelike};
    let Some(s) = server().await else { return };
    let (a, a_id) = s.user("rec_owner").await;
    let (b, b_id) = s.user("rec_member").await;
    let (gid, ch) = s.guild(&a).await;
    s.join(&a, &ch, &b).await;
    let mut gb = Gw::connect(&s, "v=9").await;
    gb.identify(&b, 0).await;

    // A Wednesday at 18:00 UTC, at least two days away.
    let mut first = (chrono::Utc::now() + Duration::days(2)).with_hour(18).unwrap().with_minute(0).unwrap().with_second(0).unwrap().with_nanosecond(0).unwrap();
    while first.weekday() != chrono::Weekday::Wed {
        first += Duration::days(1);
    }
    let at = |d: i64, h: u32| (first + Duration::days(d)).with_hour(h).unwrap().to_rfc3339();
    let base = json!({"name": "Weekly sync", "entity_type": 3, "privacy_level": 2, "entity_metadata": {"location": "Online"},
        "scheduled_start_time": at(0, 18), "scheduled_end_time": at(0, 19)});

    // Rules outside what clients may set are refused.
    let mut bad = base.clone();
    bad["recurrence_rule"] = json!({"start": at(0, 18), "frequency": 2, "interval": 1, "by_weekday": [1, 2]});
    let (st, err) = s.post(&format!("/guilds/{gid}/scheduled-events"), &a, bad).await;
    assert_eq!(st, 400, "{err}");
    assert!(err["errors"]["recurrence_rule"].is_object(), "{err}");

    let mut body = base.clone();
    body["recurrence_rule"] = json!({"start": at(0, 18), "frequency": 2, "interval": 1, "by_weekday": [2]});
    let (st, ev) = s.post(&format!("/guilds/{gid}/scheduled-events"), &a, body).await;
    assert_eq!(st, 200, "{ev}");
    let eid = ev["id"].as_str().unwrap().to_string();
    assert_eq!(ev["recurrence_rule"]["frequency"], 2);
    assert_eq!(ev["recurrence_rule"]["by_weekday"], json!([2]));
    assert_eq!(ev["guild_scheduled_event_exceptions"], json!([]));
    gb.wait("GUILD_SCHEDULED_EVENT_CREATE").await;
    s.req(reqwest::Method::PUT, &format!("/guilds/{gid}/scheduled-events/{eid}/users/@me"), Some(&b), None).await;
    gb.wait("GUILD_SCHEDULED_EVENT_USER_ADD").await;

    // Exceptions: only real occurrences, and only by those who manage the event.
    let exc = format!("/guilds/{gid}/scheduled-events/{eid}/exceptions");
    let (st, _) = s.post(&exc, &a, json!({"original_scheduled_start_time": at(1, 18), "is_canceled": true})).await;
    assert_eq!(st, 400);
    let (st, _) = s.post(&exc, &b, json!({"original_scheduled_start_time": at(7, 18), "is_canceled": true})).await;
    assert_eq!(st, 403);
    let (st, skip) = s.post(&exc, &a, json!({"original_scheduled_start_time": at(7, 18), "is_canceled": true})).await;
    assert_eq!(st, 200, "{skip}");
    assert_eq!(skip["is_canceled"], true);
    let skip_id = skip["event_exception_id"].as_str().unwrap().to_string();
    let created = gb.wait("GUILD_SCHEDULED_EVENT_EXCEPTION_CREATE").await;
    assert_eq!((created["event_exception_id"].clone(), created["guild_id"].clone()), (json!(skip_id), json!(gid)));
    let (_, moved) = s.post(&exc, &a, json!({"original_scheduled_start_time": at(14, 18), "scheduled_start_time": at(14, 20)})).await;
    let moved_id = moved["event_exception_id"].as_str().unwrap().to_string();
    gb.wait("GUILD_SCHEDULED_EVENT_EXCEPTION_CREATE").await;
    let (st, moved) = s.req(reqwest::Method::PATCH, &format!("{exc}/{moved_id}"), Some(&a), Some(json!({"scheduled_end_time": at(14, 21)}))).await;
    assert_eq!(st, 200, "{moved}");
    assert!(moved["scheduled_end_time"].as_str().unwrap().starts_with(&(first + Duration::days(14)).format("%Y-%m-%dT21:00:00").to_string()), "{moved}");
    gb.wait("GUILD_SCHEDULED_EVENT_EXCEPTION_CREATE").await;
    let (_, got) = s.get(&format!("/guilds/{gid}/scheduled-events/{eid}"), &b).await;
    assert_eq!(got["guild_scheduled_event_exceptions"].as_array().unwrap().len(), 2, "{got}");

    // Bob skips the moved occurrence; the counts and lists follow.
    let occ = format!("/guilds/{gid}/scheduled-events/{eid}/{moved_id}/users");
    let (st, r) = s.req(reqwest::Method::PUT, &format!("{occ}/@me"), Some(&b), Some(json!({"response": 0}))).await;
    assert_eq!(st, 200, "{r}");
    let add = gb.wait("GUILD_SCHEDULED_EVENT_USER_ADD").await;
    assert_eq!((add["guild_scheduled_event_exception_id"].clone(), add["response"].clone()), (json!(moved_id), json!(0)));
    let (_, counts) = s.get(&format!("/guilds/{gid}/scheduled-events/{eid}/users/counts?guild_scheduled_event_exception_ids={moved_id}&guild_scheduled_event_exception_ids={skip_id}"), &b).await;
    assert_eq!(counts["guild_scheduled_event_count"], 2, "{counts}");
    assert_eq!(counts["guild_scheduled_event_exception_counts"][&moved_id], 1, "{counts}");
    assert_eq!(counts["guild_scheduled_event_exception_counts"][&skip_id], 2, "{counts}");
    let (_, users) = s.get(&occ, &b).await;
    let ids: Vec<&str> = users.as_array().unwrap().iter().map(|u| u["user_id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec![a_id.as_str()], "{users}");
    let (_, mine) = s.get(&format!("/users/@me/scheduled-events?guild_ids={gid}"), &b).await;
    assert!(mine.as_array().unwrap().iter().any(|m| m["guild_scheduled_event_exception_id"] == moved_id && m["response"] == 0), "{mine}");
    let (st, _) = s.req(reqwest::Method::DELETE, &format!("{occ}/@me"), Some(&b), None).await;
    assert_eq!(st, 204);
    let rm = gb.wait("GUILD_SCHEDULED_EVENT_USER_REMOVE").await;
    assert_eq!(rm["user_id"], b_id);
    let (_, counts) = s.get(&format!("/guilds/{gid}/scheduled-events/{eid}/users/counts?guild_scheduled_event_exception_ids={moved_id}"), &b).await;
    assert_eq!(counts["guild_scheduled_event_exception_counts"][&moved_id], 2, "{counts}");

    // Finishing an occurrence moves the series on: next week is canceled, so
    // the one after, at its moved time.
    let ev_path = format!("/guilds/{gid}/scheduled-events/{eid}");
    s.req(reqwest::Method::PATCH, &ev_path, Some(&a), Some(json!({"status": 2}))).await;
    gb.wait("GUILD_SCHEDULED_EVENT_UPDATE").await;
    let (st, next) = s.req(reqwest::Method::PATCH, &ev_path, Some(&a), Some(json!({"status": 3}))).await;
    assert_eq!(st, 200, "{next}");
    assert_eq!(next["status"], 1, "{next}");
    let want = (first + Duration::days(14)).format("%Y-%m-%dT20:00:00").to_string();
    assert!(next["scheduled_start_time"].as_str().unwrap().starts_with(&want), "{next}");
    assert!(next["scheduled_end_time"].as_str().unwrap().starts_with(&(first + Duration::days(14)).format("%Y-%m-%dT21:00:00").to_string()), "{next}");
    assert_eq!(gb.wait("GUILD_SCHEDULED_EVENT_UPDATE").await["status"], 1);

    // Deleting one exception, then changing the rule, clears them.
    let (st, _) = s.req(reqwest::Method::DELETE, &format!("{exc}/{skip_id}"), Some(&a), None).await;
    assert_eq!(st, 204);
    assert_eq!(gb.wait("GUILD_SCHEDULED_EVENT_EXCEPTION_DELETE").await["event_exception_id"], skip_id);
    let (st, _) = s.req(reqwest::Method::DELETE, &format!("{exc}/{skip_id}"), Some(&a), None).await;
    assert_eq!(st, 404);
    let (st, up) = s
        .req(reqwest::Method::PATCH, &ev_path, Some(&a), Some(json!({"recurrence_rule": {"start": at(0, 18), "frequency": 3, "interval": 1, "by_weekday": [0, 1, 2, 3, 4]}})))
        .await;
    assert_eq!(st, 200, "{up}");
    assert_eq!(up["guild_scheduled_event_exceptions"], json!([]), "{up}");
    let cleared = gb.wait("GUILD_SCHEDULED_EVENT_EXCEPTIONS_DELETE").await;
    assert_eq!((cleared["event_id"].clone(), cleared["guild_id"].clone()), (json!(eid), json!(gid)));

    // Without a rule, exceptions don't apply.
    s.req(reqwest::Method::PATCH, &ev_path, Some(&a), Some(json!({"recurrence_rule": null}))).await;
    let (st, _) = s.post(&exc, &a, json!({"original_scheduled_start_time": at(7, 18), "is_canceled": true})).await;
    assert_eq!(st, 400);
}

#[tokio::test]
async fn automod_spam_presets_raids_and_quarantine() {
    use reqwest::Method as M;
    let dir = std::env::temp_dir().join(format!("dcb-presets-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let list = dir.join("profanity.txt");
    std::fs::write(&list, "# test list\ndarn*\n").unwrap();
    let list_path = list.to_string_lossy().to_string();
    let Some(s) = server_with(|c| {
        c.automod.spam_duplicates = 3;
        c.automod.preset_profanity = Some(list_path);
        c.automod.raid_authors = 2;
        c.automod.raid_min_mentions = 2;
        c.automod.raid_lockdown_secs = 600;
    })
    .await
    else {
        return;
    };
    let (a, _) = s.user("amx_owner").await;
    let (b, bid) = s.user("amx_b").await;
    let (c, cid) = s.user("amx_c").await;
    let (d, did) = s.user("amx_d").await;
    let (gid, general) = s.guild(&a).await;
    for t in [&b, &c, &d] {
        s.join(&a, &general, t).await;
    }
    let (_, logs) = s.post(&format!("/guilds/{gid}/channels"), &a, json!({"name": "mod-log"})).await;
    let logs = logs["id"].as_str().unwrap().to_string();
    let mut ga = Gw::connect(&s, "v=9").await;
    ga.identify(&a, MODERN_CAPS).await;
    let rules = format!("/guilds/{gid}/auto-moderation/rules");
    let say = |t: &str, content: String| {
        let (s, general, t) = (&s, general.clone(), t.to_string());
        async move { s.post(&format!("/channels/{general}/messages"), &t, json!({"content": content})).await }
    };

    // Spam: the third copy of the same message is stopped.
    let (st, r) = s.post(&rules, &a, json!({"name": "Spam", "trigger_type": 3, "enabled": true, "actions": [{"type": 1}]})).await;
    assert_eq!(st, 200, "{r}");
    for i in 0..2 {
        let (st, _) = say(&b, "Buy   NOW cheap".into()).await;
        assert_eq!(st, 200, "copy {i}");
    }
    let (st, e) = say(&b, "buy now cheap".into()).await;
    assert_eq!((st, e["code"].clone()), (StatusCode::BAD_REQUEST, json!(200000)), "{e}");
    assert_eq!(ga.wait("AUTO_MODERATION_ACTION_EXECUTION").await["rule_trigger_type"], 3);
    let (st, _) = say(&b, "something else".into()).await;
    assert_eq!(st, 200);

    // Keyword presets read the configured list and honour the allow list.
    let (st, _) = s.post(&rules, &a, json!({"name": "Bad", "trigger_type": 4, "trigger_metadata": {"presets": [9]}, "actions": [{"type": 1}]})).await;
    assert_eq!(st, 400);
    let (st, r) = s.post(&rules, &a, json!({"name": "Words", "trigger_type": 4, "enabled": true, "trigger_metadata": {"presets": [1, 2], "allow_list": ["darnell"]}, "actions": [{"type": 1}]})).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["trigger_metadata"]["presets"], json!([1, 2]));
    let (st, _) = say(&c, "oh darnit".into()).await;
    assert_eq!(st, 400);
    let (st, _) = say(&c, "hi darnell".into()).await;
    assert_eq!(st, 200);

    // Mention raids: two members sending mention-heavy messages close together.
    let (st, r) = s
        .post(&rules, &a, json!({"name": "Mentions", "trigger_type": 5, "enabled": true, "trigger_metadata": {"mention_total_limit": 10, "mention_raid_protection_enabled": true}, "actions": [{"type": 1}]}))
        .await;
    assert_eq!(st, 200, "{r}");
    let (st, _) = say(&b, format!("hey <@{cid}> <@{did}>")).await;
    assert_eq!(st, 200);
    let (st, _) = say(&c, format!("yo <@{bid}> <@{did}>")).await;
    assert_eq!(st, 400);
    let raid = ga.wait("AUTO_MODERATION_MENTION_RAID_DETECTION").await;
    assert_eq!(raid["guild_id"], gid);
    assert!(raid["suspicious_mention_activity_until"].is_string(), "{raid}");
    let (st, _) = say(&d, format!("just <@{bid}>")).await;
    assert_eq!(st, 400, "mentions stay blocked during the raid");
    let (st, _) = say(&d, "no mentions here".into()).await;
    assert_eq!(st, 200);

    // Member profiles: quarantine is only for profile rules, and needs a name match.
    let (st, _) = s.post(&rules, &a, json!({"name": "Q", "trigger_type": 1, "trigger_metadata": {"keyword_filter": ["x"]}, "actions": [{"type": 4}]})).await;
    assert_eq!(st, 400);
    let (st, r) = s
        .post(&rules, &a, json!({"name": "Names", "trigger_type": 6, "event_type": 2, "enabled": true, "trigger_metadata": {"keyword_filter": ["*scam*"]},
            "actions": [{"type": 4}, {"type": 2, "metadata": {"channel_id": logs}}]}))
        .await;
    assert_eq!(st, 200, "{r}");
    let rid = r["id"].as_str().unwrap().to_string();
    let (e, eid) = s.user("amx_scammer").await;
    s.join(&a, &general, &e).await;
    // The alert comes first, then the member update with the flag.
    let alert = loop {
        let m = ga.wait("MESSAGE_CREATE").await;
        if m["type"] == 24 {
            break m;
        }
    };
    assert_eq!(alert["channel_id"], logs);
    loop {
        let up = ga.wait("GUILD_MEMBER_UPDATE").await;
        if up["user"]["id"] == eid {
            assert_eq!(up["flags"].as_i64().unwrap() & 128, 128, "{up}");
            break;
        }
    }
    let (st, _) = say(&e, "hello".into()).await;
    assert_eq!(st, 403, "quarantined members can't talk");
    let (_, audit) = s.get(&format!("/guilds/{gid}/audit-logs?action_type=146"), &a).await;
    assert_eq!(audit["audit_log_entries"][0]["target_id"], eid, "{audit}");

    // A nickname can quarantine someone, and dropping it lets them out.
    let (st, _) = s.req(M::PATCH, &format!("/guilds/{gid}/members/@me"), Some(&b), Some(json!({"nick": "Scammer Bob"}))).await;
    assert_eq!(st, 200);
    let (_, m) = s.get(&format!("/guilds/{gid}/members/{bid}"), &a).await;
    assert_eq!(m["flags"].as_i64().unwrap() & 128, 128, "{m}");
    let (st, _) = s.req(M::PATCH, &format!("/guilds/{gid}/members/@me"), Some(&b), Some(json!({"nick": null}))).await;
    assert_eq!(st, 200);
    let (_, m) = s.get(&format!("/guilds/{gid}/members/{bid}"), &a).await;
    assert_eq!(m["flags"].as_i64().unwrap() & 128, 0, "{m}");

    // With a block action the nickname is refused outright.
    let (st, _) = s.req(M::PATCH, &format!("{rules}/{rid}"), Some(&a), Some(json!({"actions": [{"type": 1}, {"type": 4}]}))).await;
    assert_eq!(st, 200);
    let (st, err) = s.req(M::PATCH, &format!("/guilds/{gid}/members/@me"), Some(&b), Some(json!({"nick": "scam"}))).await;
    assert_eq!((st, err["code"].clone()), (StatusCode::BAD_REQUEST, json!(200000)), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[path = "support/dave.rs"]
mod dave;

#[path = "support/e2ee.rs"]
mod e2ee;

#[tokio::test]
async fn gateway_requests_remote_commands_and_reaction_batches() {
    use reqwest::Method as M;
    let Some(s) = server_with(|c| c.gateway.reaction_debounce_ms = 300).await else { return };
    let (a, aid) = s.user("ra").await;
    let (b, bid) = s.user("rb").await;
    let (c, cid) = s.user("rc").await;
    let (gid, general) = s.guild(&a).await;
    s.join(&a, &general, &b).await;
    s.join(&a, &general, &c).await;
    let mut ga = Gw::connect(&s, "v=9&encoding=json").await;
    let ra = ga.identify(&a, MODERN_CAPS).await;
    assert_ne!(MODERN_CAPS & 1 << 13, 0, "the official client debounces reactions");
    let mut ga2 = Gw::connect(&s, "v=9&encoding=json").await;
    let ra2 = ga2.identify(&a, MODERN_CAPS & !(1 << 13)).await;

    // Opcode 29 reaches only the session it names.
    let target = ra2["session_id"].as_str().unwrap();
    ga.send(json!({"op": 29, "d": {"target_session_id": target, "payload": {"type": "VOICE_STATE_UPDATE", "self_mute": true}}})).await;
    let cmd = ga2.wait("REMOTE_COMMAND").await;
    assert_eq!((cmd["target_session_id"].clone(), cmd["payload"]["self_mute"].clone()), (json!(target), json!(true)));
    assert!(ga.none_within(200, "REMOTE_COMMAND").await);
    drop(ra);

    // Opcode 30: only lists whose hash differs come back.
    let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM channels WHERE guild_id = $1 ORDER BY id").bind(gid.parse::<i64>().unwrap()).fetch_all(&s.state.db).await.unwrap();
    let joined = ids.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(",");
    let hash = dcb::api::extras::murmur3_32(joined.as_bytes(), 0).to_string();
    ga.send(json!({"op": 30, "d": {"guild_id": gid, "channel_ids_hash": hash, "role_ids_hash": "1", "emoji_ids_hash": "5", "sticker_ids_hash": "0"}})).await;
    let del = ga.wait("DELETED_ENTITY_IDS").await;
    assert!(del.get("channel_ids").is_none(), "{del}");
    assert_eq!(del["role_ids"], json!([gid]));
    assert_eq!(del["emoji_ids"], json!([]));
    assert!(del.get("sticker_ids").is_none(), "an empty list hashes to 0");

    // Opcode 35: newest members first, then paging back from the earliest seen.
    ga.send(json!({"op": 35, "d": {"guild_id": gid, "query": "", "continuation_token": null, "nonce": "n1"}})).await;
    let chunk = ga.wait("GUILD_MEMBERS_CHUNK").await;
    let order: Vec<&str> = chunk["members"].as_array().unwrap().iter().map(|m| m["user"]["id"].as_str().unwrap()).collect();
    assert_eq!((order, chunk["nonce"].clone()), (vec![cid.as_str(), bid.as_str(), aid.as_str()], json!("n1")));
    ga.send(json!({"op": 35, "d": {"guild_id": gid, "query": "", "continuation_token": bid}})).await;
    let chunk = ga.wait("GUILD_MEMBERS_CHUNK").await;
    assert_eq!(chunk["members"].as_array().unwrap().len(), 1);
    assert_eq!(chunk["members"][0]["user"]["id"], aid.as_str());
    ga.send(json!({"op": 35, "d": {"guild_id": gid, "query": "rb"}})).await;
    assert_eq!(ga.wait("GUILD_MEMBERS_CHUNK").await["members"][0]["user"]["id"], bid.as_str());

    // Opcode 38: the channels asked for that the user can see.
    ga.send(json!({"op": 38, "d": {"guild_id": gid, "obfuscated_channel_ids": [general, "1"]}})).await;
    let sync = ga.wait("CHANNEL_SYNC").await;
    assert_eq!(sync["channels"].as_array().unwrap().len(), 1);
    assert_eq!(sync["channels"][0]["id"], general.as_str());

    // A voice channel's session starts with its first member and ends with its last.
    let (_, vc) = s.post(&format!("/guilds/{gid}/channels"), &a, json!({"name": "Hangout", "type": 2})).await;
    let vch = vc["id"].as_str().unwrap().to_string();
    let mut gb = Gw::connect(&s, "v=9&encoding=json").await;
    gb.identify(&b, MODERN_CAPS).await;
    voice_join(&mut gb, &bid, &gid, Some(&vch)).await;
    let started = ga.wait("VOICE_CHANNEL_START_TIME_UPDATE").await;
    assert_eq!(started["id"], vch.as_str());
    let at = started["voice_start_time"].as_i64().expect("a start time");
    ga.send(json!({"op": 43, "d": {"guild_id": gid, "fields": ["voice_start_time"]}})).await;
    let info = ga.wait("CHANNEL_INFO").await;
    let entry = info["channels"].as_array().unwrap().iter().find(|c| c["id"] == vch.as_str()).unwrap().clone();
    assert_eq!(entry["voice_start_time"], at);
    voice_join(&mut gb, &bid, &gid, None).await;
    assert_eq!(ga.wait("VOICE_CHANNEL_START_TIME_UPDATE").await["voice_start_time"], Value::Null);

    // Others' reactions come together for a client that asks for it; one's own stay single.
    let (_, m) = s.post(&format!("/channels/{general}/messages"), &a, json!({"content": "react to me"})).await;
    let mid = m["id"].as_str().unwrap();
    for (t, e) in [(&b, "%F0%9F%91%8D"), (&c, "%F0%9F%91%8D"), (&c, "%F0%9F%94%A5")] {
        let (st, _) = s.req(M::PUT, &format!("/channels/{general}/messages/{mid}/reactions/{e}/@me"), Some(t), None).await;
        assert_eq!(st, StatusCode::NO_CONTENT);
    }
    let many = ga.wait("MESSAGE_REACTION_ADD_MANY").await;
    assert_eq!((many["message_id"].clone(), many["guild_id"].clone()), (json!(mid), json!(gid)));
    let r = many["reactions"].as_array().unwrap();
    assert_eq!(r.len(), 2, "{many}");
    assert_eq!(r[0]["users"], json!([bid, cid]));
    assert_eq!(r[1]["emoji"]["name"], "🔥");
    // The other session, without the capability, saw each one.
    for _ in 0..3 {
        ga2.wait("MESSAGE_REACTION_ADD").await;
    }
    let (st, _) = s.req(M::PUT, &format!("/channels/{general}/messages/{mid}/reactions/%F0%9F%94%A5/@me"), Some(&a), None).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_eq!(ga.wait("MESSAGE_REACTION_ADD").await["user_id"], aid.as_str());
}

#[tokio::test]
async fn account_settings_pages() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, aid) = s.user("acs").await;
    let (_, bid) = s.user("acs").await;
    let (gid, _) = s.guild(&a).await;
    let mut g = Gw::connect(&s, "v=9&encoding=json").await;
    let ready = g.identify(&a, MODERN_CAPS).await;
    assert_eq!(ready["notification_settings"], json!({"flags": 0}));

    // User-wide notification settings; omitting flags resets them.
    let (st, v) = s.req(M::PATCH, "/users/@me/notification-settings", Some(&a), Some(json!({"flags": 16}))).await;
    assert_eq!((st.as_u16(), v.clone()), (200, json!({"flags": 16})));
    assert_eq!(g.wait("NOTIFICATION_SETTINGS_UPDATE").await, json!({"flags": 16}));
    let mut g2 = Gw::connect(&s, "v=9&encoding=json").await;
    assert_eq!(g2.identify(&a, MODERN_CAPS).await["notification_settings"], json!({"flags": 16}));
    let (_, v) = s.req(M::PATCH, "/users/@me/notification-settings", Some(&a), Some(json!({}))).await;
    assert_eq!(v, json!({"flags": 0}));

    // Snapshots of guild settings, restored after a change.
    let (st, _) = s.req(M::PATCH, &format!("/users/@me/guilds/{gid}/settings"), Some(&a), Some(json!({"muted": true}))).await;
    assert_eq!(st, 200);
    let (st, list) = s.post("/users/@me/notification-settings/snapshots", &a, json!({"label": "Before the mute"})).await;
    assert_eq!(st, 200, "{list}");
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["label"], "Before the mute");
    assert!(list[0]["length"].as_i64().unwrap() > 0);
    let snap = list[0]["id"].as_str().unwrap().to_string();
    s.req(M::PATCH, &format!("/users/@me/guilds/{gid}/settings"), Some(&a), Some(json!({"muted": false}))).await;
    let (st, restored) = s.post(&format!("/users/@me/notification-settings/snapshots/{snap}/restore-guilds"), &a, json!({})).await;
    assert_eq!(st, 200, "{restored}");
    assert_eq!(restored[&gid]["muted"], true);
    loop {
        let ev = g.wait("USER_GUILD_SETTINGS_UPDATE").await;
        if ev["muted"] == true {
            break;
        }
    }
    for i in 0..4 {
        let (st, _) = s.post("/users/@me/notification-settings/snapshots", &a, json!({"label": format!("n{i}")})).await;
        assert_eq!(st, 200);
    }
    let (st, _) = s.post("/users/@me/notification-settings/snapshots", &a, json!({})).await;
    assert_eq!(st, 400, "five snapshots at most");
    let (st, list) = s.req(M::DELETE, &format!("/users/@me/notification-settings/snapshots/{snap}"), Some(&a), None).await;
    assert_eq!(st, 200);
    assert_eq!(list.as_array().unwrap().len(), 4);
    let (st, _) = s.req(M::DELETE, &format!("/users/@me/notification-settings/snapshots/{snap}"), Some(&a), None).await;
    assert_eq!(st, 404);

    // Audio settings go into the stored settings protobuf.
    let (st, _) = s.req(M::PATCH, &format!("/users/@me/audio-settings/user/{bid}"), Some(&a), Some(json!({"volume": 50}))).await;
    assert_eq!(st, 204);
    let ev = g.wait("AUDIO_SETTINGS_UPDATE").await;
    assert_eq!(ev["user"][&bid]["volume"], json!(50.0));
    assert_eq!(ev["user"][&bid]["muted"], false);
    let (_, p1) = s.get("/users/@me/settings-proto/1", &a).await;
    assert!(!p1["settings"].as_str().unwrap().is_empty());
    s.req(M::PATCH, &format!("/users/@me/audio-settings/user/{bid}"), Some(&a), Some(json!({"muted": true}))).await;
    let ev = g.wait("AUDIO_SETTINGS_UPDATE").await;
    assert_eq!((ev["user"][&bid]["volume"].clone(), ev["user"][&bid]["muted"].clone()), (json!(50.0), json!(true)));
    let (st, _) = s.req(M::PATCH, &format!("/users/@me/audio-settings/stream/{bid}"), Some(&a), Some(json!({"volume": 120}))).await;
    assert_eq!(st, 204);
    let ev = g.wait("AUDIO_SETTINGS_UPDATE").await;
    assert_eq!(ev["stream"][&bid]["volume"], json!(120.0));
    let (st, _) = s.req(M::PATCH, &format!("/users/@me/audio-settings/voice/{bid}"), Some(&a), Some(json!({}))).await;
    assert_eq!(st, 400);
    let (st, _) = s.req(M::PATCH, &format!("/users/@me/audio-settings/user/{bid}"), Some(&a), Some(json!({"volume": 300}))).await;
    assert_eq!(st, 400);

    // Custom video backgrounds.
    let (st, bg) = s.post("/users/@me/video-filters/assets", &a, json!({"type": 0, "asset": format!("data:image/png;base64,{PNG_1X1}")})).await;
    assert_eq!(st, 200, "{bg}");
    assert_eq!(bg["user_id"], aid.as_str());
    let (id, asset) = (bg["id"].as_str().unwrap().to_string(), bg["asset"].as_str().unwrap().to_string());
    let got = s.http.get(format!("{}/users/{aid}/video-filter-assets/{id}/{asset}.png", s.cdn)).send().await.unwrap();
    assert_eq!(got.status(), 200);
    let (_, used) = s.post(&format!("/users/@me/video-filters/assets/{id}/last-used"), &a, json!({})).await;
    assert!(used["last_used"].as_i64().unwrap() > 0);
    let (_, list) = s.get("/users/@me/video-filters/assets", &a).await;
    assert_eq!(list.as_array().unwrap().len(), 1);
    let (st, _) = s.req(M::DELETE, &format!("/users/@me/video-filters/assets/{id}"), Some(&a), None).await;
    assert_eq!(st, 204);
    let (_, list) = s.get("/users/@me/video-filters/assets", &a).await;
    assert_eq!(list, json!([]));
}

#[tokio::test]
async fn relationship_ignores_notes_and_bulk_changes() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, aid) = s.user("rel").await;
    let (b, bid) = s.user("rel").await;
    let (c, cid) = s.user("rel").await;
    let (_, did) = s.user("rel").await;
    let mut ga = Gw::connect(&s, "v=9&encoding=json").await;
    ga.identify(&a, MODERN_CAPS).await;

    // Ignoring a stranger adds a relationship of type 0; unignoring removes it.
    let (st, _) = s.req(M::PUT, &format!("/users/@me/relationships/{bid}/ignore"), Some(&a), None).await;
    assert_eq!(st, 204);
    let ev = ga.wait("RELATIONSHIP_ADD").await;
    assert_eq!((ev["type"].clone(), ev["user_ignored"].clone()), (json!(0), json!(true)));
    let (_, list) = s.get("/users/@me/relationships", &a).await;
    assert_eq!(list[0]["user_ignored"], true);
    let (st, _) = s.req(M::DELETE, &format!("/users/@me/relationships/{bid}/ignore"), Some(&a), None).await;
    assert_eq!(st, 204);
    assert_eq!(ga.wait("RELATIONSHIP_REMOVE").await["type"], 0);
    let (_, list) = s.get("/users/@me/relationships", &a).await;
    assert_eq!(list, json!([]));

    // A request with a note; ignoring the sender keeps the request.
    let (st, _) = s.req(M::PUT, &format!("/users/@me/relationships/{}", aid), Some(&b), Some(json!({"note": "Saw you flying by"}))).await;
    assert_eq!(st, 204);
    let ev = ga.wait("RELATIONSHIP_ADD").await;
    assert_eq!((ev["type"].clone(), ev["note"].clone()), (json!(3), json!("Saw you flying by")));
    s.req(M::PUT, &format!("/users/@me/relationships/{bid}/ignore"), Some(&a), None).await;
    let ev = ga.wait("RELATIONSHIP_UPDATE").await;
    assert_eq!((ev["type"].clone(), ev["user_ignored"].clone()), (json!(3), json!(true)));
    let (st, _) = s.req(M::PUT, &format!("/users/@me/relationships/{}", aid), Some(&c), Some(json!({"note": "x".repeat(121)}))).await;
    assert_eq!(st, 400, "notes are 120 characters at most");
    s.req(M::PUT, &format!("/users/@me/relationships/{}", aid), Some(&c), None).await;
    ga.wait("RELATIONSHIP_ADD").await;

    // Declining only the ignored requests leaves C's; the ignore stays.
    let (st, _) = s.req(M::DELETE, "/users/@me/relationships?relationship_type=3", Some(&a), Some(json!({"filters": [2]}))).await;
    assert_eq!(st, 204);
    assert_eq!(ga.wait("RELATIONSHIP_REMOVE").await["id"], bid.as_str());
    let (_, list) = s.get("/users/@me/relationships", &a).await;
    let kinds: std::collections::HashMap<String, (i64, bool)> =
        list.as_array().unwrap().iter().map(|r| (r["id"].as_str().unwrap().to_string(), (r["type"].as_i64().unwrap(), r["user_ignored"].as_bool().unwrap()))).collect();
    assert_eq!(kinds[&bid], (0, true));
    assert_eq!(kinds[&cid], (3, false));
    let (_, bl) = s.get("/users/@me/relationships", &b).await;
    assert_eq!(bl, json!([]), "B's outgoing request went too");
    let (st, _) = s.req(M::DELETE, "/users/@me/relationships?relationship_type=1", Some(&a), None).await;
    assert_eq!(st, 400);

    // Bulk add: one real user, one unknown id.
    let (st, r) = s.post("/users/@me/relationships/bulk", &a, json!({"user_ids": [did, "123"], "token": "t"})).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["successful_requests"], json!([did]));
    assert_eq!(r["failed_requests"], json!(["123"]));

    let (_, g) = s.get("/users/@me/game-relationships", &a).await;
    assert_eq!(g, json!([]));
    let (_, f) = s.get("/friend-suggestions", &a).await;
    assert_eq!(f, json!([]));
}

#[tokio::test]
async fn recent_avatars_houses_and_data_export() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, aid) = s.user("acct").await;
    let mut g = Gw::connect(&s, "v=9&encoding=json").await;
    g.identify(&a, MODERN_CAPS).await;

    // Two uploads, then the first again from the recent list.
    let (_, empty) = s.get("/users/@me/avatars", &a).await;
    assert_eq!(empty, json!({"avatars": []}));
    let png = format!("data:image/png;base64,{PNG_1X1}");
    let gif = "data:image/gif;base64,R0lGODlhAQABAAAAACw=".to_string();
    let (st, me1) = s.req(M::PATCH, "/users/@me", Some(&a), Some(json!({"avatar": png, "avatar_description": "first"}))).await;
    assert_eq!(st, 200, "{me1}");
    let (st, me2) = s.req(M::PATCH, "/users/@me", Some(&a), Some(json!({"avatar": gif}))).await;
    assert_eq!(st, 200, "{me2}");
    let (_, list) = s.get("/users/@me/avatars", &a).await;
    let avatars = list["avatars"].as_array().unwrap();
    assert_eq!(avatars.len(), 2);
    assert_eq!(avatars[1]["storage_hash"], me1["avatar"]);
    assert_eq!(avatars[1]["description"], "first");
    let first = avatars[1]["id"].as_str().unwrap().to_string();
    let (st, me3) = s.req(M::PATCH, "/users/@me", Some(&a), Some(json!({"avatar_id": first}))).await;
    assert_eq!(st, 200, "{me3}");
    assert_eq!(me3["avatar"], me1["avatar"]);
    let second = avatars[0]["id"].as_str().unwrap().to_string();
    let (st, _) = s.req(M::DELETE, &format!("/users/@me/avatars/{second}"), Some(&a), None).await;
    assert_eq!(st, 204);
    let (_, list) = s.get("/users/@me/avatars", &a).await;
    assert_eq!(list["avatars"].as_array().unwrap().len(), 1);
    let (st, _) = s.req(M::PATCH, "/users/@me", Some(&a), Some(json!({"avatar_id": second}))).await;
    assert_eq!(st, 400);

    // HypeSquad houses are exclusive flags.
    let (st, _) = s.post("/hypesquad/online", &a, json!({"house_id": 2})).await;
    assert_eq!(st, 204);
    loop {
        let u = g.wait("USER_UPDATE").await;
        if u["flags"].as_i64().unwrap() & (1 << 7) != 0 {
            break;
        }
    }
    s.post("/hypesquad/online", &a, json!({"house_id": 3})).await;
    let (_, me) = s.get("/users/@me", &a).await;
    assert_eq!(me["flags"].as_i64().unwrap() & 0x1c0, 1 << 8);
    let (st, _) = s.post("/hypesquad/online", &a, json!({"house_id": 4})).await;
    assert_eq!(st, 400);
    s.req(M::DELETE, "/hypesquad/online", Some(&a), None).await;
    let (_, me) = s.get("/users/@me", &a).await;
    assert_eq!(me["flags"].as_i64().unwrap() & 0x1c0, 0);

    let (st, _) = s.req(M::PATCH, "/users/@me/agreements", Some(&a), Some(json!({"terms": true, "privacy": true}))).await;
    assert_eq!(st, 204);
    let (st, u) = s.req(M::PATCH, "/users/@me/account", Some(&a), Some(json!({"global_name": "Alien"}))).await;
    assert_eq!((st.as_u16(), u["global_name"].clone()), (200, json!("Alien")));
    let (_, usage) = s.get("/users/@me/premium-usage", &a).await;
    assert_eq!(usage["total_large_uploads"]["value"], 0);

    // Data export: none yet, then one with a working download link.
    let (st, _) = s.get("/users/@me/harvest", &a).await;
    assert_eq!(st, 204);
    let (gid, general) = s.guild(&a).await;
    s.post(&format!("/channels/{general}/messages"), &a, json!({"content": "remember me"})).await;
    let (st, h) = s.post("/users/@me/harvest", &a, json!({})).await;
    assert_eq!(st, 200, "{h}");
    assert_eq!((h["state"].clone(), h["status"].clone(), h["user_id"].clone()), (json!("DELIVERED"), json!(3), json!(aid)));
    let pkg: Value = s.http.get(h["download_url"].as_str().unwrap()).send().await.unwrap().json().await.unwrap();
    assert_eq!(pkg["account"]["id"], aid.as_str());
    assert_eq!(pkg["messages"][0]["content"], "remember me");
    assert_eq!(pkg["guilds"][0]["id"], gid.as_str());
    let (_, again) = s.get("/users/@me/harvest", &a).await;
    assert_eq!(again["harvest_id"], h["harvest_id"]);
    let (st, _) = s.post("/users/@me/harvest", &a, json!({})).await;
    assert_eq!(st, 429, "one export a day");
}

#[tokio::test]
async fn application_emojis_and_emoji_sources() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, _) = s.user("aemo").await;
    let (b, _) = s.user("aemo").await;
    let (_, app) = s.post("/applications", &a, json!({"name": "Emoji App"})).await;
    let app_id = app["id"].as_str().unwrap().to_string();
    let uri = format!("data:image/png;base64,{PNG_1X1}");

    let (st, e) = s.post(&format!("/applications/{app_id}/emojis"), &a, json!({"name": "spark", "image": uri})).await;
    assert_eq!(st, 201, "{e}");
    let eid = e["id"].as_str().unwrap().to_string();
    assert!(e["user"]["id"].is_string());
    let (st, _) = s.post(&format!("/applications/{app_id}/emojis"), &a, json!({"name": "spark", "image": uri})).await;
    assert_eq!(st, 400, "names are unique per application");
    let (st, _) = s.post(&format!("/applications/{app_id}/emojis"), &b, json!({"name": "other", "image": uri})).await;
    assert_eq!(st, 404, "only the owner or the bot");
    let (_, list) = s.get(&format!("/applications/{app_id}/emojis"), &a).await;
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    let (st, e2) = s.req(M::PATCH, &format!("/applications/{app_id}/emojis/{eid}"), Some(&a), Some(json!({"name": "sparkle"}))).await;
    assert_eq!((st.as_u16(), e2["name"].clone()), (200, json!("sparkle")));
    let got = s.http.get(format!("{}/emojis/{eid}.png", s.cdn)).send().await.unwrap();
    assert_eq!(got.status(), 200);
    let (_, src) = s.get(&format!("/emojis/{eid}/source"), &b).await;
    assert_eq!((src["type"].clone(), src["application"]["name"].clone()), (json!("APPLICATION"), json!("Emoji App")));

    // A guild emoji's source is shown to members only, unless discoverable.
    let (gid, _) = s.guild(&a).await;
    let (_, ge) = s.post(&format!("/guilds/{gid}/emojis"), &a, json!({"name": "dot", "image": uri})).await;
    let geid = ge["id"].as_str().unwrap();
    let (_, src) = s.get(&format!("/emojis/{geid}/source"), &a).await;
    assert_eq!((src["type"].clone(), src["guild"]["id"].clone()), (json!("GUILD"), json!(gid)));
    let (st, _) = s.get(&format!("/emojis/{geid}/source"), &b).await;
    assert_eq!(st, 404);

    let (st, _) = s.req(M::DELETE, &format!("/applications/{app_id}/emojis/{eid}"), Some(&a), None).await;
    assert_eq!(st, 204);
    let (st, _) = s.get(&format!("/applications/{app_id}/emojis/{eid}"), &a).await;
    assert_eq!(st, 404);
}

#[tokio::test]
async fn bots_add_members_and_users_join_discoverable_guilds() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, _) = s.user("addm_owner").await;
    let (b, b_id) = s.user("addm_user").await;
    let (c, c_id) = s.user("addm_joiner").await;
    let (gid, _ch) = s.guild(&a).await;

    let (_, app) = s.post("/applications", &a, json!({"name": "Joiner App"})).await;
    let app_id = app["id"].as_str().unwrap().to_string();
    let (_, t) = s.post(&format!("/applications/{app_id}/bot/reset"), &a, json!({})).await;
    let bot = format!("Bot {}", t["token"].as_str().unwrap());
    // Install with Create Invite + Manage Nicknames.
    let perms = ((1u64 << 0) | (1u64 << 27)).to_string();
    let (st, r) = s.post(&format!("/oauth2/authorize?client_id={app_id}&scope=bot"), &a, json!({"authorize": true, "guild_id": gid, "permissions": perms})).await;
    assert_eq!(st, 200, "{r}");

    let redirect = "https://example.com/cb";
    s.req(M::PATCH, &format!("/applications/{app_id}"), Some(&a), Some(json!({"redirect_uris": [redirect]}))).await;
    let (_, sec) = s.post(&format!("/applications/{app_id}/reset"), &a, json!({})).await;
    let secret = sec["secret"].as_str().unwrap().to_string();
    let token_for = |scope: &'static str| {
        let (s, app_id, secret, b) = (&s, app_id.clone(), secret.clone(), b.clone());
        async move {
            let (_, r) = s.post(&format!("/oauth2/authorize?client_id={app_id}&scope={scope}&response_type=code&redirect_uri={redirect}"), &b, json!({"authorize": true})).await;
            let loc = url::Url::parse(r["location"].as_str().unwrap()).unwrap();
            let code = loc.query_pairs().find(|(k, _)| k == "code").unwrap().1.to_string();
            let v: Value = s.http.post(format!("{}/api/v9/oauth2/token", s.api)).basic_auth(&app_id, Some(&secret))
                .form(&[("grant_type", "authorization_code"), ("code", code.as_str()), ("redirect_uri", redirect)])
                .send().await.unwrap().json().await.unwrap();
            v["access_token"].as_str().unwrap().to_string()
        }
    };
    let ident_only = token_for("identify").await;
    let join_tok = token_for("identify+guilds.join").await;

    let mut gb = Gw::connect(&s, "v=9").await;
    gb.identify(&b, 0).await;
    let path = format!("/guilds/{gid}/members/{b_id}");
    // Users can't call it, and the token needs guilds.join.
    let (st, _) = s.req(M::PUT, &path, Some(&a), Some(json!({"access_token": join_tok}))).await;
    assert_eq!(st, 403);
    let (st, e) = s.req(M::PUT, &path, Some(&bot), Some(json!({"access_token": ident_only}))).await;
    assert_eq!(st, 400, "{e}");
    // Roles need Manage Roles, which the bot lacks.
    let (st, _) = s.req(M::PUT, &path, Some(&bot), Some(json!({"access_token": join_tok, "roles": []}))).await;
    assert_eq!(st, 403);
    let (st, m) = s.req(M::PUT, &path, Some(&bot), Some(json!({"access_token": join_tok, "nick": "Invited"}))).await;
    assert_eq!(st, 201, "{m}");
    assert_eq!((m["user"]["id"].clone(), m["nick"].clone()), (json!(b_id), json!("Invited")), "{m}");
    let gc = gb.wait("GUILD_CREATE").await;
    assert_eq!(gc["id"], json!(gid));
    let (st, _) = s.req(M::PUT, &path, Some(&bot), Some(json!({"access_token": join_tok}))).await;
    assert_eq!(st, 204, "already a member");

    // Joining without an invite works only for discoverable guilds.
    let me_path = format!("/guilds/{gid}/members/@me");
    let (st, _) = s.req(M::PUT, &me_path, Some(&c), None).await;
    assert_eq!(st, 404);
    let (st, _) = s.req(M::PATCH, &format!("/guilds/{gid}"), Some(&a), Some(json!({"features": ["DISCOVERABLE"]}))).await;
    assert_eq!(st, 200);
    let (st, g) = s.req(M::PUT, &me_path, Some(&c), None).await;
    assert_eq!(st, 201, "{g}");
    assert_eq!((g["id"].clone(), g["show_verification_form"].clone()), (json!(gid), json!(false)), "{g}");
    let (st, m) = s.get(&format!("/guilds/{gid}/members/{c_id}"), &a).await;
    assert_eq!((st, m["user"]["id"].clone()), (StatusCode::OK, json!(c_id)));
    let (st, g) = s.req(M::PUT, &me_path, Some(&c), None).await;
    assert_eq!((st, g["id"].clone()), (StatusCode::OK, json!(gid)), "already a member: the guild comes back");
}

#[tokio::test]
async fn dm_messages_by_user_and_group_dm_routes() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, a_id) = s.user("dmu_a").await;
    let (b, b_id) = s.user("dmu_b").await;
    let (c, c_id) = s.user("dmu_c").await;

    // No DM yet: listing fails, posting opens one.
    let (st, _) = s.get(&format!("/users/{b_id}/messages"), &a).await;
    assert_eq!(st, 404);
    let mut gb = Gw::connect(&s, "v=9").await;
    gb.identify(&b, 0).await;
    let (st, m) = s.post(&format!("/users/{b_id}/messages"), &a, json!({"content": "hi by user"})).await;
    assert_eq!(st, 200, "{m}");
    let mid = m["id"].as_str().unwrap().to_string();
    let got = gb.wait("MESSAGE_CREATE").await;
    assert_eq!(got["content"], "hi by user");
    let (_, list) = s.get(&format!("/users/{a_id}/messages"), &b).await;
    assert_eq!(list[0]["id"], json!(mid), "{list}");
    let (st, e) = s.req(M::PATCH, &format!("/users/{b_id}/messages/{mid}"), Some(&a), Some(json!({"content": "edited"}))).await;
    assert_eq!((st, e["content"].clone()), (StatusCode::OK, json!("edited")), "{e}");
    let (st, _) = s.req(M::DELETE, &format!("/users/{a_id}/messages/{mid}"), Some(&b), None).await;
    assert_eq!(st, 403, "not the author");
    let (st, _) = s.req(M::DELETE, &format!("/users/{b_id}/messages/{mid}"), Some(&a), None).await;
    assert_eq!(st, 204);

    // A group DM with one other person, two ways.
    let (st, shell) = s.post("/users/@me/channels/group-dm-shell", &a, json!({"recipient_id": c_id})).await;
    assert_eq!((st, shell["type"].clone()), (StatusCode::OK, json!(3)), "{shell}");
    let (_, g2) = s.post("/users/@me/channels", &a, json!({"recipients": [a_id, c_id]})).await;
    assert_eq!(g2["type"], 3, "{g2}");
    let (_, dm) = s.post("/users/@me/channels", &a, json!({"recipients": [c_id]})).await;
    assert_eq!(dm["type"], 1, "{dm}");

    // Leave both groups in one call.
    let mut gc = Gw::connect(&s, "v=9").await;
    gc.identify(&c, 0).await;
    let ids = json!({"channel_ids": [shell["id"], g2["id"], dm["id"]]});
    let (st, _) = s.post("/users/@me/channels/bulk-leave", &a, ids).await;
    assert_eq!(st, 204);
    gc.wait("CHANNEL_RECIPIENT_REMOVE").await;
    let (_, mine) = s.get("/users/@me/channels", &a).await;
    let mine: Vec<Value> = mine.as_array().unwrap().iter().map(|c| c["id"].clone()).collect();
    assert!(!mine.contains(&shell["id"]) && !mine.contains(&g2["id"]) && mine.contains(&dm["id"]), "{mine:?}");

    // Batch reject closes DMs; group DMs are refused.
    let (_, g3) = s.post("/users/@me/channels/group-dm-shell", &c, json!({"recipient_id": b_id})).await;
    let (st, _) = s.req(M::PUT, "/channels/recipients/@me/batch-reject", Some(&c), Some(json!({"channel_ids": [g3["id"]]}))).await;
    assert_eq!(st, 400);
    let (st, r) = s.req(M::PUT, "/channels/recipients/@me/batch-reject", Some(&c), Some(json!({"channel_ids": [dm["id"]]}))).await;
    assert_eq!((st, r[0]["id"].clone()), (StatusCode::OK, dm["id"].clone()), "{r}");
    let (st, sup) = s.get("/users/@me/message-requests/supplemental-data?channel_ids=1", &c).await;
    assert_eq!((st, sup), (StatusCode::OK, json!([])));
}

#[tokio::test]
async fn automod_alert_actions_and_incidents() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, a_id) = s.user("inc_a").await;
    let (b, _) = s.user("inc_b").await;
    let (c, _) = s.user("inc_c").await;
    let (gid, general) = s.guild(&a).await;
    s.join(&a, &general, &b).await;
    let (_, logs) = s.post(&format!("/guilds/{gid}/channels"), &a, json!({"name": "mod-log"})).await;
    let logs = logs["id"].as_str().unwrap().to_string();
    let rule = json!({"name": "Flag cats", "event_type": 1, "trigger_type": 1, "enabled": true,
        "trigger_metadata": {"keyword_filter": ["cat"]}, "actions": [{"type": 2, "metadata": {"channel_id": logs}}]});
    let (st, r) = s.post(&format!("/guilds/{gid}/auto-moderation/rules"), &a, rule).await;
    assert_eq!(st, 200, "{r}");
    let mut ga = Gw::connect(&s, "v=9&encoding=json").await;
    ga.identify(&a, MODERN_CAPS).await;

    // A flagged message still posts; the alert can delete it and records who acted.
    let (st, flagged) = s.post(&format!("/channels/{general}/messages"), &b, json!({"content": "a cat"})).await;
    assert_eq!(st, 200, "{flagged}");
    let exec = ga.wait("AUTO_MODERATION_ACTION_EXECUTION").await;
    assert_eq!(exec["message_id"], flagged["id"], "{exec}");
    let alert = loop {
        let m = ga.wait("MESSAGE_CREATE").await;
        if m["type"] == 24 { break m; }
    };
    let aid = alert["id"].as_str().unwrap().to_string();
    let act = |t: i64| json!({"channel_id": logs, "message_id": aid, "alert_action_type": t});
    let (st, _) = s.post(&format!("/guilds/{gid}/auto-moderation/alert-action"), &b, act(1)).await;
    assert_eq!(st, 403);
    let (st, _) = s.post(&format!("/guilds/{gid}/auto-moderation/alert-action"), &a, act(3)).await;
    assert_eq!(st, 204);
    let del = ga.wait("MESSAGE_DELETE").await;
    assert_eq!(del["id"], flagged["id"]);
    let up = ga.wait("MESSAGE_UPDATE").await;
    let field = |m: &Value, n: &str| m["embeds"][0]["fields"].as_array().unwrap().iter().find(|f| f["name"] == n).map(|f| f["value"].as_str().unwrap().to_string());
    let ex: Value = serde_json::from_str(&field(&up, "alert_actions_execution").unwrap()).unwrap();
    assert_eq!(ex["actions"]["3"]["actor"], json!(a_id), "{ex}");
    s.post(&format!("/guilds/{gid}/auto-moderation/alert-action"), &a, act(1)).await;
    s.post(&format!("/guilds/{gid}/auto-moderation/alert-action"), &a, act(2)).await;
    ga.wait("MESSAGE_UPDATE").await;
    let up = ga.wait("MESSAGE_UPDATE").await;
    let ex: Value = serde_json::from_str(&field(&up, "alert_actions_execution").unwrap()).unwrap();
    assert!(ex["actions"].get("1").is_none() && ex["actions"].get("3").is_some(), "{ex}");

    // Pausing invites shows on the guild and stops new joins; more than a day is refused.
    let path = format!("/guilds/{gid}/incident-actions");
    let later = (chrono::Utc::now() + chrono::Duration::hours(2)).to_rfc3339();
    let (st, _) = s.req(M::PUT, &path, Some(&a), Some(json!({"invites_disabled_until": (chrono::Utc::now() + chrono::Duration::hours(30)).to_rfc3339()}))).await;
    assert_eq!(st, 400);
    let (st, r) = s.req(M::PUT, &path, Some(&a), Some(json!({"invites_disabled_until": later}))).await;
    assert_eq!(st, 200, "{r}");
    assert!(r["invites_disabled_until"].is_string() && r["dms_disabled_until"].is_null(), "{r}");
    let gu = ga.wait("GUILD_UPDATE").await;
    assert!(gu["incidents_data"]["invites_disabled_until"].is_string(), "{gu}");
    let (_, inv) = s.post(&format!("/channels/{general}/invites"), &a, json!({})).await;
    let (st, _) = s.post(&format!("/invites/{}", inv["code"].as_str().unwrap()), &c, json!({})).await;
    assert_eq!(st, 404);
    let (_, r) = s.req(M::PUT, &path, Some(&a), Some(json!({"invites_disabled_until": null}))).await;
    assert!(r["invites_disabled_until"].is_null());
    let (st, _) = s.post(&format!("/invites/{}", inv["code"].as_str().unwrap()), &c, json!({})).await;
    assert_eq!(st, 200);

    // Reporting a raid posts a notice, and resolving it clears the raid time.
    let (st, _) = s.post(&format!("/guilds/{gid}/auto-moderation/report-raid"), &a, json!({})).await;
    assert_eq!(st, 204);
    let note = loop {
        let m = ga.wait("MESSAGE_CREATE").await;
        if m["type"] == 24 { break m; }
    };
    assert_eq!(note["embeds"][0]["type"], "auto_moderation_notification", "{note}");
    let (_, g) = s.get(&format!("/guilds/{gid}"), &a).await;
    assert!(g["incidents_data"]["raid_detected_at"].is_string(), "{g}");
    let (st, _) = s.post(&format!("/guilds/{gid}/auto-moderation/false-alarm"), &a, json!({"alert_message_id": note["id"], "reason": "NOPE"})).await;
    assert_eq!(st, 400);
    let (st, _) = s.post(&format!("/guilds/{gid}/auto-moderation/false-alarm"), &a, json!({"alert_message_id": note["id"], "reason": "LEGITIMATE_ACTIVITY"})).await;
    assert_eq!(st, 204);
    let up = loop {
        let m = ga.wait("MESSAGE_UPDATE").await;
        if m["id"] == note["id"] { break m; }
    };
    assert_eq!(field(&up, "resolved_reason").as_deref(), Some("LEGITIMATE_ACTIVITY"));
    let (_, g) = s.get(&format!("/guilds/{gid}"), &a).await;
    assert!(g["incidents_data"]["raid_detected_at"].is_null(), "{g}");
    let (st, _) = s.post(&format!("/guilds/{gid}/auto-moderation/clear-mention-raid"), &a, json!({})).await;
    assert_eq!(st, 204);
}

#[tokio::test]
async fn bulk_bans_guild_mfa_and_vanity_urls() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, a_id) = s.user("bb_a").await;
    let (b, b_id) = s.user("bb_b").await;
    let (c, c_id) = s.user("bb_c").await;
    let (d, _) = s.user("bb_d").await;
    let (gid, general) = s.guild(&a).await;
    for t in [&b, &c] {
        s.join(&a, &general, t).await;
    }
    let mut ga = Gw::connect(&s, "v=9").await;
    ga.identify(&a, 0).await;

    let (st, _) = s.post(&format!("/guilds/{gid}/bulk-ban"), &b, json!({"user_ids": [c_id]})).await;
    assert_eq!(st, 403);
    let (st, r) = s.post(&format!("/guilds/{gid}/bulk-ban"), &a, json!({"user_ids": [b_id, a_id, "1"]})).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!((r["banned_users"].clone(), r["failed_users"].clone()), (json!([b_id]), json!([a_id, "1"])), "{r}");
    let (st, e) = s.post(&format!("/guilds/{gid}/bulk-ban/v2"), &a, json!({"user_ids": [a_id]})).await;
    assert_eq!((st.as_u16(), e["code"].clone()), (500, json!(500000)), "{e}");
    let (st, _) = s.post(&format!("/guilds/{gid}/bulk-ban/v2"), &a, json!({"user_ids": [c_id, b_id]})).await;
    assert_eq!(st, 204);
    let up = ga.wait("GUILD_BULK_BAN_UPDATE").await;
    assert_eq!((up["bulk_ban"]["banned_users"].clone(), up["bulk_ban"]["failed_users"].clone()), (json!([c_id]), json!([b_id])), "{up}");
    let (st, _) = s.get(&format!("/guilds/{gid}/bans/{c_id}"), &a).await;
    assert_eq!(st, 200);

    // Turning on the 2FA requirement needs 2FA on the owner's account.
    let (st, e) = s.post(&format!("/guilds/{gid}/mfa"), &a, json!({"level": 1})).await;
    assert_eq!((st, e["code"].clone()), (StatusCode::FORBIDDEN, json!(60003)), "{e}");
    let (st, r) = s.post(&format!("/guilds/{gid}/mfa"), &a, json!({"level": 0})).await;
    assert_eq!((st, r), (StatusCode::OK, json!({"level": 0})));

    // Vanity codes become invites; taken or malformed codes are refused.
    let path = format!("/guilds/{gid}/vanity-url");
    let (st, _) = s.req(M::PATCH, &path, Some(&a), Some(json!({"code": "a b"}))).await;
    assert_eq!(st, 400);
    let (st, r) = s.req(M::PATCH, &path, Some(&a), Some(json!({"code": "bb-vanity"}))).await;
    assert_eq!((st, r["code"].clone()), (StatusCode::OK, json!("bb-vanity")), "{r}");
    let gu = ga.wait("GUILD_UPDATE").await;
    assert_eq!(gu["vanity_url_code"], "bb-vanity", "{gu}");
    let (st, r) = s.post("/invites/bb-vanity", &d, json!({})).await;
    assert_eq!(st, 200, "{r}");
    let (_, g2) = s.post("/guilds", &d, json!({"name": "Other"})).await;
    let (st, e) = s.req(M::PATCH, &format!("/guilds/{}/vanity-url", g2["id"].as_str().unwrap()), Some(&d), Some(json!({"code": "bb-vanity"}))).await;
    assert_eq!((st, e["code"].clone()), (StatusCode::BAD_REQUEST, json!(50020)), "{e}");
    let (_, v) = s.get(&path, &a).await;
    assert_eq!((v["code"].clone(), v["uses"].clone()), (json!("bb-vanity"), json!(1)), "{v}");
    let (st, r) = s.req(M::PATCH, &path, Some(&a), Some(json!({"code": null}))).await;
    assert_eq!((st, r["code"].clone()), (StatusCode::OK, Value::Null));
    let (st, _) = s.get("/invites/bb-vanity", &c).await;
    assert_eq!(st, 404);
}

#[tokio::test]
async fn auth_sessions_logout_and_password_strength() {
    use base64::Engine;
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (t1, _) = s.user("sess_a").await;
    let (_, me) = s.get("/users/@me", &t1).await;
    let email = me["email"].as_str().unwrap().to_string();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let (st, l) = s.req(M::POST, "/auth/login", None, Some(json!({"login": email, "password": "correct horse battery"}))).await;
    assert_eq!(st, 200, "{l}");
    let t2 = l["token"].as_str().unwrap().to_string();
    let props = base64::engine::general_purpose::STANDARD.encode(r#"{"os":"Linux","browser":"Firefox"}"#);
    let r = s.http.get(format!("{}/api/v9/users/@me", s.api)).header("authorization", &t2).header("x-super-properties", props).send().await.unwrap();
    assert_eq!(r.status(), 200);

    let mut g1 = Gw::connect(&s, "v=9").await;
    let ready = g1.identify(&t1, 0).await;
    let h1 = ready["auth_session_id_hash"].as_str().unwrap().to_string();
    assert!(!h1.is_empty());
    let (_, list) = s.get("/auth/sessions", &t2).await;
    let list = list["user_sessions"].as_array().unwrap().clone();
    assert_eq!(list.len(), 2, "{list:?}");
    assert!(list.iter().any(|x| x["id_hash"] == json!(h1)));
    assert!(list.iter().any(|x| x["client_info"]["os"] == "Linux" && x["client_info"]["platform"] == "Firefox"), "{list:?}");

    // Logging out the first session closes its gateway and its token stops working.
    let (st, _) = s.post("/auth/sessions/logout", &t2, json!({"session_id_hashes": [h1]})).await;
    assert_eq!(st, 204);
    loop {
        let v = g1.recv().await;
        if v["op"] == 9 {
            assert_eq!(v["d"], false);
            break;
        }
    }
    let (st, _) = s.get("/users/@me", &t1).await;
    assert_eq!(st, 401);
    let (_, list) = s.get("/auth/sessions", &t2).await;
    assert_eq!(list["user_sessions"].as_array().unwrap().len(), 1);
    let (st, _) = s.post("/auth/logout", &t2, json!({})).await;
    assert_eq!(st, 204);
    let (st, _) = s.get("/users/@me", &t2).await;
    assert_eq!(st, 401);

    let check = |p: &'static str| s.req(M::POST, "/auth/password/validate", None, Some(json!({"password": p})));
    let (_, v) = check("aaaaaaaa").await;
    assert_eq!((v["valid"].clone(), v["password_strength"].clone()), (json!(false), json!(0)));
    let (_, v) = check("Correct-Horse-42!").await;
    assert_eq!((v["valid"].clone(), v["password_strength"].clone()), (json!(true), json!(4)));
}

#[tokio::test]
async fn friend_invites_and_voice_public_keys() {
    use base64::Engine;
    use p256::ecdsa::signature::Signer;
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, a_id) = s.user("fi_alice").await;
    let (b, b_id) = s.user("fi_bob").await;
    let (c, _) = s.user("fi_carol").await;

    // Friend invites: create, look up, accept, list, revoke.
    let (st, inv) = s.req(M::POST, "/users/@me/invites", Some(&a), Some(json!({}))).await;
    assert_eq!(st, 200, "{inv}");
    assert_eq!(inv["type"], 2);
    assert_eq!(inv["max_uses"], 5);
    let code = inv["code"].as_str().unwrap().to_string();
    let (st, v) = s.get(&format!("/invites/{code}"), &b).await;
    assert_eq!((st.as_u16(), v["inviter"]["id"].clone()), (200, json!(a_id.to_string())));
    let (st, v) = s.req(M::POST, &format!("/invites/{code}"), Some(&b), Some(json!({}))).await;
    assert_eq!(st, 200, "{v}");
    let (_, rels) = s.get("/users/@me/relationships", &a).await;
    assert!(rels.as_array().unwrap().iter().any(|r| r["id"] == json!(b_id.to_string()) && r["type"] == 1), "{rels}");
    let (st, _) = s.req(M::POST, &format!("/invites/{code}"), Some(&a), Some(json!({}))).await;
    assert_eq!(st, 400);
    let (_, list) = s.get("/users/@me/invites", &a).await;
    assert_eq!(list[0]["uses"], 1);
    let (st, _) = s.req(M::POST, "/users/@me/invites", Some(&a), Some(json!({"code": code}))).await;
    assert_eq!(st, 400);
    let (st, gone) = s.req(M::DELETE, "/users/@me/invites", Some(&a), None).await;
    assert_eq!((st.as_u16(), gone.as_array().unwrap().len()), (200, 1));
    let (st, _) = s.get(&format!("/invites/{code}"), &c).await;
    assert_eq!(st, 404);

    // Friend members of a guild invite: Bob is Alice's friend and a member.
    let (gid, general) = s.guild(&b).await;
    let (_, ginv) = s.post(&format!("/channels/{general}/invites"), &b, json!({})).await;
    let gcode = ginv["code"].as_str().unwrap();
    let (st, v) = s.get(&format!("/invites/{gcode}/friend-members"), &a).await;
    assert_eq!((st.as_u16(), v["friend_member_ids"].clone()), (200, json!([b_id.to_string()])));
    let _ = gid;

    // Voice public keys: upload signed for the gateway session, then match.
    let mut g = Gw::connect(&s, "v=9").await;
    let ready = g.identify(&a, 0).await;
    let sid = ready["static_client_session_id"].as_str().unwrap().to_string();
    let sk = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
    let pk = sk.verifying_key().to_encoded_point(true).as_bytes().to_vec();
    let sign = |sid: &str| {
        let mut content = sid.as_bytes().to_vec();
        content.push(b':');
        content.extend_from_slice(&pk);
        let label = b"MLS 1.0 DiscordSelfSignature";
        let mut msg = vec![label.len() as u8];
        msg.extend_from_slice(label);
        let n = content.len();
        if n < 64 { msg.push(n as u8) } else { msg.extend_from_slice(&((n as u16) | 0x4000).to_be_bytes()) }
        msg.extend_from_slice(&content);
        let sig: p256::ecdsa::Signature = sk.sign(&msg);
        sig.to_der().as_bytes().to_vec()
    };
    let b64 = |d: &[u8]| format!("data:application/octet-stream;base64,{}", base64::engine::general_purpose::STANDARD.encode(d));
    let (st, v) = s.req(M::PUT, "/voice/public-keys", Some(&a), Some(json!({"key_version": 1, "public_key": b64(&pk), "signature": b64(&sign("wrong-session"))}))).await;
    assert_eq!(st, 400, "{v}");
    let (st, v) = s.req(M::PUT, "/voice/public-keys", Some(&a), Some(json!({"key_version": 1, "public_key": b64(&pk), "signature": b64(&sign(&sid))}))).await;
    assert_eq!(st, 204, "{v}");
    let (st, v) = s.post(&format!("/voice/{a_id}/match-public-key"), &b, json!({"key_version": 1, "public_key": b64(&pk)})).await;
    assert_eq!((st.as_u16(), v["is_match"].clone()), (200, json!(true)));
    let (_, v) = s.post(&format!("/voice/{a_id}/match-public-key"), &b, json!({"key_version": 1, "public_key": b64(&[2u8; 33])})).await;
    assert_eq!(v["is_match"], false);

    // Custom call sounds need you to be in the voice channel.
    let (st, _) = s.post(&format!("/channels/{general}/custom-call-sounds"), &b, json!({"animation_type": 1, "animation_id": 0})).await;
    assert_eq!(st, 400);
}

#[tokio::test]
async fn guild_settings_only_point_at_own_channels() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, _) = s.user("gs_owner").await;
    let (gid, general) = s.guild(&a).await;
    let (_, other) = s.guild(&a).await;
    let (_, cat) = s.post(&format!("/guilds/{gid}/channels"), &a, json!({"name": "cat", "type": 4})).await;
    for (field, ch) in [("system_channel_id", other.as_str()), ("rules_channel_id", other.as_str()), ("afk_channel_id", general.as_str()), ("system_channel_id", cat["id"].as_str().unwrap())] {
        let (st, v) = s.req(M::PATCH, &format!("/guilds/{gid}"), Some(&a), Some(json!({field: ch}))).await;
        assert_eq!(st, 400, "{field} {v}");
    }
    let (st, v) = s.req(M::PATCH, &format!("/guilds/{gid}"), Some(&a), Some(json!({"system_channel_id": general}))).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["system_channel_id"], general.as_str());
    // A channel can't be moved under another guild's channel.
    let (st, _) = s.req(M::PATCH, &format!("/guilds/{gid}/channels"), Some(&a), Some(json!([{"id": general, "parent_id": other, "lock_permissions": true}]))).await;
    assert_eq!(st, 400);
}

#[tokio::test]
async fn overwrites_only_touch_permissions_the_editor_holds() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, _) = s.user("ow_owner").await;
    let (b, b_id) = s.user("ow_mod").await;
    let (gid, general) = s.guild(&a).await;
    s.join(&a, &general, &b).await;
    // Manage Channels and Manage Roles, but not Manage Server or Administrator.
    let (_, role) = s.post(&format!("/guilds/{gid}/roles"), &a, json!({"name": "chanmod", "permissions": ((1u64 << 28) | 16).to_string()})).await;
    let rid = role["id"].as_str().unwrap().to_string();
    let (st, _) = s.req(M::PUT, &format!("/guilds/{gid}/members/{b_id}/roles/{rid}"), Some(&a), None).await;
    assert_eq!(st, 204);

    let grant = |bits: u64| json!([{"id": gid, "type": 0, "allow": bits.to_string(), "deny": "0"}]);
    let (st, _) = s.post(&format!("/guilds/{gid}/channels"), &b, json!({"name": "sneaky", "permission_overwrites": grant(32)})).await;
    assert_eq!(st, 403, "can't create a channel that hands out Manage Server");
    let (st, v) = s.post(&format!("/guilds/{gid}/channels"), &b, json!({"name": "quiet", "permission_overwrites": [{"id": gid, "type": 0, "allow": "0", "deny": "2048"}]})).await;
    assert_eq!(st, 200, "{v}");
    let (st, _) = s.req(M::PATCH, &format!("/channels/{general}"), Some(&b), Some(json!({"permission_overwrites": grant(8)}))).await;
    assert_eq!(st, 403, "can't patch in Administrator");
    let (st, _) = s.req(M::PUT, &format!("/channels/{general}/permissions/{gid}"), Some(&b), Some(json!({"type": 0, "allow": "32", "deny": "0"}))).await;
    assert_eq!(st, 403);
    let (st, _) = s.req(M::PATCH, &format!("/channels/{general}"), Some(&b), Some(json!({"permission_overwrites": [{"id": gid, "type": 0}, {"id": gid, "type": 0}]}))).await;
    assert_eq!(st, 400, "repeated ids");
    // The owner denies Manage Server here; the moderator can't lift that.
    let (st, _) = s.req(M::PUT, &format!("/channels/{general}/permissions/{rid}"), Some(&a), Some(json!({"type": 0, "allow": "0", "deny": "32"}))).await;
    assert_eq!(st, 204);
    let (st, _) = s.req(M::DELETE, &format!("/channels/{general}/permissions/{rid}"), Some(&b), None).await;
    assert_eq!(st, 403);
    let (st, v) = s.req(M::PATCH, &format!("/channels/{general}"), Some(&b), Some(json!({"permission_overwrites": [{"id": rid, "type": 0, "allow": "0", "deny": "1056"}]}))).await;
    assert_eq!(st, 200, "editing bits it holds is fine: {v}");
}

#[tokio::test]
async fn moderation_needs_the_matching_permission_and_rank() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, _) = s.user("md_owner").await;
    let (b, b_id) = s.user("md_mod").await;
    let (c, c_id) = s.user("md_member").await;
    let (gid, general) = s.guild(&a).await;
    s.join(&a, &general, &b).await;
    s.join(&a, &general, &c).await;
    // Mute Members (1 << 22) and Moderate Members (1 << 40), no Deafen.
    let (_, role) = s.post(&format!("/guilds/{gid}/roles"), &a, json!({"name": "mod", "permissions": ((1u64 << 22) | (1u64 << 40) | (1u64 << 1)).to_string()})).await;
    let rid = role["id"].as_str().unwrap().to_string();
    s.req(M::PUT, &format!("/guilds/{gid}/members/{b_id}/roles/{rid}"), Some(&a), None).await;
    let (_, high) = s.post(&format!("/guilds/{gid}/roles"), &a, json!({"name": "high"})).await;
    let hid = high["id"].as_str().unwrap().to_string();
    s.req(M::PATCH, &format!("/guilds/{gid}/roles"), Some(&a), Some(json!([{"id": hid, "position": 5}]))).await;
    let m = format!("/guilds/{gid}/members/{c_id}");
    let (st, _) = s.req(M::PATCH, &m, Some(&b), Some(json!({"deaf": true}))).await;
    assert_eq!(st, 403, "Mute Members alone doesn't deafen");
    let (st, _) = s.req(M::PATCH, &m, Some(&b), Some(json!({"mute": true}))).await;
    assert_eq!(st, 200);
    let far = (chrono::Utc::now() + chrono::Duration::days(40)).to_rfc3339();
    let (st, _) = s.req(M::PATCH, &m, Some(&b), Some(json!({"communication_disabled_until": far}))).await;
    assert_eq!(st, 400, "timeouts stop at 28 days");
    let soon = (chrono::Utc::now() + chrono::Duration::days(1)).to_rfc3339();
    let (st, v) = s.req(M::PATCH, &m, Some(&b), Some(json!({"communication_disabled_until": soon}))).await;
    assert_eq!(st, 200, "{v}");
    s.req(M::PATCH, &m, Some(&b), Some(json!({"communication_disabled_until": null}))).await;
    // Prune can't reach members whose role sits above the caller's.
    let (st, _) = s.req(M::GET, &format!("/guilds/{gid}/prune?days=1&include_roles={hid}"), Some(&b), None).await;
    assert_eq!(st, 403);

    // A timed-out member can read but not act anywhere, not only in new messages.
    let (_, msg) = s.post(&format!("/channels/{general}/messages"), &a, json!({"content": "hello"})).await;
    let mid = msg["id"].as_str().unwrap().to_string();
    s.req(M::PATCH, &m, Some(&b), Some(json!({"communication_disabled_until": soon}))).await;
    let react = format!("/channels/{general}/messages/{mid}/reactions/%F0%9F%91%8D/@me");
    let (st, _) = s.req(M::PUT, &react, Some(&c), None).await;
    assert_eq!(st, 403, "timed out members can't react");
    let (st, _) = s.get(&format!("/channels/{general}/messages"), &c).await;
    assert_eq!(st, 200, "but can still read");
    s.req(M::PATCH, &m, Some(&b), Some(json!({"communication_disabled_until": null}))).await;
    let (st, _) = s.req(M::PUT, &react, Some(&c), None).await;
    assert_eq!(st, 204);

    // Someone who blocked you can't be sent DMs.
    let (_, dm) = s.post("/users/@me/channels", &b, json!({"recipient_id": c_id})).await;
    let dm = dm["id"].as_str().unwrap().to_string();
    let (st, _) = s.post(&format!("/channels/{dm}/messages"), &b, json!({"content": "hi"})).await;
    assert_eq!(st, 200);
    let (st, _) = s.req(M::PUT, &format!("/users/@me/relationships/{b_id}"), Some(&c), Some(json!({"type": 2}))).await;
    assert_eq!(st, 204);
    let (st, e) = s.post(&format!("/channels/{dm}/messages"), &b, json!({"content": "hi again"})).await;
    assert_eq!((st, e["code"].clone()), (StatusCode::FORBIDDEN, json!(50007)));
}

#[tokio::test]
async fn member_profile_onboarding_and_server_guide() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, _) = s.user("mg_owner").await;
    let (b, b_id) = s.user("mg_member").await;
    let (gid, general) = s.guild(&a).await;
    s.join(&a, &general, &b).await;

    // Guild member profile.
    let (st, p) = s.req(M::PATCH, &format!("/guilds/{gid}/profile/@me"), Some(&b), Some(json!({"pronouns": "they/them", "bio": "hi", "theme_colors": [1, 2]}))).await;
    assert_eq!(st, 200, "{p}");
    assert_eq!((p["pronouns"].clone(), p["bio"].clone(), p["theme_colors"].clone()), (json!("they/them"), json!("hi"), json!([1, 2])));
    let (_, prof) = s.get(&format!("/users/{b_id}/profile?guild_id={gid}"), &b).await;
    assert_eq!(prof["guild_member_profile"]["pronouns"], "they/them", "{prof}");
    let (st, _) = s.req(M::PATCH, &format!("/guilds/{gid}/profile/@me"), Some(&b), Some(json!({"pronouns": "x".repeat(41)}))).await;
    assert_eq!(st, 400);

    // Onboarding: choosing an option grants its role, unchoosing removes it.
    let (_, role) = s.post(&format!("/guilds/{gid}/roles"), &a, json!({"name": "gamer"})).await;
    let rid = role["id"].as_str().unwrap().to_string();
    let onboarding = json!({"prompts": [{"id": "100", "title": "Pick", "required": true, "options": [
        {"id": "200", "title": "Games", "role_ids": [rid], "channel_ids": []},
        {"id": "201", "title": "Other", "role_ids": [], "channel_ids": []}]}], "enabled": false});
    let (st, v) = s.req(M::PUT, &format!("/guilds/{gid}/onboarding"), Some(&a), Some(onboarding)).await;
    assert_eq!(st, 200, "{v}");
    let (st, r) = s.post(&format!("/guilds/{gid}/onboarding-responses"), &b, json!({"onboarding_responses": ["200"], "onboarding_prompts_seen": {"100": 1}})).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["onboarding_responses"], json!(["200"]));
    let (_, m) = s.get(&format!("/guilds/{gid}/members/{b_id}"), &a).await;
    assert!(m["roles"].as_array().unwrap().contains(&json!(rid)), "{m}");
    assert_eq!(m["flags"].as_i64().unwrap() & 0b1010, 0b1010);
    let (st, _) = s.req(M::PUT, &format!("/guilds/{gid}/onboarding-responses"), Some(&b), Some(json!({"onboarding_responses": ["201"]}))).await;
    assert_eq!(st, 200);
    let (_, m) = s.get(&format!("/guilds/{gid}/members/{b_id}"), &a).await;
    assert!(!m["roles"].as_array().unwrap().contains(&json!(rid)), "{m}");
    // Someone with Manage Server but not Manage Roles can't add a role to an
    // option (members would then hand it to themselves).
    let (_, mods) = s.post(&format!("/guilds/{gid}/roles"), &a, json!({"name": "mods", "permissions": "32"})).await;
    let mods_id = mods["id"].as_str().unwrap().to_string();
    let (st, _) = s.req(M::PUT, &format!("/guilds/{gid}/members/{b_id}/roles/{mods_id}"), Some(&a), None).await;
    assert_eq!(st, 204);
    let (_, admin) = s.post(&format!("/guilds/{gid}/roles"), &a, json!({"name": "admin", "permissions": "8"})).await;
    let grab = json!({"prompts": [{"id": "100", "title": "Pick", "required": true, "options": [
        {"id": "200", "title": "Games", "role_ids": [rid, admin["id"]], "channel_ids": []}]}]});
    let (st, _) = s.req(M::PUT, &format!("/guilds/{gid}/onboarding"), Some(&b), Some(grab)).await;
    assert_eq!(st, 403);
    // Editing other fields without new roles still works for them.
    let (st, v) = s.req(M::PUT, &format!("/guilds/{gid}/onboarding"), Some(&b), Some(json!({"mode": 1}))).await;
    assert_eq!(st, 200, "{v}");
    let (st, _) = s.req(M::DELETE, &format!("/guilds/{gid}/members/{b_id}/roles/{mods_id}"), Some(&a), None).await;
    assert_eq!(st, 204);

    // Server guide: needs 3 actions to enable, members complete actions.
    let mut chans = vec![general.clone()];
    for n in ["rules", "intro"] {
        let (_, c) = s.post(&format!("/guilds/{gid}/channels"), &a, json!({"name": n})).await;
        chans.push(c["id"].as_str().unwrap().to_string());
    }
    let (st, _) = s.get(&format!("/guilds/{gid}/new-member-welcome"), &a).await;
    assert_eq!(st, 204);
    let actions: Vec<Value> = chans.iter().map(|c| json!({"channel_id": c, "action_type": 0, "title": "Look", "description": "d"})).collect();
    let (st, _) = s.req(M::PUT, &format!("/guilds/{gid}/new-member-welcome"), Some(&a), Some(json!({"enabled": true, "new_member_actions": actions[..2]}))).await;
    assert_eq!(st, 400);
    let (st, w) = s.req(M::PUT, &format!("/guilds/{gid}/new-member-welcome"), Some(&a), Some(json!({"enabled": true, "new_member_actions": actions, "welcome_message": {"author_ids": [], "message": "Welcome [@username]"}}))).await;
    assert_eq!(st, 200, "{w}");
    assert_eq!(w["enabled"], true);
    let (st, _) = s.req(M::PUT, &format!("/guilds/{gid}/new-member-welcome"), Some(&b), Some(json!({"enabled": false}))).await;
    assert_eq!(st, 403);
    let (st, w) = s.get(&format!("/guilds/{gid}/new-member-welcome"), &b).await;
    assert_eq!((st.as_u16(), w["new_member_actions"].as_array().unwrap().len()), (200, 3));
    for (i, c) in chans.iter().enumerate() {
        let (st, p) = s.post(&format!("/guilds/{gid}/new-member-action/{c}"), &b, json!({})).await;
        assert_eq!(st, 200, "{p}");
        assert_eq!(p["channel_actions"][c]["completed"], true);
        let (_, m) = s.get(&format!("/guilds/{gid}/members/{b_id}"), &a).await;
        let done = m["flags"].as_i64().unwrap() & (1 << 6) != 0;
        assert_eq!(done, i == 2, "{m}");
    }
    let (st, p) = s.get(&format!("/guilds/{gid}/new-member-actions"), &b).await;
    assert_eq!((st.as_u16(), p["channel_actions"].as_object().unwrap().len()), (200, 3));

    // Join requests by user and top games.
    let (st, l) = s.get(&format!("/guilds/{gid}/requests/users/{b_id}"), &b).await;
    assert_eq!((st.as_u16(), l.clone()), (200, json!([])));
    let (st, _) = s.get(&format!("/guilds/{gid}/top-games"), &b).await;
    assert_eq!(st, 403);
    let (st, t) = s.get(&format!("/guilds/{gid}/top-games"), &a).await;
    assert_eq!((st.as_u16(), t), (200, json!({"top_games": []})));
}

#[tokio::test]
async fn greet_summaries_handoff_and_signup_usernames() {
    use base64::Engine;
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, _) = s.user("gr_owner").await;
    let (b, b_id) = s.user("gr_member").await;
    let (gid, ch) = s.guild(&a).await;
    let png = base64::engine::general_purpose::STANDARD.decode(PNG_1X1).unwrap();
    let form = reqwest::multipart::Form::new().text("name", "wave").text("tags", "wave")
        .part("file", reqwest::multipart::Part::bytes(png).file_name("wave.png").mime_str("image/png").unwrap());
    let r = s.http.post(format!("{}/api/v9/guilds/{gid}/stickers", s.api)).header("Authorization", &a).multipart(form).send().await.unwrap();
    let sid = r.json::<Value>().await.unwrap()["id"].as_str().unwrap().to_string();
    s.join(&a, &ch, &b).await;

    // Greeting the join message works; greeting an ordinary message doesn't.
    let (_, hist) = s.get(&format!("/channels/{ch}/messages?limit=5"), &a).await;
    let join = hist.as_array().unwrap().iter().find(|m| m["type"] == 7 && m["author"]["id"] == json!(b_id)).cloned().expect("join message");
    let (st, m) = s.post(&format!("/channels/{ch}/greet"), &a, json!({"sticker_ids": [sid], "message_reference": {"message_id": join["id"]}})).await;
    assert_eq!(st, 200, "{m}");
    assert_eq!((m["sticker_items"][0]["id"].clone(), m["message_reference"]["message_id"].clone()), (json!(sid), join["id"].clone()));
    let (_, plain) = s.post(&format!("/channels/{ch}/messages"), &a, json!({"content": "hi"})).await;
    let (st, _) = s.post(&format!("/channels/{ch}/greet"), &a, json!({"sticker_ids": [sid], "message_reference": {"message_id": plain["id"]}})).await;
    assert_eq!(st, 400);
    let (st, _) = s.post(&format!("/channels/{ch}/greet"), &a, json!({"sticker_ids": []})).await;
    assert_eq!(st, 400);

    // The web client's "Wave to …" button in a DM sends the built-in wave sticker, then draws it from its pack.
    let (st, dm) = s.post("/users/@me/channels", &a, json!({"recipient_id": b_id})).await;
    assert_eq!(st, 200, "{dm}");
    let dm = dm["id"].as_str().unwrap();
    let (st, m) = s.post(&format!("/channels/{dm}/greet"), &a, json!({"sticker_ids": ["749054660769218631"]})).await;
    assert_eq!(st, 200, "{m}");
    assert_eq!(m["sticker_items"], json!([{"id": "749054660769218631", "name": "Wave", "format_type": 3}]));
    let (st, pack) = s.get("/sticker-packs/847199849233514549", &b).await;
    assert_eq!(st, 200, "{pack}");
    assert_eq!((pack["stickers"][0]["id"].clone(), pack["stickers"][0]["pack_id"].clone()), (json!("749054660769218631"), json!("847199849233514549")));
    let (st, one) = s.get("/stickers/749054660769218631", &b).await;
    assert_eq!((st.as_u16(), one["type"].clone()), (200, json!(1)));

    // Summaries are always empty here.
    let (st, v) = s.get(&format!("/channels/{ch}/summaries"), &b).await;
    assert_eq!((st.as_u16(), v), (200, json!({"summaries": []})));

    // Handoff: once, with the same key.
    let (st, h) = s.post("/auth/handoff", &b, json!({"key": "k1"})).await;
    assert_eq!(st, 200, "{h}");
    let ht = h["handoff_token"].as_str().unwrap().to_string();
    let (st, _) = s.req(M::POST, "/auth/handoff/exchange", None, Some(json!({"key": "other", "handoff_token": ht}))).await;
    assert_eq!(st, 400);
    let (_, h) = s.post("/auth/handoff", &b, json!({"key": "k2"})).await;
    let ht = h["handoff_token"].as_str().unwrap().to_string();
    let (st, x) = s.req(M::POST, "/auth/handoff/exchange", None, Some(json!({"key": "k2", "handoff_token": ht}))).await;
    assert_eq!(st, 200, "{x}");
    assert_eq!(x["user"]["id"], json!(b_id));
    let (st, me) = s.get("/users/@me", x["token"].as_str().unwrap()).await;
    assert_eq!((st.as_u16(), me["id"].clone()), (200, json!(b_id)));
    let (st, _) = s.req(M::POST, "/auth/handoff/exchange", None, Some(json!({"key": "k2", "handoff_token": ht}))).await;
    assert_eq!(st, 400);

    // Signing up: suggestions and availability without an account.
    let (st, sug) = s.req(M::GET, "/unique-username/username-suggestions-unauthed?global_name=Cool%20Person", None, None).await;
    assert_eq!(st, 200);
    assert!(sug["username"].as_str().unwrap().starts_with("coolperson"), "{sug}");
    let (_, bme) = s.get("/users/@me", &b).await;
    let (_, t) = s.req(M::POST, "/unique-username/username-attempt-unauthed", None, Some(json!({"username": bme["username"]}))).await;
    assert_eq!(t["taken"], true);
    let (_, t) = s.req(M::POST, "/unique-username/username-attempt-unauthed", None, Some(json!({"username": "nobody_has_this"}))).await;
    assert_eq!(t["taken"], false);
}

#[tokio::test]
async fn slack_and_github_webhooks() {
    let Some(s) = server().await else { return };
    let (a, _) = s.user("svc_hook_owner").await;
    let (_gid, ch) = s.guild(&a).await;
    let (st, h) = s.post(&format!("/channels/{ch}/webhooks"), &a, json!({"name": "Services"})).await;
    assert_eq!(st, 200, "{h}");
    let (hid, token) = (h["id"].as_str().unwrap().to_string(), h["token"].as_str().unwrap().to_string());
    let base = format!("{}/api/v9/webhooks/{hid}/{token}", s.api);

    // Slack: links become Markdown, attachments become embeds.
    let r = s.http.get(format!("{base}/slack")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let r = s.http.post(format!("{base}/slack?wait=true"))
        .json(&json!({"text": "see <https://example.com|the site>", "username": "slackbot",
            "attachments": [{"title": "Deploy", "text": "done", "color": "good", "fields": [{"title": "env", "value": "prod", "short": true}]}]}))
        .send().await.unwrap();
    assert_eq!(r.status(), 200);
    let m: Value = r.json().await.unwrap();
    assert_eq!(m["content"], "see [the site](https://example.com)");
    assert_eq!(m["author"]["username"], "slackbot");
    assert_eq!(m["embeds"][0]["title"], "Deploy");
    assert_eq!(m["embeds"][0]["fields"][0]["name"], "env");

    // GitHub: a push becomes an embed, an unknown event is accepted and ignored.
    let push = json!({"ref": "refs/heads/main", "compare": "https://github.com/o/r/compare/a...b",
        "repository": {"full_name": "o/r", "html_url": "https://github.com/o/r"},
        "sender": {"login": "octo", "avatar_url": "https://example.com/a.png", "html_url": "https://github.com/octo"},
        "commits": [{"id": "0123456789abcdef", "message": "Fix things\n\nbody", "url": "https://github.com/o/r/commit/0123456", "author": {"name": "Octo"}}]});
    let r = s.http.post(format!("{base}/github?wait=true")).header("x-github-event", "push").json(&push).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let m: Value = r.json().await.unwrap();
    assert_eq!(m["author"]["username"], "GitHub");
    let embed = &m["embeds"][0];
    assert!(embed["title"].as_str().unwrap().contains("o/r"), "{embed}");
    assert!(embed["description"].as_str().unwrap().contains("Fix things"), "{embed}");
    let r = s.http.post(format!("{base}/github")).header("x-github-event", "sponsorship").json(&json!({})).send().await.unwrap();
    assert_eq!(r.status(), 204);

    // Unknown services and bad tokens are refused.
    let r = s.http.post(format!("{base}/gitlab")).json(&json!({})).send().await.unwrap();
    assert_eq!(r.status(), 404);
    let r = s.http.get(format!("{}/api/v9/webhooks/{hid}/wrongtoken/slack", s.api)).send().await.unwrap();
    assert!(r.status().is_client_error());
}

#[tokio::test]
async fn notification_center_and_recent_mentions() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, a_id) = s.user("nc_alice").await;
    let (b, b_id) = s.user("nc_bob").await;
    let (_, me_a) = s.get("/users/@me", &a).await;
    let mut gb = Gw::connect(&s, "v=9").await;
    gb.identify(&b, 0).await;
    let mut ga = Gw::connect(&s, "v=9").await;
    ga.identify(&a, 0).await;

    // Alice asks Bob to be friends: Bob gets a pending item.
    let (_, me_b) = s.get("/users/@me", &b).await;
    let (st, _) = s.post("/users/@me/relationships", &a, json!({"username": me_b["username"], "discriminator": null})).await;
    assert_eq!(st, 204);
    let ev = gb.wait("NOTIFICATION_CENTER_ITEM_CREATE").await;
    assert_eq!(ev["type"], "friend_request_pending");
    assert_eq!(ev["other_user"]["id"], a_id);
    let pending_id = ev["id"].as_str().unwrap().to_string();
    let (st, list) = s.get("/users/@me/notification-center/items", &b).await;
    assert_eq!(st, 200, "{list}");
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert_eq!(list["has_more"], false);
    assert_eq!(list["items"][0]["acked"], false);

    // Bob accepts: his item is done and Alice gets an accepted item.
    let (st, _) = s.req(M::PUT, &format!("/users/@me/relationships/{a_id}"), Some(&b), Some(json!({}))).await;
    assert_eq!(st, 204);
    let ev = gb.wait("NOTIFICATION_CENTER_ITEMS_ACK").await;
    assert_eq!(ev["id"], pending_id);
    let ev = ga.wait("NOTIFICATION_CENTER_ITEM_CREATE").await;
    assert_eq!(ev["type"], "friend_request_accepted");
    assert_eq!(ev["other_user"]["username"], me_b["username"]);
    let accepted = ev["id"].as_str().unwrap().to_string();
    let (_, list) = s.get("/users/@me/notification-center/items", &b).await;
    assert_eq!(list["items"][0]["completed"], true);

    // Ack and bulk ack, then delete.
    let (st, _) = s.req(M::POST, &format!("/users/@me/notification-center/items/{accepted}/ack"), Some(&a), None).await;
    assert_eq!(st, 204);
    assert_eq!(ga.wait("NOTIFICATION_CENTER_ITEMS_ACK").await["id"], accepted);
    let (st, _) = s.req(M::POST, &format!("/users/@me/notification-center/items/bulk-ack?item_ids={accepted}"), Some(&a), None).await;
    assert_eq!(st, 204);
    let (st, _) = s.req(M::DELETE, &format!("/users/@me/notification-center/items/{accepted}"), Some(&a), Some(json!({"item_type": "regular"}))).await;
    assert_eq!(st, 204);
    let ev = ga.wait("NOTIFICATION_CENTER_ITEM_DELETE").await;
    assert_eq!((ev["id"].clone(), ev["user_id"].clone()), (json!(accepted), json!(a_id)));
    let (_, list) = s.get("/users/@me/notification-center/items", &a).await;
    assert!(list["items"].as_array().unwrap().is_empty());

    // Recent mentions: a direct mention and @everyone show up; a mention in a hidden channel doesn't.
    let (gid, ch) = s.guild(&a).await;
    s.join(&a, &ch, &b).await;
    let (st, m1) = s.post(&format!("/channels/{ch}/messages"), &a, json!({"content": format!("hi <@{b_id}>")})).await;
    assert_eq!(st, 200, "{m1}");
    let (_, m2) = s.post(&format!("/channels/{ch}/messages"), &a, json!({"content": "@everyone meeting"})).await;
    let (_, _plain) = s.post(&format!("/channels/{ch}/messages"), &a, json!({"content": "no ping"})).await;
    let (st, hidden) = s.post(&format!("/guilds/{gid}/channels"), &a, json!({"name": "secret", "type": 0,
        "permission_overwrites": [{"id": gid, "type": 0, "allow": "0", "deny": "1024"}]})).await;
    assert_eq!(st, 200, "{hidden}");
    let hidden = hidden["id"].as_str().unwrap().to_string();
    let (st, _) = s.post(&format!("/channels/{hidden}/messages"), &a, json!({"content": format!("secret <@{b_id}>")})).await;
    assert_eq!(st, 200);
    let (st, ms) = s.get("/users/@me/mentions?limit=25", &b).await;
    assert_eq!(st, 200, "{ms}");
    let ids: Vec<&str> = ms.as_array().unwrap().iter().map(|m| m["id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec![m2["id"].as_str().unwrap(), m1["id"].as_str().unwrap()]);
    assert_eq!(ms[0]["guild_id"], gid);
    let (_, ms) = s.get("/users/@me/mentions?everyone=false", &b).await;
    assert_eq!(ms.as_array().unwrap().len(), 1);
    let (_, list) = s.get("/users/@me/notification-center/items?with_mentions=true", &b).await;
    let kinds: Vec<&str> = list["items"].as_array().unwrap().iter().map(|i| i["type"].as_str().unwrap()).collect();
    assert_eq!(kinds, vec!["recent_mention", "recent_mention", "friend_request_pending"]);
    assert_eq!(list["items"][0]["message"]["content"], "@everyone meeting");
    assert_eq!(list["items"][0]["other_user"]["id"], a_id);
    // Paging with the cursor.
    let (_, p1) = s.get("/users/@me/notification-center/items?with_mentions=true&limit=2", &b).await;
    assert_eq!(p1["has_more"], true);
    let cur = p1["cursor"].as_str().unwrap();
    let (_, p2) = s.get(&format!("/users/@me/notification-center/items?with_mentions=true&limit=2&after={cur}"), &b).await;
    assert_eq!(p2["items"][0]["type"], "friend_request_pending");

    // Dismissing a mention hides it from both lists.
    let mid = m1["id"].as_str().unwrap();
    let (st, _) = s.req(M::DELETE, &format!("/users/@me/mentions/{mid}"), Some(&b), None).await;
    assert_eq!(st, 204);
    assert_eq!(gb.wait("RECENT_MENTION_DELETE").await["message_id"], mid);
    let (_, ms) = s.get("/users/@me/mentions", &b).await;
    assert_eq!(ms.as_array().unwrap().len(), 1);
    let m2id = m2["id"].as_str().unwrap();
    let (st, _) = s.req(M::DELETE, &format!("/users/@me/notification-center/items/{m2id}"), Some(&b), Some(json!({"item_type": "mention"}))).await;
    assert_eq!(st, 204);
    let (_, ms) = s.get("/users/@me/mentions", &b).await;
    assert!(ms.as_array().unwrap().is_empty());
    let _ = me_a;
}

#[tokio::test]
async fn remote_auth_qr_login() {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine;
    use rsa::pkcs8::EncodePublicKey;
    use rsa::{Oaep, RsaPrivateKey};
    use sha2::{Digest, Sha256};
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let Some(s) = server().await else { return };
    let (phone, phone_id) = s.user("ra_phone").await;

    // A foreign page can't open the socket.
    let mut req = format!("{}/remote-auth?v=2", s.gw).into_client_request().unwrap();
    req.headers_mut().insert("origin", "https://evil.example".parse().unwrap());
    assert!(tokio_tungstenite::connect_async(req).await.is_err());

    let key = RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap();
    let spki = key.to_public_key().to_public_key_der().unwrap();
    let dec = |b64: &str| key.decrypt(Oaep::new::<Sha256>(), &STANDARD.decode(b64).unwrap()).unwrap();
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("{}/remote-auth?v=2", s.gw)).await.unwrap();
    async fn next(ws: &mut tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>) -> Value {
        loop {
            match tokio::time::timeout(Duration::from_secs(10), ws.next()).await.unwrap().unwrap().unwrap() {
                Message::Text(t) => return serde_json::from_str(&t).unwrap(),
                Message::Close(f) => return json!({"closed": f.map(|f| u16::from(f.code))}),
                _ => {}
            }
        }
    }
    let hello = next(&mut ws).await;
    assert_eq!(hello["op"], "hello");
    ws.send(Message::Text(json!({"op": "init", "encoded_public_key": STANDARD.encode(spki.as_bytes())}).to_string().into())).await.unwrap();
    let np = next(&mut ws).await;
    assert_eq!(np["op"], "nonce_proof");
    let nonce = dec(np["encrypted_nonce"].as_str().unwrap());
    ws.send(Message::Text(json!({"op": "heartbeat"}).to_string().into())).await.unwrap();
    assert_eq!(next(&mut ws).await["op"], "heartbeat_ack");
    ws.send(Message::Text(json!({"op": "nonce_proof", "nonce": URL_SAFE_NO_PAD.encode(&nonce)}).to_string().into())).await.unwrap();
    let init = next(&mut ws).await;
    assert_eq!(init["op"], "pending_remote_init");
    let fp = init["fingerprint"].as_str().unwrap().to_string();
    assert_eq!(fp, URL_SAFE_NO_PAD.encode(Sha256::digest(spki.as_bytes())));

    // The phone scans the code: the desktop learns who it is.
    let (st, bad) = s.post("/users/@me/remote-auth", &phone, json!({"fingerprint": "nope"})).await;
    assert_eq!(st, 400, "{bad}");
    let (st, h) = s.post("/users/@me/remote-auth", &phone, json!({"fingerprint": fp})).await;
    assert_eq!(st, 200, "{h}");
    let handshake = h["handshake_token"].as_str().unwrap().to_string();
    let ticket_ev = next(&mut ws).await;
    assert_eq!(ticket_ev["op"], "pending_ticket");
    let payload = String::from_utf8(dec(ticket_ev["encrypted_user_payload"].as_str().unwrap())).unwrap();
    assert!(payload.starts_with(&format!("{phone_id}:")), "{payload}");
    // Someone else can't finish it.
    let (other, _) = s.user("ra_other").await;
    let (st, _) = s.post("/users/@me/remote-auth/finish", &other, json!({"handshake_token": handshake})).await;
    assert_eq!(st, 400);
    let (st, _) = s.post("/users/@me/remote-auth/finish", &phone, json!({"handshake_token": handshake})).await;
    assert_eq!(st, 204);
    let login = next(&mut ws).await;
    assert_eq!(login["op"], "pending_login");
    assert_eq!(next(&mut ws).await["closed"], 1000);

    // The desktop swaps the ticket for its token, once.
    let ticket = login["ticket"].as_str().unwrap();
    let (st, t) = s.req(reqwest::Method::POST, "/users/@me/remote-auth/login", None, Some(json!({"ticket": ticket}))).await;
    assert_eq!(st, 200, "{t}");
    let token = String::from_utf8(dec(t["encrypted_token"].as_str().unwrap())).unwrap();
    let (st, me) = s.get("/users/@me", &token).await;
    assert_eq!(st, 200);
    assert_eq!(me["id"], phone_id);
    let (st, _) = s.req(reqwest::Method::POST, "/users/@me/remote-auth/login", None, Some(json!({"ticket": ticket}))).await;
    assert_eq!(st, 400);

    // Cancelling tells the desktop and closes its socket.
    let key2 = RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap();
    let spki2 = key2.to_public_key().to_public_key_der().unwrap();
    let (mut ws2, _) = tokio_tungstenite::connect_async(format!("{}/remote-auth?v=2", s.gw)).await.unwrap();
    next(&mut ws2).await;
    ws2.send(Message::Text(json!({"op": "init", "encoded_public_key": STANDARD.encode(spki2.as_bytes())}).to_string().into())).await.unwrap();
    let np = next(&mut ws2).await;
    let n2 = key2.decrypt(Oaep::new::<Sha256>(), &STANDARD.decode(np["encrypted_nonce"].as_str().unwrap()).unwrap()).unwrap();
    ws2.send(Message::Text(json!({"op": "nonce_proof", "nonce": URL_SAFE_NO_PAD.encode(&n2)}).to_string().into())).await.unwrap();
    let fp2 = next(&mut ws2).await["fingerprint"].as_str().unwrap().to_string();
    let (_, h2) = s.post("/users/@me/remote-auth", &phone, json!({"fingerprint": fp2})).await;
    next(&mut ws2).await;
    let (st, _) = s.post("/users/@me/remote-auth/cancel", &phone, json!({"handshake_token": h2["handshake_token"]})).await;
    assert_eq!(st, 204);
    assert_eq!(next(&mut ws2).await["op"], "cancel");

    // A wrong nonce fails the handshake.
    let (mut ws3, _) = tokio_tungstenite::connect_async(format!("{}/remote-auth?v=2", s.gw)).await.unwrap();
    next(&mut ws3).await;
    ws3.send(Message::Text(json!({"op": "init", "encoded_public_key": STANDARD.encode(spki2.as_bytes())}).to_string().into())).await.unwrap();
    next(&mut ws3).await;
    ws3.send(Message::Text(json!({"op": "nonce_proof", "nonce": "AAAA"}).to_string().into())).await.unwrap();
    assert_eq!(next(&mut ws3).await["closed"], 4002);
}

#[tokio::test]
async fn small_client_routes() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, _) = s.user("small_owner").await;
    let (b, b_id) = s.user("small_member").await;
    let (gid, ch) = s.guild(&a).await;
    s.join(&a, &ch, &b).await;

    let (st, r) = s.post("/attachments/refresh-urls", &a, json!({"attachment_urls": ["https://cdn.example/a.png?ex=1"]})).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["refreshed_urls"][0]["refreshed"], "https://cdn.example/a.png?ex=1");
    let (st, _) = s.post("/attachments/refresh-urls", &a, json!({"attachment_urls": []})).await;
    assert_eq!(st, 400);
    let (st, r) = s.post("/unfurler/embed-urls", &a, json!({"urls": ["not a url"]})).await;
    assert_eq!((st.as_u16(), r["embeds"].clone()), (200, json!([])));

    // A role that can manage messages also gets pin and slowmode bypass after migrating.
    let (st, role) = s.post(&format!("/guilds/{gid}/roles"), &a, json!({"name": "mods", "permissions": (1u64 << 13).to_string()})).await;
    assert_eq!(st, 200, "{role}");
    let (st, _) = s.req(M::POST, &format!("/guilds/{gid}/migrate-pin-permission"), Some(&b), None).await;
    assert_eq!(st, 403);
    let (st, _) = s.req(M::POST, &format!("/guilds/{gid}/migrate-pin-permission"), Some(&a), None).await;
    assert_eq!(st, 204);
    let (st, _) = s.req(M::POST, &format!("/guilds/{gid}/migrate-bypass-slowmode-permission"), Some(&a), None).await;
    assert_eq!(st, 204);
    let (_, roles) = s.get(&format!("/guilds/{gid}/roles"), &a).await;
    let mods = roles.as_array().unwrap().iter().find(|r| r["name"] == "mods").unwrap();
    let p: u64 = mods["permissions"].as_str().unwrap().parse().unwrap();
    assert_eq!(p, (1 << 13) | (1 << 51) | (1 << 52));

    let (st, _) = s.req(M::POST, &format!("/users/@me/guilds/{gid}/member/ack-dm-upsell-settings"), Some(&b), None).await;
    assert_eq!(st, 204);
    let (_, m) = s.get(&format!("/guilds/{gid}/members/{b_id}"), &b).await;
    assert_eq!(m["flags"].as_i64().unwrap() & (1 << 9), 1 << 9, "{m}");

    let (st, _) = s.post("/users/@me/devices", &a, json!({"provider": "gcm", "token": "abc"})).await;
    assert_eq!(st, 204);
    let (st, _) = s.req(M::POST, &format!("/channels/{ch}/safety-warnings/ack"), Some(&b), Some(json!({"warning_ids": ["1"]}))).await;
    assert_eq!(st, 200);
    let (st, _) = s.get("/sticker-packs/1", &a).await;
    assert_eq!(st, 404);
}

#[tokio::test]
async fn commerce_routes_are_empty() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, _) = s.user("shop_owner").await;
    let (b, _) = s.user("shop_member").await;
    let (gid, ch) = s.guild(&a).await;
    s.join(&a, &ch, &b).await;
    let (st, v) = s.get("/users/@me/entitlements", &a).await;
    assert_eq!((st.as_u16(), v), (200, json!([])));
    let (st, v) = s.get("/quests/@me", &a).await;
    assert_eq!(st, 200);
    assert_eq!(v["quests"], json!([]));
    let (st, v) = s.get("/users/@me/virtual-currency/balance", &a).await;
    assert_eq!((st.as_u16(), v["balance"].clone()), (200, json!(0)));
    let (st, v) = s.get("/store/skus/123", &a).await;
    assert_eq!((st.as_u16(), v["code"].clone()), (404, json!(10027)));
    let (st, _) = s.post("/store/skus/123/purchase", &a, json!({})).await;
    assert_eq!(st, 400);
    let (st, _) = s.post("/users/@me/billing/subscriptions", &a, json!({})).await;
    assert_eq!(st, 400);
    let (st, v) = s.get("/users/@me/billing/subscriptions", &a).await;
    assert_eq!((st.as_u16(), v), (200, json!([])));
    let (st, v) = s.get(&format!("/guilds/{gid}/analytics/engagement/overview"), &a).await;
    assert_eq!((st.as_u16(), v), (200, json!([])));
    let (st, _) = s.get(&format!("/guilds/{gid}/analytics/engagement/overview"), &b).await;
    assert_eq!(st, 403);
    let (st, _) = s.req(M::GET, "/users/@me/billing/location-info", Some(&a), None).await;
    assert_eq!(st, 200);
}

#[tokio::test]
async fn teams_and_application_extras() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, a_id) = s.user("teamowner").await;
    let (b, b_id) = s.user("teammate").await;
    let (c, _) = s.user("outsider").await;
    sqlx::query("UPDATE users SET verified = true WHERE id = ANY($1)")
        .bind(vec![a_id.parse::<i64>().unwrap(), b_id.parse::<i64>().unwrap()])
        .execute(&s.state.db)
        .await
        .unwrap();

    // Teams: create, invite, accept, roles.
    let (st, team) = s.post("/teams", &a, json!({"name": "Crew"})).await;
    assert!(st.is_success(), "{team}");
    let team_id = team["id"].as_str().unwrap().to_string();
    assert_eq!(team["owner_user_id"], json!(a_id));
    let (_, bme) = s.get("/users/@me", &b).await;
    let (st, m) = s.post(&format!("/teams/{team_id}/members"), &a, json!({"username": bme["username"], "discriminator": bme["discriminator"], "role": "developer"})).await;
    assert!(st.is_success(), "{m}");
    assert_eq!(m["membership_state"], 1);
    let tok: String = sqlx::query_scalar("SELECT invite_token FROM team_members WHERE user_id = $1").bind(b_id.parse::<i64>().unwrap()).fetch_one(&s.state.db).await.unwrap();
    let (st, _) = s.post("/teams/invite/accept", &b, json!({"token": tok})).await;
    assert!(st.is_success(), "{st}");
    let (st, teams) = s.get("/teams", &b).await;
    assert_eq!(st, 200);
    assert!(teams.as_array().unwrap().iter().any(|t| t["id"] == json!(team_id)), "{teams}");
    let (st, _) = s.get(&format!("/teams/{team_id}"), &c).await;
    assert!(st.is_client_error());

    // Transfer an app to the team; a developer member can now edit it.
    let (_, app) = s.post("/applications", &a, json!({"name": "Team App"})).await;
    let app_id = app["id"].as_str().unwrap().to_string();
    let (st, moved) = s.post(&format!("/applications/{app_id}/transfer"), &a, json!({"team_id": team_id})).await;
    assert_eq!(st, 200, "{moved}");
    assert_eq!(moved["team"]["id"], json!(team_id));
    let (st, edited) = s.req(M::PATCH, &format!("/applications/{app_id}"), Some(&b), Some(json!({"description": "by a teammate"}))).await;
    assert_eq!(st, 200, "{edited}");
    let (st, _) = s.req(M::PATCH, &format!("/applications/{app_id}"), Some(&c), Some(json!({"description": "nope"}))).await;
    assert!(st.is_client_error());
    let (st, apps) = s.get(&format!("/teams/{team_id}/applications"), &b).await;
    assert_eq!(st, 200);
    assert_eq!(apps[0]["id"], json!(app_id));
    let (st, e) = s.post(&format!("/teams/{team_id}/delete"), &a, json!({})).await;
    assert_eq!(st, 400, "a team that owns apps can't be deleted: {e}");

    // Testers.
    let (_, cme) = s.get("/users/@me", &c).await;
    let (st, t) = s.post(&format!("/oauth2/applications/{app_id}/allowlist"), &a, json!({"username": cme["username"], "discriminator": cme["discriminator"]})).await;
    assert_eq!(st, 200, "{t}");
    let (_, list) = s.get(&format!("/oauth2/applications/{app_id}/allowlist"), &a).await;
    assert_eq!(list.as_array().unwrap().len(), 1);

    // Rich presence assets.
    let png = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";
    let (st, asset) = s.post(&format!("/oauth2/applications/{app_id}/assets"), &a, json!({"name": "Logo", "type": 1, "image": png})).await;
    assert_eq!(st, 201, "{asset}");
    assert_eq!(asset["name"], "logo");
    let (_, assets) = s.get(&format!("/oauth2/applications/{app_id}/assets"), &c).await;
    assert_eq!(assets[0]["id"], asset["id"]);
    let r = reqwest::get(format!("{}/app-assets/{app_id}/{}.png", s.cdn, asset["id"].as_str().unwrap())).await.unwrap();
    assert_eq!(r.status(), 200);

    // Embedded activity: config, shelf, launch, leave.
    let (st, _) = s.post(&format!("/applications/{app_id}/set-embedded"), &a, json!({"embedded": true})).await;
    assert_eq!(st, 204);
    let (st, cfg) = s.req(M::PATCH, &format!("/applications/{app_id}/embedded-activity-config"), Some(&a), Some(json!({"supported_platforms": ["web", "android"], "shelf_rank": 3}))).await;
    assert_eq!(st, 200, "{cfg}");
    assert_eq!(cfg["supported_platforms"], json!(["web", "android"]));
    let (_, shelf) = s.get("/activities/shelf", &c).await;
    assert!(shelf["applications"].as_array().unwrap().iter().any(|x| x["id"] == json!(app_id)), "{shelf}");
    let (_, ch) = s.guild(&a).await;
    let mut gw = Gw::connect(&s, "v=9").await;
    gw.identify(&a, 0).await;
    let (st, e) = s.post(&format!("/activities/{ch}/{app_id}"), &a, json!({})).await;
    assert_eq!(st, 204, "{e}");
    let ev = gw.wait("EMBEDDED_ACTIVITY_UPDATE_V2").await;
    assert_eq!(ev["participants"][0]["user_id"], json!(a_id));
    let iid = ev["instance_id"].as_str().unwrap().to_string();
    let (st, inst) = s.get(&format!("/applications/{app_id}/activity-instances/{}", ev["composite_instance_id"].as_str().unwrap()), &a).await;
    assert_eq!(st, 200, "{inst}");
    let (st, _) = s.post(&format!("/applications/{app_id}/activities/{}/instances/{iid}/leave", ev["location"]["id"].as_str().unwrap()), &a, json!({})).await;
    assert_eq!(st, 204);
    let ev = gw.wait("EMBEDDED_ACTIVITY_UPDATE_V2").await;
    assert_eq!(ev["participants"], json!([]));

    // Linked roles metadata and proxy config.
    let (st, md) = s.req(M::PUT, &format!("/applications/{app_id}/role-connections/metadata"), Some(&a), Some(json!([{"type": 7, "key": "verified", "name": "Verified", "description": "Has verified"}]))).await;
    assert_eq!(st, 200, "{md}");
    let (st, px) = s.post(&format!("/applications/{app_id}/proxy-config"), &a, json!({"url_map": [{"prefix": "/api", "target": "example.com"}]})).await;
    assert_eq!(st, 200, "{px}");
    assert_eq!(px["url_map"][0]["prefix"], "/api");

    // Managed links (with and without a trailing slash).
    let (st, link) = s.post(&format!("/applications/{app_id}/managed-links/"), &a, json!({"title": "Join", "description": "Come play", "image": png})).await;
    assert_eq!(st, 201, "{link}");
    let lid = link["link_id"].as_str().unwrap();
    let (st, got) = s.get(&format!("/applications/{app_id}/managed-links/{lid}"), &c).await;
    assert_eq!((st, got["title"].clone()), (StatusCode::OK, json!("Join")));
}

#[tokio::test]
async fn oauth2_pkce_device_flow_and_userinfo() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, _) = s.user("devowner").await;
    let (b, b_id) = s.user("devuser").await;
    let (_, app) = s.post("/applications", &a, json!({"name": "Device App"})).await;
    let app_id = app["id"].as_str().unwrap().to_string();
    let redirect = "https://example.com/cb";
    s.req(M::PATCH, &format!("/applications/{app_id}"), Some(&a), Some(json!({"redirect_uris": [redirect]}))).await;
    sqlx::query("UPDATE applications SET flags = flags | 256 WHERE id = $1").bind(app_id.parse::<i64>().unwrap()).execute(&s.state.db).await.unwrap();
    let token_url = format!("{}/api/v9/oauth2/token", s.api);

    // PKCE with a public client: no secret, the verifier proves the code.
    let verifier = "a".repeat(50);
    let challenge = {
        use base64::Engine;
        use sha2::Digest;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(verifier.as_bytes()))
    };
    let (st, r) = s
        .post(&format!("/oauth2/authorize?client_id={app_id}&scope=identify+openid+email&response_type=code&redirect_uri={redirect}&code_challenge={challenge}&code_challenge_method=S256"), &b, json!({"authorize": true}))
        .await;
    assert_eq!(st, 200, "{r}");
    let loc = url::Url::parse(r["location"].as_str().unwrap()).unwrap();
    let code = loc.query_pairs().find(|(k, _)| k == "code").unwrap().1.to_string();
    let bad: Value = s.http.post(&token_url).form(&[("grant_type", "authorization_code"), ("client_id", app_id.as_str()), ("code", code.as_str()), ("redirect_uri", redirect), ("code_verifier", &"b".repeat(50))]).send().await.unwrap().json().await.unwrap();
    assert_eq!(bad["error"], "invalid_grant", "{bad}");
    let (st, r) = s
        .post(&format!("/oauth2/authorize?client_id={app_id}&scope=identify+openid+email&response_type=code&redirect_uri={redirect}&code_challenge={challenge}&code_challenge_method=S256&nonce=n-0S6_WzA2Mj"), &b, json!({"authorize": true}))
        .await;
    assert_eq!(st, 200);
    let loc = url::Url::parse(r["location"].as_str().unwrap()).unwrap();
    let code = loc.query_pairs().find(|(k, _)| k == "code").unwrap().1.to_string();
    let ok: Value = s.http.post(&token_url).form(&[("grant_type", "authorization_code"), ("client_id", app_id.as_str()), ("code", code.as_str()), ("redirect_uri", redirect), ("code_verifier", verifier.as_str())]).send().await.unwrap().json().await.unwrap();
    let bearer = format!("Bearer {}", ok["access_token"].as_str().unwrap_or_else(|| panic!("{}", ok.to_string())));
    let (st, info) = s.get("/oauth2/userinfo", &bearer).await;
    assert_eq!(st, 200, "{info}");
    assert_eq!(info["sub"], json!(b_id));
    assert!(info["email"].is_string(), "{info}");
    assert!(info["preferred_username"].is_string());
    let (st, keys) = s.req(M::GET, "/oauth2/keys", None, None).await;
    assert_eq!((st, keys["keys"].is_array()), (StatusCode::OK, true));
    // The ID token verifies against the published key.
    {
        use base64::Engine;
        use p256::ecdsa::signature::Verifier;
        let idt = ok["id_token"].as_str().expect("id_token").to_string();
        let parts: Vec<&str> = idt.split('.').collect();
        let dec = |x: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(x).unwrap();
        let claims: Value = serde_json::from_slice(&dec(parts[1])).unwrap();
        assert_eq!((claims["sub"].clone(), claims["aud"].clone()), (json!(b_id), json!(app_id)));
        assert_eq!(claims["nonce"], "n-0S6_WzA2Mj", "the authorize nonce comes back in the ID token");
        let k = &keys["keys"][0];
        let mut point = vec![4u8];
        point.extend(dec(k["x"].as_str().unwrap()));
        point.extend(dec(k["y"].as_str().unwrap()));
        let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&point).unwrap();
        let sig = p256::ecdsa::Signature::from_slice(&dec(parts[2])).unwrap();
        vk.verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig).expect("signature");
    }
    let (st, toks) = s.get(&format!("/oauth2/applications/{app_id}/tokens"), &b).await;
    assert_eq!(st, 200);
    assert_eq!(toks.as_array().unwrap().len(), 1, "{toks}");

    // Device flow: pending, then granted by the user, then a token.
    let dev: Value = s.http.post(format!("{}/api/v9/oauth2/device/authorize", s.api)).form(&[("client_id", app_id.as_str()), ("scope", "identify")]).send().await.unwrap().json().await.unwrap();
    let device_code = dev["device_code"].as_str().unwrap_or_else(|| panic!("{}", dev.to_string())).to_string();
    let user_code = dev["user_code"].as_str().unwrap().to_string();
    let poll = || s.http.post(&token_url).form(&[("grant_type", "urn:ietf:params:oauth:grant-type:device_code"), ("client_id", app_id.as_str()), ("device_code", device_code.as_str())]).send();
    let pending: Value = poll().await.unwrap().json().await.unwrap();
    assert_eq!(pending["error"], "authorization_pending");
    let (st, v) = s.post("/oauth2/device/verify", &b, json!({"user_code": user_code.to_lowercase()})).await;
    assert_eq!((st, v["type"].clone(), v["client_id"].clone()), (StatusCode::OK, json!("pending"), json!(app_id)), "{v}");
    let (st, _) = s.post("/oauth2/device/finish", &b, json!({"user_code": user_code, "result": "granted"})).await;
    assert_eq!(st, 204);
    let done: Value = poll().await.unwrap().json().await.unwrap();
    let bearer = format!("Bearer {}", done["access_token"].as_str().unwrap_or_else(|| panic!("{}", done.to_string())));
    let (st, me) = s.get("/users/@me", &bearer).await;
    assert_eq!((st, me["id"].clone()), (StatusCode::OK, json!(b_id)));
    let again: Value = poll().await.unwrap().json().await.unwrap();
    assert_eq!(again["error"], "invalid_grant");

    // Provisional accounts issued by the app's bot.
    let (_, t) = s.post(&format!("/applications/{app_id}/bot/reset"), &a, json!({})).await;
    let bot = format!("Bot {}", t["token"].as_str().unwrap());
    let (st, pt) = s.post("/partner-sdk/token/bot", &bot, json!({"external_user_id": "player-1", "preferred_global_name": "Player One"})).await;
    assert_eq!(st, 200, "{pt}");
    let pbearer = format!("Bearer {}", pt["access_token"].as_str().unwrap());
    let (st, pme) = s.get("/users/@me", &pbearer).await;
    assert_eq!(st, 200, "{pme}");
    assert_eq!(pme["global_name"], "Player One");
    let (_, pt2) = s.post("/partner-sdk/token/bot", &bot, json!({"external_user_id": "player-1"})).await;
    let (_, pme2) = s.get("/users/@me", &format!("Bearer {}", pt2["access_token"].as_str().unwrap())).await;
    assert_eq!(pme2["id"], pme["id"], "same player, same account");
    let (st, _) = s.post("/partner-sdk/token/bot", &b, json!({"external_user_id": "x"})).await;
    assert_eq!(st, 403, "users can't mint provisional accounts");
    let (st, _) = s.post("/partner-sdk/provisional-accounts/unmerge/bot", &bot, json!({"external_user_id": "player-1"})).await;
    assert_eq!(st, 204);
    let (st, _) = s.get("/users/@me", &pbearer).await;
    assert_eq!(st, 401, "unmerging drops the tokens");
}

/// A browser-style client: STUN, DTLS-SRTP and its own SSRCs, next to a native one.
#[tokio::test]
async fn voice_webrtc_browser_client() {
    use dcb::voice::{srtp, webrtc};
    let Some(s) = server_with(|c| c.voice.rtcp_report_interval_ms = 0).await else { return };
    let (a, aid) = s.user("rtc_a").await;
    let (b, bid) = s.user("rtc_b").await;
    let (gid, general) = s.guild(&a).await;
    s.join(&a, &general, &b).await;
    let (_, vc) = s.post(&format!("/guilds/{gid}/channels"), &a, json!({"name": "Web", "type": 2})).await;
    let vch = vc["id"].as_str().unwrap().to_string();
    let mut ga = Gw::connect(&s, "v=9&encoding=json").await;
    let sa = ga.identify(&a, MODERN_CAPS).await["session_id"].as_str().unwrap().to_string();
    let mut gb = Gw::connect(&s, "v=9&encoding=json").await;
    let sb = gb.identify(&b, MODERN_CAPS).await["session_id"].as_str().unwrap().to_string();
    let (_, server_a) = voice_join(&mut ga, &aid, &gid, Some(&vch)).await;
    let (_, server_b) = voice_join(&mut gb, &bid, &gid, Some(&vch)).await;
    // A sends no codecs, so it gets Opus on 120.
    let (mut va, _, _) = Vc::connect_with(&s, &server_a.unwrap(), &gid, &aid, &sa, dcb::voice::Mode::Aes256Gcm, json!({}), json!([])).await;

    let server_b = server_b.unwrap();
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{}/?v=8", s.voice)).await.unwrap();
    Vc::recv(&mut ws, 8).await;
    let ident = json!({"op": 0, "d": {"server_id": gid, "user_id": bid, "session_id": sb, "token": server_b["token"], "max_dave_protocol_version": 0}});
    ws.send(Message::Text(ident.to_string().into())).await.unwrap();
    let ready = Vc::recv(&mut ws, 2).await;
    let b_ssrc = ready["ssrc"].as_u64().unwrap() as u32;

    // The browser's offer fragment: its ICE credentials, certificate and extensions.
    let cert = webrtc::Cert::generate().unwrap();
    let (ufrag, pwd) = ("brws", "browserpasswordbrowser12");
    let fragment = format!("a=extmap-allow-mixed\na=ice-ufrag:{ufrag}\na=ice-pwd:{pwd}\na=fingerprint:{}\na=extmap:3 urn:ietf:params:rtp-hdrext:ssrc-audio-level\na=rtpmap:111 opus/48000/2", cert.fingerprint);
    let codecs = json!([{"name": "opus", "type": "audio", "priority": 1000, "payload_type": 111, "rtx_payload_type": null}]);
    let select = json!({"op": 1, "d": {"protocol": "webrtc", "data": fragment, "sdp": fragment, "codecs": codecs}});
    ws.send(Message::Text(select.to_string().into())).await.unwrap();
    let desc = Vc::recv(&mut ws, 4).await;
    assert!(desc.get("secret_key").is_none() && desc.get("mode").is_none());
    let sdp = desc["sdp"].as_str().unwrap().to_string();
    let line = |p: &str| sdp.lines().find_map(|l| l.strip_prefix(p)).unwrap_or_else(|| panic!("{p} missing from {sdp}")).to_string();
    let (s_ufrag, s_pwd, fp) = (line("a=ice-ufrag:"), line("a=ice-pwd:"), line("a=fingerprint:"));
    assert!(line("c=").starts_with("IN IP4 "));
    let cand: Vec<String> = line("a=candidate:").split(' ').map(String::from).collect();
    let target = format!("{}:{}", cand[4], cand[5]);

    // ICE: a binding request with the server's password gets an answer.
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp.connect(&target).await.unwrap();
    let mut buf = vec![0u8; 4096];
    udp.send(&webrtc::stun::request(&format!("{s_ufrag}:{ufrag}"), "wrong password")).await.unwrap();
    assert!(tokio::time::timeout(Duration::from_millis(300), udp.recv(&mut buf)).await.is_err(), "bad password answered");
    udp.send(&webrtc::stun::request(&format!("{s_ufrag}:{ufrag}"), &s_pwd)).await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(3), udp.recv(&mut buf)).await.expect("no STUN answer").unwrap();
    assert!(webrtc::stun::is_stun(&buf[..n]) && buf[0..2] == [1, 1]);

    // DTLS as the client; the server's certificate must match its fingerprint.
    let start = std::time::Instant::now();
    let mut dtls = dimpl::Dtls::new_12(Arc::new(dimpl::Config::default()), cert.dtls.clone(), start);
    dtls.set_active(true);
    dtls.handle_timeout(start).unwrap();
    let (mut keys, mut connected, mut server_cert) = (None, false, None);
    let mut out = vec![0u8; 4096];
    while !(connected && keys.is_some()) {
        assert!(start.elapsed() < Duration::from_secs(5), "DTLS handshake timed out");
        loop {
            match dtls.poll_output(&mut out) {
                dimpl::Output::Packet(p) => {
                    udp.send(p).await.unwrap();
                }
                dimpl::Output::Timeout(_) => break,
                dimpl::Output::Connected => connected = true,
                dimpl::Output::PeerCert(c) => server_cert = Some(c.to_vec()),
                dimpl::Output::KeyingMaterial(km, p) => keys = Some((km.to_vec(), p)),
                _ => {}
            }
        }
        match tokio::time::timeout(Duration::from_millis(50), udp.recv(&mut buf)).await {
            Ok(n) => dtls.handle_packet(&buf[..n.unwrap()]).unwrap(),
            Err(_) => dtls.handle_timeout(std::time::Instant::now()).unwrap(),
        }
    }
    let digest = {
        use sha2::Digest;
        sha2::Sha256::digest(server_cert.unwrap())
    };
    let hex: Vec<String> = digest.iter().map(|b| format!("{b:02X}")).collect();
    assert_eq!(fp, format!("sha-256 {}", hex.join(":")));
    let (km, profile) = keys.unwrap();
    let profile = match profile {
        dimpl::SrtpProfile::AES128_CM_SHA1_80 => srtp::Profile::AesCm128Sha1_80,
        dimpl::SrtpProfile::AEAD_AES_128_GCM => srtp::Profile::AeadAes128Gcm,
        _ => srtp::Profile::AeadAes256Gcm,
    };
    let ((ck, cs), (sk, ss)) = srtp::split_material(profile, &km).unwrap();
    let (mut tx, mut rx) = (srtp::Context::new(profile, &ck, &cs), srtp::Context::new(profile, &sk, &ss));

    // The browser speaks with an SSRC of its own; A hears it as the assigned one.
    ws.send(Message::Text(json!({"op": 5, "d": {"speaking": 1, "delay": 0, "ssrc": 777}}).to_string().into())).await.unwrap();
    assert_eq!(Vc::recv(&mut va.ws, 5).await, json!({"user_id": bid, "ssrc": b_ssrc, "speaking": 1}));
    // Audio level on the browser's extension id 3 arrives on the native id 1.
    let mut pkt = vec![0x90, 111, 0, 9, 0, 0, 1, 0];
    pkt.extend_from_slice(&777u32.to_be_bytes());
    pkt.extend_from_slice(&[0xBE, 0xDE, 0, 1, 0x30, 0x85, 0, 0]);
    pkt.extend_from_slice(b"browser opus");
    udp.send(&tx.protect_rtp(&pkt).unwrap()).await.unwrap();
    let (ssrc, pt, plain) = va.recv_rtp(2000).await.expect("A got nothing from the browser");
    assert_eq!((ssrc, pt), (b_ssrc, 120));
    assert_eq!(&plain[..4], &[0x10, 0x85, 0, 0]);
    assert_eq!(&plain[4..], b"browser opus");

    // A's audio reaches the browser over SRTP, on the browser's payload type.
    va.send_audio(1, b"native opus", 0).await;
    let got = loop {
        let n = tokio::time::timeout(Duration::from_secs(3), udp.recv(&mut buf)).await.expect("browser got nothing").unwrap();
        if buf[0] >> 6 == 2 && !(192..=223).contains(&buf[1]) {
            break rx.unprotect_rtp(&buf[..n]).expect("SRTP from the server decrypts");
        }
    };
    assert_eq!(u32::from_be_bytes(got[8..12].try_into().unwrap()), va.ssrc);
    assert_eq!(got[1] & 0x7f, 111);
    assert!(got.ends_with(b"native opus"));

    // A asks for a keyframe of the browser's video: the browser gets it on its own SSRC.
    ws.send(Message::Text(json!({"op": 12, "d": {"audio_ssrc": 777, "video_ssrc": 888, "rtx_ssrc": 889, "streams": [{"type": "video", "rid": "100", "ssrc": 888, "rtx_ssrc": 889, "active": true, "quality": 100}]}}).to_string().into())).await.unwrap();
    let v = Vc::recv(&mut va.ws, 12).await;
    assert_eq!((v["audio_ssrc"].as_u64(), v["video_ssrc"].as_u64()), (Some(b_ssrc as u64), Some(b_ssrc as u64 + 1)));
    let mut pli = vec![0x81, 206, 0, 2];
    pli.extend_from_slice(&va.ssrc.to_be_bytes());
    pli.extend_from_slice(&(b_ssrc + 1).to_be_bytes());
    let sealed = dcb::voice::crypto::seal_rtcp(va.mode, &va.key, &pli, 1).unwrap();
    va.udp.send(&sealed).await.unwrap();
    let fb = loop {
        let n = tokio::time::timeout(Duration::from_secs(3), udp.recv(&mut buf)).await.expect("no PLI for the browser").unwrap();
        if (192..=223).contains(&buf[1]) {
            break rx.unprotect_rtcp(&buf[..n]).expect("SRTCP decrypts");
        }
    };
    assert_eq!(fb[1], 206);
    assert_eq!(u32::from_be_bytes(fb[8..12].try_into().unwrap()), 888);
}

#[tokio::test]
async fn forum_post_data_and_unsupported_features() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, a_id) = s.user("post_owner").await;
    let (b, _) = s.user("post_reader").await;
    let (c, _) = s.user("post_outsider").await;
    let (gid, ch) = s.guild(&a).await;
    s.join(&a, &ch, &b).await;
    let (_, forum) = s.post(&format!("/guilds/{gid}/channels"), &a, json!({"name": "forum", "type": 15})).await;
    let fid = forum["id"].as_str().unwrap().to_string();
    let (st, post) = s.post(&format!("/channels/{fid}/threads"), &a, json!({"name": "first post", "message": {"content": "hello forum"}})).await;
    assert!(st.is_success(), "{post}");
    let tid = post["id"].as_str().unwrap().to_string();
    let (st, v) = s.post(&format!("/channels/{fid}/post-data"), &b, json!({"thread_ids": [tid.clone(), "123"]})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["threads"][&tid]["first_message"]["content"], json!("hello forum"));
    assert_eq!(v["threads"][&tid]["owner"]["user"]["id"], json!(a_id));
    assert!(v["threads"].get("123").is_none());
    let (st, _) = s.post(&format!("/channels/{fid}/post-data"), &c, json!({"thread_ids": [tid.clone()]})).await;
    assert!(st.is_client_error());
    let (st, _) = s.post(&format!("/channels/{ch}/post-data"), &a, json!({"thread_ids": []})).await;
    assert_eq!(st, 400);
    // Unsupported features answer with an empty list or a clear refusal.
    let (st, v) = s.get("/games/detectable", &a).await;
    assert_eq!((st.as_u16(), v), (200, json!([])));
    let (st, v) = s.post("/ai/translate", &a, json!({})).await;
    assert_eq!(st, 400);
    assert!(v["message"].as_str().unwrap().contains("AI"));
    let (st, v) = s.get(&format!("/guilds/{gid}/powerups"), &b).await;
    assert_eq!((st.as_u16(), v), (200, json!([])));
    let (st, _) = s.get(&format!("/guilds/{gid}/powerups"), &c).await;
    assert!(st.is_client_error());
    let (st, v) = s.req(M::PATCH, "/users/@me/connections/github/1", Some(&a), Some(json!({}))).await;
    assert_eq!((st.as_u16(), v["code"].clone()), (404, json!(10017)));
    let (st, _) = s.req(M::POST, "/auth/forgot", None, Some(json!({"login": "x@example.com"}))).await;
    assert_eq!(st, 200, "forgot answers the same for unknown addresses");
    let (st, _) = s.req(M::GET, "/updates/distributions/app/manifests/latest", None, None).await;
    assert_eq!(st, 204);
}

#[tokio::test]
async fn reports_all_versions() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, aid) = s.user("rpa").await;
    let (b, bid) = s.user("rpb").await;
    let (gid, general) = s.guild(&a).await;
    s.join(&a, &general, &b).await;
    let (_, m) = s.post(&format!("/channels/{general}/messages"), &b, json!({"content": "buy cheap stuff"})).await;
    let mid = m["id"].as_str().unwrap().to_string();
    let email = format!("dsa{mid}@example.com");

    // v1
    let (st, r) = s.get("/report", &a).await;
    assert_eq!((st, r[2]["reason"].clone()), (StatusCode::OK, json!(2)));
    let (st, r) = s.post("/report", &a, json!({"channel_id": general, "message_id": mid, "reason": 2})).await;
    assert_eq!(st, 200, "{r}");
    assert!(r["id"].is_string());
    let (st, _) = s.post("/report", &a, json!({"user_id": bid, "reason": 9})).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // v2: staged reports need MANAGE_MESSAGES in a guild channel.
    let (st, opts) = s.get("/report/options", &a).await;
    assert_eq!((st, opts[2]["value"].clone()), (StatusCode::OK, json!("spamming")));
    let (st, t) = s.post(&format!("/reports/channels/{general}/messages/{mid}"), &b, json!({})).await;
    assert_eq!(st, 200);
    let staged = json!({"token": t["token"], "report_type": "spamming", "report_subtype": "sub_spam", "subject": "spam", "description": "it's spam"});
    let (st, _) = s.post("/reports", &b, staged.clone()).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, t) = s.post(&format!("/reports/channels/{general}/messages/{mid}"), &a, json!({})).await;
    assert_eq!(st, 200);
    let mut staged = staged;
    staged["token"] = t["token"].clone();
    let (st, _) = s.post("/reports", &a, staged.clone()).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = s.post("/reports", &a, staged).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "tokens are single use");

    // v3 menus
    let (st, menu) = s.get("/reporting/menu/message", &a).await;
    assert_eq!((st, menu["postback_url"].clone()), (StatusCode::OK, json!("/api/reporting/message")));
    let root = menu["root_node_id"].to_string();
    let first_child = menu["nodes"][&root]["children"][0][1].clone();
    let (st, _) = s.get("/reporting/menu/nope", &a).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let body = json!({"version": "1.0", "variant": "1", "name": "message", "language": "en", "breadcrumbs": [1, first_child],
        "elements": {"details": ["spam bot"]}, "channel_id": general, "message_id": mid});
    let (st, r) = s.post("/reporting/message", &a, body).await;
    assert_eq!(st, 200, "{r}");
    assert!(r["report_id"].is_string());
    let (st, _) = s.post("/reporting/user", &a, json!({"name": "user", "breadcrumbs": [1, 10]})).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "user reports need reported_user_id");
    let (st, _) = s.post("/reporting/guild", &b, json!({"name": "guild", "breadcrumbs": [1, 11], "guild_id": gid})).await;
    assert_eq!(st, 200);

    // Without an account: email code, verify, submit.
    let (st, caps) = s.req(M::GET, "/reporting/unauthenticated/capabilities", None, None).await;
    assert_eq!(st, 200);
    assert!(caps["capabilities"].as_array().unwrap().contains(&json!("user")));
    let (st, _) = s.req(M::GET, "/reporting/unauthenticated/menu/user", None, None).await;
    assert_eq!(st, 200);
    let (st, _) = s.req(M::POST, "/reporting/unauthenticated/user/code", None, Some(json!({"name": "user", "email": email.as_str()}))).await;
    assert_eq!(st, 200);
    let code: String = sqlx::query_scalar("SELECT code FROM report_email_codes WHERE email = $1").bind(&email).fetch_one(&s.state.db).await.unwrap();
    let (st, _) = s.req(M::POST, "/reporting/unauthenticated/user/verify", None, Some(json!({"email": email.as_str(), "code": "x"}))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, v) = s.req(M::POST, "/reporting/unauthenticated/user/verify", None, Some(json!({"email": email.as_str(), "code": code}))).await;
    assert_eq!(st, 200, "{v}");
    let sub = json!({"name": "user", "breadcrumbs": [1, 12], "email_token": v["token"], "reported_user_id": bid});
    let (st, r) = s.req(M::POST, "/reporting/unauthenticated/user", None, Some(sub.clone())).await;
    assert_eq!(st, 200, "{r}");
    let (st, _) = s.req(M::POST, "/reporting/unauthenticated/user", None, Some(sub)).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "email tokens are single use");
    let (st, _) = s.req(M::POST, "/reporting/review", None, Some(json!({"token": "abc"}))).await;
    assert_eq!(st, 200);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM reports WHERE reporter_id = $1 OR reporter_email = $2")
        .bind(aid.parse::<i64>().unwrap())
        .bind(&email)
        .fetch_one(&s.state.db)
        .await
        .unwrap();
    assert_eq!(n, 4);
}

#[tokio::test]
async fn discovery_listing_metadata_and_profile() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, _) = s.user("dsa").await;
    let (b, _) = s.user("dsb").await;
    let (gid, general) = s.guild(&a).await;
    s.join(&a, &general, &b).await;
    let name = format!("Zebra Club {gid}");
    let (st, _) = s.req(M::PATCH, &format!("/guilds/{gid}"), Some(&a), Some(json!({"name": name, "description": "stripes and more"}))).await;
    assert_eq!(st, 200);

    let (st, cats) = s.req(M::GET, "/discovery/categories?primary_only=true", None, None).await;
    assert_eq!(st, 200);
    assert!(cats.as_array().unwrap().iter().all(|c| c["is_primary"] == true));
    let (_, v) = s.get("/discovery/valid-term?term=zebras", &a).await;
    assert_eq!(v["valid"], true);

    // Settings need MANAGE_GUILD.
    let (st, _) = s.get(&format!("/guilds/{gid}/discovery-metadata"), &b).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, m) = s.req(M::PATCH, &format!("/guilds/{gid}/discovery-metadata"), Some(&a),
        Some(json!({"primary_category_id": 1, "keywords": ["zebra", "stripes"], "is_published": true, "about": "All about zebras",
                    "reasons_to_join": [{"reason": "Zebras", "emoji_name": "🦓"}]}))).await;
    assert_eq!(st, 200, "{m}");
    assert_eq!((m["guild_id"].clone(), m["primary_category_id"].clone()), (json!(gid), json!(1)));
    let (st, _) = s.req(M::PATCH, &format!("/guilds/{gid}/discovery-metadata"), Some(&a), Some(json!({"primary_category_id": 22}))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "22 isn't a primary category");
    let (st, _) = s.req(M::PUT, &format!("/guilds/{gid}/discovery-categories/22"), Some(&a), None).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (_, m) = s.get(&format!("/guilds/{gid}/discovery-metadata"), &a).await;
    assert_eq!(m["category_ids"], json!([22]));
    let (st, req) = s.get(&format!("/guilds/{gid}/discovery-requirements"), &a).await;
    assert_eq!((st, req["valid_rules_channel"].clone()), (StatusCode::OK, json!(false)));

    // Not discoverable yet: no landing page and not in search.
    let (st, _) = s.req(M::GET, &format!("/discovery/{gid}"), None, None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    sqlx::query("UPDATE guilds SET features = array_append(features, 'DISCOVERABLE') WHERE id = $1").bind(gid.parse::<i64>().unwrap()).execute(&s.state.db).await.unwrap();
    let (st, page) = s.req(M::GET, &format!("/discovery/{gid}"), None, None).await;
    assert_eq!(st, 200, "{page}");
    assert_eq!((page["guild"]["about"].clone(), page["guild"]["approximate_member_count"].clone()), (json!("All about zebras"), json!(2)));
    let (_, found) = s.get("/discoverable-guilds/search?query=zebra%20stripes", &b).await;
    let hit = found["guilds"].as_array().unwrap().iter().find(|g| g["id"] == gid.as_str()).cloned().expect("found by keyword");
    assert_eq!(hit["primary_category"]["name"], "Gaming");
    let (_, found) = s.req(M::GET, "/discovery/search?query=zebra", None, None).await;
    assert!(found["guilds"].as_array().unwrap().iter().any(|g| g["id"] == gid.as_str()));
    let (_, listed) = s.get(&format!("/discoverable-guilds?guild_ids={gid}"), &b).await;
    assert_eq!(listed["guilds"][0]["name"], name.as_str());
    let (_, listed) = s.get("/discoverable-guilds?categories=22", &b).await;
    assert!(listed["guilds"].as_array().unwrap().iter().any(|g| g["id"] == gid.as_str()));

    // Guild profile: discoverable guilds are visible to anyone; tags need GUILD_TAGS.
    let (st, p) = s.get(&format!("/guilds/{gid}/profile"), &b).await;
    assert_eq!((st, p["name"].clone()), (StatusCode::OK, json!(name)));
    let (st, _) = s.req(M::PATCH, &format!("/guilds/{gid}/profile"), Some(&a), Some(json!({"tag": "ZEB"}))).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let mut ga = Gw::connect(&s, "v=9&encoding=json").await;
    ga.identify(&a, MODERN_CAPS).await;
    let (st, p) = s.req(M::PATCH, &format!("/guilds/{gid}/profile"), Some(&a),
        Some(json!({"description": "new stripes", "brand_color_primary": "#AABBCC", "visibility": 1,
                    "traits": [{"label": "Friendly", "emoji_name": "😀"}], "game_application_ids": ["123"]}))).await;
    assert_eq!(st, 200, "{p}");
    assert_eq!((p["description"].clone(), p["brand_color_primary"].clone(), p["traits"][0]["position"].clone()), (json!("new stripes"), json!("#aabbcc"), json!(0)));
    assert_eq!(ga.wait("GUILD_UPDATE").await["description"], "new stripes");
}

#[tokio::test]
async fn lobby_members_messages_and_links() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (dev, _) = s.user("lb_owner").await;
    let (a, _) = s.app_bot(&dev, "Lobby Owner").await;
    let (b, b_id) = s.user("lb_bob").await;
    let (c, c_id) = s.user("lb_carol").await;
    let mut gb = Gw::connect(&s, "v=9").await;
    gb.identify(&b, 0).await;

    // Create with a member; the member hears about it.
    let (st, l) = s.post("/lobbies", &a, json!({"metadata": {"topic": "raid"}, "members": [{"id": b_id}]})).await;
    assert_eq!(st, 200, "{l}");
    let lid = l["id"].as_str().unwrap().to_string();
    assert_eq!(l["members"][0]["id"], b_id);
    assert_eq!(l["metadata"]["topic"], "raid");
    let ev = gb.wait("LOBBY_CREATE").await;
    assert_eq!((ev["id"].clone(), ev["members"][0]["connected"].clone()), (json!(lid), json!(false)));
    let (st, got) = s.get(&format!("/lobbies/{lid}"), &b).await;
    assert_eq!(st, 200, "{got}");
    let (st, err) = s.get(&format!("/lobbies/{lid}"), &c).await;
    assert_eq!((st.as_u16(), err["code"].clone()), (404, json!(10031)));
    let big: serde_json::Map<String, Value> = (0..26).map(|i| (format!("k{i}"), json!("v"))).collect();
    let (st, err) = s.req(M::PATCH, &format!("/lobbies/{lid}"), Some(&a), Some(json!({"metadata": big}))).await;
    assert_eq!((st.as_u16(), err["code"].clone()), (400, json!(50035)));
    let (st, _) = s.req(M::PATCH, &format!("/lobbies/{lid}"), Some(&b), Some(json!({"flags": 1}))).await;
    assert_eq!(st, 403);

    // Join-or-create by secret is idempotent for the same app.
    let (st, j1) = s.req(M::PUT, "/lobbies", Some(&c), Some(json!({"secret": "s3cret", "member_metadata": {"lvl": "9"}}))).await;
    assert_eq!(st, 200, "{j1}");
    let (_, j2) = s.req(M::PUT, "/lobbies", Some(&c), Some(json!({"secret": "s3cret"}))).await;
    assert_eq!(j1["id"], j2["id"]);
    assert_eq!(j2["members"].as_array().unwrap().len(), 1);

    // Add a member, then chat.
    let (st, m) = s.req(M::PUT, &format!("/lobbies/{lid}/members/{c_id}"), Some(&a), Some(json!({"metadata": {"role": "tank"}, "flags": 1}))).await;
    assert_eq!(st, 200, "{m}");
    assert_eq!(m["flags"], 1);
    let ev = gb.wait("LOBBY_MEMBER_ADD").await;
    assert_eq!((ev["member"]["id"].clone(), ev["lobby_id"].clone()), (json!(c_id), json!(lid)));
    let (st, msg) = s.post(&format!("/lobbies/{lid}/messages"), &b, json!({"content": "gg", "metadata": {"x": "1"}})).await;
    assert_eq!(st, 200, "{msg}");
    assert_eq!((msg["lobby_id"].clone(), msg["channel_id"].clone(), msg["author"]["id"].clone()), (json!(lid), json!(lid), json!(b_id)));
    assert_eq!(gb.wait("LOBBY_MESSAGE_CREATE").await["content"], "gg");
    let (st, list) = s.get(&format!("/lobbies/{lid}/messages?limit=10"), &c).await;
    assert_eq!(st, 200, "{list}");
    assert_eq!(list[0]["id"], msg["id"]);
    let mid = msg["id"].as_str().unwrap();
    let (st, _) = s.req(M::PUT, &format!("/lobbies/{lid}/messages/{mid}/moderation-metadata"), Some(&a), Some(json!({"flagged": "no"}))).await;
    assert_eq!(st, 204);
    assert_eq!(gb.wait("LOBBY_MESSAGE_UPDATE").await["moderation_metadata"]["flagged"], "no");

    // Link a guild channel, invite through it, unlink it.
    let (_, ch) = s.guild(&a).await;
    let (st, linked) = s.req(M::PATCH, &format!("/lobbies/{lid}/channel-linking"), Some(&a), Some(json!({"channel_id": ch}))).await;
    assert_eq!(st, 200, "{linked}");
    assert_eq!(linked["linked_channel"]["id"], ch);
    assert_eq!(gb.wait("LOBBY_UPDATE").await["linked_channel"]["id"], ch);
    let (st, inv) = s.post(&format!("/lobbies/{lid}/members/@me/invites"), &b, json!({})).await;
    assert_eq!(st, 200, "{inv}");
    assert!(inv["code"].as_str().is_some());
    let (st, chan) = s.req(M::DELETE, &format!("/channels/{ch}/linked-lobby"), Some(&a), None).await;
    assert_eq!(st, 200, "{chan}");
    assert_eq!(chan["linked_lobby"], Value::Null);

    // Bulk remove, leave, delete.
    let (st, out) = s.post(&format!("/lobbies/{lid}/members/bulk"), &a, json!([{"id": c_id, "remove_member": true}])).await;
    assert_eq!(st, 200, "{out}");
    assert_eq!(gb.wait("LOBBY_MEMBER_REMOVE").await["member"]["id"], c_id);
    let (st, _) = s.req(M::DELETE, &format!("/lobbies/{lid}/members/@me"), Some(&b), None).await;
    assert_eq!(st, 204);
    let ev = gb.wait("LOBBY_DELETE").await;
    assert_eq!((ev["id"].clone(), ev["reason"].clone()), (json!(lid), json!("removed")));
    let (st, _) = s.req(M::DELETE, &format!("/lobbies/{lid}"), Some(&a), None).await;
    assert_eq!(st, 204);
    let (st, _) = s.get(&format!("/lobbies/{lid}"), &a).await;
    assert_eq!(st, 404);
}

#[tokio::test]
async fn app_widget_configs_identities_and_profile_widgets() {
    let Some(s) = server().await else { return };
    use reqwest::Method as M;
    let (a, a_id) = s.user("aw_owner").await;
    let (b, b_id) = s.user("aw_other").await;
    let (_, app) = s.post("/applications", &a, json!({"name": "Widget Game"})).await;
    let app_id = app["id"].as_str().unwrap().to_string();
    let cfgs = format!("/applications/{app_id}/widget-configs");

    // Widget configs: owner only, validated, draft until published.
    let surfaces = json!({"widget_top": {"layout": "widget_top_hero", "components": {"header": {"fields": {"title": {"value_type": "custom_string", "presentation_type": "text", "value": "Rank"}}}}}});
    let (st, _) = s.post(&cfgs, &b, json!({"display_name": "Stats", "surfaces": surfaces})).await;
    assert_eq!(st, 404);
    let (st, v) = s.post(&cfgs, &a, json!({"display_name": "Stats", "surfaces": {"nowhere": {}}})).await;
    assert_eq!((st, v["code"].clone()), (StatusCode::BAD_REQUEST, json!(50035)), "{v}");
    let (st, cfg) = s.post(&cfgs, &a, json!({"display_name": "Stats", "surfaces": surfaces})).await;
    assert_eq!(st, 200, "{cfg}");
    assert_eq!((cfg["status"].clone(), cfg["published_at"].clone(), cfg["application_id"].clone()), (json!("draft"), Value::Null, json!(app_id)));
    let cid = cfg["config_id"].as_str().unwrap().to_string();
    let (st, v) = s.req(M::PATCH, &format!("{cfgs}/{cid}"), Some(&a), Some(json!({"display_name": "Ranked"}))).await;
    assert_eq!((st, v["display_name"].clone(), v["surfaces"].clone()), (StatusCode::OK, json!("Ranked"), surfaces.clone()));
    let (_, v) = s.get("/widget-configs/featured", &b).await;
    assert!(!v["application_ids"].as_array().unwrap().contains(&json!(app_id)));
    let (st, v) = s.post(&format!("{cfgs}/{cid}/publish"), &a, json!({})).await;
    assert_eq!((st, v["status"].clone()), (StatusCode::OK, json!("published")));
    assert!(v["published_at"].is_string());
    let (_, v) = s.get("/widget-configs/featured", &b).await;
    assert_eq!(v["configs"][app_id.as_str()][0]["config_id"], json!(cid), "{v}");
    let (_, v) = s.get("/widget-configs/developer", &a).await;
    assert_eq!(v["configs"][app_id.as_str()].as_array().unwrap().len(), 1);
    let (_, v) = s.post(&format!("{cfgs}/{cid}/unpublish"), &a, json!({})).await;
    assert_eq!(v["status"], "draft");
    let (_, v) = s.get(&cfgs, &a).await;
    assert_eq!(v.as_array().unwrap().len(), 1);
    let (_, v) = s.get("/widget-configs/layout-definitions", &a).await;
    assert_eq!(v["widget_top_hero"]["surface"], "widget_top");
    let (st, _) = s.req(M::DELETE, &format!("{cfgs}/{cid}"), Some(&a), None).await;
    assert_eq!(st, 204);
    let (st, _) = s.req(M::DELETE, &format!("{cfgs}/{cid}"), Some(&a), None).await;
    assert_eq!(st, 404);

    // Identities: only the app's bot sets profile data; the user controls visibility.
    let (_, t) = s.post(&format!("/applications/{app_id}/bot/reset"), &a, json!({})).await;
    let bot = format!("Bot {}", t["token"].as_str().unwrap());
    let prof = format!("/applications/{app_id}/users/{b_id}/identities/ext-42/profile");
    let (st, v) = s.req(M::PATCH, &prof, Some(&a), Some(json!({"username": "x"}))).await;
    assert_eq!((st, v["code"].clone()), (StatusCode::FORBIDDEN, json!(20002)));
    let (st, _) = s.req(M::GET, &prof, Some(&bot), None).await;
    assert_eq!(st, 404);
    // Not on someone who never used the app.
    let (st, _) = s.req(M::PATCH, &prof, Some(&bot), Some(json!({"username": "x"}))).await;
    assert_eq!(st, 404);
    let b_token = oauth_token(&s, &a, &app_id, &b, "identify").await;
    let body = json!({"username": "Gamer42", "metadata": {"level": "7"}, "data": {"primary": {"rank_name": "Gold", "total_wins": 12}, "dynamic": [{"name": "Kills", "value": 3, "type": 2}]}});
    let (st, v) = s.req(M::PATCH, &prof, Some(&bot), Some(body)).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!((v["username"].clone(), v["data_trusted"].clone()), (json!("Gamer42"), json!(true)));
    assert_eq!(v["external_id"]["provider_issued_user_id"], "ext-42");
    let (_, v) = s.req(M::GET, &prof, Some(&bot), None).await;
    assert_eq!(v["data"]["primary"]["rank_name"], "Gold");
    let (_, v) = s.get(&format!("/users/{b_id}/application-identities?with_profiles=true"), &a).await;
    assert_eq!(v["identities"][0]["provider_issued_user_id"], "ext-42", "{v}");
    assert_eq!(v["identities"][0]["profile"]["connection_visible"], true);
    let (st, _) = s.req(M::PATCH, &format!("/users/@me/application-identities/{app_id}/ext-42/config"), Some(&b), Some(json!({"connection_visible": false}))).await;
    assert_eq!(st, 204);
    let (_, v) = s.get(&format!("/users/{b_id}/application-identities"), &a).await;
    assert!(v["identities"].as_array().unwrap().is_empty(), "{v}");
    let (_, v) = s.get(&format!("/users/{b_id}/application-identities"), &b).await;
    assert_eq!(v["identities"].as_array().unwrap().len(), 1);

    // Bulk lookup takes the application's OAuth2 token, not a player's.
    let (st, _) = s.post("/application-identities", &a, json!({"user_ids": [b_id]})).await;
    assert_eq!(st, 401);
    let (st, _) = s.post("/application-identities", &b_token, json!({"user_ids": [b_id]})).await;
    assert_eq!(st, 403);
    let tok = format!("oa.{}", unique("awtok"));
    sqlx::query("INSERT INTO oauth2_grants (id, application_id, user_id, scopes, access_token, expires_at) VALUES ($1, $2, $3, $4, $5, now() + interval '1 hour')")
        .bind(s.state.next_id())
        .bind(app_id.parse::<i64>().unwrap())
        .bind(a_id.parse::<i64>().unwrap())
        .bind(vec!["identify".to_string()])
        .bind(&tok)
        .execute(&s.state.db)
        .await
        .unwrap();
    let (st, v) = s.post("/application-identities", &format!("Bearer {tok}"), json!({"user_ids": [b_id, "junk"]})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v, json!([{"user_id": b_id, "external_user_id": "ext-42"}]));

    // Profile widgets: one per type, ids kept across saves.
    let w = json!({"widgets": [{"data": {"type": "favorite_games", "games": [{"game_id": app_id, "comment": "Best", "tags": ["expert", "open_to_teach"]}]}}]});
    let (st, v) = s.req(M::PUT, "/users/@me/widgets", Some(&b), Some(w)).await;
    assert_eq!(st, 200, "{v}");
    let wid = v[0]["id"].as_str().unwrap().to_string();
    assert_eq!(v[0]["data"]["games"][0]["tags"], json!(["expert", "open_to_teach"]));
    let again = json!({"widgets": [{"id": wid, "data": v[0]["data"]}, {"data": {"type": "played_games", "games": []}}]});
    let (_, v2) = s.req(M::PUT, "/users/@me/widgets", Some(&b), Some(again)).await;
    assert_eq!((v2[0]["id"].clone(), v2[0]["updated_at"].clone()), (v[0]["id"].clone(), v[0]["updated_at"].clone()));
    let dup = json!({"widgets": [{"data": {"type": "played_games"}}, {"data": {"type": "played_games"}}]});
    let (st, _) = s.req(M::PUT, "/users/@me/widgets", Some(&b), Some(dup)).await;
    assert_eq!(st, 400);
    let (_, v) = s.get("/users/@me/widgets/suggested-games", &b).await;
    assert!(v["suggested_games"].as_array().unwrap().is_empty() && v["suggested_wishlist_games"].is_array(), "{v}");
}

#[tokio::test]
async fn app_widget_guild_png() {
    let Some(s) = server().await else { return };
    let (a, _) = s.user("aw_png").await;
    let (gid, _) = s.guild(&a).await;
    let url = format!("{}/api/v9/guilds/{gid}/widget.png?style=banner2", s.api);
    let res = s.http.get(&url).send().await.unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    s.req(reqwest::Method::PATCH, &format!("/guilds/{gid}/widget"), Some(&a), Some(json!({"enabled": true}))).await;
    let res = s.http.get(&url).send().await.unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.headers()["content-type"], "image/png");
    let body = res.bytes().await.unwrap();
    assert_eq!(&body[..8], b"\x89PNG\r\n\x1a\n");
}

/// An OAuth2 access token for `user`, granted to `app_id` with these scopes ("a+b").
async fn oauth_token(s: &Server, owner: &str, app_id: &str, user: &str, scope: &str) -> String {
    let (v, _) = oauth_grant(s, owner, app_id, user, scope).await;
    format!("Bearer {}", v["access_token"].as_str().unwrap_or_else(|| panic!("{}", v.to_string())))
}

/// The whole token response for `user` authorizing `app_id`, and the app's secret.
async fn oauth_grant(s: &Server, owner: &str, app_id: &str, user: &str, scope: &str) -> (Value, String) {
    let redirect = "https://example.com/lobby-cb";
    s.req(reqwest::Method::PATCH, &format!("/applications/{app_id}"), Some(owner), Some(json!({"redirect_uris": [redirect]}))).await;
    let (_, sec) = s.post(&format!("/applications/{app_id}/reset"), owner, json!({})).await;
    let secret = sec["secret"].as_str().unwrap().to_string();
    let (_, r) = s.post(&format!("/oauth2/authorize?client_id={app_id}&scope={scope}&response_type=code&redirect_uri={redirect}"), user, json!({"authorize": true})).await;
    let loc = url::Url::parse(r["location"].as_str().unwrap_or_else(|| panic!("{}", r.to_string()))).unwrap();
    let code = loc.query_pairs().find(|(k, _)| k == "code").unwrap().1.to_string();
    let v: Value = s.http.post(format!("{}/api/v9/oauth2/token", s.api)).basic_auth(app_id, Some(&secret))
        .form(&[("grant_type", "authorization_code"), ("code", code.as_str()), ("redirect_uri", redirect)])
        .send().await.unwrap().json().await.unwrap();
    (v, secret)
}

#[tokio::test]
async fn public_oauth2_clients_must_use_pkce_and_get_no_app_tokens() {
    let Some(s) = server().await else { return };
    let (dev, _) = s.user("pub_dev").await;
    let (user, _) = s.user("pub_user").await;
    let (_, app) = s.post("/applications", &dev, json!({"name": "Public Client"})).await;
    let app_id = app["id"].as_str().unwrap().to_string();
    let redirect = "https://example.com/pub-cb";
    s.req(reqwest::Method::PATCH, &format!("/applications/{app_id}"), Some(&dev), Some(json!({"redirect_uris": [redirect]}))).await;
    sqlx::query("UPDATE applications SET flags = flags | 256 WHERE id = $1").bind(app_id.parse::<i64>().unwrap()).execute(&s.state.db).await.unwrap();
    let post = |form: Vec<(&'static str, String)>, header: Option<&'static str>| {
        let mut r = s.http.post(format!("{}/api/v9/oauth2/token", s.api)).form(&form);
        if let Some(h) = header {
            r = r.header("authorization", h);
        }
        async move {
            let r = r.send().await.unwrap();
            (r.status().as_u16(), r.json::<Value>().await.unwrap_or(Value::Null))
        }
    };

    // Anyone knows the client id, so it alone never gets a token acting as the owner.
    let (st, _) = post(vec![("grant_type", "client_credentials".into()), ("client_id", app_id.clone())], None).await;
    assert_eq!(st, 401);

    // A code made without PKCE can't be redeemed without the secret, even with some other header.
    let (_, r) = s.post(&format!("/oauth2/authorize?client_id={app_id}&scope=identify&response_type=code&redirect_uri={redirect}"), &user, json!({"authorize": true})).await;
    let loc = url::Url::parse(r["location"].as_str().unwrap()).unwrap();
    let code = loc.query_pairs().find(|(k, _)| k == "code").unwrap().1.to_string();
    let form = vec![("grant_type", "authorization_code".into()), ("code", code), ("redirect_uri", redirect.to_string()), ("client_id", app_id.clone())];
    let (st, v) = post(form, Some("Bearer whatever")).await;
    assert_eq!((st, v["error"].clone()), (400, json!("invalid_client")), "{v}");

    // A public client's token never carries role_connections.write: anyone can act as
    // that client, so it would let users write their own linked-roles data.
    let verifier = "v".repeat(43);
    let (_, r) = s
        .post(&format!("/oauth2/authorize?client_id={app_id}&scope=identify+role_connections.write&response_type=code&redirect_uri={redirect}&code_challenge={verifier}&code_challenge_method=plain"), &user, json!({"authorize": true}))
        .await;
    let loc = url::Url::parse(r["location"].as_str().unwrap()).unwrap();
    let code = loc.query_pairs().find(|(k, _)| k == "code").unwrap().1.to_string();
    let form = vec![("grant_type", "authorization_code".into()), ("code", code), ("redirect_uri", redirect.to_string()), ("client_id", app_id.clone()), ("code_verifier", verifier)];
    let (st, v) = post(form, None).await;
    assert_eq!((st, v["scope"].clone()), (200, json!("identify")), "{v}");
    let bearer = format!("Bearer {}", v["access_token"].as_str().unwrap());
    let (st, _) = s.req(reqwest::Method::PUT, &format!("/users/@me/applications/{app_id}/role-connection"), Some(&bearer), Some(json!({"platform_name": "Mine"}))).await;
    assert!(st.is_client_error(), "{st}");
}

#[tokio::test]
async fn lobby_message_delete_oauth2_scope_and_region() {
    use reqwest::Method as M;
    let Some(s) = server_with(|c| c.voice.lobby_region = "eu-west".into()).await else { return };
    let (dev, _) = s.user("lbd_owner").await;
    let (a, _) = s.app_bot(&dev, "Lobby Owner").await;
    let (b, b_id) = s.user("lbd_bob").await;
    let (c, c_id) = s.user("lbd_carol").await;
    let mut gb = Gw::connect(&s, "v=9").await;
    gb.identify(&b, 0).await;
    let (_, l) = s.post("/lobbies", &a, json!({"members": [{"id": b_id}, {"id": c_id}]})).await;
    let lid = l["id"].as_str().unwrap().to_string();
    assert_eq!(gb.wait("LOBBY_CREATE").await["region"], "eu-west");

    // Authors delete their own messages, the owning app any; others can't.
    let (_, m1) = s.post(&format!("/lobbies/{lid}/messages"), &b, json!({"content": "oops"})).await;
    let (_, m2) = s.post(&format!("/lobbies/{lid}/messages"), &c, json!({"content": "spam"})).await;
    let (m1, m2) = (m1["id"].as_str().unwrap().to_string(), m2["id"].as_str().unwrap().to_string());
    let (st, _) = s.req(M::DELETE, &format!("/lobbies/{lid}/messages/{m1}"), Some(&c), None).await;
    assert_eq!(st, 403);
    let (st, _) = s.req(M::DELETE, &format!("/lobbies/{lid}/messages/{m1}"), Some(&b), None).await;
    assert_eq!(st, 204);
    let ev = gb.wait("LOBBY_MESSAGE_DELETE").await;
    assert_eq!((ev["id"].clone(), ev["lobby_id"].clone()), (json!(m1), json!(lid)));
    let (st, err) = s.req(M::DELETE, &format!("/lobbies/{lid}/messages/{m1}"), Some(&b), None).await;
    assert_eq!((st.as_u16(), err["code"].clone()), (404, json!(10008)));
    let (st, _) = s.req(M::DELETE, &format!("/lobbies/{lid}/messages/{m2}"), Some(&a), None).await;
    assert_eq!(st, 204);
    assert_eq!(gb.wait("LOBBY_MESSAGE_DELETE").await["id"], json!(m2));
    let (_, list) = s.get(&format!("/lobbies/{lid}/messages"), &b).await;
    assert_eq!(list, json!([]));

    // OAuth2: lobby routes need lobbies.write, and act for the token's application.
    let (_, app) = s.post("/applications", &dev, json!({"name": "Lobby Game"})).await;
    let app_id = app["id"].as_str().unwrap().to_string();
    let ident = oauth_token(&s, &dev, &app_id, &b, "identify").await;
    let lw = oauth_token(&s, &dev, &app_id, &b, "identify+lobbies.write").await;
    let (st, err) = s.req(M::PUT, "/lobbies", Some(&ident), Some(json!({"secret": "oauth"}))).await;
    assert_eq!((st.as_u16(), err["code"].clone()), (403, json!(50001)));
    let (st, ol) = s.req(M::PUT, "/lobbies", Some(&lw), Some(json!({"secret": "oauth"}))).await;
    assert_eq!(st, 200, "{ol}");
    assert_eq!((ol["application_id"].clone(), ol["members"][0]["id"].clone()), (json!(app_id), json!(b_id)));
    let olid = ol["id"].as_str().unwrap().to_string();
    // The app's own secret space: the same secret from a plain user is another lobby.
    let (_, other) = s.req(M::PUT, "/lobbies", Some(&b), Some(json!({"secret": "oauth"}))).await;
    assert_ne!(other["id"], json!(olid));
    let (st, msg) = s.post(&format!("/lobbies/{olid}/messages"), &lw, json!({"content": "hi"})).await;
    assert_eq!(st, 200, "{msg}");
    let (st, _) = s.req(M::DELETE, &format!("/lobbies/{olid}/messages/{}", msg["id"].as_str().unwrap()), Some(&lw), None).await;
    assert_eq!(st, 204);
    let (st, _) = s.post(&format!("/lobbies/{olid}/messages"), &ident, json!({"content": "hi"})).await;
    assert_eq!(st, 403);
    // Bot-only routes don't take Bearer tokens at all.
    let (st, _) = s.get(&format!("/lobbies/{olid}"), &lw).await;
    assert_eq!(st, 401);
    let (st, _) = s.post("/lobbies", &lw, json!({})).await;
    assert_eq!(st, 401);
    let (st, _) = s.req(M::DELETE, &format!("/lobbies/{olid}/members/@me"), Some(&lw), None).await;
    assert_eq!(st, 204);
}

#[tokio::test]
async fn lobbies_in_ready() {
    let Some(s) = server().await else { return };
    let (dev, _) = s.user("lbr_owner").await;
    let (a, _) = s.app_bot(&dev, "Lobby Owner").await;
    let (b, b_id) = s.user("lbr_bob").await;
    let (_, l) = s.post("/lobbies", &a, json!({"metadata": {"map": "dust"}, "members": [{"id": b_id, "metadata": {"team": "red"}}]})).await;
    let lid = l["id"].as_str().unwrap().to_string();

    // AUTO_LOBBY_CONNECT: the lobbies come in READY, and no LOBBY_CREATE follows.
    let mut g = Gw::connect(&s, "v=9").await;
    let ready = g.identify(&b, 1 << 16).await;
    let lobbies = ready["lobbies"].as_array().expect("lobbies in READY");
    assert_eq!(lobbies.len(), 1, "{ready}");
    let got = &lobbies[0];
    assert_eq!((got["id"].clone(), got["metadata"]["map"].clone(), got["region"].clone()), (json!(lid), json!("dust"), json!("us-east")));
    assert_eq!((got["members"][0]["metadata"]["team"].clone(), got["members"][0]["connected"].clone()), (json!("red"), json!(false)));
    assert_eq!(got["voice_states"], json!([]));
    assert!(g.none_within(300, "LOBBY_CREATE").await);

    // Without it, READY has no lobbies and LOBBY_CREATE streams in after.
    let mut g2 = Gw::connect(&s, "v=9").await;
    let ready = g2.identify(&b, 0).await;
    assert!(ready.get("lobbies").is_none());
    assert_eq!(g2.wait("LOBBY_CREATE").await["id"], json!(lid));
}

#[tokio::test]
async fn guild_integration_routes() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, _) = s.user("int_owner").await;
    let (b, _) = s.user("int_member").await;
    let (gid, ch) = s.guild(&a).await;
    s.join(&a, &ch, &b).await;
    let (_, app) = s.post("/applications", &a, json!({"name": "Int App"})).await;
    let app_id = app["id"].as_str().unwrap().to_string();
    let (st, r) = s.post(&format!("/oauth2/authorize?client_id={app_id}&scope=bot"), &a, json!({"authorize": true, "guild_id": gid, "permissions": "0"})).await;
    assert_eq!(st, 200, "{r}");
    let (st, v) = s.get("/users/@me/guilds/integration-application-ids", &b).await;
    assert_eq!(st, 200);
    assert_eq!(v[&gid], json!([app_id.clone()]));
    let (st, _) = s.req(M::PATCH, &format!("/guilds/{gid}/integrations/{app_id}"), Some(&a), Some(json!({"expire_grace_period": 7}))).await;
    assert_eq!(st, 204);
    let (st, _) = s.req(M::PATCH, &format!("/guilds/{gid}/integrations/{app_id}"), Some(&a), Some(json!({"expire_grace_period": 5}))).await;
    assert_eq!(st, 400);
    let (st, _) = s.post(&format!("/guilds/{gid}/integrations/{app_id}/sync"), &b, json!({})).await;
    assert_eq!(st, 403);
    let (st, _) = s.post(&format!("/guilds/{gid}/integrations/{app_id}/sync"), &a, json!({})).await;
    assert_eq!(st, 204);
    let (st, v) = s.post(&format!("/guilds/{gid}/integrations/1/sync"), &a, json!({})).await;
    assert_eq!((st.as_u16(), v["code"].clone()), (404, json!(10005)));
    let (st, v) = s.post(&format!("/guilds/{gid}/migrate-command-scope"), &a, json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["integration_ids_with_app_commands"], json!([]));
    let (st, _) = s.post(&format!("/guilds/{gid}/integrations"), &a, json!({"type": "twitch", "id": "1"})).await;
    assert_eq!(st, 400);
    let (st, _) = s.get(&format!("/channels/{ch}/integrations"), &a).await;
    assert_eq!(st, 400);
    let (st, v) = s.post("/integrations/1/join", &a, json!({})).await;
    assert_eq!((st.as_u16(), v["code"].clone()), (404, json!(10005)));
}

#[tokio::test]
async fn only_the_apps_bot_owns_its_lobbies() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (dev, _) = s.user("lbo_dev").await;
    let (bot, app_id) = s.app_bot(&dev, "Owned Lobbies").await;
    let (b, b_id) = s.user("lbo_bob").await;
    let (mallory, m_id) = s.user("lbo_mallory").await;
    let (_, l) = s.post("/lobbies", &bot, json!({"members": [{"id": b_id}]})).await;
    let lid = l["id"].as_str().unwrap().to_string();
    let (_, msg) = s.post(&format!("/lobbies/{lid}/messages"), &b, json!({"content": "private"})).await;
    let mid = msg["id"].as_str().unwrap().to_string();

    // A player's token for the same game is not the game: it can't read, post into,
    // delete in or invite people from lobbies it isn't in.
    let token = oauth_token(&s, &dev, &app_id, &mallory, "identify+lobbies.write").await;
    let (st, _) = s.get(&format!("/lobbies/{lid}/messages"), &token).await;
    assert_eq!(st, 404);
    let (st, _) = s.post(&format!("/lobbies/{lid}/messages"), &token, json!({"content": "hi"})).await;
    assert_eq!(st, 404);
    let (st, _) = s.req(M::DELETE, &format!("/lobbies/{lid}/messages/{mid}"), Some(&token), None).await;
    assert_eq!(st, 404);
    let (st, _) = s.post(&format!("/lobbies/{lid}/members/{b_id}/invites"), &token, json!({})).await;
    assert_eq!(st, 404);
    // The bot may (once a channel is linked); members can't make invites for each other.
    let (st, err) = s.post(&format!("/lobbies/{lid}/members/{b_id}/invites"), &bot, json!({})).await;
    assert_eq!((st.as_u16(), err["code"].clone()), (404, json!(10003)));
    let (_, l2) = s.post("/lobbies", &bot, json!({"members": [{"id": b_id}, {"id": m_id}]})).await;
    let lid2 = l2["id"].as_str().unwrap();
    let (st, _) = s.post(&format!("/lobbies/{lid2}/members/{b_id}/invites"), &mallory, json!({})).await;
    assert_eq!(st, 403);

    // A plain user can't pull strangers into a lobby of their own.
    let (st, _) = s.post("/lobbies", &mallory, json!({"members": [{"id": b_id}]})).await;
    assert_eq!(st, 403);
    let (_, own) = s.req(M::PUT, "/lobbies", Some(&mallory), Some(json!({"secret": "mine"}))).await;
    let own = own["id"].as_str().unwrap();
    let (st, _) = s.req(M::PUT, &format!("/lobbies/{own}/members/{b_id}"), Some(&mallory), Some(json!({}))).await;
    assert_eq!(st, 403);
}

#[tokio::test]
async fn lobby_idle_timeout_shuts_it_down() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (dev, _) = s.user("lbi_owner").await;
    let (a, _) = s.app_bot(&dev, "Lobby Owner").await;
    let (b, b_id) = s.user("lbi_bob").await;
    let mut ga = Gw::connect(&s, "v=9").await;
    ga.identify(&a, 0).await;
    let (st, err) = s.post("/lobbies", &a, json!({"idle_timeout_seconds": 4})).await;
    assert_eq!((st.as_u16(), err["code"].clone()), (400, json!(50035)));
    let (_, l) = s.post("/lobbies", &a, json!({"idle_timeout_seconds": 5, "members": [{"id": b_id}]})).await;
    let lid = l["id"].as_str().unwrap().to_string();
    let lid_n: i64 = lid.parse().unwrap();
    let backdate = |id: i64| {
        let db = s.state.db.clone();
        async move {
            sqlx::query("UPDATE lobbies SET empty_since = empty_since - interval '1 minute' WHERE id = $1").bind(id).execute(&db).await.unwrap();
        }
    };

    // With a member it never idles out.
    backdate(lid_n).await;
    assert!(!dcb::api::lobbies::shut_down_idle(&s.state).await.unwrap().contains(&lid_n));

    // Empty, it lasts until its timeout passes, then the owner hears it's gone.
    let (st, _) = s.req(M::DELETE, &format!("/lobbies/{lid}/members/{b_id}"), Some(&a), None).await;
    assert_eq!(st, 204);
    assert!(!dcb::api::lobbies::shut_down_idle(&s.state).await.unwrap().contains(&lid_n));
    backdate(lid_n).await;
    assert!(dcb::api::lobbies::shut_down_idle(&s.state).await.unwrap().contains(&lid_n));
    let ev = ga.wait("LOBBY_DELETE").await;
    assert_eq!((ev["id"].clone(), ev["reason"].clone()), (json!(lid), json!("deleted")));
    let (st, _) = s.get(&format!("/lobbies/{lid}"), &a).await;
    assert_eq!(st, 404);

    // A lobby made empty starts idle; someone joining stops the clock.
    let (_, l2) = s.post("/lobbies", &a, json!({"idle_timeout_seconds": 5})).await;
    let l2_n: i64 = l2["id"].as_str().unwrap().parse().unwrap();
    let (st, _) = s.req(M::PUT, &format!("/lobbies/{l2_n}/members/{b_id}"), Some(&a), None).await;
    assert_eq!(st, 200);
    backdate(l2_n).await;
    assert!(!dcb::api::lobbies::shut_down_idle(&s.state).await.unwrap().contains(&l2_n));
    let (st, _) = s.req(M::DELETE, &format!("/lobbies/{l2_n}/members/@me"), Some(&b), None).await;
    assert_eq!(st, 204);
    let empty: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar("SELECT empty_since FROM lobbies WHERE id = $1").bind(l2_n).fetch_one(&s.state.db).await.unwrap();
    assert!(empty.is_some());
}

#[tokio::test]
async fn app_widget_profile_and_resolved_assets() {
    let Some(s) = server_with(|c| c.app_widgets.max_configs_per_application = 2).await else { return };
    use reqwest::Method as M;
    let (a, _) = s.user("awr_owner").await;
    let (b, b_id) = s.user("awr_other").await;
    let (_, app) = s.post("/applications", &a, json!({"name": "Asset Game"})).await;
    let app_id = app["id"].as_str().unwrap().to_string();
    let app_num: i64 = app_id.parse().unwrap();

    // A keyed application asset, referenced from a config by key (with a fallback by id).
    let asset_id = s.state.next_id();
    let other_id = s.state.next_id();
    for (id, key) in [(asset_id, "rank_gold"), (other_id, "unused")] {
        sqlx::query("INSERT INTO application_assets (id, application_id, kind, name, visibility, metadata) VALUES ($1, $2, 1, $3, 'public', $4)")
            .bind(id)
            .bind(app_num)
            .bind(key)
            .bind(json!({"content_type": "image/png", "width": 64, "height": 64, "is_animated": false}))
            .execute(&s.state.db)
            .await
            .unwrap();
    }
    let field = json!({"value_type": "application_asset", "presentation_type": "image", "value": "rank_gold",
                       "fallback": {"value_type": "application_asset", "presentation_type": "image", "value": asset_id.to_string()}});
    let surfaces = json!({"widget_top": {"layout": "widget_top_hero", "components": {"header": {"fields": {"image": field}}}}});
    let cfgs = format!("/applications/{app_id}/widget-configs");
    let (st, cfg) = s.post(&cfgs, &a, json!({"display_name": "Ranks", "surfaces": surfaces})).await;
    assert_eq!(st, 200, "{cfg}");
    let resolved = cfg["resolved_assets"].as_array().unwrap();
    assert_eq!(resolved.len(), 1, "{cfg}");
    assert_eq!((resolved[0]["asset_id"].clone(), resolved[0]["key"].clone(), resolved[0]["asset_type"].clone()), (json!(asset_id.to_string()), json!("rank_gold"), json!("image")));
    assert_eq!((resolved[0]["metadata"]["width"].clone(), resolved[0]["visibility"].clone()), (json!(64), json!("public")));
    let cid = cfg["config_id"].as_str().unwrap().to_string();
    let (_, v) = s.post(&format!("{cfgs}/{cid}/publish"), &a, json!({})).await;
    assert_eq!(v["resolved_assets"][0]["key"], "rank_gold");
    let (_, v) = s.get("/widget-configs/featured", &b).await;
    assert_eq!(v["configs"][app_id.as_str()][0]["resolved_assets"][0]["key"], "rank_gold", "{v}");
    // Without asset fields there is nothing to resolve.
    let plain = json!({"widget_top": {"layout": "widget_top_hero", "components": {"header": {"fields": {"title": {"value_type": "custom_string", "presentation_type": "text", "value": "Hi"}}}}}});
    let (_, v) = s.req(M::PATCH, &format!("{cfgs}/{cid}"), Some(&a), Some(json!({"surfaces": plain}))).await;
    assert_eq!(v["resolved_assets"], json!([]));
    // The configured limit applies.
    let (st, _) = s.post(&cfgs, &a, json!({"display_name": "Two"})).await;
    assert_eq!(st, 200);
    let (st, v) = s.post(&cfgs, &a, json!({"display_name": "Three"})).await;
    assert_eq!((st, v["code"].clone()), (StatusCode::BAD_REQUEST, json!(30001)));

    // Profile widgets show on the user's profile.
    let (_, p) = s.get(&format!("/users/{b_id}/profile"), &a).await;
    assert_eq!(p["widgets"], json!([]), "{p}");
    let w = json!({"widgets": [{"data": {"type": "favorite_games", "games": [{"game_id": app_id, "comment": "Best", "tags": ["expert"]}]}},
                               {"data": {"type": "application", "application_id": app_id}}]});
    let (st, saved) = s.req(M::PUT, "/users/@me/widgets", Some(&b), Some(w)).await;
    assert_eq!(st, 200, "{saved}");
    let (st, p) = s.get(&format!("/users/{b_id}/profile"), &a).await;
    assert_eq!(st, 200);
    assert_eq!(p["widgets"], saved);
    assert_eq!(p["widgets"][0]["data"]["games"][0], json!({"game_id": app_id, "comment": "Best", "tags": ["expert"]}));
    assert_eq!(p["widgets"][1]["data"], json!({"type": "application", "application_id": app_id}));
    assert!(p["widgets"][0]["id"].is_string() && p["widgets"][0]["updated_at"].is_string());
    let (_, p) = s.get("/users/@me/profile", &b).await;
    assert_eq!(p["widgets"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn app_widget_layouts_from_config() {
    use dcb::config::{WidgetLayoutComponent, WidgetLayoutDefinition, WidgetLayoutField};
    let Some(s) = server_with(|c| {
        c.app_widgets.max_game_comment_length = 5;
        c.app_widgets.layout_definitions = vec![WidgetLayoutDefinition {
            key: "widget_bottom_progress".into(),
            surface: "widget_bottom".into(),
            display_name: "Goal".into(),
            components: vec![WidgetLayoutComponent {
                key: "bar".into(),
                display_name: "Bar".into(),
                required: true,
                fields: vec![WidgetLayoutField { key: "done".into(), display_name: "Done".into(), required: true, allowed_presentation_types: vec!["number".into()] }],
            }],
        }];
    })
    .await
    else {
        return;
    };
    use reqwest::Method as M;
    let (a, _) = s.user("awl_owner").await;
    let (_, v) = s.get("/widget-configs/layout-definitions", &a).await;
    assert_eq!(v, json!({"widget_bottom_progress": {"surface": "widget_bottom", "key": "widget_bottom_progress", "display_name": "Goal",
        "components": {"bar": {"display_name": "Bar", "required": true, "fields": {"done": {"display_name": "Done", "required": true, "allowed_presentation_types": ["number"]}}}}}}));
    let (_, app) = s.post("/applications", &a, json!({"name": "Layout Game"})).await;
    let cfgs = format!("/applications/{}/widget-configs", app["id"].as_str().unwrap());
    let field = json!({"value_type": "data", "presentation_type": "number", "value": "total_wins"});
    let (st, _) = s.post(&cfgs, &a, json!({"display_name": "X", "surfaces": {"widget_top": {"layout": "widget_top_hero", "components": {}}}})).await;
    assert_eq!(st, 400, "widget_top_hero isn't configured");
    let (st, v) = s.post(&cfgs, &a, json!({"display_name": "X", "surfaces": {"widget_bottom": {"layout": "widget_bottom_progress", "components": {"bar": {"fields": {"done": field}}}}}})).await;
    assert_eq!(st, 200, "{v}");
    let long = json!({"widgets": [{"data": {"type": "favorite_games", "games": [{"game_id": "1", "comment": "too long"}]}}]});
    let (st, _) = s.req(M::PUT, "/users/@me/widgets", Some(&a), Some(long)).await;
    assert_eq!(st, 400);
}

#[tokio::test]
async fn discovery_categories_and_terms_from_config() {
    use dcb::config::DiscoveryCategory;
    use reqwest::Method as M;
    let Some(s) = server_with(|c| {
        let cat = |id: i64, name: &str, is_primary: bool, fr: Option<&str>| DiscoveryCategory {
            id,
            name: name.into(),
            is_primary,
            name_localizations: fr.map(|f| [("fr".to_string(), f.to_string())].into_iter().collect()).unwrap_or_default(),
        };
        c.discovery.categories = vec![cat(7, "Everything", true, None), cat(100, "Gaming", true, Some("Jeux")), cat(101, "Zines", false, None)];
        c.discovery.default_primary_category_id = 7;
        c.discovery.banned_terms = vec!["Gizmo".into()];
    })
    .await
    else {
        return;
    };
    let (a, _) = s.user("dcfg").await;
    let (gid, _) = s.guild(&a).await;
    let (st, cats) = s.req(M::GET, "/discovery/categories", None, None).await;
    assert_eq!(st, 200);
    assert_eq!(cats, json!([{"id": 7, "name": "Everything", "is_primary": true}, {"id": 100, "name": "Gaming", "is_primary": true}, {"id": 101, "name": "Zines", "is_primary": false}]));
    let (_, cats) = s.req(M::GET, "/discovery/categories?primary_only=true&locale=fr", None, None).await;
    assert_eq!(cats, json!([{"id": 7, "name": "Everything", "is_primary": true}, {"id": 100, "name": "Jeux", "is_primary": true}]));

    let (_, m) = s.get(&format!("/guilds/{gid}/discovery-metadata"), &a).await;
    assert_eq!(m["primary_category_id"], 7, "{m}");
    let (st, _) = s.req(M::PATCH, &format!("/guilds/{gid}/discovery-metadata"), Some(&a), Some(json!({"primary_category_id": 1}))).await;
    assert_eq!(st, 400, "1 isn't configured");
    let (st, _) = s.req(M::PATCH, &format!("/guilds/{gid}/discovery-metadata"), Some(&a), Some(json!({"primary_category_id": 101}))).await;
    assert_eq!(st, 400, "101 isn't primary");
    let (st, m) = s.req(M::PATCH, &format!("/guilds/{gid}/discovery-metadata"), Some(&a), Some(json!({"primary_category_id": 100}))).await;
    assert_eq!((st, m["primary_category_id"].clone()), (StatusCode::OK, json!(100)));
    let (st, _) = s.req(M::PUT, &format!("/guilds/{gid}/discovery-categories/22"), Some(&a), None).await;
    assert_eq!(st, 404);
    let (st, _) = s.req(M::PUT, &format!("/guilds/{gid}/discovery-categories/101"), Some(&a), None).await;
    assert_eq!(st, 204);

    // Banned terms come from the config; the built-in ones are gone.
    let (_, v) = s.get("/discovery/valid-term?term=nsfw", &a).await;
    assert_eq!(v["valid"], true);
    let (_, v) = s.get("/discovery/valid-term?term=my%20gizmos", &a).await;
    assert_eq!(v["valid"], false);
    let (st, v) = s.req(M::PATCH, &format!("/guilds/{gid}/discovery-metadata"), Some(&a), Some(json!({"keywords": ["GIZMO"]}))).await;
    assert_eq!(st, 400, "{v}");
    let (st, _) = s.req(M::PATCH, &format!("/guilds/{gid}"), Some(&a), Some(json!({"name": "Gizmo Hub"}))).await;
    assert_eq!(st, 200);
    let (_, req) = s.get(&format!("/guilds/{gid}/discovery-requirements"), &a).await;
    assert_eq!(req["nsfw_properties"]["name_banned_keywords"], json!(["gizmo"]), "{req}");
}

#[tokio::test]
async fn lobby_voice_calls() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (dev, _) = s.user("lbv_owner").await;
    let (a, _) = s.app_bot(&dev, "Lobby Owner").await;
    let (b, b_id) = s.user("lbv_bob").await;
    let (c, c_id) = s.user("lbv_carol").await;
    let (d, _) = s.user("lbv_dave").await;
    let (_, l) = s.post("/lobbies", &a, json!({"members": [{"id": b_id}, {"id": c_id}]})).await;
    let lid = l["id"].as_str().unwrap().to_string();
    let mut gb = Gw::connect(&s, "v=9").await;
    let sb = gb.identify(&b, 0).await["session_id"].as_str().unwrap().to_string();
    let mut gc = Gw::connect(&s, "v=9").await;
    gc.identify(&c, 0).await;

    // Opcode 17 joins the lobby's call: a voice state, a connect, a voice server.
    gb.send(json!({"op": 17, "d": [{"lobby_id": lid, "self_mute": true, "self_deaf": false}]})).await;
    let st = gb.wait("LOBBY_VOICE_STATE_UPDATE").await;
    assert_eq!((st["lobby_id"].clone(), st["channel_id"].clone(), st["user_id"].clone()), (json!(lid), json!(lid), json!(b_id)));
    assert_eq!((st["session_id"].clone(), st["self_mute"].clone()), (json!(sb), json!(true)));
    let conn = gb.wait("LOBBY_MEMBER_CONNECT").await;
    assert_eq!((conn["member"]["id"].clone(), conn["member"]["connected"].clone(), conn["lobby_id"].clone()), (json!(b_id), json!(true), json!(lid)));
    let server = gb.wait("LOBBY_VOICE_SERVER_UPDATE").await;
    assert_eq!(server["lobby_id"], json!(lid));
    assert_eq!(gc.wait("LOBBY_VOICE_STATE_UPDATE").await["user_id"], json!(b_id));
    assert_eq!(gc.wait("LOBBY_MEMBER_CONNECT").await["member"]["id"], json!(b_id));

    // The gateway lobby object shows who is in the call.
    let mut gc2 = Gw::connect(&s, "v=9").await;
    let ready = gc2.identify(&c, 1 << 16).await;
    let got = &ready["lobbies"][0];
    assert_eq!(got["voice_states"][0]["user_id"], json!(b_id), "{got}");
    let mine = got["members"].as_array().unwrap().iter().find(|m| m["id"] == json!(b_id)).unwrap();
    assert_eq!(mine["connected"], true);

    // The voice server takes the token with the lobby as the server id.
    let mut vb = Vc::connect(&s, &server, &lid, &b_id, &sb, dcb::voice::Mode::Aes256Gcm).await;

    // Muting changes the state without a new voice server; a ping hands it out again.
    gb.send(json!({"op": 17, "d": [{"lobby_id": lid, "self_mute": false, "self_deaf": true}]})).await;
    assert_eq!(gb.wait("LOBBY_VOICE_STATE_UPDATE").await["self_deaf"], true);
    assert!(gb.none_within(300, "LOBBY_VOICE_SERVER_UPDATE").await);
    gb.send(json!({"op": 42, "d": {"lobby_id": lid}})).await;
    assert_eq!(gb.wait("LOBBY_VOICE_SERVER_UPDATE").await["lobby_id"], json!(lid));

    // Not a member: nothing happens.
    let mut gd = Gw::connect(&s, "v=9").await;
    gd.identify(&d, 0).await;
    gd.send(json!({"op": 17, "d": [{"lobby_id": lid, "self_mute": false, "self_deaf": false}]})).await;
    assert!(gd.none_within(300, "LOBBY_VOICE_SERVER_UPDATE").await);

    // Leaving (not listing the lobby) ends the call and the voice connection.
    gb.send(json!({"op": 17, "d": []})).await;
    let left = gc.wait("LOBBY_VOICE_STATE_UPDATE").await;
    let left = if left["channel_id"].is_null() { left } else { gc.wait("LOBBY_VOICE_STATE_UPDATE").await };
    assert_eq!((left["user_id"].clone(), left["channel_id"].clone()), (json!(b_id), Value::Null));
    let dc = gc.wait("LOBBY_MEMBER_DISCONNECT").await;
    assert_eq!((dc["member"]["id"].clone(), dc["member"]["connected"].clone()), (json!(b_id), json!(false)));
    loop {
        match tokio::time::timeout(Duration::from_secs(5), vb.ws.next()).await.expect("voice not closed") {
            Some(Ok(Message::Close(Some(f)))) => {
                assert_eq!(u16::from(f.code), 4014);
                break;
            }
            Some(Ok(_)) => continue,
            other => panic!("expected close, got {other:?}"),
        }
    }
    // Its token no longer gets in.
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{}/?v=8", s.voice)).await.unwrap();
    Vc::recv(&mut ws, 8).await;
    ws.send(Message::Text(json!({"op": 0, "d": {"server_id": lid, "user_id": b_id, "session_id": sb, "token": server["token"]}}).to_string().into())).await.unwrap();
    loop {
        match tokio::time::timeout(Duration::from_secs(5), ws.next()).await.unwrap() {
            Some(Ok(Message::Close(Some(f)))) => {
                assert_eq!(u16::from(f.code), 4004);
                break;
            }
            Some(Ok(_)) => continue,
            other => panic!("expected close, got {other:?}"),
        }
    }

    // Removed from the lobby while in its call: out of the call too.
    gb.send(json!({"op": 17, "d": [{"lobby_id": lid, "self_mute": false, "self_deaf": false}]})).await;
    gb.wait("LOBBY_VOICE_SERVER_UPDATE").await;
    let (st, _) = s.req(M::DELETE, &format!("/lobbies/{lid}/members/{b_id}"), Some(&a), None).await;
    assert_eq!(st, 204);
    let left = gb.wait("LOBBY_VOICE_STATE_UPDATE").await;
    assert_eq!(left["channel_id"], Value::Null);
    gb.wait("LOBBY_DELETE").await;
}

/// Starts a listener that records the texts the server sends through the webhook provider.
async fn sms_catcher() -> (String, std::sync::Arc<std::sync::Mutex<Vec<Value>>>) {
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
    let keep = seen.clone();
    let app = axum::Router::new().route(
        "/sms",
        axum::routing::post(move |axum::Json(v): axum::Json<Value>| {
            let keep = keep.clone();
            async move {
                keep.lock().unwrap().push(v);
                "ok"
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/sms", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, seen)
}

/// Waits for one more text to `to` than it had when `before` was counted (texts for a
/// password reset go out in the background), then returns its code.
async fn next_code(seen: &std::sync::Arc<std::sync::Mutex<Vec<Value>>>, to: &str, before: usize) -> String {
    for _ in 0..100 {
        if texts_to(seen, to) > before {
            return last_code(seen, to);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("no new text to {to}");
}

fn texts_to(seen: &std::sync::Arc<std::sync::Mutex<Vec<Value>>>, to: &str) -> usize {
    seen.lock().unwrap().iter().filter(|t| t["to"] == to).count()
}

fn last_code(seen: &std::sync::Arc<std::sync::Mutex<Vec<Value>>>, to: &str) -> String {
    let texts = seen.lock().unwrap();
    let body = texts.iter().rev().find(|t| t["to"] == to).expect("a text to that number")["body"].as_str().unwrap().to_string();
    body.split_whitespace().find(|w| w.trim_end_matches('.').len() == 6 && w.trim_end_matches('.').chars().all(|c| c.is_ascii_digit())).unwrap().trim_end_matches('.').to_string()
}

#[tokio::test]
async fn phone_numbers_and_sms_two_factor() {
    use reqwest::Method as M;
    let (hook, seen) = sms_catcher().await;
    let Some(s) = server_with(move |c| {
        c.sms.provider = "webhook".into();
        c.sms.webhook_url = hook;
    })
    .await
    else {
        return;
    };
    let pw = "correct horse battery";
    let (a, _) = s.user("phone_a").await;
    let (b, _) = s.user("phone_b").await;
    let phone = format!("+1555{:07}", rand::random::<u32>() % 10_000_000);

    // Add a number: code by text, code for a token, token and password for the number.
    let (st, v) = s.post("/users/@me/phone", &a, json!({"phone": "12345"})).await;
    assert_eq!(st, 400, "{v}");
    let (st, v) = s.post("/users/@me/phone", &a, json!({"phone": phone, "change_phone_reason": "user_settings_update"})).await;
    assert_eq!(st, 204, "{v}");
    let code = last_code(&seen, &phone);
    let verify = |body: Value| s.req(M::POST, "/phone-verifications/verify", None, Some(body));
    let (st, _) = verify(json!({"phone": phone, "code": "000000"})).await;
    assert_eq!(st, 400);
    let (st, v) = verify(json!({"phone": phone, "code": code})).await;
    assert_eq!(st, 200, "{v}");
    let token = v["token"].as_str().unwrap().to_string();
    let (st, _) = s.post("/users/@me/phone", &a, json!({"phone_token": token, "password": "wrong"})).await;
    assert_eq!(st, 400);
    let (_, v) = verify(json!({"phone": phone, "code": code})).await;
    assert!(v["token"].is_null(), "a code works once");
    let (st, v) = s.post("/users/@me/phone", &a, json!({"phone_token": token, "password": pw})).await;
    assert_eq!(st, 204, "{v}");
    let (_, me) = s.get("/users/@me", &a).await;
    assert_eq!(me["phone"], json!(phone));

    // The same number on another account moves it there.
    s.post("/users/@me/phone", &b, json!({"phone": phone})).await;
    let (_, v) = verify(json!({"phone": phone, "code": last_code(&seen, &phone)})).await;
    let (st, _) = s.post("/users/@me/phone", &b, json!({"phone_token": v["token"], "password": pw})).await;
    assert_eq!(st, 204);
    let (_, me) = s.get("/users/@me", &a).await;
    assert!(me["phone"].is_null(), "{me}");

    // SMS two-factor needs TOTP first.
    let (st, v) = s.post("/users/@me/mfa/sms/enable", &b, json!({"password": pw})).await;
    assert_eq!(v["code"], 60002, "{st} {v}");
    let secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let (st, v) = s.post("/users/@me/mfa/totp/enable", &b, json!({"password": pw, "secret": secret, "code": totp_now(secret, 0)})).await;
    assert_eq!(st, 200, "{v}");
    let b = v["token"].as_str().unwrap().to_string();
    let backup = v["backup_codes"][0]["code"].as_str().unwrap().to_string();
    let (st, v) = s.post("/users/@me/mfa/sms/enable", &b, json!({"password": pw})).await;
    assert_eq!(st, 204, "{v}");
    let (_, me) = s.get("/users/@me", &b).await;
    assert_eq!(me["authenticator_types"], json!([2, 3]));
    let email = me["email"].as_str().unwrap().to_string();
    let (_, l) = s.req(M::POST, "/auth/login", None, Some(json!({"login": email, "password": pw}))).await;
    assert_eq!(l["sms"], true, "{l}");
    let (st, v) = s.req(M::POST, "/auth/mfa/sms/send", None, Some(json!({"ticket": l["ticket"]}))).await;
    assert_eq!(st, 200, "{v}");
    assert!(v["phone"].as_str().unwrap().ends_with(&phone[phone.len() - 4..]));
    let (st, v) = s.req(M::POST, "/auth/mfa/sms", None, Some(json!({"ticket": l["ticket"], "code": last_code(&seen, &phone)}))).await;
    assert_eq!(st, 200, "{v}");
    assert!(v["token"].is_string());

    // Swapping in another number needs a two-factor check too (or it could take over
    // SMS two-factor), and SMS two-factor starts off for the new number.
    let phone2 = format!("+1555{:07}", rand::random::<u32>() % 10_000_000);
    s.post("/users/@me/phone", &b, json!({"phone": phone2})).await;
    let (_, v) = verify(json!({"phone": phone2, "code": last_code(&seen, &phone2)})).await;
    let token2 = v["token"].as_str().unwrap().to_string();
    let (st, v) = s.post("/users/@me/phone", &b, json!({"phone_token": token2, "password": pw})).await;
    assert_eq!((st.as_u16(), v["code"].clone()), (401, json!(60003)), "{v}");
    let (st, f) = s.post("/mfa/finish", &b, json!({"ticket": v["mfa"]["ticket"], "mfa_type": "backup", "data": backup})).await;
    assert_eq!(st, 200, "{f}");
    let r = s.http.post(format!("{}/api/v9/users/@me/phone", s.api)).header("authorization", &b).header("x-discord-mfa-authorization", f["token"].as_str().unwrap()).json(&json!({"phone_token": token2, "password": pw})).send().await.unwrap();
    assert_eq!(r.status(), 204);
    let (_, me) = s.get("/users/@me", &b).await;
    assert_eq!((me["phone"].clone(), me["authenticator_types"].clone()), (json!(phone2), json!([2])));

    // Removing the number needs a two-factor check and turns SMS two-factor off.
    let (st, v) = s.req(M::DELETE, "/users/@me/phone", Some(&b), Some(json!({"password": pw}))).await;
    assert_eq!(st, 401, "{v}");
    let (st, f) = s.post("/mfa/finish", &b, json!({"ticket": v["mfa"]["ticket"], "mfa_type": "totp", "data": totp_now(secret, 1)})).await;
    assert_eq!(st, 200, "{f}");
    let r = s.http.delete(format!("{}/api/v9/users/@me/phone", s.api)).header("authorization", &b).header("x-discord-mfa-authorization", f["token"].as_str().unwrap()).json(&json!({"password": pw})).send().await.unwrap();
    assert_eq!(r.status(), 204);
    let (_, me) = s.get("/users/@me", &b).await;
    assert_eq!((me["phone"].clone(), me["authenticator_types"].clone()), (Value::Null, json!([2])));

    // Guesses sent all at once still share one code's five tries.
    let (c, _) = s.user("phone_c").await;
    let phone3 = format!("+1555{:07}", rand::random::<u32>() % 10_000_000);
    s.post("/users/@me/phone", &c, json!({"phone": phone3})).await;
    let code3 = last_code(&seen, &phone3);
    let wrong = if code3 == "000000" { "111111" } else { "000000" };
    let guesses = (0..12).map(|_| verify(json!({"phone": phone3, "code": wrong})));
    futures::future::join_all(guesses).await;
    let (_, v) = verify(json!({"phone": phone3, "code": code3})).await;
    assert!(v["token"].is_null(), "the right code after the tries ran out: {v}");
}

/// The newest logged mail to `to`, and the secret after `marker` in it.
fn mailed(s: &Server, to: &str, marker: &str) -> String {
    let mail = s.state.mail.logged().into_iter().rev().find(|m| m.to == to && m.body.contains(marker)).unwrap_or_else(|| panic!("no mail to {to} with {marker}"));
    let rest = &mail.body[mail.body.find(marker).unwrap() + marker.len()..];
    rest.split(|c: char| c.is_whitespace()).next().unwrap().to_string()
}

#[tokio::test]
async fn mail_verify_reset_one_time_login_and_email_change() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, aid) = s.user("mailer").await;
    let (_, me) = s.get("/users/@me", &a).await;
    let email = me["email"].as_str().unwrap().to_string();
    assert_eq!(me["verified"], false);
    assert!(!s.state.mail.delivers());

    // Registration mailed a verification link; resending inside a minute is refused.
    let vtok = mailed(&s, &email, "/verify#token=");
    let (st, _) = s.req(M::POST, "/auth/verify/resend", Some(&a), None).await;
    assert_eq!(st, 429);
    let (st, v) = s.req(M::POST, "/auth/verify", None, Some(json!({"token": "nope"}))).await;
    assert_eq!(st, 400, "{v}");
    let mut gw = Gw::connect(&s, "v=9&encoding=json").await;
    gw.identify(&a, MODERN_CAPS).await;
    let (st, v) = s.req(M::POST, "/auth/verify", None, Some(json!({"token": vtok}))).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["user_id"], aid.as_str());
    assert!(v["token"].is_string());
    assert_eq!(gw.wait("USER_UPDATE").await["verified"], true);
    let (st, _) = s.req(M::POST, "/auth/verify", None, Some(json!({"token": vtok}))).await;
    assert_eq!(st, 400, "a link works once");
    let (st, _) = s.req(M::POST, "/auth/verify/resend", Some(&a), None).await;
    assert_eq!(st, 400, "nothing left to verify");

    // Forgot password: same answer for unknown addresses, a phone number answers 70007 (codes go by text).
    let (st, v) = s.req(M::POST, "/auth/forgot", None, Some(json!({"login": "nobody-here@example.com"}))).await;
    assert_eq!((st.as_u16(), v["method"].as_str()), (200, Some("one_time_login")), "{v}");
    let (st, _) = s.req(M::POST, "/auth/forgot", None, Some(json!({"login": "+15555550100"}))).await;
    assert_eq!(st, 400);
    let (st, v) = s.req(M::POST, "/auth/forgot", None, Some(json!({"login": email.to_uppercase()}))).await;
    assert_eq!((st.as_u16(), v["method"].as_str()), (200, Some("one_time_login")), "{v}");
    let rtok = mailed(&s, &email, "/reset#token=");
    let otl = mailed(&s, &email, "login_ticket=");
    let (st, v) = s.req(M::POST, "/auth/reset", None, Some(json!({"token": rtok, "password": "short"}))).await;
    assert_eq!(st, 400, "{v}");
    // Tokens carry whole seconds, so step past the second the old token was made in.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let (st, v) = s.req(M::POST, "/auth/reset", None, Some(json!({"token": rtok, "password": "a brand new password"}))).await;
    assert_eq!(st, 200, "{v}");
    let a2 = v["token"].as_str().unwrap().to_string();
    let (st, _) = s.get("/users/@me", &a).await;
    assert_eq!(st, 401, "a reset signs out older tokens");
    let (st, _) = s.get("/users/@me", &a2).await;
    assert_eq!(st, 200);
    let (st, _) = s.req(M::POST, "/auth/one-time-login", None, Some(json!({"ticket": otl}))).await;
    assert_eq!(st, 400, "a reset uses up the one-time login link too");
    let (st, v) = s.req(M::POST, "/auth/login", None, Some(json!({"login": email, "password": "a brand new password"}))).await;
    assert_eq!(st, 200, "{v}");

    // One-time login on its own.
    sqlx::query("UPDATE email_tokens SET created_at = now() - interval '2 minutes' WHERE user_id = $1").bind(aid.parse::<i64>().unwrap()).execute(&s.state.db).await.unwrap();
    s.req(M::POST, "/auth/forgot", None, Some(json!({"login": email}))).await;
    let otl = mailed(&s, &email, "login_ticket=");
    let (st, v) = s.req(M::POST, "/auth/one-time-login", None, Some(json!({"ticket": otl}))).await;
    assert_eq!(st, 200, "{v}");
    let a3 = v["token"].as_str().unwrap().to_string();
    let (st, _) = s.req(M::POST, "/auth/one-time-login", None, Some(json!({"ticket": otl}))).await;
    assert_eq!(st, 400);

    // A reset link pending when the address changes stops working.
    sqlx::query("UPDATE email_tokens SET created_at = now() - interval '2 minutes' WHERE user_id = $1").bind(aid.parse::<i64>().unwrap()).execute(&s.state.db).await.unwrap();
    s.req(M::POST, "/auth/forgot", None, Some(json!({"login": email}))).await;
    let stale_reset = mailed(&s, &email, "/reset#token=");

    // Changing a verified address needs the code mailed to it.
    let new_email = format!("moved-{aid}@example.com");
    let (st, v) = s.req(M::PATCH, "/users/@me", Some(&a3), Some(json!({"email": new_email, "password": "a brand new password"}))).await;
    assert_eq!(st, 400, "{v}");
    assert!(v["errors"]["email_token"].is_object(), "{v}");
    let (st, _) = s.req(M::PUT, "/users/@me/email", Some(&a3), None).await;
    assert_eq!(st, 204);
    let code = mailed(&s, &email, "is:\n\n");
    let (st, _) = s.req(M::POST, "/users/@me/email/verify-code", Some(&a3), Some(json!({"code": "000000x"}))).await;
    assert_eq!(st, 400);
    let (st, v) = s.req(M::POST, "/users/@me/email/verify-code", Some(&a3), Some(json!({"code": code}))).await;
    assert_eq!(st, 200, "{v}");
    let etok = v["token"].as_str().unwrap().to_string();
    let (st, v) = s.req(M::PATCH, "/users/@me", Some(&a3), Some(json!({"email": new_email, "email_token": etok, "password": "a brand new password"}))).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!((v["email"].as_str(), v["verified"].as_bool()), (Some(new_email.as_str()), Some(false)));
    let (st, _) = s.req(M::POST, "/auth/reset", None, Some(json!({"token": stale_reset, "password": "taken over account"}))).await;
    assert_eq!(st, 400, "a reset link mailed to the old address dies with it");
    let vtok = mailed(&s, &new_email, "/verify#token=");
    let (st, _) = s.req(M::POST, "/auth/verify", None, Some(json!({"token": vtok}))).await;
    assert_eq!(st, 200);
}

#[tokio::test]
async fn mail_reset_asks_for_two_factor() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, aid) = s.user("mailmfa").await;
    let (_, me) = s.get("/users/@me", &a).await;
    let email = me["email"].as_str().unwrap().to_string();
    let pw = "correct horse battery";
    let secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let (st, v) = s.post("/users/@me/mfa/totp/enable", &a, json!({"password": pw, "secret": secret, "code": totp_now(secret, 0)})).await;
    assert_eq!(st, 200, "{v}");
    let backup = v["backup_codes"][0]["code"].as_str().unwrap().to_string();

    let (st, v) = s.req(M::POST, "/auth/forgot", None, Some(json!({"login": email}))).await;
    assert_eq!(st, 200, "{v}");
    let reset_mail = s.state.mail.logged().into_iter().rev().find(|m| m.to == email && m.body.contains("/reset#token=")).unwrap();
    assert!(!reset_mail.body.contains("login_ticket="), "no one-time login for two-factor accounts");
    let rtok = mailed(&s, &email, "/reset#token=");
    let (st, v) = s.req(M::POST, "/auth/reset", None, Some(json!({"token": rtok, "password": "another new password"}))).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!((v["mfa"].as_bool(), v["user_id"].as_str()), (Some(true), Some(aid.as_str())), "{v}");
    let ticket = v["ticket"].as_str().unwrap().to_string();
    let (st, v) = s.req(M::POST, "/auth/reset", None, Some(json!({"token": rtok, "password": "another new password", "ticket": ticket, "method": "backup", "code": "nope-nope"}))).await;
    assert_eq!(st, 400, "{v}");
    let (st, v) = s.req(M::POST, "/auth/reset", None, Some(json!({"token": rtok, "password": "another new password", "ticket": ticket, "method": "backup", "code": backup}))).await;
    assert_eq!(st, 200, "{v}");
    assert!(v["token"].is_string(), "{v}");
    let (st, _) = s.req(M::POST, "/auth/reset", None, Some(json!({"token": rtok, "password": "another new password", "ticket": ticket, "method": "backup", "code": backup}))).await;
    assert_eq!(st, 400);
}

/// A bare SMTP server on localhost that keeps each message's DATA section.
async fn smtp_catcher() -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("smtp://{}", listener.local_addr().unwrap());
    let keep = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else { return };
            let keep = keep.clone();
            tokio::spawn(async move {
                let (r, mut w) = sock.into_split();
                let mut lines = BufReader::new(r).lines();
                w.write_all(b"220 catcher ESMTP\r\n").await.ok();
                while let Ok(Some(line)) = lines.next_line().await {
                    let cmd = line.to_ascii_uppercase();
                    if cmd.starts_with("EHLO") || cmd.starts_with("HELO") {
                        w.write_all(b"250-catcher\r\n250 OK\r\n").await.ok();
                    } else if cmd.starts_with("DATA") {
                        w.write_all(b"354 go on\r\n").await.ok();
                        let mut data = String::new();
                        while let Ok(Some(l)) = lines.next_line().await {
                            if l == "." {
                                break;
                            }
                            data.push_str(&l);
                            data.push('\n');
                        }
                        // Undo quoted-printable: soft line breaks and escaped `=`.
                        keep.lock().unwrap().push(data.replace("=\n", "").replace("=3D", "="));
                        w.write_all(b"250 queued\r\n").await.ok();
                    } else if cmd.starts_with("QUIT") {
                        w.write_all(b"221 bye\r\n").await.ok();
                        return;
                    } else {
                        w.write_all(b"250 OK\r\n").await.ok();
                    }
                }
            });
        }
    });
    (url, seen)
}

#[tokio::test]
async fn mail_over_smtp_and_backup_codes_key() {
    use reqwest::Method as M;
    let (smtp, seen) = smtp_catcher().await;
    let Some(s) = server_with(move |c| {
        c.mail.smtp_url = smtp;
        c.mail.from = "dcb test <noreply@example.com>".into();
    })
    .await else { return };
    assert!(s.state.mail.delivers());
    let (a, _) = s.user("smtpuser").await;
    let (_, me) = s.get("/users/@me", &a).await;
    let email = me["email"].as_str().unwrap().to_string();
    let wait_for = |marker: &'static str| {
        let seen = seen.clone();
        async move {
            for _ in 0..50 {
                if let Some(m) = seen.lock().unwrap().iter().rev().find(|m| m.contains(marker)).cloned() {
                    return m;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            panic!("no mail with {marker}");
        }
    };
    let after = |mail: &str, marker: &str| mail[mail.find(marker).unwrap() + marker.len()..].split(|c: char| c.is_whitespace()).next().unwrap().to_string();

    // Registration's verification link arrives over SMTP, not in the log.
    let mail = wait_for("/verify#token=").await;
    assert!(mail.contains(&format!("To: {email}")), "{mail}");
    assert!(mail.contains("From: \"dcb test\" <noreply@example.com>") || mail.contains("From: dcb test <noreply@example.com>"), "{mail}");
    assert!(s.state.mail.logged().is_empty());
    let tok = after(&mail, "/verify#token=");
    let (st, v) = s.req(M::POST, "/auth/verify", None, Some(json!({"token": tok}))).await;
    assert_eq!(st, 200, "{tok} {mail} {v}");

    // With real mail and a verified address, viewing backup codes needs the mailed key.
    let pw = "correct horse battery";
    let secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let (st, v) = s.post("/users/@me/mfa/totp/enable", &a, json!({"password": pw, "secret": secret, "code": totp_now(secret, 0)})).await;
    assert_eq!(st, 200, "{v}");
    let a = v["token"].as_str().unwrap().to_string();
    let (st, v) = s.post("/auth/verify/view-backup-codes-challenge", &a, json!({"password": pw})).await;
    assert_eq!(st, 200, "{v}");
    let mail = wait_for("view your two-factor backup codes").await;
    let key = after(&mail, "is:\n\n");
    let (st, _) = s.post("/users/@me/mfa/codes-verification", &a, json!({"nonce": v["nonce"], "key": "deadbeef"})).await;
    assert_eq!(st, 400);
    let (st, r) = s.post("/users/@me/mfa/codes-verification", &a, json!({"nonce": v["nonce"], "key": key})).await;
    assert_eq!(st, 400, "a wrong key used the nonce up: {r}");
    let (_, v) = s.post("/auth/verify/view-backup-codes-challenge", &a, json!({"password": pw})).await;
    for _ in 0..50 {
        if seen.lock().unwrap().iter().filter(|m| m.contains("view your two-factor backup codes")).count() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let mail = seen.lock().unwrap().iter().rev().find(|m| m.contains("view your two-factor backup codes")).cloned().unwrap();
    let key = after(&mail, "is:\n\n");
    let (st, r) = s.post("/users/@me/mfa/codes-verification", &a, json!({"nonce": v["regenerate_nonce"], "regenerate": true, "key": key})).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["backup_codes"].as_array().unwrap().len(), 10);
}

#[tokio::test]
async fn phone_password_reset_and_phone_sign_up() {
    use reqwest::Method as M;
    let (hook, seen) = sms_catcher().await;
    let Some(s) = server_with(move |c| {
        c.sms.provider = "webhook".into();
        c.sms.webhook_url = hook;
    })
    .await
    else {
        return;
    };
    let pw = "correct horse battery";
    let call = |path: &'static str, body: Value| s.req(M::POST, path, None, Some(body));

    // Sign up with a number instead of an email.
    let phone = format!("+1555{:07}", rand::random::<u32>() % 10_000_000);
    let (st, v) = call("/auth/register/phone", json!({"phone": phone})).await;
    assert_eq!(st, 204, "{v}");
    let (_, v) = call("/phone-verifications/verify", json!({"phone": phone, "code": last_code(&seen, &phone)})).await;
    let ptoken = v["token"].as_str().unwrap().to_string();
    let username = unique("phone_signup");
    let (st, v) = call("/auth/register", json!({"username": username, "password": pw, "phone_token": ptoken, "date_of_birth": "1999-01-01", "consent": true})).await;
    assert_eq!(st, 200, "{v}");
    let a = v["token"].as_str().unwrap().to_string();
    let (_, me) = s.get("/users/@me", &a).await;
    assert_eq!(me["phone"], json!(phone));
    let (st, _) = call("/auth/register", json!({"username": unique("phone_again"), "password": pw, "phone_token": ptoken, "date_of_birth": "1999-01-01"})).await;
    assert_eq!(st, 400, "a phone token works once");

    // Forgot password by phone: 70007 whether or not the number is known, a text only if it is.
    let (st, v) = call("/auth/forgot", json!({"login": "+15550000000"})).await;
    assert_eq!((st.as_u16(), v["code"].clone()), (400, json!(70007)));
    let before = texts_to(&seen, &phone);
    let (_, v) = call("/auth/forgot", json!({"login": phone})).await;
    assert_eq!(v["code"], 70007);
    let (_, v) = call("/phone-verifications/verify", json!({"phone": phone, "code": next_code(&seen, &phone, before).await})).await;
    let rtoken = v["token"].as_str().unwrap().to_string();
    // Token cutoffs are whole seconds.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let (st, _) = call("/auth/reset", json!({"token": rtoken, "password": "short"})).await;
    assert_eq!(st, 400);
    let (st, v) = call("/auth/reset", json!({"token": rtoken, "password": "a brand new password"})).await;
    assert_eq!(st, 200, "{v}");
    let fresh = v["token"].as_str().unwrap().to_string();
    let (st, _) = s.req(M::GET, "/users/@me", Some(&a), None).await;
    assert_eq!(st, 401, "the reset ends other sessions");
    let (st, _) = s.req(M::GET, "/users/@me", Some(&fresh), None).await;
    assert_eq!(st, 200);
    let (st, _) = call("/auth/reset", json!({"token": rtoken, "password": "another new password"})).await;
    assert_eq!(st, 400, "a reset token works once");
    let (st, v) = call("/auth/login", json!({"login": username, "password": "a brand new password"})).await;
    assert_eq!(st, 200, "{v}");

    // With two-factor on, the reset asks for a code first, and a text isn't accepted as one.
    let secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let (st, v) = s.post("/users/@me/mfa/totp/enable", &fresh, json!({"password": "a brand new password", "secret": secret, "code": totp_now(secret, 0)})).await;
    assert_eq!(st, 200, "{v}");
    let before = texts_to(&seen, &phone);
    call("/auth/forgot", json!({"login": phone})).await;
    let (_, v) = call("/phone-verifications/verify", json!({"phone": phone, "code": next_code(&seen, &phone, before).await})).await;
    let ptok = v["token"].clone();
    let (st, c) = call("/auth/reset", json!({"token": ptok, "password": "third password here"})).await;
    assert_eq!((st.as_u16(), c["mfa"].clone(), c["sms"].clone()), (200, json!(true), json!(false)), "{c}");
    assert!(c["token"].is_null());
    let (st, _) = call("/auth/reset", json!({"token": ptok, "ticket": c["ticket"], "method": "sms", "code": "123456", "password": "third password here"})).await;
    assert_eq!(st, 400);
    let (st, v) = call("/auth/reset", json!({"token": ptok, "ticket": c["ticket"], "method": "totp", "code": totp_now(secret, 1), "password": "third password here"})).await;
    assert_eq!(st, 200, "{v}");
    assert!(v["token"].is_string());
    let (st, _) = call("/auth/login", json!({"login": username, "password": "third password here"})).await;
    assert_eq!(st, 200);

    // Email addresses still go to the mail side.
    let (st, v) = call("/auth/forgot", json!({"login": "someone@example.com"})).await;
    assert_eq!(st, 200, "{v}");
}

#[tokio::test]
async fn directory_routes_and_survey() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, _) = s.user("dir_a").await;
    let (b, _) = s.user("dir_b").await;
    let (_, g) = s.post("/guilds", &a, json!({"name": "dir"})).await;
    let gid = g["id"].as_str().unwrap().to_string();
    let (_, ch) = s.post(&format!("/guilds/{gid}/channels"), &a, json!({"name": "general"})).await;
    let cid = ch["id"].as_str().unwrap().to_string();

    // No channel here is a directory: members get 50024, outsiders no access.
    let (st, v) = s.get(&format!("/channels/{cid}/directory-entries/counts"), &a).await;
    assert_eq!((st.as_u16(), v["code"].clone()), (400, json!(50024)), "{v}");
    let (st, v) = s.req(M::POST, &format!("/channels/{cid}/directory-entry/{gid}"), Some(&a), Some(json!({}))).await;
    assert_eq!(v["code"], 50024, "{st} {v}");
    let (st, _) = s.get(&format!("/channels/{cid}/directory-entries"), &b).await;
    assert!(st == 403 || st == 404, "{st}");

    let (st, v) = s.get(&format!("/guilds/{gid}/directory-entries/broadcast?type=0&entity_id={gid}"), &a).await;
    assert_eq!((st.as_u16(), v), (200, json!({"can_broadcast": false, "has_broadcast": false})));
    let (st, _) = s.get(&format!("/guilds/{gid}/directory-entries/broadcast?type=0"), &b).await;
    assert!(st.is_client_error());

    let (st, _) = s.post("/dev-portal-csat-survey-response", &a, json!({"csat_response": 5})).await;
    assert_eq!(st, 204);
    let (st, _) = s.post("/dev-portal-csat-survey-response", &a, json!({"csat_response": 9})).await;
    assert_eq!(st, 400);
}

#[tokio::test]
async fn game_claims_without_a_game_catalog() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, _) = s.user("claim_a").await;
    let (b, _) = s.user("claim_b").await;
    let (_, app) = s.post("/applications", &a, json!({"name": "Claim App"})).await;
    let id = app["id"].as_str().unwrap().to_string();
    let (st, v) = s.get(&format!("/applications/{id}/game-claims"), &a).await;
    assert_eq!((st.as_u16(), v), (200, json!([])));
    let (st, v) = s.req(M::PUT, &format!("/applications/{id}/game-claims/123"), Some(&a), Some(json!({}))).await;
    assert_eq!((st.as_u16(), v["code"].clone()), (404, json!(10002)), "{v}");
    let (st, _) = s.get(&format!("/applications/{id}/game-claims"), &b).await;
    assert!(st.is_client_error(), "only people who manage the app see its claims");
    let (st, v) = s.req(M::GET, "/applications/non-games/detectable", None, None).await;
    assert_eq!((st.as_u16(), v), (200, json!([])));
}

#[tokio::test]
async fn partner_sdk_dm_summaries_and_moderation_metadata() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (dev, _) = s.user("psdk_dev").await;
    let (c, c_id) = s.user("psdk_c").await;
    let (d, d_id) = s.user("psdk_d").await;
    let (e, e_id) = s.user("psdk_e").await;
    let (_, app) = s.post("/applications", &dev, json!({"name": "Game"})).await;
    let app_id = app["id"].as_str().unwrap().to_string();
    s.req(M::PATCH, &format!("/applications/{app_id}"), Some(&dev), Some(json!({"integration_types_config": {"0": {}, "1": {}}}))).await;
    let (_, t) = s.post(&format!("/applications/{app_id}/bot/reset"), &dev, json!({})).await;
    let bot = format!("Bot {}", t["token"].as_str().unwrap());
    for who in [&c, &d] {
        let (st, r) = s.post(&format!("/oauth2/authorize?client_id={app_id}&scope=applications.commands&integration_type=1"), who, json!({"authorize": true, "integration_type": 1})).await;
        assert_eq!(st, 200, "{r}");
    }
    let dm_with = async |x: &str, x_id: &str, y: &str, y_id: &str| -> String {
        s.req(M::PUT, &format!("/users/@me/relationships/{y_id}"), Some(x), Some(json!({}))).await;
        s.req(M::PUT, &format!("/users/@me/relationships/{x_id}"), Some(y), Some(json!({}))).await;
        let (st, dm) = s.post("/users/@me/channels", x, json!({"recipient_id": y_id})).await;
        assert_eq!(st, 200, "{dm}");
        dm["id"].as_str().unwrap().to_string()
    };
    let dm = dm_with(&c, &c_id, &d, &d_id).await;
    let (_, m) = s.post(&format!("/channels/{dm}/messages"), &c, json!({"content": "gg"})).await;
    let mid = m["id"].as_str().unwrap().to_string();

    let (st, v) = s.get("/partner-sdk/users/@me/channels", &d).await;
    assert_eq!((st.as_u16(), v), (200, json!([{"user_id": c_id, "last_message_id": mid}])));

    let path = format!("/partner-sdk/dms/{c_id}/{d_id}/messages/{mid}/moderation-metadata");
    let (st, _) = s.req(M::PUT, &path, Some(&c), Some(json!({"metadata": {"flag": "ok"}}))).await;
    assert_eq!(st, 403, "user accounts can't set it");
    let (st, v) = s.req(M::PUT, &path, Some(&bot), Some(json!({"metadata": {"a": "1", "b": "2", "c": "3", "d": "4", "e": "5", "f": "6"}}))).await;
    assert_eq!(st, 400, "{v}");
    let (st, v) = s.req(M::PUT, &path, Some(&bot), Some(json!({"metadata": {"flag": "ok"}}))).await;
    assert_eq!(st, 204, "{v}");

    // Someone who never authorized the app is out of reach.
    let dm2 = dm_with(&c, &c_id, &e, &e_id).await;
    let (_, m2) = s.post(&format!("/channels/{dm2}/messages"), &c, json!({"content": "hi"})).await;
    let (st, _) = s.req(M::PUT, &format!("/partner-sdk/dms/{c_id}/{e_id}/messages/{}/moderation-metadata", m2["id"].as_str().unwrap()), Some(&bot), Some(json!({"metadata": {}}))).await;
    assert_eq!(st, 403);
}

#[tokio::test]
async fn computed_permission_routes_and_nick_alias() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, _) = s.user("cperm_a").await;
    let (b, bid) = s.user("cperm_b").await;
    let (c, _) = s.user("cperm_c").await;
    let (gid, cid) = s.guild(&a).await;
    s.join(&a, &cid, &b).await;
    let p = |v: &Value| v["permissions"].as_str().unwrap().parse::<u64>().unwrap();
    let (_, roles) = s.get(&format!("/guilds/{gid}/roles"), &a).await;
    let everyone: u64 = roles.as_array().unwrap().iter().find(|r| r["id"] == gid.as_str()).unwrap()["permissions"].as_str().unwrap().parse().unwrap();
    let (_, role) = s.post(&format!("/guilds/{gid}/roles"), &a, json!({"name": "mods", "permissions": "8192"})).await;
    let rid = role["id"].as_str().unwrap().to_string();

    let (st, v) = s.get(&format!("/guilds/{gid}/permissions/member/{bid}"), &a).await;
    assert_eq!((st.as_u16(), p(&v)), (200, everyone), "{v}");
    let (_, v) = s.get(&format!("/guilds/{gid}/permissions/role/{rid}"), &b).await;
    assert_eq!(p(&v), everyone | 8192);
    let (_, v) = s.get(&format!("/guilds/{gid}/permissions/role/{gid}"), &b).await;
    assert_eq!(p(&v), everyone);
    let (st, v) = s.get(&format!("/guilds/{gid}/permissions/role/1"), &a).await;
    assert_eq!((st.as_u16(), v["code"].clone()), (404, json!(10011)));
    let (st, _) = s.get(&format!("/guilds/{gid}/permissions/role/{rid}"), &c).await;
    assert!(st.is_client_error());

    // A member overwrite that takes away sending also takes away embeds, unless implicit=false.
    let (st, _) = s.req(M::PUT, &format!("/channels/{cid}/permissions/{bid}"), Some(&a), Some(json!({"type": 1, "deny": "2048"}))).await;
    assert_eq!(st, 204);
    let (_, v) = s.get(&format!("/channels/{cid}/permissions/member/{bid}"), &a).await;
    assert_eq!(p(&v) & (2048 | 16384), 0, "{v}");
    let (_, v) = s.get(&format!("/channels/{cid}/permissions/member/{bid}?implicit=false"), &a).await;
    assert_eq!(p(&v) & (2048 | 16384), everyone & 16384, "{v}");
    let (_, v) = s.get(&format!("/channels/{cid}/permissions/role/{rid}"), &b).await;
    assert_eq!(p(&v), everyone | 8192, "role results leave member overwrites out");
    let (st, _) = s.get(&format!("/channels/{cid}/permissions/member/{bid}"), &c).await;
    assert!(st.is_client_error());

    let (st, v) = s.req(M::PATCH, &format!("/guilds/{gid}/members/@me/nick"), Some(&b), Some(json!({"nick": "bee"}))).await;
    assert_eq!((st.as_u16(), v), (200, json!({"nick": "bee"})));
    let (_, m) = s.get(&format!("/guilds/{gid}/members/{bid}"), &a).await;
    assert_eq!(m["nick"], "bee");
}

#[tokio::test]
async fn application_identity_lookups_and_delete() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, _) = s.user("aid_a").await;
    let (b, b_id) = s.user("aid_b").await;
    let (bot, app_id) = s.app_bot(&a, "Identity Game").await;
    let _ = oauth_token(&s, &a, &app_id, &b, "identify").await;
    let (st, v) = s.req(M::PATCH, &format!("/applications/{app_id}/users/{b_id}/identities/p-7/profile"), Some(&bot), Some(json!({"username": "Seven"}))).await;
    assert!(st.is_success(), "{st} {v}");

    let want = json!({"identities": [{"user_id": b_id, "provider_type": "NONE", "provider_issued_user_id": "p-7"}]});
    let (st, v) = s.get(&format!("/users/{b_id}/application-identities/{app_id}"), &bot).await;
    assert_eq!((st.as_u16(), v), (200, want.clone()));
    let (_, v) = s.get(&format!("/applications/{app_id}/application-identities/NONE/p-7"), &bot).await;
    assert_eq!(v, want);
    let (_, v) = s.get(&format!("/applications/{app_id}/application-identities/STEAM/p-7"), &bot).await;
    assert_eq!(v, json!({"identities": []}));
    let (st, v) = s.get(&format!("/users/{b_id}/application-identities/{app_id}"), &a).await;
    assert_eq!((st.as_u16(), v["code"].clone()), (403, json!(20002)), "only the app's bot");

    let del = format!("/users/{b_id}/application-identities/{app_id}/NONE/p-7/delete");
    let (st, _) = s.req(M::POST, &del, Some(&bot), None).await;
    assert_eq!(st, 204);
    let (st, _) = s.req(M::POST, &del, Some(&bot), None).await;
    assert_eq!(st, 404);
    let (_, v) = s.get(&format!("/users/{b_id}/application-identities/{app_id}"), &bot).await;
    assert_eq!(v, json!({"identities": []}));
}

#[tokio::test]
async fn role_connection_delete_and_sku_subscriptions() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, _) = s.user("rcd_a").await;
    let (b, _) = s.user("rcd_b").await;
    let (_, app) = s.post("/applications", &a, json!({"name": "Linked Roles"})).await;
    let app_id = app["id"].as_str().unwrap().to_string();
    let tok = oauth_token(&s, &a, &app_id, &b, "role_connections.write").await;
    let path = format!("/users/@me/applications/{app_id}/role-connection");
    let (st, v) = s.req(M::PUT, &path, Some(&tok), Some(json!({"platform_name": "Game", "platform_username": "bee"}))).await;
    assert_eq!(st, 200, "{v}");
    let (st, _) = s.req(M::DELETE, &path, Some(&b), None).await;
    assert_eq!(st, 401, "only the app removes it");
    let (st, _) = s.req(M::GET, "/users/@me/applications/1/role-connection", Some(&tok), None).await;
    assert_eq!(st, 403, "a token only reaches its own app's connection");
    let (st, _) = s.req(M::DELETE, &path, Some(&tok), None).await;
    assert_eq!(st, 204);
    let (_, v) = s.get(&path, &b).await;
    assert_eq!(v["platform_name"], Value::Null, "{v}");

    let (st, v) = s.get("/skus/1/subscriptions?user_id=1", &a).await;
    assert_eq!((st.as_u16(), v["code"].clone()), (404, json!(10027)));
    let (st, v) = s.get("/skus/1/subscriptions/2", &a).await;
    assert_eq!((st.as_u16(), v["code"].clone()), (404, json!(10027)));
}

#[tokio::test]
async fn invites_for_chosen_users_and_with_roles() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, _) = s.user("tgt_a").await;
    let (b, b_id) = s.user("tgt_b").await;
    let (c, c_id) = s.user("tgt_c").await;
    let (gid, cid) = s.guild(&a).await;
    let (_, role) = s.post(&format!("/guilds/{gid}/roles"), &a, json!({"name": "guests"})).await;
    let rid = role["id"].as_str().unwrap().to_string();

    let (st, inv) = s.post(&format!("/channels/{cid}/invites"), &a, json!({"target_user_ids": [b_id], "role_ids": [rid]})).await;
    assert_eq!(st, 200, "{inv}");
    assert_eq!(inv["roles"][0]["id"], rid.as_str(), "{inv}");
    let code = inv["code"].as_str().unwrap().to_string();
    let (st, _) = s.req(M::GET, &format!("/invites/{code}"), None, None).await;
    assert_eq!(st, 404, "hidden from people it isn't for");
    let (st, _) = s.get(&format!("/invites/{code}"), &c).await;
    assert_eq!(st, 404);
    let (st, _) = s.post(&format!("/invites/{code}"), &c, json!({})).await;
    assert_eq!(st, 404);
    let (st, v) = s.post(&format!("/invites/{code}"), &b, json!({})).await;
    assert_eq!(st, 200, "{v}");
    let (_, m) = s.get(&format!("/guilds/{gid}/members/{b_id}"), &a).await;
    assert_eq!(m["roles"], json!([rid]), "{m}");

    // The list, as a CSV, and changes to it.
    let res = s.http.get(format!("{}/api/v9/invites/{code}/target-users", s.api)).header("authorization", &a).send().await.unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.text().await.unwrap(), format!("user_id\n{b_id}\n"));
    let (st, _) = s.get(&format!("/invites/{code}/target-users"), &b).await;
    assert_eq!(st, 403);
    let (st, _) = s.post(&format!("/invites/{code}/target-users/bulk-add"), &a, json!({"user_ids": [c_id]})).await;
    assert_eq!(st, 204);
    let (st, v) = s.get(&format!("/invites/{code}/target-users/job-status"), &a).await;
    assert_eq!((st.as_u16(), v["status"].clone(), v["total_users"].clone()), (200, json!(2), json!(2)), "{v}");
    let (st, _) = s.req(M::DELETE, &format!("/invites/{code}/target-users/{c_id}"), Some(&a), None).await;
    assert_eq!(st, 204);
    let (st, _) = s.post(&format!("/invites/{code}"), &c, json!({})).await;
    assert_eq!(st, 404);
    let (st, _) = s.req(M::PUT, &format!("/invites/{code}/target-users/{c_id}"), Some(&a), None).await;
    assert_eq!(st, 204);
    let (st, v) = s.post(&format!("/invites/{code}"), &c, json!({})).await;
    assert_eq!(st, 200, "{v}");

    // A CSV upload: bad lines come back by number.
    let form = reqwest::multipart::Form::new().part("target_users_file", reqwest::multipart::Part::bytes(b"user_id\nnope\n".to_vec()).file_name("t.csv"));
    let res = s.http.put(format!("{}/api/v9/invites/{code}/target-users", s.api)).header("authorization", &a).multipart(form).send().await.unwrap();
    assert_eq!(res.status(), 400);
    let v: Value = res.json().await.unwrap();
    assert_eq!(v, json!({"target_users_file": ["Line 2: invalid user ID format"]}));
    let form = reqwest::multipart::Form::new().part("target_users_file", reqwest::multipart::Part::bytes(format!("user_id\n{b_id}\n").into_bytes()).file_name("t.csv"));
    let res = s.http.put(format!("{}/api/v9/invites/{code}/target-users", s.api)).header("authorization", &a).multipart(form).send().await.unwrap();
    assert_eq!(res.status(), 204);

    // Creating with a file, and roles need MANAGE_ROLES.
    let form = reqwest::multipart::Form::new()
        .text("payload_json", json!({"max_uses": 1}).to_string())
        .part("target_users_file", reqwest::multipart::Part::bytes(format!("{c_id}\n").into_bytes()).file_name("t.csv"));
    let res = s.http.post(format!("{}/api/v9/channels/{cid}/invites", s.api)).header("authorization", &a).multipart(form).send().await.unwrap();
    assert_eq!(res.status(), 200);
    let (st, _) = s.post(&format!("/channels/{cid}/invites"), &b, json!({"role_ids": [rid]})).await;
    assert_eq!(st, 403);
    let (st, v) = s.post(&format!("/channels/{cid}/invites"), &b, json!({})).await;
    assert_eq!(st, 200, "plain invites still work: {v}");
    assert!(v.get("roles").is_none());
}

#[tokio::test]
async fn role_invites_stop_giving_roles_the_creator_lost() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, _) = s.user("rinv_a").await;
    let (b, b_id) = s.user("rinv_b").await;
    let (c, c_id) = s.user("rinv_c").await;
    let (gid, cid) = s.guild(&a).await;
    let (_, guests) = s.post(&format!("/guilds/{gid}/roles"), &a, json!({"name": "guests"})).await;
    let guests = guests["id"].as_str().unwrap().to_string();
    let (_, mods) = s.post(&format!("/guilds/{gid}/roles"), &a, json!({"name": "mods", "permissions": (1u64 << 28).to_string()})).await;
    let mods = mods["id"].as_str().unwrap().to_string();
    let (st, _) = s.req(M::PATCH, &format!("/guilds/{gid}/roles"), Some(&a), Some(json!([{"id": guests, "position": 1}, {"id": mods, "position": 2}]))).await;
    assert_eq!(st, 200);
    let (_, plain) = s.post(&format!("/channels/{cid}/invites"), &a, json!({})).await;
    let (st, _) = s.post(&format!("/invites/{}", plain["code"].as_str().unwrap()), &b, json!({})).await;
    assert_eq!(st, 200);
    let (st, _) = s.req(M::PUT, &format!("/guilds/{gid}/members/{b_id}/roles/{mods}"), Some(&a), None).await;
    assert_eq!(st, 204);

    let too_many: Vec<String> = (0..251).map(|_| guests.clone()).collect();
    let (st, _) = s.post(&format!("/channels/{cid}/invites"), &b, json!({"role_ids": too_many})).await;
    assert_eq!(st, 400);
    let (st, inv) = s.post(&format!("/channels/{cid}/invites"), &b, json!({"role_ids": [guests]})).await;
    assert_eq!(st, 200, "{inv}");

    // b loses MANAGE_ROLES: the invite still lets people in, but gives no roles.
    let (st, _) = s.req(M::DELETE, &format!("/guilds/{gid}/members/{b_id}/roles/{mods}"), Some(&a), None).await;
    assert_eq!(st, 204);
    let (st, v) = s.post(&format!("/invites/{}", inv["code"].as_str().unwrap()), &c, json!({})).await;
    assert_eq!(st, 200, "{v}");
    let (_, m) = s.get(&format!("/guilds/{gid}/members/{c_id}"), &a).await;
    assert_eq!(m["roles"], json!([]), "{m}");
}

#[tokio::test]
async fn app_skus_and_test_entitlements() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (a, _) = s.user("ent_a").await;
    let (b, b_id) = s.user("ent_b").await;
    let (c, c_id) = s.user("ent_c").await;
    let (bot, app_id) = s.app_bot(&a, "Premium Bot").await;
    let mut gw = Gw::connect(&s, "v=9").await;
    gw.identify(&b, 0).await;

    let (st, sku) = s.post("/store/skus", &a, json!({"application_id": app_id, "type": 3, "name": {"default": "Gem Pack"}, "flags": 4})).await;
    assert_eq!(st, 200, "{sku}");
    assert_eq!((sku["slug"].clone(), sku["flags"].clone()), (json!("gem-pack"), json!(4)));
    let sku_id = sku["id"].as_str().unwrap().to_string();
    let (_, list) = s.get(&format!("/applications/{app_id}/skus"), &bot).await;
    assert_eq!(list[0]["id"], sku_id.as_str());
    let (st, _) = s.post("/store/skus", &c, json!({"application_id": app_id, "type": 3, "name": "x"})).await;
    assert!(st.is_client_error());
    let (st, _) = s.get(&format!("/store/skus/{sku_id}"), &c).await;
    assert_eq!(st, 404);

    let base = format!("/applications/{app_id}/entitlements");
    // Only someone who uses the app can be given one: the grant is announced to them.
    let (st, _) = s.post(&base, &a, json!({"sku_id": sku_id, "owner_id": c_id, "owner_type": 2})).await;
    assert_eq!(st, 404);
    let (st, _) = s.post(&base, &a, json!({"sku_id": sku_id, "owner_id": b_id, "owner_type": 2})).await;
    assert_eq!(st, 404);
    oauth_token(&s, &a, &app_id, &b, "identify").await;
    let (st, v) = s.post(&base, &a, json!({"sku_id": "1", "owner_id": b_id, "owner_type": 2})).await;
    assert_eq!((st.as_u16(), v["code"].clone()), (404, json!(10027)));
    let (st, e) = s.post(&base, &a, json!({"sku_id": sku_id, "owner_id": b_id, "owner_type": 2})).await;
    assert_eq!(st, 200, "{e}");
    assert_eq!((e["type"].clone(), e["user_id"].clone()), (json!(4), json!(b_id)));
    assert!(e.get("ends_at").is_none());
    let eid = e["id"].as_str().unwrap().to_string();
    assert_eq!(gw.wait("ENTITLEMENT_CREATE").await["id"], eid.as_str());

    let (_, v) = s.get(&format!("{base}?user_id={b_id}&sku_ids={sku_id}"), &bot).await;
    assert_eq!(v.as_array().unwrap().len(), 1, "{v}");
    let (_, v) = s.get("/users/@me/entitlements?with_sku=true", &b).await;
    assert_eq!(v[0]["sku"]["name"], "Gem Pack", "{v}");
    let (st, _) = s.post(&format!("{base}/{eid}/consume"), &bot, json!({})).await;
    assert_eq!(st, 204);
    assert_eq!(gw.wait("ENTITLEMENT_UPDATE").await["consumed"], true);
    let (_, v) = s.get(&format!("/users/@me/applications/{app_id}/entitlements"), &b).await;
    assert_eq!(v, json!([]), "consumed ones are left out by default");

    let (st, _) = s.req(M::DELETE, &format!("{base}/{eid}"), Some(&a), None).await;
    assert_eq!(st, 204);
    assert_eq!(gw.wait("ENTITLEMENT_DELETE").await["deleted"], true);
    let (_, v) = s.get(&base, &bot).await;
    assert_eq!(v, json!([]));
    let (_, v) = s.get(&format!("{base}?exclude_deleted=false"), &bot).await;
    assert_eq!(v[0]["deleted"], true);
    let (st, _) = s.get(&format!("{base}/{eid}"), &c).await;
    assert!(st.is_client_error());
}

#[tokio::test]
async fn refresh_tokens_rotate_and_expire() {
    let Some(s) = server().await else { return };
    let (dev, _) = s.user("rt_dev").await;
    let (user, _) = s.user("rt_user").await;
    let (_, app) = s.post("/applications", &dev, json!({"name": "Refresher"})).await;
    let app_id = app["id"].as_str().unwrap().to_string();
    let (v, secret) = oauth_grant(&s, &dev, &app_id, &user, "identify").await;
    let first = v["refresh_token"].as_str().unwrap().to_string();
    let refresh = |rt: String| {
        let r = s.http.post(format!("{}/api/v9/oauth2/token", s.api)).basic_auth(&app_id, Some(&secret)).form(&[("grant_type", "refresh_token"), ("refresh_token", rt.as_str())]);
        async move {
            let r = r.send().await.unwrap();
            (r.status().as_u16(), r.json::<Value>().await.unwrap())
        }
    };
    let (st, v) = refresh(first.clone()).await;
    assert_eq!(st, 200, "{v}");
    let second = v["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(first, second);
    let (st, v) = refresh(first).await;
    assert_eq!((st, v["error"].as_str()), (400, Some("invalid_grant")), "a used refresh token is spent");

    // Past refresh_token_days the token no longer works, and the sweep drops the grant.
    sqlx::query("UPDATE oauth2_grants SET created_at = now() - interval '31 days', expires_at = now() - interval '1 day' WHERE refresh_token = $1")
        .bind(&second).execute(&s.state.db).await.unwrap();
    let (st, v) = refresh(second.clone()).await;
    assert_eq!((st, v["error"].as_str()), (400, Some("invalid_grant")), "{v}");
    dcb::api::oauth2::sweep(&s.state).await.unwrap();
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM oauth2_grants WHERE refresh_token = $1").bind(&second).fetch_one(&s.state.db).await.unwrap();
    assert_eq!(left, 0);
}

#[tokio::test]
async fn password_change_and_reset_end_other_sessions_and_reset_ends_app_grants() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (dev, _) = s.user("pwr_dev").await;
    let (t1, _) = s.user("pwr_user").await;
    let (_, me) = s.get("/users/@me", &t1).await;
    let email = me["email"].as_str().unwrap().to_string();
    let (_, app) = s.post("/applications", &dev, json!({"name": "Authorized App"})).await;
    let app_id = app["id"].as_str().unwrap().to_string();
    let bearer = oauth_token(&s, &dev, &app_id, &t1, "identify").await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let (st, l) = s.req(M::POST, "/auth/login", None, Some(json!({"login": email, "password": "correct horse battery"}))).await;
    assert_eq!(st, 200, "{l}");
    let t2 = l["token"].as_str().unwrap().to_string();
    let mut g1 = Gw::connect(&s, "v=9").await;
    g1.identify(&t1, 0).await;
    let mut g2 = Gw::connect(&s, "v=9").await;
    g2.identify(&t2, 0).await;

    // Changing the password from the second session closes the first one's gateway,
    // leaves the second one's alone, and keeps the apps the user authorized.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let (st, v) = s.req(M::PATCH, "/users/@me", Some(&t2), Some(json!({"password": "correct horse battery", "new_password": "a changed password"}))).await;
    assert_eq!(st, 200, "{v}");
    let t3 = v["token"].as_str().unwrap().to_string();
    loop {
        let v = g1.recv().await;
        if v["op"] == 9 {
            break;
        }
    }
    let (_, list) = s.get("/auth/sessions", &t3).await;
    assert!(list["user_sessions"].as_array().unwrap().iter().all(|x| x["id_hash"] != json!(dcb::auth::session_hash(&t1))), "{list}");
    let r = s.http.get(format!("{}/api/v9/users/@me", s.api)).header("authorization", &bearer).send().await.unwrap();
    assert_eq!(r.status(), 200, "a password change keeps app grants");

    // A reset by mail ends every session, the second gateway included, and every app grant.
    s.req(M::POST, "/auth/forgot", None, Some(json!({"login": email}))).await;
    let rtok = mailed(&s, &email, "/reset#token=");
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let (st, v) = s.req(M::POST, "/auth/reset", None, Some(json!({"token": rtok, "password": "a reset password here"}))).await;
    assert_eq!(st, 200, "{v}");
    loop {
        let v = g2.recv().await;
        if v["op"] == 9 {
            break;
        }
    }
    let r = s.http.get(format!("{}/api/v9/users/@me", s.api)).header("authorization", &bearer).send().await.unwrap();
    assert_eq!(r.status(), 401, "a reset ends app grants");
    let (st, _) = s.get("/users/@me", v["token"].as_str().unwrap()).await;
    assert_eq!(st, 200, "the reset's own new token works");
}

#[tokio::test]
async fn phone_number_logs_in_when_phones_are_on() {
    use reqwest::Method as M;
    let Some(s) = server().await else { return };
    let (_, uid) = s.user("phone_login").await;
    sqlx::query("UPDATE users SET phone = NULL WHERE phone = '+15555550142'").execute(&s.state.db).await.unwrap();
    sqlx::query("UPDATE users SET phone = '+15555550142' WHERE id = $1").bind(uid.parse::<i64>().unwrap()).execute(&s.state.db).await.unwrap();
    let (st, v) = s.req(M::POST, "/auth/login", None, Some(json!({"login": "+1 (555) 555-0142", "password": "correct horse battery"}))).await;
    assert_eq!(st, 200, "{v}");
    assert!(v["token"].is_string(), "{v}");
    let (st, _) = s.req(M::POST, "/auth/login", None, Some(json!({"login": "+15555550142", "password": "wrong password"}))).await;
    assert_eq!(st, 400);

    let Some(off) = server_with(|c| c.sms.provider = "disabled".into()).await else { return };
    let (_, uid) = off.user("phone_login_off").await;
    sqlx::query("UPDATE users SET phone = NULL WHERE phone = '+15555550143'").execute(&off.state.db).await.unwrap();
    sqlx::query("UPDATE users SET phone = '+15555550143' WHERE id = $1").bind(uid.parse::<i64>().unwrap()).execute(&off.state.db).await.unwrap();
    let (st, _) = off.req(M::POST, "/auth/login", None, Some(json!({"login": "+15555550143", "password": "correct horse battery"}))).await;
    assert_eq!(st, 400, "no phone login while phone numbers are off");
}

#[tokio::test]
async fn errors_and_404s_match_discord() {
    let Some(s) = server().await else { return };
    let (a, a_id) = s.user("errfmt").await;
    let (b, _) = s.user("errfmt_b").await;
    let (gid, ch) = s.guild(&a).await;
    let fake = "1100000000000000000";

    // Unknown routes are Discord's 404 with code 0, never 200 [].
    let (st, v) = s.get("/this/route/does/not/exist", &a).await;
    assert_eq!((st, v), (StatusCode::NOT_FOUND, json!({"message": "404: Not Found", "code": 0})));
    let (st, v) = s.req(reqwest::Method::POST, "/no/such/thing", Some(&a), Some(json!({}))).await;
    assert_eq!((st, v["code"].clone()), (StatusCode::NOT_FOUND, json!(0)));
    let (st, v) = s.req(reqwest::Method::PUT, "/users/@me/settings", Some(&a), Some(json!({}))).await;
    assert_eq!((st, v["message"].clone(), v["code"].clone()), (StatusCode::METHOD_NOT_ALLOWED, json!("405: Method Not Allowed"), json!(0)));

    // Resources that don't exist are coded 404s, not empty lists.
    let (st, v) = s.get(&format!("/users/{fake}/relationships"), &a).await;
    assert_eq!((st, v["code"].clone()), (StatusCode::NOT_FOUND, json!(10013)), "{v}");
    let (st, v) = s.get(&format!("/users/{a_id}/relationships"), &a).await;
    assert_eq!((st, v), (StatusCode::OK, json!([])));
    let (st, v) = s.get(&format!("/guilds/{fake}/regions"), &a).await;
    assert_eq!((st, v["code"].clone()), (StatusCode::NOT_FOUND, json!(10004)), "{v}");
    let (st, v) = s.get(&format!("/guilds/{gid}/regions"), &b).await;
    assert_eq!((st, v["code"].clone()), (StatusCode::NOT_FOUND, json!(10004)), "not a member: {v}");
    let (st, v) = s.get(&format!("/guilds/{gid}/regions"), &a).await;
    assert_eq!((st, v[0]["id"].clone()), (StatusCode::OK, json!("local")));

    // Body errors: bad JSON is 50109, bad fields are 50035 with a field path.
    let raw = |body: &'static str, ctype: Option<&'static str>| {
        let mut r = s.http.post(format!("{}/api/v9/channels/{ch}/messages", s.api)).header("authorization", a.as_str()).body(body);
        if let Some(c) = ctype {
            r = r.header("content-type", c);
        }
        r
    };
    let res = raw("{not json", Some("application/json")).send().await.unwrap();
    assert_eq!(res.status(), 400);
    let v: Value = res.json().await.unwrap();
    assert_eq!(v, json!({"message": "The request body contains invalid JSON.", "code": 50109}));
    let res = s.http.post(format!("{}/api/v9/guilds", s.api)).header("authorization", a.as_str()).header("content-type", "text/plain").body(r#"{"name": "x"}"#).send().await.unwrap();
    assert_eq!(res.status(), 400);
    let v: Value = res.json().await.unwrap();
    assert_eq!(v["code"], 50035, "{v}");
    assert_eq!(v["errors"]["_errors"][0]["code"], "CONTENT_TYPE_INVALID", "{v}");
    let (st, v) = s.post("/guilds", &a, json!({})).await;
    assert_eq!((st, v["code"].clone(), v["message"].clone()), (StatusCode::BAD_REQUEST, json!(50035), json!("Invalid Form Body")), "{v}");
    assert_eq!(v["errors"]["name"]["_errors"][0]["code"], "BASE_TYPE_REQUIRED", "{v}");
    let (st, v) = s.post("/guilds", &a, json!({"name": ["x"]})).await;
    assert_eq!((st, v["code"].clone()), (StatusCode::BAD_REQUEST, json!(50035)), "{v}");
    assert!(v["errors"]["name"]["_errors"][0]["code"].is_string(), "{v}");
    let (st, v) = s.get("/channels/notanid", &a).await;
    assert_eq!((st, v["code"].clone()), (StatusCode::BAD_REQUEST, json!(50035)), "{v}");
    assert_eq!(v["errors"]["channel_id"]["_errors"][0]["code"], "NUMBER_TYPE_COERCE", "{v}");
    let (st, v) = s.get(&format!("/guilds/{gid}/bans?limit=abc"), &a).await;
    assert_eq!((st, v["errors"]["limit"]["_errors"][0]["code"].clone()), (StatusCode::BAD_REQUEST, json!("NUMBER_TYPE_COERCE")), "{v}");
}

#[tokio::test]
async fn bans_page_and_search() {
    let Some(s) = server().await else { return };
    let (a, _) = s.user("banner").await;
    let (gid, _) = s.guild(&a).await;
    let mut banned = vec![];
    for n in ["bana", "banb", "banc"] {
        let (_, id) = s.user(n).await;
        let (st, _) = s.req(reqwest::Method::PUT, &format!("/guilds/{gid}/bans/{id}"), Some(&a), Some(json!({}))).await;
        assert_eq!(st, 204);
        banned.push(id);
    }
    banned.sort_by_key(|i| i.parse::<i64>().unwrap());
    let ids = |v: &Value| v.as_array().unwrap().iter().map(|b| b["user"]["id"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    let (_, page) = s.get(&format!("/guilds/{gid}/bans?limit=2"), &a).await;
    assert_eq!(ids(&page), banned[..2].to_vec());
    let (_, page) = s.get(&format!("/guilds/{gid}/bans?limit=2&after={}", banned[1]), &a).await;
    assert_eq!(ids(&page), banned[2..].to_vec());
    let (_, page) = s.get(&format!("/guilds/{gid}/bans?before={}", banned[2]), &a).await;
    assert_eq!(ids(&page), banned[..2].to_vec());

    let (_, user) = s.get(&format!("/users/{}", banned[0]), &a).await;
    let name = user["username"].as_str().unwrap().to_string();
    let (st, found) = s.get(&format!("/guilds/{gid}/bans/search?query={}&limit=10", &name[..name.len() - 2]), &a).await;
    assert_eq!(st, 200, "{found}");
    assert_eq!(ids(&found), vec![banned[0].clone()]);
    let (_, found) = s.get(&format!("/guilds/{gid}/bans/search?user_ids={}&user_ids={}", banned[1], banned[2]), &a).await;
    assert_eq!(ids(&found), banned[1..].to_vec());
    let (st, v) = s.get(&format!("/guilds/{gid}/bans/search"), &a).await;
    assert_eq!((st, v["code"].clone()), (StatusCode::BAD_REQUEST, json!(50035)));
}

#[tokio::test]
async fn adding_to_a_dm_makes_a_group() {
    let Some(s) = server().await else { return };
    let (a, _) = s.user("dmgrp_a").await;
    let (_, b_id) = s.user("dmgrp_b").await;
    let (_, c_id) = s.user("dmgrp_c").await;
    let (_, dm) = s.post("/users/@me/channels", &a, json!({"recipient_id": b_id})).await;
    let dm_id = dm["id"].as_str().unwrap();
    let (st, g) = s.req(reqwest::Method::PUT, &format!("/channels/{dm_id}/recipients/{c_id}"), Some(&a), None).await;
    assert_eq!(st, 200, "{g}");
    assert_eq!(g["type"], 3);
    assert_ne!(g["id"], dm["id"]);
    let mut got: Vec<&str> = g["recipients"].as_array().unwrap().iter().map(|u| u["id"].as_str().unwrap()).collect();
    got.sort();
    let mut want = vec![b_id.as_str(), c_id.as_str()];
    want.sort();
    assert_eq!(got, want);

    // Renaming, adding, removing and leaving each leave a system message, as on Discord;
    // ?silent=true leaves without one.
    let gid = g["id"].as_str().unwrap();
    let (d, d_id) = s.user("dmgrp_d").await;
    let (st, _) = s.req(reqwest::Method::PATCH, &format!("/channels/{gid}"), Some(&a), Some(json!({"name": "Fun Group"}))).await;
    assert_eq!(st, 200);
    let (st, _) = s.req(reqwest::Method::PATCH, &format!("/channels/{gid}"), Some(&a), Some(json!({"name": "Fun Group"}))).await;
    assert_eq!(st, 200);
    let (st, _) = s.req(reqwest::Method::PUT, &format!("/channels/{gid}/recipients/{d_id}"), Some(&a), None).await;
    assert_eq!(st, 204);
    let (st, _) = s.req(reqwest::Method::DELETE, &format!("/channels/{gid}/recipients/{c_id}"), Some(&a), None).await;
    assert_eq!(st, 204);
    let (_, hist) = s.get(&format!("/channels/{gid}/messages?limit=10"), &a).await;
    let seen: Vec<(i64, String, Vec<String>)> = hist.as_array().unwrap().iter().rev().map(|m| {
        (m["type"].as_i64().unwrap(), m["content"].as_str().unwrap().to_string(), m["mentions"].as_array().unwrap().iter().map(|u| u["id"].as_str().unwrap().to_string()).collect())
    }).collect();
    assert_eq!(seen, vec![(4, "Fun Group".to_string(), vec![]), (1, String::new(), vec![d_id.clone()]), (2, String::new(), vec![c_id.clone()])]);
    let (_, ch) = s.get(&format!("/channels/{gid}"), &a).await;
    assert_eq!(ch["last_message_id"], hist[0]["id"]);
    let (st, _) = s.req(reqwest::Method::DELETE, &format!("/channels/{gid}?silent=true"), Some(&d), None).await;
    assert_eq!(st, 200);
    let (_, after) = s.get(&format!("/channels/{gid}/messages?limit=10"), &a).await;
    assert_eq!(after.as_array().unwrap().len(), 3);
}

#[tokio::test]
async fn gateway_close_codes_match_discord() {
    let Some(s) = server().await else { return };
    let (a, _) = s.user("gwcodes").await;
    let props = json!({"os": "Linux", "browser": "Chrome"});

    // Opcodes only the server sends, and ones past Discord's range, close with 4001.
    let mut g = Gw::connect(&s, "v=9").await;
    g.identify(&a, 0).await;
    g.send(json!({"op": 11, "d": null})).await;
    assert_eq!(g.close_code().await, 4001);
    let mut g = Gw::connect(&s, "v=9").await;
    g.identify(&a, 0).await;
    g.send(json!({"op": 99, "d": null})).await;
    assert_eq!(g.close_code().await, 4001);

    let mut g = Gw::connect(&s, "v=9").await;
    g.send(json!({"op": 2, "d": {"token": a, "properties": props, "shard": [1, 1]}})).await;
    assert_eq!(g.close_code().await, 4010);
    let mut g = Gw::connect(&s, "v=9").await;
    g.send(json!({"op": 2, "d": {"token": a, "properties": props, "intents": 1u64 << 40}})).await;
    assert_eq!(g.close_code().await, 4013);
    let mut g = Gw::connect(&s, "v=9").await;
    g.send(json!({"op": 2, "d": {"token": a, "properties": props, "shard": [0, 1], "intents": 513}})).await;
    let ready = g.wait("READY").await;
    let session_id = ready["session_id"].as_str().unwrap().to_string();
    let seq = g.seq;
    drop(g);
    tokio::time::sleep(Duration::from_millis(200)).await;

    // A resume with a dead token is 4004, and one ahead of the server's sequence is 4007.
    let mut g = Gw::connect(&s, "v=9").await;
    g.send(json!({"op": 6, "d": {"token": "not a token", "session_id": session_id, "seq": seq}})).await;
    assert_eq!(g.close_code().await, 4004);
    let mut g = Gw::connect(&s, "v=9").await;
    g.send(json!({"op": 6, "d": {"token": a, "session_id": session_id, "seq": seq + 1000}})).await;
    assert_eq!(g.close_code().await, 4007);
}

#[tokio::test]
async fn android_sessions_show_as_mobile() {
    let Some(s) = server().await else { return };
    let (a, a_id) = s.user("droid").await;
    let (b, _) = s.user("droid_watcher").await;
    let (_, ch) = s.guild(&a).await;
    s.join(&a, &ch, &b).await;
    let mut gb = Gw::connect(&s, "v=9").await;
    gb.identify(&b, 0).await;
    let mut ga = Gw::connect(&s, "v=9").await;
    ga.send(json!({"op": 2, "d": {"token": a, "capabilities": 0, "properties": {"os": "Android", "browser": "Discord Android"}, "presence": {"status": "online", "activities": []}}})).await;
    let ready = ga.wait("READY").await;
    let mine = ready["sessions"].as_array().map(|v| v.iter().any(|x| x["client_info"]["client"] == "mobile"));
    assert_ne!(mine, Some(false), "{}", ready["sessions"]);
    loop {
        let p = gb.wait("PRESENCE_UPDATE").await;
        if p["user"]["id"] == a_id.as_str() {
            assert_eq!(p["client_status"], json!({"mobile": "online"}), "{p}");
            break;
        }
    }
}

#[tokio::test]
async fn held_reactions_arrive_before_their_removal() {
    let Some(s) = server().await else { return };
    let (a, _) = s.user("rxorder_a").await;
    let (b, _) = s.user("rxorder_b").await;
    let (_, ch) = s.guild(&a).await;
    s.join(&a, &ch, &b).await;
    let mut ga = Gw::connect(&s, "v=9").await;
    ga.identify(&a, MODERN_CAPS).await;
    let (_, m) = s.post(&format!("/channels/{ch}/messages"), &a, json!({"content": "quick"})).await;
    let mid = m["id"].as_str().unwrap();
    let thumbs = "%F0%9F%91%8D";
    let path = format!("/channels/{ch}/messages/{mid}/reactions/{thumbs}/@me");
    s.req(reqwest::Method::PUT, &path, Some(&b), None).await;
    s.req(reqwest::Method::DELETE, &path, Some(&b), None).await;
    let mut seen = vec![];
    while seen.len() < 2 {
        let v = ga.recv().await;
        let t = v["t"].as_str().unwrap_or("");
        if t.starts_with("MESSAGE_REACTION_") {
            seen.push(t.to_string());
        }
    }
    assert_eq!(seen, vec!["MESSAGE_REACTION_ADD", "MESSAGE_REACTION_REMOVE"]);
}

#[tokio::test]
async fn client_compat_routes_answer() {
    let Some(s) = server().await else { return };
    let (a, _) = s.user("compat").await;
    let (gid, ch) = s.guild(&a).await;
    let (st, v) = s.get("/users/@me/custom-themes", &a).await;
    assert_eq!((st, v), (StatusCode::OK, json!({"custom_themes": []})));
    let (st, v) = s.get(&format!("/channels/{ch}/follower-stats"), &a).await;
    assert_eq!((st, v["code"].clone()), (StatusCode::BAD_REQUEST, json!(50024)), "a text channel has no followers");
    let (st, v) = s.get(&format!("/stage-instances/extra?channel_ids={ch}"), &a).await;
    assert_eq!((st, v), (StatusCode::OK, json!([])));
    let (st, v) = s.get("/stage-instances", &a).await;
    assert_eq!((st, v), (StatusCode::OK, json!([])));
    let (st, v) = s.get(&format!("/guilds/{gid}/application-commands/1100000000000000000"), &a).await;
    assert_eq!((st, v["code"].clone()), (StatusCode::NOT_FOUND, json!(10002)), "{v}");
    let (st, _) = s.req(reqwest::Method::POST, "/users/@me/captcha/verify", Some(&a), Some(json!({"captcha_key": "x"}))).await;
    assert_eq!(st, 204);
    let (st, v) = s.req(reqwest::Method::POST, "/users/@me/mfa/codes", Some(&a), Some(json!({"password": "correct horse battery", "regenerate": false}))).await;
    assert_eq!((st, v["code"].clone()), (StatusCode::BAD_REQUEST, json!(60002)), "{v}");
    let (st, v) = s.req(reqwest::Method::POST, &format!("/channels/{ch}/thread-members/@me"), Some(&a), None).await;
    assert_eq!((st, v["code"].clone()), (StatusCode::BAD_REQUEST, json!(50024)), "not a thread: {v}");
}

/// A logged-in admin panel session: (cookie header value, csrf token).
async fn admin_login(s: &Server, login: &str) -> (StatusCode, Value, Option<String>) {
    let res = s
        .http
        .post(format!("{}/admin/api/login", s.api))
        .json(&json!({"login": login, "password": "correct horse battery"}))
        .send()
        .await
        .unwrap();
    let st = res.status();
    let cookie = res
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .map(|c| c.split(';').next().unwrap().to_string());
    let v: Value = serde_json::from_str(&res.text().await.unwrap()).unwrap_or(Value::Null);
    (st, v, cookie)
}

async fn admin_req(s: &Server, method: reqwest::Method, path: &str, cookie: &str, csrf: Option<&str>, body: Option<Value>) -> (StatusCode, Value) {
    let mut r = s.http.request(method, format!("{}/admin/api{path}", s.api)).header("cookie", cookie);
    if let Some(c) = csrf {
        r = r.header("x-csrf-token", c);
    }
    if let Some(b) = body {
        r = r.json(&b);
    }
    let res = r.send().await.unwrap();
    let st = res.status();
    (st, serde_json::from_str(&res.text().await.unwrap()).unwrap_or(Value::Null))
}

/// Each test server gets its own bus channel, so the registration switch of one test
/// doesn't close sign-ups for the others sharing the database.
async fn admin_server() -> Option<Server> {
    let chan = unique("admintest");
    server_with(move |c| c.bus.channel = chan).await
}

async fn username_of(s: &Server, token: &str) -> String {
    s.get("/users/@me", token).await.1["username"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn admin_panel_needs_an_admin_and_csrf() {
    let Some(s) = admin_server().await else { return };
    // The page itself is served with a strict content security policy.
    let res = s.http.get(format!("{}/admin", s.api)).send().await.unwrap();
    assert_eq!(res.status(), 200);
    assert!(res.headers()["content-security-policy"].to_str().unwrap().contains("script-src 'self'"));
    assert!(res.text().await.unwrap().contains("/admin/admin.js"));
    // Without a login, the API refuses.
    let (st, _) = admin_req(&s, reqwest::Method::GET, "/stats", "dcb_admin=nope", None, None).await;
    assert_eq!(st, 401);

    let (_, plain_id) = s.user("notadmin").await;
    let plain = sqlx::query_scalar::<_, String>("SELECT username FROM users WHERE id = $1").bind(plain_id.parse::<i64>().unwrap()).fetch_one(&s.state.db).await.unwrap();
    let (st, v, cookie) = admin_login(&s, &plain).await;
    assert_eq!(st, 400, "{v}");
    assert_eq!(v["errors"]["login"]["_errors"][0]["code"], "NOT_ADMIN");
    assert!(cookie.is_none());
    let (st, v, _) = admin_login(&s, "nobody-at-all-here").await;
    assert_eq!((st, v["errors"]["login"]["_errors"][0]["code"].clone()), (StatusCode::BAD_REQUEST, json!("INVALID_LOGIN")));

    let (_, admin_id) = s.user("boss").await;
    sqlx::query("UPDATE users SET admin = true WHERE id = $1").bind(admin_id.parse::<i64>().unwrap()).execute(&s.state.db).await.unwrap();
    let name: String = sqlx::query_scalar("SELECT username FROM users WHERE id = $1").bind(admin_id.parse::<i64>().unwrap()).fetch_one(&s.state.db).await.unwrap();
    let (st, v, cookie) = admin_login(&s, &name).await;
    assert_eq!(st, 200, "{v}");
    let cookie = cookie.expect("a session cookie");
    assert!(cookie.starts_with("dcb_admin="));
    let csrf = v["csrf"].as_str().unwrap().to_string();

    let (st, v) = admin_req(&s, reqwest::Method::GET, "/stats", &cookie, None, None).await;
    assert_eq!(st, 200, "{v}");
    assert!(v["users"].as_i64().unwrap() >= 2);
    assert_eq!(v["registration"]["mode"], "open");
    // Changes need the CSRF token, and a browser Origin of this server.
    let (st, _) = admin_req(&s, reqwest::Method::PUT, "/registration", &cookie, None, Some(json!({"mode": "closed"}))).await;
    assert_eq!(st, 403);
    let (st, _) = admin_req(&s, reqwest::Method::PUT, "/registration", &cookie, Some("wrong"), Some(json!({"mode": "closed"}))).await;
    assert_eq!(st, 403);
    let res = s
        .http
        .put(format!("{}/admin/api/registration", s.api))
        .header("cookie", &cookie)
        .header("x-csrf-token", &csrf)
        .header("origin", "https://evil.example")
        .json(&json!({"mode": "closed"}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 403);
    let (st, v) = admin_req(&s, reqwest::Method::PUT, "/registration", &cookie, Some(&csrf), Some(json!({"mode": "nonsense"}))).await;
    assert_eq!(st, 400, "{v}");

    // Logging out ends the session.
    let (st, _) = admin_req(&s, reqwest::Method::POST, "/logout", &cookie, Some(&csrf), None).await;
    assert_eq!(st, 204);
    let (st, _) = admin_req(&s, reqwest::Method::GET, "/stats", &cookie, None, None).await;
    assert_eq!(st, 401);
}

#[tokio::test]
async fn admin_registration_switch_works_at_runtime() {
    let Some(s) = admin_server().await else { return };
    let (tok, _) = s.user("regboss").await;
    let name = username_of(&s, &tok).await;
    // Named in the config instead of the database.
    let s = {
        let chan = s.state.cfg.bus.channel.clone();
        let name = name.clone();
        server_with(move |c| {
            c.bus.channel = chan;
            c.admin.users = vec![name];
        })
        .await
        .unwrap()
    };
    let (st, v, cookie) = admin_login(&s, &name).await;
    assert_eq!(st, 200, "{v}");
    let (cookie, csrf) = (cookie.unwrap(), v["csrf"].as_str().unwrap().to_string());

    let (st, v) = admin_req(&s, reqwest::Method::PUT, "/registration", &cookie, Some(&csrf), Some(json!({"mode": "closed"}))).await;
    assert_eq!((st, v["mode"].clone(), v["from_panel"].clone()), (StatusCode::OK, json!("closed"), json!(true)));
    let u = unique("late");
    let (st, v) = s
        .req(reqwest::Method::POST, "/auth/register", None, Some(json!({"username": u, "password": "correct horse battery", "email": format!("{u}@example.com"), "consent": true})))
        .await;
    assert_eq!(st, 400, "{v}");
    assert_eq!(v["code"], 50035);
    assert_eq!(v["errors"]["email"]["_errors"][0]["code"], "REGISTRATION_DISABLED");
    let (_, v) = s.req(reqwest::Method::GET, "/instance", None, None).await;
    assert_eq!(v["registration"], "closed");

    let (st, v) = admin_req(&s, reqwest::Method::PUT, "/registration", &cookie, Some(&csrf), Some(json!({"mode": "invite"}))).await;
    assert_eq!((st, v["mode"].clone()), (StatusCode::OK, json!("invite")));
    let (st, v) = s
        .req(reqwest::Method::POST, "/auth/register", None, Some(json!({"username": u, "password": "correct horse battery", "consent": true})))
        .await;
    assert_eq!((st, v["errors"]["invite"]["_errors"][0]["code"].clone()), (StatusCode::BAD_REQUEST, json!("BASE_TYPE_REQUIRED")), "{v}");

    // Null goes back to the config file's mode.
    let (st, v) = admin_req(&s, reqwest::Method::PUT, "/registration", &cookie, Some(&csrf), Some(json!({"mode": null}))).await;
    assert_eq!((st, v["mode"].clone(), v["from_panel"].clone()), (StatusCode::OK, json!("open"), json!(false)));
    s.user("onceagain").await;

    let (st, v) = admin_req(&s, reqwest::Method::GET, "/audit", &cookie, None, None).await;
    assert_eq!(st, 200);
    let actions: Vec<&str> = v["entries"].as_array().unwrap().iter().filter_map(|e| e["action"].as_str()).collect();
    assert!(actions.iter().filter(|a| **a == "registration.set").count() >= 3, "{actions:?}");
}

#[tokio::test]
async fn admin_manages_users_and_servers() {
    let Some(s) = admin_server().await else { return };
    let (boss_tok, boss_id) = s.user("chief").await;
    sqlx::query("UPDATE users SET admin = true WHERE id = $1").bind(boss_id.parse::<i64>().unwrap()).execute(&s.state.db).await.unwrap();
    let boss = username_of(&s, &boss_tok).await;
    let (_, v, cookie) = admin_login(&s, &boss).await;
    let (cookie, csrf) = (cookie.unwrap(), v["csrf"].as_str().unwrap().to_string());
    let post = |path: String, body: Option<Value>| {
        let (cookie, csrf) = (cookie.clone(), csrf.clone());
        let s = &s;
        async move { admin_req(s, reqwest::Method::POST, &path, &cookie, Some(&csrf), body).await }
    };

    let (bad_tok, bad_id) = s.user("spammer").await;
    let bad = username_of(&s, &bad_tok).await;
    let (st, v) = admin_req(&s, reqwest::Method::GET, &format!("/users?q={bad}"), &cookie, None, None).await;
    assert_eq!((st, v["total"].clone()), (StatusCode::OK, json!(1)), "{v}");
    assert_eq!(v["users"][0]["id"], bad_id.as_str());

    // Banning logs them out and stops logins.
    let (st, v) = post(format!("/users/{bad_id}/ban"), Some(json!({"reason": "spam"}))).await;
    assert_eq!((st, v["disabled"].clone(), v["ban_reason"].clone()), (StatusCode::OK, json!(true), json!("spam")), "{v}");
    let (st, _) = s.get("/users/@me", &bad_tok).await;
    assert_eq!(st, 401);
    let (st, v) = s.req(reqwest::Method::POST, "/auth/login", None, Some(json!({"login": bad, "password": "correct horse battery"}))).await;
    assert_eq!((st, v["errors"]["login"]["_errors"][0]["code"].clone()), (StatusCode::BAD_REQUEST, json!("ACCOUNT_DISABLED")), "{v}");
    let (_, v) = admin_req(&s, reqwest::Method::GET, "/users?filter=banned", &cookie, None, None).await;
    assert!(v["users"].as_array().unwrap().iter().any(|u| u["id"] == bad_id.as_str()));
    let (st, _) = post(format!("/users/{bad_id}/unban"), None).await;
    assert_eq!(st, 200);
    let (st, v) = s.req(reqwest::Method::POST, "/auth/login", None, Some(json!({"login": bad, "password": "correct horse battery"}))).await;
    assert_eq!(st, 200, "{v}");

    // An admin can't lock themselves out.
    let (st, _) = post(format!("/users/{boss_id}/disable"), None).await;
    assert_eq!(st, 403);
    let (st, _) = post(format!("/users/{boss_id}/revoke-admin"), None).await;
    assert_eq!(st, 403);

    // Servers: list and delete.
    let (gid, _) = s.guild(&bad_tok_fresh(&s, &bad).await).await;
    let (st, v) = admin_req(&s, reqwest::Method::GET, &format!("/guilds?q={gid}"), &cookie, None, None).await;
    assert_eq!((st, v["guilds"][0]["id"].clone()), (StatusCode::OK, json!(gid)), "{v}");
    let (st, _) = admin_req(&s, reqwest::Method::DELETE, &format!("/guilds/{gid}"), &cookie, Some(&csrf), None).await;
    assert_eq!(st, 204);
    let (_, v) = admin_req(&s, reqwest::Method::GET, &format!("/guilds?q={gid}"), &cookie, None, None).await;
    assert_eq!(v["total"], 0);

    // Deleting a user erases them, along with servers they own.
    let fresh = bad_tok_fresh(&s, &bad).await;
    let (gid2, _) = s.guild(&fresh).await;
    let (st, _) = admin_req(&s, reqwest::Method::DELETE, &format!("/users/{bad_id}"), &cookie, Some(&csrf), None).await;
    assert_eq!(st, 204);
    let deleted: bool = sqlx::query_scalar("SELECT deleted FROM users WHERE id = $1").bind(bad_id.parse::<i64>().unwrap()).fetch_one(&s.state.db).await.unwrap();
    assert!(deleted);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM guilds WHERE id = $1").bind(gid2.parse::<i64>().unwrap()).fetch_one(&s.state.db).await.unwrap();
    assert_eq!(left, 0);

    let (_, v) = admin_req(&s, reqwest::Method::GET, "/audit", &cookie, None, None).await;
    let actions: Vec<&str> = v["entries"].as_array().unwrap().iter().filter_map(|e| e["action"].as_str()).collect();
    for a in ["user.ban", "user.unban", "guild.delete", "user.delete", "login"] {
        assert!(actions.contains(&a), "{a} missing from {actions:?}");
    }
}

async fn bad_tok_fresh(s: &Server, login: &str) -> String {
    let (st, v) = s.req(reqwest::Method::POST, "/auth/login", None, Some(json!({"login": login, "password": "correct horse battery"}))).await;
    assert_eq!(st, 200, "{v}");
    v["token"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn admin_login_asks_for_two_factor_code() {
    let Some(s) = admin_server().await else { return };
    let (tok, id) = s.user("mfaboss").await;
    let name = username_of(&s, &tok).await;
    sqlx::query("UPDATE users SET admin = true, mfa_enabled = true WHERE id = $1").bind(id.parse::<i64>().unwrap()).execute(&s.state.db).await.unwrap();
    let (st, v, cookie) = admin_login(&s, &name).await;
    assert_eq!((st, v["errors"]["code"]["_errors"][0]["code"].clone()), (StatusCode::BAD_REQUEST, json!("MFA_REQUIRED")), "{v}");
    assert!(cookie.is_none());
    let res = s
        .http
        .post(format!("{}/admin/api/login", s.api))
        .json(&json!({"login": name, "password": "correct horse battery", "code": "000000"}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 400);
    let v: Value = res.json().await.unwrap();
    assert_eq!(v["errors"]["code"]["_errors"][0]["code"], "INVALID_CODE");
}
