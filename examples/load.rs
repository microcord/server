//! Load and soak driver for a running dcb.
//!
//! Registers users, puts them in one guild, keeps a gateway connection open for each,
//! then drives messages, presence changes, lazy member-list subscriptions and REST
//! bursts while measuring how long events take to reach every client.
//!
//! ```sh
//! cargo run --release --example load -- --api http://127.0.0.1:8080 --gateway ws://127.0.0.1:8081 \
//!     --users 1000 --duration 60 --messages-per-sec 20 --presence-per-sec 20 --lazy
//! ```
//!
//! The server should run with `rate_limits.enabled = false` (or high limits) and a
//! high `gateway.identifies_per_minute`; see `scripts/load/dcb-load.toml`.
//! `--soak N` repeats the workload for N rounds and drops/reconnects a slice of
//! connections between rounds, so leaks show up in `scripts/load/watch.sh` output.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::Parser;
use futures::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

#[derive(Parser, Clone)]
struct Args {
    #[arg(long, default_value = "http://127.0.0.1:8080")]
    api: String,
    /// Gateway URL, or several separated by commas (one per process): connection i
    /// uses the i-th, and a RESUME goes to the next one, to test handover between nodes.
    #[arg(long, default_value = "ws://127.0.0.1:8081")]
    gateway: String,
    /// Gateway connections (one user each).
    #[arg(long, default_value_t = 200)]
    users: usize,
    /// Seconds each round of traffic lasts.
    #[arg(long, default_value_t = 30)]
    duration: u64,
    /// Messages posted per second across all senders.
    #[arg(long, default_value_t = 10.0)]
    messages_per_sec: f64,
    /// Presence updates (op 3) per second across all connections.
    #[arg(long, default_value_t = 0.0)]
    presence_per_sec: f64,
    /// Typing indicators per second across all users.
    #[arg(long, default_value_t = 0.0)]
    typing_per_sec: f64,
    /// Every connection subscribes to the lazy member list (op 14) of the channel.
    #[arg(long)]
    lazy: bool,
    /// Concurrent REST reads fired at the end of each round.
    #[arg(long, default_value_t = 0)]
    rest_burst: usize,
    /// Gateway compression: none, zlib-stream or zstd-stream.
    #[arg(long, default_value = "none")]
    compress: String,
    /// Connections opened at once.
    #[arg(long, default_value_t = 64)]
    connect_concurrency: usize,
    /// Rounds; between rounds 10% of connections drop and come back (half by RESUME).
    #[arg(long, default_value_t = 1)]
    soak: usize,
    /// Keeps registered users here and reuses them on the next run against the same server.
    #[arg(long, default_value = "target/load-users.json")]
    cache: String,
    /// Heartbeat interval override in ms (0 = what HELLO says).
    #[arg(long, default_value_t = 0)]
    heartbeat_ms: u64,
}

#[derive(Default)]
struct Stats {
    dispatches: AtomicU64,
    bytes: AtomicU64,
    msg_received: AtomicU64,
    list_updates: AtomicU64,
    presence_received: AtomicU64,
    /// Opcode 7 (the server is restarting): expected, and the client comes back.
    asked_reconnect: AtomicU64,
    closes: Mutex<BTreeMap<String, u64>>,
    fanout_us: Mutex<Vec<u32>>,
    ready_ms: Mutex<Vec<u32>>,
    rest_ms: Mutex<Vec<u32>>,
    post_ms: Mutex<Vec<u32>>,
    errors: Mutex<BTreeMap<String, u64>>,
}

impl Stats {
    fn err(&self, what: impl Into<String>) {
        *self.errors.lock().unwrap().entry(what.into()).or_default() += 1;
    }
    fn closed(&self, what: impl Into<String>) {
        *self.closes.lock().unwrap().entry(what.into()).or_default() += 1;
    }
}

fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros() as u64
}

fn pct(v: &mut [u32], p: f64) -> u32 {
    if v.is_empty() {
        return 0;
    }
    v.sort_unstable();
    let i = ((v.len() as f64 - 1.0) * p).round() as usize;
    v[i.min(v.len() - 1)]
}

fn summary(name: &str, unit: &str, v: &Mutex<Vec<u32>>) {
    let mut v = std::mem::take(&mut *v.lock().unwrap());
    if v.is_empty() {
        return;
    }
    let n = v.len();
    println!(
        "  {name:<22} n={n:<9} p50={}{unit} p90={}{unit} p99={}{unit} max={}{unit}",
        pct(&mut v, 0.5),
        pct(&mut v, 0.9),
        pct(&mut v, 0.99),
        pct(&mut v, 1.0)
    );
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct Cache {
    api: String,
    guild_id: String,
    channel_id: String,
    tokens: Vec<String>,
}

struct Http {
    c: reqwest::Client,
    base: String,
}

impl Http {
    async fn req(
        &self,
        m: reqwest::Method,
        path: &str,
        tok: Option<&str>,
        body: Option<Value>,
    ) -> anyhow::Result<(u16, Value)> {
        let mut r = self.c.request(m, format!("{}/api/v9{path}", self.base));
        if let Some(t) = tok {
            r = r.header("authorization", t);
        }
        if let Some(b) = body {
            r = r.json(&b);
        }
        let res = r.send().await?;
        let s = res.status().as_u16();
        let t = res.text().await?;
        Ok((s, serde_json::from_str(&t).unwrap_or(Value::Null)))
    }
}

async fn register(http: &Http, name: &str) -> anyhow::Result<String> {
    let (s, v) = http
        .req(
            reqwest::Method::POST,
            "/auth/register",
            None,
            Some(json!({"username": name, "password": "load test password", "email": format!("{name}@load.invalid"), "date_of_birth": "1990-01-01", "consent": true})),
        )
        .await?;
    anyhow::ensure!(s == 200, "register {name}: {s} {v}");
    Ok(v["token"].as_str().unwrap_or_default().to_string())
}

async fn setup(args: &Args, http: &Arc<Http>) -> anyhow::Result<Cache> {
    let mut cache: Cache = std::fs::read(&args.cache)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    if cache.api != args.api
        || cache.tokens.is_empty()
        || http
            .req(
                reqwest::Method::GET,
                "/users/@me",
                Some(&cache.tokens[0]),
                None,
            )
            .await?
            .0
            != 200
    {
        cache = Cache {
            api: args.api.clone(),
            ..Default::default()
        };
    }
    let run = format!("{:x}", now_us() % 0xffffff);
    if cache.tokens.is_empty() {
        let owner = register(http, &format!("loadowner{run}")).await?;
        let (s, g) = http
            .req(
                reqwest::Method::POST,
                "/guilds",
                Some(&owner),
                Some(json!({"name": "load test"})),
            )
            .await?;
        anyhow::ensure!(s == 200, "create guild: {s} {g}");
        cache.guild_id = g["id"].as_str().unwrap_or_default().into();
        cache.channel_id = g["system_channel_id"].as_str().unwrap_or_default().into();
        cache.tokens.push(owner);
    }
    let need = args.users.saturating_sub(cache.tokens.len());
    if need > 0 {
        let (s, inv) = http
            .req(
                reqwest::Method::POST,
                &format!("/channels/{}/invites", cache.channel_id),
                Some(&cache.tokens[0]),
                Some(json!({"max_age": 0, "max_uses": 0})),
            )
            .await?;
        anyhow::ensure!(s == 200, "invite: {s} {inv}");
        let code = inv["code"].as_str().unwrap_or_default().to_string();
        let t0 = Instant::now();
        let start = cache.tokens.len();
        let made: Vec<anyhow::Result<String>> = futures::stream::iter(start..start + need)
            .map(|i| {
                let http = http.clone();
                let code = code.clone();
                let name = format!("load{run}u{i}");
                async move {
                    let tok = register(&http, &name).await?;
                    let (s, v) = http
                        .req(
                            reqwest::Method::POST,
                            &format!("/invites/{code}"),
                            Some(&tok),
                            Some(json!({})),
                        )
                        .await?;
                    anyhow::ensure!(s == 200, "join: {s} {v}");
                    Ok(tok)
                }
            })
            .buffer_unordered(16)
            .collect()
            .await;
        for m in made {
            cache.tokens.push(m?);
        }
        println!(
            "registered and joined {need} users in {:.1}s",
            t0.elapsed().as_secs_f64()
        );
        if let Some(dir) = std::path::Path::new(&args.cache).parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        std::fs::write(&args.cache, serde_json::to_vec(&cache)?)?;
    }
    cache.tokens.truncate(args.users);
    Ok(cache)
}

enum Cmd {
    Send(Value),
    /// Drop the socket without a close frame (or with 4000 when `true`) and stop.
    Drop,
}

struct Client {
    tx: mpsc::UnboundedSender<Cmd>,
    task: tokio::task::JoinHandle<Option<(String, u64)>>,
}

struct Decoder {
    zlib: Option<flate2::Decompress>,
    zstd: Option<zstd::stream::raw::Decoder<'static>>,
}

impl Decoder {
    fn new(compress: &str) -> Self {
        Decoder {
            zlib: (compress == "zlib-stream").then(|| flate2::Decompress::new(true)),
            zstd: (compress == "zstd-stream").then(|| zstd::stream::raw::Decoder::new().unwrap()),
        }
    }
    fn decode(&mut self, bytes: &[u8]) -> Option<Vec<u8>> {
        if let Some(z) = &mut self.zlib {
            let mut out = Vec::new();
            let mut buf = vec![0u8; 64 * 1024];
            let mut pos = 0usize;
            loop {
                let (i0, o0) = (z.total_in(), z.total_out());
                z.decompress(&bytes[pos..], &mut buf, flate2::FlushDecompress::Sync)
                    .ok()?;
                let (read, wrote) = ((z.total_in() - i0) as usize, (z.total_out() - o0) as usize);
                pos += read;
                out.extend_from_slice(&buf[..wrote]);
                if pos >= bytes.len() && wrote < buf.len() {
                    return Some(out);
                }
            }
        }
        if let Some(d) = &mut self.zstd {
            use zstd::stream::raw::{InBuffer, Operation, OutBuffer};
            let mut out = Vec::new();
            let mut buf = vec![0u8; 64 * 1024];
            let mut input = InBuffer::around(bytes);
            loop {
                let mut o = OutBuffer::around(&mut buf[..]);
                d.run(&mut input, &mut o).ok()?;
                let wrote = o.pos();
                out.extend_from_slice(&buf[..wrote]);
                if input.pos() >= bytes.len() && wrote < buf.len() {
                    return Some(out);
                }
            }
        }
        Some(bytes.to_vec())
    }
}

fn gateway_for(args: &Args, i: usize) -> String {
    let all: Vec<&str> = args.gateway.split(',').map(str::trim).collect();
    all[i % all.len()].to_string()
}

/// Opens one gateway connection. With `resume`, sends RESUME instead of IDENTIFY.
/// Returns once READY (or RESUMED) arrived; the task returns the session for a later resume.
async fn connect(
    args: &Args,
    gateway: &str,
    stats: &Arc<Stats>,
    token: &str,
    resume: Option<(String, u64)>,
    lazy: Option<(String, String)>,
) -> anyhow::Result<Client> {
    let url = if args.compress == "none" {
        format!("{gateway}/?v=9&encoding=json")
    } else {
        format!(
            "{}/?v=9&encoding=json&compress={}",
            gateway, args.compress
        )
    };
    let t0 = Instant::now();
    let (ws, _) = tokio::time::timeout(
        Duration::from_secs(30),
        tokio_tungstenite::connect_async(url),
    )
    .await??;
    let (mut sink, mut stream) = ws.split();
    let mut dec = Decoder::new(&args.compress);
    let read = async |stream: &mut futures::stream::SplitStream<_>,
                      dec: &mut Decoder|
           -> anyhow::Result<Value> {
        loop {
            let m: Message = tokio::time::timeout(Duration::from_secs(60), stream.next())
                .await?
                .ok_or_else(|| anyhow::anyhow!("eof"))??;
            let b = match m {
                Message::Text(t) => t.as_bytes().to_vec(),
                Message::Binary(b) => b.to_vec(),
                Message::Close(f) => anyhow::bail!("closed {:?}", f.map(|f| f.code)),
                _ => continue,
            };
            let plain = dec
                .decode(&b)
                .ok_or_else(|| anyhow::anyhow!("decompress"))?;
            return Ok(serde_json::from_slice(&plain)?);
        }
    };
    let hello = read(&mut stream, &mut dec).await?;
    let hb = if args.heartbeat_ms > 0 {
        args.heartbeat_ms
    } else {
        hello["d"]["heartbeat_interval"].as_u64().unwrap_or(41250)
    };
    let resumed = resume.is_some();
    let first = match &resume {
        Some((sid, seq)) => json!({"op": 6, "d": {"token": token, "session_id": sid, "seq": seq}}),
        None => {
            json!({"op": 2, "d": {"token": token, "capabilities": 16381, "properties": {"os": "Linux", "browser": "load"}, "presence": {"status": "online"}}})
        }
    };
    sink.send(Message::Text(first.to_string().into())).await?;
    let mut seq = resume.as_ref().map(|r| r.1).unwrap_or(0);
    let mut sid = resume.map(|r| r.0).unwrap_or_default();
    loop {
        let v = read(&mut stream, &mut dec).await?;
        if let Some(s) = v["s"].as_u64() {
            seq = s;
        }
        match (v["op"].as_u64(), v["t"].as_str()) {
            (Some(0), Some("READY")) => {
                sid = v["d"]["session_id"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                break;
            }
            (Some(0), Some("RESUMED")) => break,
            (Some(9), _) => anyhow::bail!("invalid session"),
            _ => {}
        }
    }
    stats
        .ready_ms
        .lock()
        .unwrap()
        .push(t0.elapsed().as_millis() as u32);
    if !resumed {
        if let Some((g, c)) = lazy {
            let sub = json!({"op": 14, "d": {"guild_id": g, "typing": true, "activities": true, "threads": true, "channels": {c: [[0, 99]]}}});
            sink.send(Message::Text(sub.to_string().into())).await?;
        }
    }

    let (tx, mut rx) = mpsc::unbounded_channel::<Cmd>();
    let stats = stats.clone();
    let task = tokio::spawn(async move {
        let mut beat = tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_millis(hb),
            Duration::from_millis(hb),
        );
        loop {
            tokio::select! {
                _ = beat.tick() => {
                    if sink.send(Message::Text(json!({"op": 1, "d": seq}).to_string().into())).await.is_err() {
                        stats.closed("send failed");
                        return None;
                    }
                }
                c = rx.recv() => match c {
                    Some(Cmd::Send(v)) => {
                        if sink.send(Message::Text(v.to_string().into())).await.is_err() {
                            stats.closed("send failed");
                            return None;
                        }
                    }
                    Some(Cmd::Drop) => {
                        // An abrupt drop leaves the session resumable.
                        drop(sink);
                        drop(stream);
                        return Some((sid, seq));
                    }
                    None => {
                        let _ = sink.send(Message::Close(Some(tokio_tungstenite::tungstenite::protocol::CloseFrame { code: 1000.into(), reason: "".into() }))).await;
                        return None;
                    }
                },
                m = stream.next() => {
                    let m = match m {
                        Some(Ok(m)) => m,
                        Some(Err(e)) => { stats.closed(format!("error: {e}")); return None; }
                        None => { stats.closed("eof"); return None; }
                    };
                    let b = match m {
                        Message::Text(t) => t.as_bytes().to_vec(),
                        Message::Binary(b) => b.to_vec(),
                        Message::Close(f) => { stats.closed(format!("close {}", f.map(|f| u16::from(f.code)).unwrap_or(1005))); return None; }
                        _ => continue,
                    };
                    stats.bytes.fetch_add(b.len() as u64, Ordering::Relaxed);
                    let Some(plain) = dec.decode(&b) else { stats.closed("bad compression"); return None; };
                    let Ok(v) = serde_json::from_slice::<Value>(&plain) else { stats.err("bad json"); continue; };
                    if let Some(s) = v["s"].as_u64() { seq = s; }
                    match v["op"].as_u64() {
                        Some(0) => {
                            stats.dispatches.fetch_add(1, Ordering::Relaxed);
                            match v["t"].as_str() {
                                Some("MESSAGE_CREATE") => {
                                    stats.msg_received.fetch_add(1, Ordering::Relaxed);
                                    if let Some(t) = v["d"]["content"].as_str().and_then(|c| c.strip_prefix("t=")).and_then(|t| t.parse::<u64>().ok()) {
                                        let lat = now_us().saturating_sub(t).min(u32::MAX as u64) as u32;
                                        stats.fanout_us.lock().unwrap().push(lat);
                                    }
                                }
                                Some("GUILD_MEMBER_LIST_UPDATE") => { stats.list_updates.fetch_add(1, Ordering::Relaxed); }
                                Some("PRESENCE_UPDATE") => { stats.presence_received.fetch_add(1, Ordering::Relaxed); }
                                _ => {}
                            }
                        }
                        // A restarting server asks clients to come back: resume, like a real client.
                        Some(7) => { stats.asked_reconnect.fetch_add(1, Ordering::Relaxed); return Some((sid, seq)); }
                        Some(9) => { stats.closed("invalid session (op 9)"); return None; }
                        _ => {}
                    }
                }
            }
        }
    });
    Ok(Client { tx, task })
}

fn rss_of(pid: Option<u32>) -> String {
    let Some(pid) = pid else { return String::new() };
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let rss = status
        .lines()
        .find(|l| l.starts_with("VmRSS"))
        .map(|l| l.split_whitespace().nth(1).unwrap_or("0").to_string())
        .unwrap_or_default();
    let fds = std::fs::read_dir(format!("/proc/{pid}/fd"))
        .map(|d| d.count())
        .unwrap_or(0);
    format!(
        " | server rss={}MB fds={fds}",
        rss.parse::<u64>().unwrap_or(0) / 1024
    )
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let server_pid: Option<u32> = std::env::var("DCB_PID").ok().and_then(|p| p.parse().ok());
    let http = Arc::new(Http {
        c: reqwest::Client::builder()
            .pool_max_idle_per_host(256)
            .build()?,
        base: args.api.clone(),
    });
    let cache = setup(&args, &http).await?;
    let stats = Arc::new(Stats::default());
    let lazy = args
        .lazy
        .then(|| (cache.guild_id.clone(), cache.channel_id.clone()));

    // Connect everyone.
    let t0 = Instant::now();
    let results: Vec<(usize, anyhow::Result<Client>)> =
        futures::stream::iter(cache.tokens.iter().cloned().enumerate())
            .map(|(i, tok)| {
                let (args, stats, lazy) = (args.clone(), stats.clone(), lazy.clone());
                async move { (i, connect(&args, &gateway_for(&args, i), &stats, &tok, None, lazy).await) }
            })
            .buffer_unordered(args.connect_concurrency)
            .collect()
            .await;
    let mut clients: Vec<Option<Client>> = (0..cache.tokens.len()).map(|_| None).collect();
    for (i, r) in results {
        match r {
            Ok(c) => clients[i] = Some(c),
            Err(e) => stats.err(format!("connect: {e}")),
        }
    }
    let up = clients.iter().filter(|c| c.is_some()).count();
    println!(
        "{up}/{} connections ready in {:.1}s{}",
        cache.tokens.len(),
        t0.elapsed().as_secs_f64(),
        rss_of(server_pid)
    );
    summary("READY latency", "ms", &stats.ready_ms);

    for round in 1..=args.soak {
        let before_msgs = stats.msg_received.load(Ordering::Relaxed);
        let before_disp = stats.dispatches.load(Ordering::Relaxed);
        let before_bytes = stats.bytes.load(Ordering::Relaxed);
        let t0 = Instant::now();
        let end = t0 + Duration::from_secs(args.duration);
        let mut drivers = tokio::task::JoinSet::new();
        // Message senders: posted over REST, timed by content.
        if args.messages_per_sec > 0.0 {
            let (http, stats, cache_ch, toks) = (
                http.clone(),
                stats.clone(),
                cache.channel_id.clone(),
                cache.tokens.clone(),
            );
            let rate = args.messages_per_sec;
            drivers.spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs_f64(1.0 / rate));
                let mut i = 0usize;
                let mut inflight = tokio::task::JoinSet::new();
                while Instant::now() < end {
                    tick.tick().await;
                    i += 1;
                    let (http, stats, ch, tok) = (
                        http.clone(),
                        stats.clone(),
                        cache_ch.clone(),
                        toks[i % toks.len().min(50)].clone(),
                    );
                    inflight.spawn(async move {
                        let t = Instant::now();
                        match http
                            .req(
                                reqwest::Method::POST,
                                &format!("/channels/{ch}/messages"),
                                Some(&tok),
                                Some(json!({"content": format!("t={}", now_us())})),
                            )
                            .await
                        {
                            Ok((200, _)) => stats
                                .post_ms
                                .lock()
                                .unwrap()
                                .push(t.elapsed().as_millis() as u32),
                            Ok((s, v)) => stats.err(format!("post message {s}: {}", v["message"])),
                            Err(e) => stats.err(format!("post message: {e}")),
                        }
                    });
                    while inflight.try_join_next().is_some() {}
                }
                while inflight.join_next().await.is_some() {}
            });
        }
        if args.typing_per_sec > 0.0 {
            let (http, stats, ch, toks) = (
                http.clone(),
                stats.clone(),
                cache.channel_id.clone(),
                cache.tokens.clone(),
            );
            let rate = args.typing_per_sec;
            drivers.spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs_f64(1.0 / rate));
                let mut i = 0usize;
                while Instant::now() < end {
                    tick.tick().await;
                    i += 1;
                    let (http, stats, ch, tok) = (
                        http.clone(),
                        stats.clone(),
                        ch.clone(),
                        toks[i % toks.len()].clone(),
                    );
                    tokio::spawn(async move {
                        if let Ok((s, _)) = http
                            .req(
                                reqwest::Method::POST,
                                &format!("/channels/{ch}/typing"),
                                Some(&tok),
                                None,
                            )
                            .await
                        {
                            if s != 204 && s != 200 {
                                stats.err(format!("typing {s}"));
                            }
                        }
                    });
                }
            });
        }
        if args.presence_per_sec > 0.0 {
            let senders: Vec<mpsc::UnboundedSender<Cmd>> =
                clients.iter().flatten().map(|c| c.tx.clone()).collect();
            let rate = args.presence_per_sec;
            drivers.spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs_f64(1.0 / rate));
                let mut i = 0usize;
                let statuses = ["online", "idle", "dnd"];
                while Instant::now() < end && !senders.is_empty() {
                    tick.tick().await;
                    i += 1;
                    let st = statuses[(i / senders.len()) % 3];
                    let _ = senders[i % senders.len()].send(Cmd::Send(json!({"op": 3, "d": {"status": st, "since": 0, "activities": [], "afk": false}})));
                }
            });
        }
        let mut last = Instant::now();
        while drivers.try_join_next().is_some() || !drivers.is_empty() {
            tokio::select! {
                _ = drivers.join_next() => {}
                _ = tokio::time::sleep(Duration::from_secs(10)) => {}
            }
            if last.elapsed() >= Duration::from_secs(10) {
                last = Instant::now();
                println!(
                    "  [{:>4}s] dispatches={} messages={} list_updates={} presences={}{}",
                    t0.elapsed().as_secs(),
                    stats.dispatches.load(Ordering::Relaxed) - before_disp,
                    stats.msg_received.load(Ordering::Relaxed) - before_msgs,
                    stats.list_updates.load(Ordering::Relaxed),
                    stats.presence_received.load(Ordering::Relaxed),
                    rss_of(server_pid)
                );
            }
        }
        // Let the tail of the fan-out arrive.
        tokio::time::sleep(Duration::from_secs(3)).await;
        if args.rest_burst > 0 {
            let t = Instant::now();
            let res: Vec<()> = futures::stream::iter(0..args.rest_burst)
                .map(|i| {
                    let (http, stats, ch, tok) = (
                        http.clone(),
                        stats.clone(),
                        cache.channel_id.clone(),
                        cache.tokens[i % cache.tokens.len()].clone(),
                    );
                    async move {
                        let t = Instant::now();
                        match http
                            .req(
                                reqwest::Method::GET,
                                &format!("/channels/{ch}/messages?limit=50"),
                                Some(&tok),
                                None,
                            )
                            .await
                        {
                            Ok((200, _)) => stats
                                .rest_ms
                                .lock()
                                .unwrap()
                                .push(t.elapsed().as_millis() as u32),
                            Ok((s, _)) => stats.err(format!("rest read {s}")),
                            Err(e) => stats.err(format!("rest read: {e}")),
                        }
                    }
                })
                .buffer_unordered(256)
                .collect()
                .await;
            println!(
                "  REST burst of {} reads in {:.2}s",
                res.len(),
                t.elapsed().as_secs_f64()
            );
        }
        let secs = t0.elapsed().as_secs_f64();
        let alive = clients
            .iter()
            .flatten()
            .filter(|c| !c.task.is_finished())
            .count();
        println!(
            "round {round}: {:.0}s, {alive}/{} connections alive, {} dispatches ({:.0}/s), {} MESSAGE_CREATE, {:.1} MB received{}",
            secs,
            clients.len(),
            stats.dispatches.load(Ordering::Relaxed) - before_disp,
            (stats.dispatches.load(Ordering::Relaxed) - before_disp) as f64 / secs,
            stats.msg_received.load(Ordering::Relaxed) - before_msgs,
            (stats.bytes.load(Ordering::Relaxed) - before_bytes) as f64 / 1e6,
            rss_of(server_pid)
        );
        summary("POST message", "ms", &stats.post_ms);
        summary("fan-out latency", "us", &stats.fanout_us);
        summary("REST read", "ms", &stats.rest_ms);

        // Churn: drop 10% of connections; resume half, re-identify the rest.
        if round < args.soak {
            // Bring back clients a restarting server asked to reconnect: RESUME on the
            // next gateway, or identify again when no process has the session any more.
            let mut back = (0usize, 0usize);
            for idx in 0..clients.len() {
                if !clients[idx].as_ref().is_some_and(|c| c.task.is_finished()) {
                    continue;
                }
                let c = clients[idx].take().unwrap();
                let Some(session) = c.task.await.ok().flatten() else {
                    continue;
                };
                let gw = gateway_for(&args, idx + 1);
                let c = match connect(&args, &gw, &stats, &cache.tokens[idx], Some(session), lazy.clone()).await {
                    Ok(c) => {
                        back.0 += 1;
                        Ok(c)
                    }
                    Err(_) => {
                        back.1 += 1;
                        connect(&args, &gw, &stats, &cache.tokens[idx], None, lazy.clone()).await
                    }
                };
                match c {
                    Ok(c) => clients[idx] = Some(c),
                    Err(e) => stats.err(format!("reconnect after opcode 7: {e}")),
                }
            }
            if back != (0, 0) {
                println!("  came back after opcode 7: {} resumed, {} identified again", back.0, back.1);
            }
            let n = clients.len() / 10;
            for i in 0..n {
                let idx = (round * 7919 + i * 13) % clients.len();
                let Some(c) = clients[idx].take() else {
                    continue;
                };
                let _ = c.tx.send(Cmd::Drop);
                let session = c.task.await.ok().flatten();
                let resume = if i % 2 == 0 { session } else { None };
                let gw = gateway_for(&args, if resume.is_some() { idx + 1 } else { idx });
                match connect(&args, &gw, &stats, &cache.tokens[idx], resume, lazy.clone()).await {
                    Ok(c) => clients[idx] = Some(c),
                    Err(e) => stats.err(format!("reconnect: {e}")),
                }
            }
            summary("reconnect latency", "ms", &stats.ready_ms);
        }
    }

    let asked = stats.asked_reconnect.load(Ordering::Relaxed);
    if asked > 0 {
        println!("asked to reconnect (opcode 7): {asked}");
    }
    let closes = std::mem::take(&mut *stats.closes.lock().unwrap());
    if !closes.is_empty() {
        println!("unexpected closes: {closes:?}");
    }
    let errors = std::mem::take(&mut *stats.errors.lock().unwrap());
    if !errors.is_empty() {
        println!("errors: {errors:?}");
    }
    let tasks: Vec<_> = clients
        .into_iter()
        .flatten()
        .map(|c| {
            drop(c.tx);
            c.task
        })
        .collect();
    let _ = tokio::time::timeout(Duration::from_secs(5), futures::future::join_all(tasks)).await;
    println!("done{}", rss_of(server_pid));
    if !closes.is_empty() || !errors.is_empty() {
        std::process::exit(1);
    }
    Ok(())
}
