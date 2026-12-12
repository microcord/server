//! Link previews ("unfurling"): turns URLs in message content into embeds,
//! the way Discord's link embedder does, then sends a partial MESSAGE_UPDATE.
//!
//! Fetching arbitrary URLs from the server is a classic SSRF hole, so by default
//! every resolved address must be public (no loopback, private, link-local,
//! CGNAT, multicast or reserved ranges), IP-literal URLs are checked the same
//! way, redirects are capped and re-checked, and responses are size and time
//! limited. When `embeds.proxy` is set the proxy resolves names, so the address
//! check applies only to IP literals; restrict the proxy itself in that case.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use serde_json::{json, Map, Value};

use crate::bus::Target;
use crate::config::EmbedsConfig;
use crate::state::State;

/// Message flag that turns previews off.
pub const SUPPRESS_EMBEDS: i64 = 1 << 2;

pub struct Unfurler {
    client: reqwest::Client,
    cfg: EmbedsConfig,
    cache: DashMap<String, (Instant, Option<Value>)>,
    /// Public CDN base, for media proxy links.
    cdn: String,
    secret: String,
}

fn sign(secret: &str, msg: &str) -> String {
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(format!("media-proxy:{secret}").as_bytes()).expect("hmac key");
    mac.update(msg.as_bytes());
    mac.finalize().into_bytes()[..12].iter().map(|b| format!("{b:02x}")).collect()
}

/// True for addresses that are reachable on the public internet.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (64..128).contains(&o[1]))
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || o[0] >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let s = v6.segments();
            // NAT64 well-known prefix carries an IPv4 address in the low bits.
            if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
                let o = v6.octets();
                return is_public(IpAddr::V4(std::net::Ipv4Addr::new(o[12], o[13], o[14], o[15])));
            }
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0x2001 && s[1] == 0x0db8))
        }
    }
}

/// DNS resolver that drops non-public addresses.
struct GuardedResolver {
    allow_private: bool,
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let allow = self.allow_private;
        Box::pin(async move {
            let host = name.as_str().to_string();
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0)).await?.filter(|a| allow || is_public(a.ip())).collect();
            if addrs.is_empty() {
                return Err(format!("{host} resolves to no public address").into());
            }
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

fn host_allowed(cfg: &EmbedsConfig, url: &reqwest::Url) -> bool {
    if !matches!(url.scheme(), "http" | "https") {
        return false;
    }
    let Some(host) = url.host_str() else { return false };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if cfg.blocked_hosts.iter().any(|b| host == *b || host.ends_with(&format!(".{b}"))) {
        return false;
    }
    if host == "localhost" || host.ends_with(".localhost") {
        return cfg.allow_private_networks;
    }
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    match bare.parse::<IpAddr>() {
        Ok(ip) => cfg.allow_private_networks || is_public(ip),
        Err(_) => true,
    }
}

/// Whether the server may post to `url` (interaction endpoints and the like).
pub fn outbound_allowed(url: &reqwest::Url, allow_private: bool) -> bool {
    let cfg = EmbedsConfig { allow_private_networks: allow_private, blocked_hosts: vec![], ..EmbedsConfig::default() };
    host_allowed(&cfg, url)
}

/// HTTP client for posting to developer-supplied URLs: no redirects, and names
/// must resolve to public addresses unless `allow_private`.
pub fn outbound_client(allow_private: bool, timeout_ms: u64) -> reqwest::Client {
    reqwest::Client::builder()
        .user_agent("Discord-Interactions/1.0 (+https://discord.com)")
        .timeout(Duration::from_millis(timeout_ms))
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(GuardedResolver { allow_private }))
        .no_proxy()
        .build()
        .expect("http client")
}

/// Reads a response body, counting bytes after any decompression, and gives
/// up once it passes `max`. Keeps a hostile server from sending a huge or
/// highly compressed body into memory.
pub async fn read_capped(mut res: reqwest::Response, max: usize) -> Option<Vec<u8>> {
    if res.content_length().is_some_and(|l| l as usize > max) {
        return None;
    }
    let mut body = Vec::new();
    while let Some(chunk) = res.chunk().await.ok()? {
        if body.len() + chunk.len() > max {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    Some(body)
}

/// URLs in message content that Discord would preview: http(s) links not
/// wrapped in `<...>`, with trailing punctuation trimmed. Deduplicated.
pub fn extract_urls(content: &str, max: usize) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    let mut rest = content;
    let mut offset = 0;
    while let Some(i) = rest.find("http") {
        let start = offset + i;
        let tail = &content[start..];
        if !(tail.starts_with("http://") || tail.starts_with("https://")) {
            offset = start + 4;
            rest = &content[offset..];
            continue;
        }
        let end = tail.find(|c: char| c.is_whitespace() || c == '<' || c == '>' || c == '"' || c == '|').unwrap_or(tail.len());
        let mut url = &tail[..end];
        while let Some(last) = url.chars().last() {
            let unbalanced_paren = last == ')' && url.matches('(').count() < url.matches(')').count();
            if ".,:;!?'*_~".contains(last) || unbalanced_paren {
                url = &url[..url.len() - last.len_utf8()];
            } else {
                break;
            }
        }
        let suppressed = start > 0 && content[..start].ends_with('<') && tail[end..].starts_with('>');
        if !suppressed && url.len() > "https://".len() && !out.iter().any(|u| u == url) {
            out.push(url.to_string());
            if out.len() >= max {
                break;
            }
        }
        offset = start + end.max(1);
        rest = &content[offset.min(content.len())..];
    }
    out
}

const MAX_META_TAGS: usize = 256;

/// Pulls `<meta>` properties and `<title>` out of an HTML head. Not a full
/// parser, but tolerant of attribute order, quoting and case.
fn meta_tags(html: &str) -> (Map<String, Value>, Option<String>) {
    let lower = html.to_ascii_lowercase();
    let mut meta = Map::new();
    let head_end = lower.find("</head").unwrap_or(lower.len());
    let mut pos = 0;
    while let Some(i) = lower[pos..head_end].find("<meta") {
        let start = pos + i;
        let end = lower[start..].find('>').map(|e| start + e).unwrap_or(lower.len());
        let attrs = parse_attrs(&html[start + 5..end]);
        let key = attrs.get("property").or_else(|| attrs.get("name")).or_else(|| attrs.get("itemprop")).map(|k| k.to_ascii_lowercase());
        if let (Some(k), Some(v)) = (key, attrs.get("content")) {
            meta.entry(k).or_insert_with(|| Value::String(html_unescape(v)));
        }
        pos = end.min(head_end);
        if meta.len() >= MAX_META_TAGS {
            break;
        }
    }
    let title = lower.find("<title").and_then(|i| {
        let open = lower[i..].find('>')? + i + 1;
        let close = lower[open..].find("</title")? + open;
        Some(html_unescape(html[open..close].trim()))
    });
    (meta, title.filter(|t| !t.is_empty()))
}

fn parse_attrs(s: &str) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') {
            i += 1;
        }
        let ks = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'=' && b[i] != b'/' {
            i += 1;
        }
        let key = s[ks..i].to_ascii_lowercase();
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < b.len() && b[i] == b'=' {
            i += 1;
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            let val = if i < b.len() && (b[i] == b'"' || b[i] == b'\'') {
                let q = b[i];
                i += 1;
                let vs = i;
                while i < b.len() && b[i] != q {
                    i += 1;
                }
                let v = &s[vs..i];
                i += 1;
                v
            } else {
                let vs = i;
                while i < b.len() && !b[i].is_ascii_whitespace() {
                    i += 1;
                }
                &s[vs..i]
            };
            if !key.is_empty() {
                out.insert(key, val.to_string());
            }
        } else if ks == i {
            i += 1;
        }
    }
    out
}

fn html_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        let Some(semi) = tail.as_bytes().iter().take(12).position(|b| *b == b';') else {
            out.push('&');
            rest = &tail[1..];
            continue;
        };
        let ent = &tail[1..semi];
        let ch = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" | "#39" => Some('\''),
            "nbsp" => Some('\u{a0}'),
            e if e.starts_with("#x") || e.starts_with("#X") => u32::from_str_radix(&e[2..], 16).ok().and_then(char::from_u32),
            e if e.starts_with('#') => e[1..].parse().ok().and_then(char::from_u32),
            _ => None,
        };
        match ch {
            Some(c) => {
                out.push(c);
                rest = &tail[semi + 1..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

fn media(px: &dyn Fn(&str) -> String, url: &str, w: Option<u64>, h: Option<u64>) -> Value {
    let mut m = json!({"url": url, "proxy_url": px(url)});
    if let (Some(w), Some(h)) = (w, h) {
        m["width"] = json!(w);
        m["height"] = json!(h);
    }
    m
}

/// Builds an embed from a page's metadata. `None` when there is nothing to show.
pub fn html_embed(px: &dyn Fn(&str) -> String, page_url: &reqwest::Url, html: &str) -> Option<Value> {
    let (meta, title) = meta_tags(html);
    let get = |k: &str| meta.get(k).and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty());
    let abs = |u: &str| page_url.join(u).ok().filter(|u| matches!(u.scheme(), "http" | "https")).map(|u| u.to_string());
    let num = |k: &str| get(k).and_then(|v| v.parse::<u64>().ok());

    let title = get("og:title").or_else(|| get("twitter:title")).map(str::to_string).or(title);
    let description = get("og:description").or_else(|| get("twitter:description")).or_else(|| get("description"));
    let image = get("og:image:secure_url").or_else(|| get("og:image")).or_else(|| get("og:image:url")).or_else(|| get("twitter:image")).or_else(|| get("twitter:image:src")).and_then(abs);
    let video = get("og:video:secure_url").or_else(|| get("og:video:url")).or_else(|| get("og:video")).and_then(abs);
    if title.is_none() && description.is_none() && image.is_none() {
        return None;
    }
    let canonical = get("og:url").and_then(abs).unwrap_or_else(|| page_url.to_string());
    let kind = match (get("og:type"), video.is_some()) {
        (_, true) => "video",
        (Some("article"), _) => "article",
        _ => "link",
    };
    let mut e = json!({"type": kind, "url": canonical});
    if let Some(t) = title {
        e["title"] = json!(truncate(&t, 256));
    }
    if let Some(d) = description {
        e["description"] = json!(truncate(d, 350));
    }
    if let Some(site) = get("og:site_name") {
        e["provider"] = json!({"name": truncate(site, 256)});
    }
    if let Some(c) = get("theme-color").and_then(|c| c.strip_prefix('#')).and_then(|c| u32::from_str_radix(c, 16).ok()) {
        e["color"] = json!(c);
    }
    if let Some(img) = image {
        let m = media(px, &img, num("og:image:width"), num("og:image:height"));
        if get("twitter:card") == Some("summary_large_image") {
            e["image"] = m;
        } else {
            e["thumbnail"] = m;
        }
    }
    if let Some(v) = video {
        e["video"] = media(px, &v, num("og:video:width"), num("og:video:height"));
    }
    Some(e)
}

impl Unfurler {
    pub fn new(cfg: &EmbedsConfig, cdn: &str, secret: &str) -> anyhow::Result<Self> {
        let guard = cfg.clone();
        let redirects = cfg.max_redirects;
        let policy = reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() >= redirects {
                attempt.error("too many redirects")
            } else if !host_allowed(&guard, attempt.url()) {
                attempt.error("redirect to a blocked address")
            } else {
                attempt.follow()
            }
        });
        let mut b = reqwest::Client::builder()
            .user_agent(cfg.user_agent.clone())
            .timeout(Duration::from_millis(cfg.timeout_ms))
            .connect_timeout(Duration::from_millis(cfg.timeout_ms.min(3000)))
            .redirect(policy)
            .dns_resolver(Arc::new(GuardedResolver { allow_private: cfg.allow_private_networks }))
            .no_proxy();
        if let Some(p) = &cfg.proxy {
            b = b.proxy(reqwest::Proxy::all(p)?);
        }
        Ok(Self { client: b.build()?, cfg: cfg.clone(), cache: DashMap::new(), cdn: cdn.trim_end_matches('/').to_string(), secret: secret.to_string() })
    }

    /// CDN link that fetches `url` through the media proxy, so clients never
    /// contact third-party hosts directly. Off when `media_proxy` is false.
    pub fn proxy_url(&self, url: &str) -> String {
        if !self.cfg.media_proxy {
            return url.to_string();
        }
        use base64::Engine;
        let enc = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(url);
        let name = url.split(['?', '#']).next().unwrap_or("").rsplit('/').next().filter(|n| !n.is_empty() && n.len() < 100).unwrap_or("media");
        let name: String = name.chars().filter(|c| c.is_ascii_alphanumeric() || "._-".contains(*c)).collect();
        format!("{}/external/{}/{enc}/{}", self.cdn, sign(&self.secret, &enc), if name.is_empty() { "media".into() } else { name })
    }

    /// Checks a media proxy link and fetches what it points to.
    pub async fn proxy_fetch(&self, sig: &str, enc: &str) -> Option<(String, Vec<u8>)> {
        use base64::Engine;
        if !self.cfg.media_proxy || !crate::auth::ct_eq(sign(&self.secret, enc).as_bytes(), sig.as_bytes()) {
            return None;
        }
        let raw = String::from_utf8(base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(enc).ok()?).ok()?;
        self.fetch_media(&raw, self.cfg.media_proxy_max_bytes).await
    }

    /// Fetches an image or video (never SVG) through the same address guard,
    /// up to `max` bytes. Used by the media proxy and for webhook `avatar_url`.
    pub async fn fetch_media(&self, raw: &str, max: usize) -> Option<(String, Vec<u8>)> {
        let url = reqwest::Url::parse(raw).ok()?;
        if !host_allowed(&self.cfg, &url) {
            return None;
        }
        let mut res = self.client.get(url).send().await.ok()?;
        if !res.status().is_success() {
            return None;
        }
        let ctype = res.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_ascii_lowercase();
        if !(ctype.starts_with("image/") || ctype.starts_with("video/")) || ctype.contains("svg") {
            return None;
        }
        if res.content_length().is_some_and(|l| l as usize > max) {
            return None;
        }
        let mut body = Vec::new();
        while let Ok(Some(chunk)) = res.chunk().await {
            body.extend_from_slice(&chunk);
            if body.len() > max {
                return None;
            }
        }
        Some((ctype, body))
    }

    /// Fetches one URL and turns it into an embed. Cached for `cache_secs`.
    pub async fn embed_for(&self, raw: &str) -> Option<Value> {
        if let Some(hit) = self.cache.get(raw) {
            if hit.0.elapsed() < Duration::from_secs(self.cfg.cache_secs) {
                return hit.1.clone();
            }
        }
        let result = self.fetch(raw).await;
        if self.cache.len() >= self.cfg.cache_entries {
            self.cache.retain(|_, v| v.0.elapsed() < Duration::from_secs(self.cfg.cache_secs));
            if self.cache.len() >= self.cfg.cache_entries {
                self.cache.clear();
            }
        }
        self.cache.insert(raw.to_string(), (Instant::now(), result.clone()));
        result
    }

    async fn fetch(&self, raw: &str) -> Option<Value> {
        let url = reqwest::Url::parse(raw).ok()?;
        if !host_allowed(&self.cfg, &url) {
            return None;
        }
        let mut res = self.client.get(url.clone()).header("accept", "text/html,application/xhtml+xml,image/*;q=0.9,*/*;q=0.5").send().await.ok()?;
        if !res.status().is_success() {
            return None;
        }
        let final_url = res.url().clone();
        let ctype = res.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_ascii_lowercase();
        let limit = if ctype.starts_with("image/") { 64 * 1024 } else { self.cfg.max_bytes };
        let mut body = Vec::new();
        while let Ok(Some(chunk)) = res.chunk().await {
            body.extend_from_slice(&chunk);
            if body.len() >= limit {
                break;
            }
        }
        if ctype.starts_with("image/") {
            let (w, h) = crate::storage::image_size(&body).map(|(w, h)| (Some(w as u64), Some(h as u64))).unwrap_or((None, None));
            return Some(json!({"type": "image", "url": raw, "thumbnail": media(&|u| self.proxy_url(u), final_url.as_str(), w, h)}));
        }
        if ctype.starts_with("video/") {
            return Some(json!({"type": "video", "url": raw, "video": media(&|u| self.proxy_url(u), final_url.as_str(), None, None)}));
        }
        if !(ctype.contains("html") || ctype.is_empty()) {
            return None;
        }
        let html = String::from_utf8_lossy(&body);
        html_embed(&|u| self.proxy_url(u), &final_url, &html)
    }
}

/// Generated embeds have a non-"rich" type; user-supplied ones are "rich".
fn is_generated(e: &Value) -> bool {
    e.get("type").and_then(|t| t.as_str()).is_some_and(|t| t != "rich")
}

/// Unfurls the links in a message in the background and, when anything
/// changed, stores the embeds and sends a partial MESSAGE_UPDATE.
pub fn spawn(state: &State, target: Target, guild_id: Option<i64>, channel_id: i64, message_id: i64, content: String, flags: i64) {
    let Some(unfurler) = state.unfurler.clone() else { return };
    let state = state.clone();
    tokio::spawn(async move {
        let urls = if flags & SUPPRESS_EMBEDS != 0 { vec![] } else { extract_urls(&content, unfurler.cfg.max_per_message) };
        let mut generated = vec![];
        for u in &urls {
            if let Some(e) = unfurler.embed_for(u).await {
                generated.push(e);
            }
        }
        let Ok(Some(row)) = state.messages.get(channel_id, message_id).await else { return };
        // The content may have been edited while we fetched; a later task handles that.
        if row.content != content {
            return;
        }
        let current = row.embeds.0.as_array().cloned().unwrap_or_default();
        let mut next: Vec<Value> = current.iter().filter(|e| !is_generated(e)).cloned().collect();
        next.extend(generated);
        next.truncate(10);
        if next == current {
            return;
        }
        if sqlx::query("UPDATE messages SET embeds = $2 WHERE id = $1").bind(message_id).bind(sqlx::types::Json(Value::Array(next.clone()))).execute(&state.db).await.is_err() {
            return;
        }
        let mut ev = json!({"id": message_id.to_string(), "channel_id": channel_id.to_string(), "embeds": next});
        if let Some(g) = guild_id {
            ev["guild_id"] = json!(g.to_string());
        }
        state.dispatch(target, "MESSAGE_UPDATE", ev);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serves one canned HTTP response per connection.
    async fn serve(body: Vec<u8>, chunked: bool) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let body = body.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    let head = if chunked {
                        "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n".to_string()
                    } else {
                        format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len())
                    };
                    let _ = s.write_all(head.as_bytes()).await;
                    if chunked {
                        for part in body.chunks(8192) {
                            let _ = s.write_all(format!("{:x}\r\n", part.len()).as_bytes()).await;
                            let _ = s.write_all(part).await;
                            let _ = s.write_all(b"\r\n").await;
                        }
                        let _ = s.write_all(b"0\r\n\r\n").await;
                    } else {
                        let _ = s.write_all(&body).await;
                    }
                });
            }
        });
        format!("http://{addr}/")
    }

    #[tokio::test]
    async fn response_bodies_are_capped() {
        let client = outbound_client(true, 5000);
        for chunked in [false, true] {
            let big = serve(vec![b' '; 300 * 1024], chunked).await;
            assert!(read_capped(client.get(&big).send().await.unwrap(), 64 * 1024).await.is_none(), "chunked={chunked}");
            let small = serve(b"{\"type\":1}".to_vec(), chunked).await;
            assert_eq!(read_capped(client.get(&small).send().await.unwrap(), 64 * 1024).await.unwrap(), b"{\"type\":1}");
        }
    }

    #[test]
    fn meta_tags_stop_at_the_head() {
        let mut html = String::from("<html><head><meta property=\"og:title\" content=\"Hi\">");
        for i in 0..2000 {
            html.push_str(&format!("<meta name=\"k{i}\" content=\"v\">"));
        }
        html.push_str("</head><body><meta property=\"og:description\" content=\"late\"></body>");
        let (meta, _) = meta_tags(&html);
        assert_eq!(meta["og:title"], "Hi");
        assert!(meta.len() <= MAX_META_TAGS);
        assert!(!meta.contains_key("og:description"));
    }

    #[test]
    fn finds_urls() {
        let u = extract_urls("see https://a.example/x, and <https://b.example/> or (https://c.example/wiki/Foo_(bar)) http://d.example/!", 5);
        assert_eq!(u, vec!["https://a.example/x", "https://c.example/wiki/Foo_(bar)", "http://d.example/"]);
        assert!(extract_urls("httpfoo http:/x", 5).is_empty());
        assert_eq!(extract_urls("https://a.example https://a.example", 5).len(), 1);
    }

    #[test]
    fn public_addresses() {
        for bad in ["127.0.0.1", "10.1.2.3", "192.168.0.1", "172.16.5.5", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fd00::1", "fe80::1", "::ffff:127.0.0.1", "64:ff9b::a00:1"] {
            assert!(!is_public(bad.parse().unwrap()), "{bad}");
        }
        for ok in ["1.1.1.1", "93.184.216.34", "2606:4700::1111"] {
            assert!(is_public(ok.parse().unwrap()), "{ok}");
        }
    }

    #[test]
    fn reads_open_graph() {
        let html = r##"<html><head><title>Fallback</title>
            <meta property="og:title" content="Hello &amp; welcome">
            <meta content='A page' name=description>
            <meta property="og:site_name" content="Example">
            <meta property="og:image" content="/img.png"><meta name="twitter:card" content="summary_large_image">
            <meta name="theme-color" content="#5865F2"></head><body></body></html>"##;
        let px = |u: &str| u.to_string();
        let e = html_embed(&px, &reqwest::Url::parse("https://example.com/a/b").unwrap(), html).unwrap();
        assert_eq!(e["title"], "Hello & welcome");
        assert_eq!(e["description"], "A page");
        assert_eq!(e["provider"]["name"], "Example");
        assert_eq!(e["image"]["url"], "https://example.com/img.png");
        assert_eq!(e["color"], 0x5865F2);
        assert_eq!(e["type"], "link");
        assert!(html_embed(&px, &reqwest::Url::parse("https://e.com").unwrap(), "<html><body>nothing</body></html>").is_none());
    }
}
