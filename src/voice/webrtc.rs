//! WebRTC transport for browser clients: ICE-lite (STUN binding), DTLS-SRTP
//! and the SDP the voice gateway trades with them.
//!
//! The browser sends an SDP fragment in Select Protocol (`protocol: "webrtc"`)
//! with its ICE credentials, DTLS fingerprint and RTP header extensions. The
//! server answers in Session Description with an `sdp` holding its own ICE
//! credentials, fingerprint and one host candidate on the voice UDP port, from
//! which the browser builds its remote answer. Media then flows on that same
//! UDP socket: STUN, DTLS and SRTP are told apart by their first byte.
//!
//! Browsers pick their own SSRCs. The server rewrites them into the block it
//! assigned in Ready on the way in (and back on RTCP going out), so to everyone
//! else a browser looks like any other client.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use hmac::{Hmac, Mac};
use rand::Rng;
use serde_json::Value;
use sha1::Sha1;
use sha2::{Digest, Sha256};

use super::media::Layer;
use super::srtp;

/// The server's DTLS certificate, made once per process.
pub struct Cert {
    pub dtls: dimpl::DtlsCertificate,
    /// `sha-256 AA:BB:...`
    pub fingerprint: String,
    config: Arc<dimpl::Config>,
}

impl Cert {
    pub fn generate() -> anyhow::Result<Cert> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let mut params = rcgen::CertificateParams::new(vec!["microcord".into()])?;
        params.serial_number = Some(rcgen::SerialNumber::from(rand::random::<[u8; 16]>().to_vec()));
        let cert = params.self_signed(&key)?;
        let der = cert.der().to_vec();
        let fingerprint = format!("sha-256 {}", colon_hex(&Sha256::digest(&der)));
        let config = Arc::new(dimpl::Config::builder().build().map_err(|e| anyhow::anyhow!("dtls config: {e:?}"))?);
        Ok(Cert { dtls: dimpl::DtlsCertificate { certificate: der, private_key: key.serialize_der() }, fingerprint, config })
    }
}

fn colon_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(":")
}

fn parse_colon_hex(s: &str) -> Option<Vec<u8>> {
    s.split(':').map(|h| u8::from_str_radix(h, 16).ok()).collect()
}

/// What the server needs from the browser's SDP fragment.
#[derive(Debug, Default, Clone)]
pub struct Offer {
    pub ufrag: String,
    pub pwd: String,
    /// (hash algorithm, digest), one per `a=fingerprint` line.
    pub fingerprints: Vec<(String, Vec<u8>)>,
    /// RTP header extension id -> URI.
    pub extmap: HashMap<u8, String>,
}

impl Offer {
    pub fn parse(sdp: &str) -> Option<Offer> {
        let mut o = Offer::default();
        for line in sdp.lines().map(str::trim) {
            if let Some(v) = line.strip_prefix("a=ice-ufrag:") {
                o.ufrag = v.to_string();
            } else if let Some(v) = line.strip_prefix("a=ice-pwd:") {
                o.pwd = v.to_string();
            } else if let Some(v) = line.strip_prefix("a=fingerprint:") {
                let (alg, fp) = v.split_once(' ')?;
                o.fingerprints.push((alg.to_ascii_lowercase(), parse_colon_hex(fp.trim())?));
            } else if let Some(v) = line.strip_prefix("a=extmap:") {
                let mut it = v.split_whitespace();
                let id = it.next()?.split('/').next()?.parse().ok()?;
                if let Some(uri) = it.next() {
                    o.extmap.insert(id, uri.to_string());
                }
            }
        }
        (!o.ufrag.is_empty() && !o.pwd.is_empty()).then_some(o)
    }
}

/// The `sdp` of Session Description for a WebRTC client.
pub fn answer_sdp(ip: &str, port: u16, ufrag: &str, pwd: &str, fingerprint: &str) -> String {
    let fam = if ip.contains(':') { "IP6" } else { "IP4" };
    format!(
        "m=audio {port} ICE/SDP\na=fingerprint:{fingerprint}\nc=IN {fam} {ip}\na=rtcp:{port}\na=ice-ufrag:{ufrag}\na=ice-pwd:{pwd}\na=ice-lite\na=fingerprint:{fingerprint}\na=candidate:1 1 UDP 2130706431 {ip} {port} typ host\n"
    )
}

fn random_token(n: usize) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut r = rand::thread_rng();
    (0..n).map(|_| CHARS[r.gen_range(0..CHARS.len())] as char).collect()
}

/// RTP header extension IDs a native (UDP) client uses.
pub fn native_extmap() -> HashMap<u8, String> {
    [
        (1, "urn:ietf:params:rtp-hdrext:ssrc-audio-level"),
        (2, "urn:ietf:params:rtp-hdrext:toffset"),
        (3, "http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time"),
        (4, "urn:3gpp:video-orientation"),
        (5, "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01"),
        (6, "http://www.webrtc.org/experiments/rtp-hdrext/playout-delay"),
        (7, "http://www.webrtc.org/experiments/rtp-hdrext/video-content-type"),
        (8, "http://www.webrtc.org/experiments/rtp-hdrext/video-timing"),
        (9, "https://discord.com/#rtp-hdrext/2018-07-29/speaker"),
        (10, "urn:ietf:params:rtp-hdrext:sdes:mid"),
        (11, "urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id"),
        (12, "urn:ietf:params:rtp-hdrext:sdes:repaired-rtp-stream-id"),
    ]
    .into_iter()
    .map(|(i, u)| (i, u.to_string()))
    .collect()
}

/// Rewrites the RTP header extensions of a packet split into the clear header
/// (ending with the 4-byte extension header) and the rest (extension body then
/// payload), from one ID map to another. Extensions the receiver has no ID for
/// are dropped.
pub fn remap_extensions(head: &mut Vec<u8>, rest: &mut Vec<u8>, from: &HashMap<u8, String>, to: &HashMap<u8, String>) {
    if head.len() < 16 || head[0] & 0x10 == 0 || from == to {
        return;
    }
    let h = head.len();
    let profile = u16::from_be_bytes([head[h - 4], head[h - 3]]);
    let len = 4 * u16::from_be_bytes([head[h - 2], head[h - 1]]) as usize;
    if rest.len() < len {
        return;
    }
    let body = &rest[..len];
    let mut elems: Vec<(u8, &[u8])> = vec![];
    let mut i = 0;
    if profile == 0xBEDE {
        while i < body.len() {
            let b = body[i];
            if b == 0 {
                i += 1;
                continue;
            }
            let (id, l) = (b >> 4, (b & 0x0f) as usize + 1);
            if id == 15 || i + 1 + l > body.len() {
                break;
            }
            elems.push((id, &body[i + 1..i + 1 + l]));
            i += 1 + l;
        }
    } else if profile & 0xfff0 == 0x1000 {
        while i + 1 < body.len() {
            let id = body[i];
            if id == 0 {
                i += 1;
                continue;
            }
            let l = body[i + 1] as usize;
            if i + 2 + l > body.len() {
                break;
            }
            elems.push((id, &body[i + 2..i + 2 + l]));
            i += 2 + l;
        }
    } else {
        return;
    }
    let by_uri: HashMap<&str, u8> = to.iter().map(|(i, u)| (u.as_str(), *i)).collect();
    let mapped: Vec<(u8, &[u8])> = elems.into_iter().filter_map(|(id, data)| Some((*by_uri.get(from.get(&id)?.as_str())?, data))).collect();
    let one_byte = mapped.iter().all(|(id, d)| *id <= 14 && (1..=16).contains(&d.len()));
    let mut nb = vec![];
    for (id, d) in &mapped {
        if one_byte {
            nb.push((id << 4) | (d.len() as u8 - 1));
        } else {
            nb.push(*id);
            nb.push(d.len() as u8);
        }
        nb.extend_from_slice(d);
    }
    while nb.len() % 4 != 0 {
        nb.push(0);
    }
    let payload = rest[len..].to_vec();
    head.truncate(h - 4);
    if mapped.is_empty() {
        head[0] &= !0x10;
        *rest = payload;
        return;
    }
    head.extend_from_slice(&(if one_byte { 0xBEDEu16 } else { 0x1000 }).to_be_bytes());
    head.extend_from_slice(&((nb.len() / 4) as u16).to_be_bytes());
    nb.extend_from_slice(&payload);
    *rest = nb;
}

/// The most browser SSRCs one connection may alias to the server's.
pub const MAX_SSRC_ALIASES: usize = 64;

/// Turns a browser's op 12 into the SSRCs the server assigned, remembering
/// which browser SSRC stands for which.
pub fn translate_video(d: &Value, audio_ssrc: u32, assigned: &[Layer], map: &mut HashMap<u32, u32>) -> Value {
    let mut d = d.clone();
    // The browser picks these numbers, so a client resending op 12 with new ones
    // mustn't grow the map without end (op 5 has the same cap).
    let room = |map: &HashMap<u32, u32>, from: u32| map.len() < MAX_SSRC_ALIASES || map.contains_key(&from);
    let mut set = |v: &mut Value, to: u32| {
        if let Some(from) = v.as_u64().filter(|x| *x != 0) {
            if room(map, from as u32) {
                map.insert(from as u32, to);
            }
            *v = to.into();
        }
    };
    if let Some(v) = d.get_mut("audio_ssrc") {
        set(v, audio_ssrc);
    }
    let mut first = None;
    if let Some(streams) = d.get_mut("streams").and_then(|s| s.as_array_mut()) {
        for (i, s) in streams.iter_mut().enumerate() {
            let Some(l) = assigned.get(i) else { break };
            let was = s.get("ssrc").and_then(|v| v.as_u64());
            if let Some(v) = s.get_mut("ssrc") {
                set(v, l.ssrc);
            }
            if let Some(v) = s.get_mut("rtx_ssrc") {
                set(v, l.rtx_ssrc);
            }
            if first.is_none() {
                first = was.map(|w| (w, i));
            }
        }
    }
    let top_video = d.get("video_ssrc").and_then(|v| v.as_u64()).unwrap_or(0);
    if let Some(l) = assigned.first() {
        if top_video != 0 && !map.contains_key(&(top_video as u32)) && room(map, top_video as u32) {
            map.insert(top_video as u32, l.ssrc);
        }
        if let Some(rtx) = d.get("rtx_ssrc").and_then(|v| v.as_u64()).filter(|x| *x != 0) {
            let target = first.filter(|(w, _)| *w == top_video).and_then(|(_, i)| assigned.get(i)).unwrap_or(l).rtx_ssrc;
            if room(map, rtx as u32) {
                map.entry(rtx as u32).or_insert(target);
            }
        }
    }
    for k in ["video_ssrc", "rtx_ssrc"] {
        if let Some(v) = d.get_mut(k) {
            if let Some(from) = v.as_u64().filter(|x| *x != 0) {
                if let Some(to) = map.get(&(from as u32)) {
                    *v = (*to).into();
                }
            }
        }
    }
    d
}

pub mod stun {
    use super::*;

    pub const COOKIE: u32 = 0x2112_A442;
    const BINDING_REQUEST: u16 = 0x0001;
    const BINDING_SUCCESS: u16 = 0x0101;
    const USERNAME: u16 = 0x0006;
    const MESSAGE_INTEGRITY: u16 = 0x0008;
    const XOR_MAPPED_ADDRESS: u16 = 0x0020;
    const FINGERPRINT: u16 = 0x8028;

    pub fn is_stun(pkt: &[u8]) -> bool {
        pkt.len() >= 20 && pkt[0] < 4 && pkt[4..8] == COOKIE.to_be_bytes() && pkt.len() == 20 + u16::from_be_bytes([pkt[2], pkt[3]]) as usize
    }

    pub struct Request<'a> {
        pub tid: [u8; 12],
        pub username: &'a str,
        integrity_at: Option<usize>,
    }

    fn attrs(pkt: &[u8]) -> impl Iterator<Item = (usize, u16, &[u8])> {
        let mut i = 20;
        std::iter::from_fn(move || {
            if i + 4 > pkt.len() {
                return None;
            }
            let t = u16::from_be_bytes([pkt[i], pkt[i + 1]]);
            let l = u16::from_be_bytes([pkt[i + 2], pkt[i + 3]]) as usize;
            if i + 4 + l > pkt.len() {
                return None;
            }
            let at = i;
            let v = &pkt[i + 4..i + 4 + l];
            i += 4 + l.div_ceil(4) * 4;
            Some((at, t, v))
        })
    }

    pub fn parse_request(pkt: &[u8]) -> Option<Request<'_>> {
        if !is_stun(pkt) || u16::from_be_bytes([pkt[0], pkt[1]]) != BINDING_REQUEST {
            return None;
        }
        let mut username = None;
        let mut integrity_at = None;
        for (at, t, v) in attrs(pkt) {
            match t {
                USERNAME => username = std::str::from_utf8(v).ok(),
                MESSAGE_INTEGRITY => integrity_at = Some(at),
                _ => {}
            }
        }
        Some(Request { tid: pkt[8..20].try_into().ok()?, username: username?, integrity_at })
    }

    fn integrity(msg: &[u8], key: &[u8]) -> [u8; 20] {
        let mut m = <Hmac<Sha1> as Mac>::new_from_slice(key).expect("any key length");
        m.update(msg);
        m.finalize().into_bytes().into()
    }

    /// Checks MESSAGE-INTEGRITY with the short-term credential `pwd`.
    pub fn verify(pkt: &[u8], req: &Request, pwd: &str) -> bool {
        let Some(at) = req.integrity_at else { return false };
        if pkt.len() < at + 24 {
            return false;
        }
        let mut msg = pkt[..at].to_vec();
        msg[2..4].copy_from_slice(&((at + 24 - 20) as u16).to_be_bytes());
        crate::auth::ct_eq(&integrity(&msg, pwd.as_bytes())[..], &pkt[at + 4..at + 24])
    }

    pub fn success(tid: &[u8; 12], from: SocketAddr, pwd: &str) -> Vec<u8> {
        let mut m = vec![];
        m.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
        m.extend_from_slice(&[0, 0]);
        m.extend_from_slice(&COOKIE.to_be_bytes());
        m.extend_from_slice(tid);
        let mut xor = vec![0u8];
        let port = from.port() ^ (COOKIE >> 16) as u16;
        match from.ip() {
            std::net::IpAddr::V4(ip) => {
                xor.push(1);
                xor.extend_from_slice(&port.to_be_bytes());
                xor.extend_from_slice(&(u32::from(ip) ^ COOKIE).to_be_bytes());
            }
            std::net::IpAddr::V6(ip) => {
                xor.push(2);
                xor.extend_from_slice(&port.to_be_bytes());
                let mut mask = COOKIE.to_be_bytes().to_vec();
                mask.extend_from_slice(tid);
                xor.extend(ip.octets().iter().zip(&mask).map(|(a, b)| a ^ b));
            }
        }
        push_attr(&mut m, XOR_MAPPED_ADDRESS, &xor);
        let len = (m.len() - 20 + 24) as u16;
        m[2..4].copy_from_slice(&len.to_be_bytes());
        let mi = integrity(&m, pwd.as_bytes());
        push_attr(&mut m, MESSAGE_INTEGRITY, &mi);
        let len = (m.len() - 20 + 8) as u16;
        m[2..4].copy_from_slice(&len.to_be_bytes());
        let fp = crc32fast::hash(&m) ^ 0x5354_554e;
        push_attr(&mut m, FINGERPRINT, &fp.to_be_bytes());
        m
    }

    fn push_attr(m: &mut Vec<u8>, t: u16, v: &[u8]) {
        m.extend_from_slice(&t.to_be_bytes());
        m.extend_from_slice(&(v.len() as u16).to_be_bytes());
        m.extend_from_slice(v);
        while !m.len().is_multiple_of(4) {
            m.push(0);
        }
    }

    /// A binding request, for tests.
    pub fn request(username: &str, pwd: &str) -> Vec<u8> {
        let mut m = vec![0, 1, 0, 0];
        m.extend_from_slice(&COOKIE.to_be_bytes());
        m.extend_from_slice(&rand::random::<[u8; 12]>());
        push_attr(&mut m, USERNAME, username.as_bytes());
        let len = (m.len() - 20 + 24) as u16;
        m[2..4].copy_from_slice(&len.to_be_bytes());
        let mi = integrity(&m, pwd.as_bytes());
        push_attr(&mut m, MESSAGE_INTEGRITY, &mi);
        m
    }
}

/// One browser's transport.
pub struct Rtc {
    pub ufrag: String,
    pub pwd: String,
    pub remote: Offer,
    pub state: Mutex<RtcState>,
}

pub struct RtcState {
    pub addr: Option<SocketAddr>,
    dtls: dimpl::Dtls,
    pub timeout: Option<Instant>,
    pub inbound: Option<srtp::Context>,
    pub outbound: Option<srtp::Context>,
    cert_ok: bool,
    keys: Option<(srtp::Profile, Vec<u8>)>,
    pub failed: bool,
    /// Browser SSRC -> assigned SSRC, and back.
    pub ssrc_in: HashMap<u32, u32>,
}

impl RtcState {
    pub fn ssrc_out(&self, assigned: u32) -> Option<u32> {
        self.ssrc_in.iter().find(|(_, a)| **a == assigned).map(|(b, _)| *b)
    }
}

impl Rtc {
    pub fn new(cert: &Cert, remote: Offer) -> Rtc {
        let now = Instant::now();
        let mut dtls = dimpl::Dtls::new_12(cert.config.clone(), cert.dtls.clone(), now);
        dtls.set_active(false);
        // The engine sets itself up on its first timeout.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| dtls.handle_timeout(now)));
        Rtc {
            ufrag: random_token(8),
            pwd: random_token(24),
            remote,
            state: Mutex::new(RtcState { addr: None, dtls, timeout: None, inbound: None, outbound: None, cert_ok: false, keys: None, failed: false, ssrc_in: HashMap::new() }),
        }
    }

    pub fn connected(&self) -> bool {
        let s = self.state.lock().unwrap();
        s.outbound.is_some() && s.addr.is_some()
    }

    /// Feeds a DTLS record; returns records to send back.
    pub fn on_dtls(&self, pkt: &[u8]) -> Vec<Vec<u8>> {
        let mut s = self.state.lock().unwrap();
        if s.failed {
            return vec![];
        }
        guarded(&mut s, |s| {
            if let Err(e) = s.dtls.handle_packet(pkt) {
                tracing::debug!("webrtc dtls: {e:?}");
            }
        });
        self.drain(&mut s)
    }

    pub fn on_timeout(&self, now: Instant) -> Vec<Vec<u8>> {
        let mut s = self.state.lock().unwrap();
        if s.failed || !s.timeout.is_some_and(|t| t <= now) {
            return vec![];
        }
        guarded(&mut s, |s| {
            if let Err(e) = s.dtls.handle_timeout(now) {
                tracing::debug!("webrtc dtls timeout: {e:?}");
                s.failed = true;
            }
        });
        if s.failed {
            return vec![];
        }
        self.drain(&mut s)
    }

    fn drain(&self, s: &mut RtcState) -> Vec<Vec<u8>> {
        let mut out = vec![];
        if s.failed {
            return out;
        }
        guarded(s, |s| out = self.poll(s));
        out
    }

    fn poll(&self, s: &mut RtcState) -> Vec<Vec<u8>> {
        let mut out = vec![];
        let mut buf = vec![0u8; 2048];
        loop {
            match s.dtls.poll_output(&mut buf) {
                dimpl::Output::Packet(p) => out.push(p.to_vec()),
                dimpl::Output::BufferTooSmall { needed } => buf.resize(needed, 0),
                dimpl::Output::Timeout(t) => {
                    s.timeout = Some(t);
                    break;
                }
                dimpl::Output::PeerCert(der) => {
                    let ok = self.remote.fingerprints.iter().any(|(alg, fp)| match alg.as_str() {
                        "sha-256" => Sha256::digest(der).as_slice() == fp.as_slice(),
                        "sha-384" => sha2::Sha384::digest(der).as_slice() == fp.as_slice(),
                        "sha-512" => sha2::Sha512::digest(der).as_slice() == fp.as_slice(),
                        "sha-1" => <Sha1 as sha1::Digest>::digest(der).as_slice() == fp.as_slice(),
                        _ => false,
                    });
                    if !ok {
                        tracing::debug!("webrtc: client certificate does not match its fingerprint");
                        s.failed = true;
                        return out;
                    }
                    s.cert_ok = true;
                    tracing::debug!("webrtc: client certificate matches");
                }
                dimpl::Output::KeyingMaterial(km, profile) => {
                    let p = match profile {
                        dimpl::SrtpProfile::AES128_CM_SHA1_80 => srtp::Profile::AesCm128Sha1_80,
                        dimpl::SrtpProfile::AEAD_AES_128_GCM => srtp::Profile::AeadAes128Gcm,
                        dimpl::SrtpProfile::AEAD_AES_256_GCM => srtp::Profile::AeadAes256Gcm,
                        _ => continue,
                    };
                    s.keys = Some((p, km.to_vec()));
                }
                dimpl::Output::CloseNotify => {
                    s.failed = true;
                    break;
                }
                _ => {}
            }
        }
        if s.cert_ok && s.inbound.is_none() {
            if let Some((p, km)) = s.keys.take() {
                if let Some(((ck, cs), (sk, ss))) = srtp::split_material(p, &km) {
                    // We are the DTLS server: the client's keys protect what it sends.
                    tracing::debug!("webrtc: srtp keys ready ({p:?})");
                    s.inbound = Some(srtp::Context::new(p, &ck, &cs));
                    s.outbound = Some(srtp::Context::new(p, &sk, &ss));
                }
            }
        }
        out
    }
}

/// Runs DTLS engine code so that a panic in it ends this one connection, not
/// the UDP loop it runs on.
fn guarded(s: &mut RtcState, f: impl FnOnce(&mut RtcState)) {
    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&mut *s))).is_err() {
        s.failed = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_offer_fragment() {
        let f = "a=extmap-allow-mixed\na=ice-ufrag:9WZo\na=ice-pwd:vcfFowC3gQI1KHu0Fm5ZTXum\na=ice-options:trickle\na=fingerprint:sha-256 71:20:4C:BE:C2:D0:B7:9B:73:5B:4B:29:7C:32:41:25:D8:D2:BC:66:74:D3:93:98:B3:0D:01:F7:67:19:01:13\na=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level\na=extmap:3 http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01\na=rtpmap:111 opus/48000/2";
        let o = Offer::parse(f).unwrap();
        assert_eq!((o.ufrag.as_str(), o.pwd.as_str()), ("9WZo", "vcfFowC3gQI1KHu0Fm5ZTXum"));
        assert_eq!(o.fingerprints[0].1.len(), 32);
        assert_eq!(o.extmap[&3], "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01");
        let sdp = answer_sdp("1.2.3.4", 50000, "abcd", "p".repeat(24).as_str(), "sha-256 AA");
        for need in ["a=fingerprint:", "a=ice-ufrag:abcd", "a=ice-pwd:", "a=candidate:", "c=IN IP4 1.2.3.4"] {
            assert!(sdp.contains(need), "{need}");
        }
    }

    #[test]
    fn stun_binding() {
        let req = stun::request("srv1:cli1", "serverpassword");
        assert!(stun::is_stun(&req));
        let r = stun::parse_request(&req).unwrap();
        assert_eq!(r.username, "srv1:cli1");
        assert!(stun::verify(&req, &r, "serverpassword"));
        assert!(!stun::verify(&req, &r, "wrong"));
        let from: SocketAddr = "10.0.0.7:4242".parse().unwrap();
        let resp = stun::success(&r.tid, from, "serverpassword");
        assert!(stun::is_stun(&resp));
        assert_eq!(&resp[0..2], &[1, 1]);
        // XOR-MAPPED-ADDRESS decodes back to the source address.
        let port = u16::from_be_bytes([resp[26], resp[27]]) ^ 0x2112;
        let ip = u32::from_be_bytes(resp[28..32].try_into().unwrap()) ^ stun::COOKIE;
        assert_eq!((std::net::Ipv4Addr::from(ip), port), (std::net::Ipv4Addr::new(10, 0, 0, 7), 4242));
        // The fingerprint covers everything before it.
        let n = resp.len();
        assert_eq!(u32::from_be_bytes(resp[n - 4..].try_into().unwrap()), crc32fast::hash(&resp[..n - 8]) ^ 0x5354_554e);
    }

    #[test]
    fn remaps_extensions() {
        let browser: HashMap<u8, String> = [(1, "urn:ietf:params:rtp-hdrext:ssrc-audio-level".to_string()), (3, "http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time".to_string()), (4, "urn:x-unknown".to_string())].into();
        let native = native_extmap();
        let mut head = vec![0x90, 111, 0, 1, 0, 0, 0, 1, 0, 0, 0, 9, 0xBE, 0xDE, 0, 3];
        // audio level (id 1, 1 byte), abs-send-time (id 3, 3 bytes), unknown id 4 (1 byte), padding.
        let mut rest = vec![0x10, 0x85, 0x32, 1, 2, 3, 0x40, 0x99, 0, 0, 0, 0, b'o', b'p'];
        remap_extensions(&mut head, &mut rest, &browser, &native);
        assert_eq!(&head[12..16], &[0xBE, 0xDE, 0, 2]);
        assert_eq!(rest, vec![0x10, 0x85, 0x32, 1, 2, 3, 0, 0, b'o', b'p']);
        // Nothing the receiver knows: the extension goes away.
        let mut head = vec![0x90, 111, 0, 1, 0, 0, 0, 1, 0, 0, 0, 9, 0xBE, 0xDE, 0, 1];
        let mut rest = vec![0x40, 0x99, 0, 0, b'o'];
        remap_extensions(&mut head, &mut rest, &browser, &native);
        assert_eq!((head.len(), head[0], rest), (12, 0x80, vec![b'o']));
    }

    #[test]
    fn translates_browser_video() {
        let assigned = vec![Layer { rid: "100".into(), quality: 100, ssrc: 101, rtx_ssrc: 102, active: true }];
        let mut map = HashMap::new();
        let d = serde_json::json!({"audio_ssrc": 5000, "video_ssrc": 6000, "rtx_ssrc": 6001, "streams": [{"type": "video", "rid": "100", "ssrc": 6000, "rtx_ssrc": 6001, "active": true}]});
        let t = translate_video(&d, 100, &assigned, &mut map);
        assert_eq!((t["audio_ssrc"].as_u64(), t["video_ssrc"].as_u64(), t["rtx_ssrc"].as_u64()), (Some(100), Some(101), Some(102)));
        assert_eq!(t["streams"][0]["ssrc"], 101);
        assert_eq!((map[&5000], map[&6000], map[&6001]), (100, 101, 102));
        // Resending with ever new numbers stops adding aliases at the cap.
        for n in 0..500u64 {
            let d = serde_json::json!({"audio_ssrc": 10_000 + n, "video_ssrc": 20_000 + n, "rtx_ssrc": 30_000 + n});
            translate_video(&d, 100, &assigned, &mut map);
        }
        assert_eq!(map.len(), MAX_SSRC_ALIASES);
    }
}
