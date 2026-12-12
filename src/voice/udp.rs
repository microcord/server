//! The UDP side: IP discovery, pings, the media relay and RTCP.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::webrtc::{stun, Rtc};
use super::{crypto, media, rtcp, Peer, VoiceServer};

const PING: u32 = 0x1337_CAFE;
const PONG: u32 = 0x1337_F00D;

const DISCOVERY_LEN: usize = 74;

/// A discovery request: type 1, length 70, then the client's SSRC.
fn discovery_ssrc(pkt: &[u8]) -> Option<u32> {
    (pkt.len() == DISCOVERY_LEN && pkt[0..2] == [0, 1] && pkt[2..4] == [0, 70]).then(|| u32::from_be_bytes(pkt[4..8].try_into().unwrap()))
}

/// The answer: type 2, length 70, SSRC, the address as seen from here, the port.
pub fn discovery_reply(ssrc: u32, from: SocketAddr) -> [u8; DISCOVERY_LEN] {
    let mut out = [0u8; DISCOVERY_LEN];
    out[0..2].copy_from_slice(&[0, 2]);
    out[2..4].copy_from_slice(&[0, 70]);
    out[4..8].copy_from_slice(&ssrc.to_be_bytes());
    let ip = from.ip().to_string();
    let n = ip.len().min(63);
    out[8..8 + n].copy_from_slice(&ip.as_bytes()[..n]);
    out[72..74].copy_from_slice(&from.port().to_be_bytes());
    out
}

pub async fn run(server: Arc<VoiceServer>) {
    let mut buf = vec![0u8; 4096];
    loop {
        let (n, from) = match server.udp.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(e) => {
                tracing::debug!("voice udp receive failed: {e}");
                continue;
            }
        };
        let pkt = &buf[..n];
        if stun::is_stun(pkt) {
            on_stun(&server, pkt, from).await;
            continue;
        }
        if let Some(p) = server.rtc_by_addr.get(&from).map(|p| p.clone()) {
            if let Some(rtc) = p.rtc() {
                on_webrtc(&server, &p, &rtc, pkt).await;
            }
            continue;
        }
        if let Some(ssrc) = discovery_ssrc(pkt) {
            if let Some(p) = server.by_ssrc.get(&ssrc).map(|p| p.clone()) {
                // Discovery is unauthenticated and SSRCs are guessable, so it may
                // only bind the peer's address the first time, or from the address
                // its WebSocket came from. Anything else would let a stranger
                // redirect the room's media to themselves or to a victim. Packets
                // that decrypt with the peer's key can still move it (see relay).
                {
                    let mut addr = p.addr.lock().unwrap();
                    let ok = match *addr {
                        None => super::ip_matches(p.client_ip, from.ip()),
                        Some(cur) => cur == from || p.client_ip == Some(from.ip().to_canonical()),
                    };
                    if ok {
                        *addr = Some(from);
                    }
                }
                // The reply is no bigger than the request, so answering anyone
                // amplifies nothing.
                let _ = server.udp.send_to(&discovery_reply(ssrc, from), from).await;
            }
            continue;
        }
        if n == 8 && pkt[0..4] == PING.to_be_bytes() {
            let mut pong = [0u8; 8];
            pong[0..4].copy_from_slice(&PONG.to_be_bytes());
            pong[4..8].copy_from_slice(&pkt[4..8]);
            let _ = server.udp.send_to(&pong, from).await;
            continue;
        }
        if rtcp::is_rtcp(pkt) {
            on_rtcp(&server, pkt, from).await;
            continue;
        }
        if n < 12 || pkt[0] >> 6 != 2 {
            continue;
        }
        relay(&server, pkt, from).await;
    }
}

async fn relay(server: &VoiceServer, pkt: &[u8], from: SocketAddr) {
    let ssrc = u32::from_be_bytes(pkt[8..12].try_into().unwrap());
    let Some(sender) = server.by_ssrc.get(&ssrc).map(|p| p.clone()) else { return };
    let Some((key, mode)) = *sender.key.lock().unwrap() else { return };
    let Some((h, plain)) = crypto::open(mode, &key, pkt) else { return };
    // Only packets that decrypt with the sender's key may move its address (NAT rebinding).
    *sender.addr.lock().unwrap() = Some(from);
    relay_clear(server, &sender, &pkt[..h], plain).await;
}

/// Sends a packet that arrived from `sender`, given as its clear header (up to
/// the 4-byte extension header) and the rest in the clear, to everyone else.
async fn relay_clear(server: &VoiceServer, sender: &Arc<Peer>, head: &[u8], plain: Vec<u8>) {
    let sender = sender.clone();
    let ssrc = u32::from_be_bytes(head[8..12].try_into().unwrap());
    {
        let seq = u16::from_be_bytes([head[2], head[3]]);
        let ts = u32::from_be_bytes(head[4..8].try_into().unwrap());
        let now = Instant::now();
        let rate = if ssrc == sender.ssrc { 48_000 } else { 90_000 };
        let mut rx = sender.rx.lock().unwrap();
        rx.entry(ssrc).or_insert_with(|| rtcp::RxStats::new(seq, rate, now)).on_packet(seq, ts, now);
    }
    // Video goes to each listener only on the layer it asked for (op 15).
    let layers = if ssrc == sender.ssrc { vec![] } else { sender.layers.lock().unwrap().clone() };
    let layer = layers.iter().find(|l| l.ssrc == ssrc || l.rtx_ssrc == ssrc).map(|l| l.ssrc);
    let pt = head[1] & 0x7f;
    let from_rtc = sender.rtc();
    let from_codecs = sender.codecs.lock().unwrap().clone();
    let mut out = vec![];
    let mut keyframes = vec![];
    for o in server.others(&sender) {
        if !o.connected() {
            continue;
        }
        if let Some(layer) = layer {
            let want = o.wants.lock().unwrap().quality_for(&layers);
            let Some(pick) = media::pick(&layers, want, true).map(|l| l.ssrc) else { continue };
            let prev = o.picked.lock().unwrap().insert(sender.user_id, pick);
            if prev.is_some_and(|p| p != pick) || (prev.is_none() && pick != layer) {
                keyframes.push(pick);
            }
            if pick != layer {
                continue;
            }
        }
        let mut head = head.to_vec();
        if let Some(mapped) = media::map_payload_type(&from_codecs, &o.codecs.lock().unwrap(), pt) {
            head[1] = (head[1] & 0x80) | mapped;
        }
        let to_rtc = o.rtc();
        let mut rest = plain.clone();
        if from_rtc.is_some() || to_rtc.is_some() {
            let from_ext = from_rtc.as_ref().map_or(&server.native_ext, |r| &r.remote.extmap);
            let to_ext = to_rtc.as_ref().map_or(&server.native_ext, |r| &r.remote.extmap);
            crate::voice::webrtc::remap_extensions(&mut head, &mut rest, from_ext, to_ext);
        }
        if let Some(sealed) = seal_rtp(&o, &head, &rest) {
            out.push(sealed);
        }
    }
    for (sealed, addr) in out {
        let _ = server.udp.send_to(&sealed, addr).await;
    }
    // A listener moved to another layer: ask the sender for a keyframe on it.
    keyframes.sort_unstable();
    keyframes.dedup();
    for media_ssrc in keyframes {
        forward(server, &sender, &rtcp::pli(rtcp::SERVER_SSRC, media_ssrc)).await;
    }
}

/// Encrypts a clear RTP packet for one listener, on whichever transport it uses.
fn seal_rtp(o: &Peer, head: &[u8], rest: &[u8]) -> Option<(Vec<u8>, SocketAddr)> {
    if let Some(rtc) = o.rtc() {
        let mut s = rtc.state.lock().unwrap();
        let addr = s.addr?;
        let mut pkt = head.to_vec();
        pkt.extend_from_slice(rest);
        return Some((s.outbound.as_mut()?.protect_rtp(&pkt)?, addr));
    }
    let (Some((key, mode)), Some(addr)) = (*o.key.lock().unwrap(), *o.addr.lock().unwrap()) else { return None };
    let counter = o.out_nonce.fetch_add(1, Ordering::Relaxed);
    Some((crypto::seal(mode, &key, head, rest, counter)?, addr))
}

/// A STUN binding request from a browser checking its route (ICE): answer it,
/// and take its source as the browser's address.
async fn on_stun(server: &VoiceServer, pkt: &[u8], from: SocketAddr) {
    let Some(req) = stun::parse_request(pkt) else { return };
    let local = req.username.split(':').next().unwrap_or_default();
    let Some(p) = server.rtc_by_ufrag.get(local).map(|p| p.clone()) else { return };
    let Some(rtc) = p.rtc() else { return };
    if !stun::verify(pkt, &req, &rtc.pwd) {
        return;
    }
    let old = rtc.state.lock().unwrap().addr.replace(from);
    if old != Some(from) {
        if let Some(a) = old {
            server.rtc_by_addr.remove_if(&a, |_, v| Arc::ptr_eq(v, &p));
        }
        server.rtc_by_addr.insert(from, p.clone());
    }
    let _ = server.udp.send_to(&stun::success(&req.tid, from, &rtc.pwd), from).await;
}

/// DTLS, SRTP or SRTCP from a browser.
async fn on_webrtc(server: &VoiceServer, p: &Arc<Peer>, rtc: &Rtc, pkt: &[u8]) {
    let Some(&first) = pkt.first() else { return };
    let from = rtc.state.lock().unwrap().addr;
    let Some(from) = from else { return };
    if (20..=63).contains(&first) {
        for out in rtc.on_dtls(pkt) {
            let _ = server.udp.send_to(&out, from).await;
        }
        return;
    }
    if !(128..=191).contains(&first) {
        return;
    }
    if rtcp::is_rtcp(pkt) {
        let plain = {
            let mut s = rtc.state.lock().unwrap();
            let Some(mut plain) = s.inbound.as_mut().and_then(|c| c.unprotect_rtcp(pkt)) else { return };
            // Its own SSRCs become the assigned ones.
            let mut i = 0;
            while i + 8 <= plain.len() {
                let own = u32::from_be_bytes(plain[i + 4..i + 8].try_into().unwrap());
                if let Some(a) = s.ssrc_in.get(&own) {
                    plain[i + 4..i + 8].copy_from_slice(&a.to_be_bytes());
                }
                i += 4 * (u16::from_be_bytes([plain[i + 2], plain[i + 3]]) as usize + 1);
            }
            plain
        };
        rtcp_clear(server, p, &plain).await;
        return;
    }
    let pkt = {
        let mut s = rtc.state.lock().unwrap();
        let Some(mut pkt) = s.inbound.as_mut().and_then(|c| c.unprotect_rtp(pkt)) else {
            tracing::debug!("webrtc: srtp packet failed to decrypt");
            return;
        };
        let own = u32::from_be_bytes(pkt[8..12].try_into().unwrap());
        // Media from an SSRC it hasn't announced (op 5 or op 12) can't be told apart.
        let Some(a) = s.ssrc_in.get(&own) else {
            tracing::debug!("webrtc: media from unannounced ssrc {own}");
            return;
        };
        pkt[8..12].copy_from_slice(&a.to_be_bytes());
        pkt
    };
    let Some(h) = crypto::rtp_header_len(&pkt) else { return };
    relay_clear(server, p, &pkt[..h], pkt[h..].to_vec()).await;
}

/// Retransmits DTLS handshake flights that went unanswered.
pub async fn dtls_timers(server: Arc<VoiceServer>) {
    let mut tick = tokio::time::interval(Duration::from_millis(50));
    loop {
        tick.tick().await;
        let now = Instant::now();
        let peers: Vec<Arc<Peer>> = server.rtc_by_ufrag.iter().map(|e| e.value().clone()).collect();
        for p in peers {
            let Some(rtc) = p.rtc() else { continue };
            let out = rtc.on_timeout(now);
            let addr = rtc.state.lock().unwrap().addr;
            if let Some(addr) = addr {
                for pkt in out {
                    let _ = server.udp.send_to(&pkt, addr).await;
                }
            }
        }
    }
}

/// RTCP from a client: sender reports feed our receiver reports, and
/// feedback about someone else's stream goes on to them.
async fn on_rtcp(server: &VoiceServer, pkt: &[u8], from: SocketAddr) {
    let ssrc = u32::from_be_bytes(pkt[4..8].try_into().unwrap());
    let Some(sender) = server.by_ssrc.get(&ssrc).map(|p| p.clone()) else { return };
    let Some((key, mode)) = *sender.key.lock().unwrap() else { return };
    let Some(plain) = crypto::open_rtcp(mode, &key, pkt) else { return };
    *sender.addr.lock().unwrap() = Some(from);
    rtcp_clear(server, &sender, &plain).await;
}

async fn rtcp_clear(server: &VoiceServer, sender: &Arc<Peer>, plain: &[u8]) {
    let now = Instant::now();
    for part in rtcp::split(plain) {
        if let Some((stream, ntp_mid)) = rtcp::sender_report(part) {
            if let Some(s) = sender.rx.lock().unwrap().get_mut(&stream) {
                s.on_sender_report(ntp_mid, now);
            }
            continue;
        }
        let Some(target) = rtcp::feedback_target(part) else { continue };
        let Some(owner) = server.by_ssrc.get(&target).map(|p| p.clone()) else { continue };
        if owner.channel_id != sender.channel_id || Arc::ptr_eq(&owner, sender) {
            continue;
        }
        forward(server, &owner, part).await;
    }
}

async fn forward(server: &VoiceServer, to: &Peer, plain: &[u8]) {
    if let Some(rtc) = to.rtc() {
        let sealed = {
            let mut s = rtc.state.lock().unwrap();
            let Some(addr) = s.addr else { return };
            let pkt = to_browser_ssrcs(&s, plain);
            let Some(out) = s.outbound.as_mut().and_then(|c| c.protect_rtcp(&pkt)) else { return };
            (out, addr)
        };
        let _ = server.udp.send_to(&sealed.0, sealed.1).await;
        return;
    }
    let (Some((key, mode)), Some(addr)) = (*to.key.lock().unwrap(), *to.addr.lock().unwrap()) else { return };
    let counter = to.out_nonce.fetch_add(1, Ordering::Relaxed);
    if let Some(out) = crypto::seal_rtcp(mode, &key, plain, counter) {
        let _ = server.udp.send_to(&out, addr).await;
    }
}

/// RTCP about a browser's own streams names them by the SSRCs it chose.
fn to_browser_ssrcs(s: &super::webrtc::RtcState, plain: &[u8]) -> Vec<u8> {
    let mut pkt = plain.to_vec();
    let fix = |pkt: &mut [u8], at: usize| {
        if at + 4 <= pkt.len() {
            let a = u32::from_be_bytes(pkt[at..at + 4].try_into().unwrap());
            if let Some(own) = s.ssrc_out(a) {
                pkt[at..at + 4].copy_from_slice(&own.to_be_bytes());
            }
        }
    };
    let mut i = 0;
    while i + 8 <= pkt.len() {
        let len = 4 * (u16::from_be_bytes([pkt[i + 2], pkt[i + 3]]) as usize + 1);
        let end = (i + len).min(pkt.len());
        match pkt[i + 1] {
            // Receiver report blocks: the first word of each is the source.
            200 | 201 => {
                let count = (pkt[i] & 0x1f) as usize;
                let start = i + if pkt[i + 1] == 200 { 28 } else { 8 };
                for b in 0..count {
                    fix(&mut pkt, start + 24 * b);
                }
            }
            // Feedback: the media source follows the sender.
            205 | 206 => fix(&mut pkt, i + 8),
            _ => {}
        }
        i = end.max(i + 4);
    }
    pkt
}

/// Sends every connected client a receiver report for the streams it sends.
pub async fn send_reports(server: Arc<VoiceServer>) {
    let every = server.state.cfg.voice.rtcp_report_interval_ms;
    if every == 0 {
        return;
    }
    let mut tick = tokio::time::interval(Duration::from_millis(every));
    loop {
        tick.tick().await;
        let peers: Vec<Arc<Peer>> = server.rooms.iter().flat_map(|r| r.values().cloned().collect::<Vec<_>>()).collect();
        let now = Instant::now();
        for p in peers {
            let blocks: Vec<[u8; 24]> = {
                let mut rx = p.rx.lock().unwrap();
                rx.iter_mut().map(|(ssrc, s)| s.report_block(*ssrc, now)).collect()
            };
            if !blocks.is_empty() {
                forward(&server, &p, &rtcp::receiver_report(&blocks)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn discovery() {
        let mut req = [0u8; 74];
        req[0..4].copy_from_slice(&[0, 1, 0, 70]);
        req[4..8].copy_from_slice(&42u32.to_be_bytes());
        assert_eq!(super::discovery_ssrc(&req), Some(42));
        let r = super::discovery_reply(42, "10.1.2.3:5555".parse().unwrap());
        assert_eq!(&r[8..16], b"10.1.2.3");
        assert_eq!(u16::from_be_bytes([r[72], r[73]]), 5555);
    }
}
