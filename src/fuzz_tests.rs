//! Random-input tests for the parsers that read bytes or JSON straight from clients:
//! none of them may panic, hang or allocate without bound, whatever arrives.
//!
//! They run with the unit tests on stable Rust. Each feeds both pure noise and
//! mutations of valid input (bit flips, truncation, splices, length fields set to
//! extremes), which reach far deeper into a parser than noise alone.
//!
//! `FUZZ_ITERS` sets the rounds per target (default 3000; CI's nightly-style job can
//! raise it) and `FUZZ_SEED` replays a failure: a failing round prints its seed.

use std::collections::HashMap;

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::{json, Value};

use crate::gateway::etf;
use crate::voice::{crypto, dave, media, rtcp, srtp, webrtc};

fn iters() -> usize {
    std::env::var("FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(3000)
}

/// Runs `f` once per round with its own seeded generator, and names the seed of a
/// round that panics so it can be replayed with `FUZZ_SEED`.
fn rounds(name: &str, mut f: impl FnMut(&mut StdRng)) {
    if let Some(seed) = std::env::var("FUZZ_SEED").ok().and_then(|v| v.parse::<u64>().ok()) {
        f(&mut StdRng::seed_from_u64(seed));
        return;
    }
    let base: u64 = rand::random();
    for i in 0..iters() as u64 {
        let seed = base.wrapping_add(i);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&mut StdRng::seed_from_u64(seed))));
        if r.is_err() {
            panic!("{name}: input from FUZZ_SEED={seed} panicked");
        }
    }
}

fn noise(rng: &mut StdRng, max: usize) -> Vec<u8> {
    let n = rng.gen_range(0..=max);
    (0..n).map(|_| rng.gen()).collect()
}

/// A valid input changed a little: the kind of input that gets past the first checks.
fn mutate(rng: &mut StdRng, seed: &[u8]) -> Vec<u8> {
    let mut v = seed.to_vec();
    for _ in 0..rng.gen_range(1..=4) {
        match rng.gen_range(0..6) {
            0 if !v.is_empty() => {
                let i = rng.gen_range(0..v.len());
                v[i] ^= 1 << rng.gen_range(0..8);
            }
            1 if !v.is_empty() => {
                let i = rng.gen_range(0..v.len());
                v[i] = *[0u8, 1, 0x7f, 0x80, 0xff].get(rng.gen_range(0..5)).unwrap();
            }
            2 => v.truncate(rng.gen_range(0..=v.len())),
            3 => {
                let i = rng.gen_range(0..=v.len());
                let extra = noise(rng, 16);
                v.splice(i..i, extra);
            }
            // A length or count field set to its largest value.
            4 if v.len() >= 4 => {
                let i = rng.gen_range(0..v.len() - 3);
                v[i..i + 4].copy_from_slice(&[0xff, 0xff, 0xff, rng.gen()]);
            }
            _ => {
                if !v.is_empty() {
                    let i = rng.gen_range(0..v.len());
                    let j = rng.gen_range(i..v.len());
                    let chunk = v[i..=j].to_vec();
                    let k = rng.gen_range(0..=v.len());
                    v.splice(k..k, chunk);
                }
            }
        }
    }
    v
}

fn input(rng: &mut StdRng, seeds: &[Vec<u8>], max_noise: usize) -> Vec<u8> {
    if rng.gen_bool(0.25) || seeds.is_empty() {
        noise(rng, max_noise)
    } else {
        let pick = rng.gen_range(0..seeds.len());
        mutate(rng, &seeds[pick])
    }
}

/// A random JSON value, a few levels deep, biased to the shapes clients send.
fn value(rng: &mut StdRng, depth: u32) -> Value {
    let keys = ["type", "rid", "ssrc", "rtx_ssrc", "active", "quality", "max_bitrate", "max_framerate", "max_resolution", "streams", "video_ssrc", "audio_ssrc", "name", "payload_type", "rtx_payload_type", "priority", "codecs", "width", "height", "x"];
    match rng.gen_range(0..if depth == 0 { 6 } else { 8 }) {
        0 => Value::Null,
        1 => Value::Bool(rng.gen()),
        2 => json!(rng.gen::<i64>()),
        3 => json!(*[0u64, 1, 2, 100, u32::MAX as u64, u64::MAX].get(rng.gen_range(0..6)).unwrap()),
        4 => json!(rng.gen::<f64>() * 1e12 - 5e11),
        5 => {
            let n = rng.gen_range(0..40);
            Value::String((0..n).map(|_| *['a', 'h', '1', 'é', '\u{1F600}', '"', '\0', 'x'].get(rng.gen_range(0..8)).unwrap()).collect())
        }
        6 => Value::Array((0..rng.gen_range(0..12)).map(|_| value(rng, depth - 1)).collect()),
        _ => Value::Object((0..rng.gen_range(0..10)).map(|_| (keys[rng.gen_range(0..keys.len())].to_string(), value(rng, depth - 1))).collect()),
    }
}

#[test]
fn etf_decode_never_panics() {
    let seeds: Vec<Vec<u8>> = [
        json!({"op": 2, "d": {"token": "abc", "properties": {"os": "linux"}, "intents": 513, "capabilities": 16381, "presence": {"status": "online", "activities": []}}}),
        json!({"op": 14, "d": {"guild_id": "1", "channels": {"2": [[0, 99], [100, 199]]}, "typing": true, "members": ["3", "4"]}}),
        json!([1.5, -2, null, true, "x", {"a": [[]]}, 18446744073709551615u64, -9223372036854775808i64]),
    ]
    .iter()
    .map(etf::encode)
    .collect();
    rounds("etf::decode", |rng| {
        let _ = etf::decode(&input(rng, &seeds, 64));
    });
}

#[test]
fn rtp_and_rtcp_parsing_never_panics() {
    let mut rtp = vec![0x90, 0x78, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0xbe, 0xde, 0, 1, 0x10, 0xaa, 0, 0];
    rtp.extend_from_slice(&[7; 40]);
    let sr = {
        let mut p = vec![0x80, 200, 0, 6];
        p.extend_from_slice(&[1; 24]);
        p
    };
    let mut compound = sr.clone();
    compound.extend_from_slice(&rtcp::pli(5, 6));
    compound.extend_from_slice(&rtcp::receiver_report(&[[2; 24]]));
    let seeds = vec![rtp, sr, compound];
    let key = [9u8; 32];
    rounds("rtp/rtcp", |rng| {
        let p = input(rng, &seeds, 128);
        let _ = crypto::rtp_header_len(&p);
        let _ = rtcp::is_rtcp(&p);
        for part in rtcp::split(&p) {
            let _ = rtcp::feedback_target(part);
            let _ = rtcp::sender_report(part);
        }
        for mode in [crypto::Mode::Aes256Gcm, crypto::Mode::XChaCha20Poly1305] {
            let _ = crypto::open(mode, &key, &p);
            let _ = crypto::open_rtcp(mode, &key, &p);
        }
    });
}

#[test]
fn srtp_unprotect_never_panics() {
    let profiles = [srtp::Profile::AesCm128Sha1_80, srtp::Profile::AeadAes128Gcm, srtp::Profile::AeadAes256Gcm];
    let mut rtp = vec![0x90, 0x6f, 0x12, 0x34, 0, 0, 0x10, 0, 0, 0, 0, 0x42, 0xbe, 0xde, 0, 1, 0x22, 1, 2, 3];
    rtp.extend_from_slice(&[5; 60]);
    let mut rtcp_pkt = vec![0x80, 200, 0, 6];
    rtcp_pkt.extend_from_slice(&[1; 24]);
    rounds("srtp", |rng| {
        let profile = profiles[rng.gen_range(0..profiles.len())];
        let km: Vec<u8> = (0..profile.material_len()).map(|_| rng.gen()).collect();
        let Some(((ck, cs), _)) = srtp::split_material(profile, &km) else { return };
        let mut sender = srtp::Context::new(profile, &ck, &cs);
        let mut receiver = srtp::Context::new(profile, &ck, &cs);
        // Protected packets are valid input to mutate, so the checks past the tag run too.
        let seeds: Vec<Vec<u8>> = [sender.protect_rtp(&rtp), sender.protect_rtcp(&rtcp_pkt)].into_iter().flatten().collect();
        for _ in 0..8 {
            let p = input(rng, &seeds, 128);
            let _ = receiver.unprotect_rtp(&p);
            let _ = receiver.unprotect_rtcp(&p);
            let _ = receiver.protect_rtp(&p);
            let _ = receiver.protect_rtcp(&p);
        }
    });
}

#[test]
fn stun_sdp_and_extensions_never_panic() {
    let stun_seed = webrtc::stun::request("abcd:efgh", "password-password");
    let sdp = webrtc::answer_sdp("10.0.0.1", 50000, "ufrag", "pwd-pwd-pwd-pwd-pwd-pwd", "AA:BB:CC:DD");
    let sdp = format!("{sdp}a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level\r\na=extmap:300 x\r\na=fingerprint:sha-256 zz\r\n");
    let native = webrtc::native_extmap();
    rounds("stun/sdp", |rng| {
        let p = input(rng, std::slice::from_ref(&stun_seed), 96);
        if let Some(req) = webrtc::stun::parse_request(&p) {
            let _ = webrtc::stun::verify(&p, &req, "password-password");
        }
        let s = input(rng, &[sdp.clone().into_bytes()], 200);
        if let Some(offer) = webrtc::Offer::parse(&String::from_utf8_lossy(&s)) {
            let mut head = input(rng, &[vec![0x90, 0x6f, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0xbe, 0xde, 0, 2, 0x10, 0xaa, 0x21, 1, 2, 0]], 40);
            let mut rest = noise(rng, 32);
            webrtc::remap_extensions(&mut head, &mut rest, &offer.extmap, &native);
        }
        let mut head = input(rng, &[vec![0x90, 0x6f, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0x10, 0x00, 0, 1, 1, 2, 3, 4]], 40);
        let mut rest = noise(rng, 32);
        webrtc::remap_extensions(&mut head, &mut rest, &native, &native);
    });
}

#[test]
fn dave_messages_never_panic() {
    rounds("dave", |rng| {
        let p = noise(rng, 512);
        let _ = dave::parse_key_package(&p, 1);
        let _ = dave::parse_commit(&p);
        let p = mutate(rng, &[0, 1, 0, 1, 0, 0, 0, 0x40, 0, 0x20, 1, 2, 3, 4, 0, 0, 0, 0x10, 9, 9, 9, 9]);
        let _ = dave::parse_key_package(&p, 1);
        let _ = dave::parse_commit(&p);
    });
}

#[test]
fn voice_json_handlers_never_panic() {
    rounds("voice json", |rng| {
        let identify = value(rng, 4);
        let layers = media::assign_streams(rng.gen(), &identify);
        let d = value(rng, 4);
        let (_, mine) = media::video_state(rng.gen(), rng.gen(), &layers, &d);
        let _ = media::ready_streams(&mine);
        let _ = media::pick(&mine, rng.gen(), rng.gen());
        let codecs = media::parse_codecs(Some(&value(rng, 4)));
        let others = media::parse_codecs(Some(&value(rng, 4)));
        let _ = media::send_codec(&codecs, &[&others]);
        let _ = media::map_payload_type(&codecs, &others, rng.gen());
        let mut map: HashMap<u32, u32> = (0..rng.gen_range(0..8)).map(|_| (rng.gen(), rng.gen())).collect();
        let _ = webrtc::translate_video(&value(rng, 4), rng.gen(), &layers, &mut map);
    });
}

#[test]
fn text_from_users_and_remote_pages_never_panics() {
    let page = r#"<html><head><meta property="og:title" content="A &amp; B &#x1F600; &#99999999;"><meta name="twitter:image" content="/i.png"><meta property="og:video:width" content="18446744073709551616"><link rel="alternate" type="application/json+oembed" href="//x"><title>T</title><meta property=og:description content='é'></head></html>"#;
    let base = reqwest::Url::parse("https://example.com/a/b").unwrap();
    let px = |u: &str| format!("https://cdn/{u}");
    let content = "see https://a.example/x?y=1 <https://b.example> https://é.example/%zz ||https://c.example|| [x](https://d.example)";
    rounds("text", |rng| {
        let html = String::from_utf8_lossy(&input(rng, &[page.as_bytes().to_vec()], 300)).into_owned();
        let _ = crate::unfurl::html_embed(&px, &base, &html);
        let text = String::from_utf8_lossy(&input(rng, &[content.as_bytes().to_vec()], 200)).into_owned();
        let _ = crate::unfurl::extract_urls(&text, 5);
        let mut headers = axum::http::HeaderMap::new();
        if let Ok(v) = axum::http::HeaderValue::from_bytes(&input(rng, &[b"1.2.3.4, ::ffff:10.0.0.1 , [::1]:80, unknown".to_vec()], 60)) {
            headers.insert("x-forwarded-for", v.clone());
            headers.insert("forwarded", v);
        }
        let trusted = crate::client_ip::parse_trusted(&["10.0.0.0/8".into(), "::1/128".into(), "0.0.0.0/0".into()]);
        let _ = crate::client_ip::resolve(&headers, Some("10.1.1.1".parse().unwrap()), &trusted);
    });
}

#[test]
fn settings_protos_and_uploaded_images_never_panic() {
    let proto = vec![0x0a, 0x05, 0x08, 0x01, 0x10, 0x96, 0x01, 0x12, 0x02, 0x08, 0x00, 0x1d, 1, 2, 3, 4, 0x21, 1, 2, 3, 4, 5, 6, 7, 8];
    let images = [b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\x06\0\0\0".to_vec(), b"GIF89a\x01\0\x01\0".to_vec(), b"{\"v\":\"5.7\",\"layers\":[]}".to_vec(), b"RIFF\0\0\0\0WEBPVP8X".to_vec()];
    rounds("protos", |rng| {
        let _ = crate::api::account::parse(&input(rng, std::slice::from_ref(&proto), 64));
        let _ = crate::api::stickers::format_of(&input(rng, &images, 64));
    });
}
