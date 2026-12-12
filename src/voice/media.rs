//! Video, simulcast and codecs: which SSRCs a client sends on, which layer of
//! someone's video each listener gets (Media Sink Wants), and which codec and
//! RTP payload types each client uses.

use std::collections::HashMap;

use serde_json::{json, Map, Value};

/// SSRCs reserved per connection: audio, then a primary and RTX pair per stream.
pub const SSRC_BLOCK: u32 = 16;
/// The most simulcast streams one connection may offer.
pub const MAX_STREAMS: usize = ((SSRC_BLOCK - 1) / 2) as usize;
/// Most codecs a client may offer, and most entries in its media sink wants.
pub const MAX_CODECS: usize = 32;
pub const MAX_WANTS: usize = 256;

/// One video stream (simulcast layer) a client sends.
#[derive(Clone, Debug, PartialEq)]
pub struct Layer {
    pub rid: String,
    pub quality: u8,
    pub ssrc: u32,
    pub rtx_ssrc: u32,
    pub active: bool,
}

/// The streams to assign in Ready, from what Identify offered. Streams get
/// SSRCs in the order offered; `screen` is reported as `video`, as Discord does.
pub fn assign_streams(audio_ssrc: u32, identify: &Value) -> Vec<Layer> {
    let video = identify.get("video").and_then(|v| v.as_bool()).unwrap_or(false);
    let offered: Vec<&Value> = identify.get("streams").and_then(|v| v.as_array()).map(|a| a.iter().collect()).unwrap_or_default();
    let mut out = vec![];
    for s in offered.iter().filter(|s| s.get("type").and_then(|v| v.as_str()).is_none_or(|t| t == "video" || t == "screen")).take(MAX_STREAMS) {
        let quality = s.get("quality").and_then(|v| v.as_u64()).unwrap_or(100).min(100) as u8;
        let rid = s.get("rid").and_then(|v| v.as_str()).filter(|r| r.len() <= 16).map(str::to_string).unwrap_or_else(|| quality.to_string());
        let i = out.len() as u32;
        out.push(Layer { rid, quality, ssrc: audio_ssrc + 1 + 2 * i, rtx_ssrc: audio_ssrc + 2 + 2 * i, active: false });
    }
    if out.is_empty() && video {
        out.push(Layer { rid: "100".into(), quality: 100, ssrc: audio_ssrc + 1, rtx_ssrc: audio_ssrc + 2, active: false });
    }
    out
}

pub fn ready_streams(layers: &[Layer]) -> Value {
    Value::Array(layers.iter().map(|l| json!({"type": "video", "rid": l.rid, "quality": l.quality, "ssrc": l.ssrc, "rtx_ssrc": l.rtx_ssrc, "active": l.active})).collect())
}

/// Cleans a client's op 12 for the others: its own audio SSRC, only streams on
/// SSRCs it owns, and no fields the server doesn't send. Returns the payload
/// to relay and the layers it describes.
pub fn video_state(user_id: i64, audio_ssrc: u32, assigned: &[Layer], d: &Value) -> (Value, Vec<Layer>) {
    let owns = |s: u32| s > audio_ssrc && s < audio_ssrc + SSRC_BLOCK;
    let mut layers = vec![];
    let mut streams = vec![];
    // Bounded like op 0's streams: the relay walks these layers for every video packet.
    for s in d.get("streams").and_then(|v| v.as_array()).into_iter().flatten() {
        if layers.len() >= MAX_STREAMS {
            break;
        }
        let Some(ssrc) = s.get("ssrc").and_then(|v| v.as_u64()).map(|v| v as u32).filter(|s| owns(*s)) else { continue };
        if layers.iter().any(|l: &Layer| l.ssrc == ssrc) {
            continue;
        }
        let known = assigned.iter().find(|l| l.ssrc == ssrc);
        let rtx_ssrc = s.get("rtx_ssrc").and_then(|v| v.as_u64()).map(|v| v as u32).filter(|s| owns(*s)).or(known.map(|l| l.rtx_ssrc)).unwrap_or(ssrc + 1);
        let quality = s.get("quality").and_then(|v| v.as_u64()).map(|q| q.min(100) as u8).or(known.map(|l| l.quality)).unwrap_or(100);
        let rid = s.get("rid").and_then(|v| v.as_str()).filter(|r| r.len() <= 16).map(str::to_string).or(known.map(|l| l.rid.clone())).unwrap_or_else(|| quality.to_string());
        let active = s.get("active").and_then(|v| v.as_bool()).unwrap_or(false);
        let mut o = Map::new();
        if let Some(t) = s.get("type").and_then(|v| v.as_str()) {
            o.insert("type".into(), json!(if t == "screen" { "video" } else { t }));
        }
        o.insert("ssrc".into(), json!(ssrc));
        o.insert("rtx_ssrc".into(), json!(rtx_ssrc));
        o.insert("rid".into(), json!(rid));
        o.insert("quality".into(), json!(quality));
        o.insert("active".into(), json!(active));
        for k in ["max_framerate", "max_resolution"] {
            if let Some(v) = s.get(k).filter(|v| v.is_number() || v.as_object().is_some_and(|o| o.len() <= 4 && o.values().all(|x| x.is_number() || x.as_str().is_some_and(|t| t.len() <= 16)))) {
                o.insert(k.into(), v.clone());
            }
        }
        streams.push(Value::Object(o));
        layers.push(Layer { rid, quality, ssrc, rtx_ssrc, active });
    }
    // Older clients send only the top-level SSRCs.
    let top = d.get("video_ssrc").and_then(|v| v.as_u64()).map(|v| v as u32).unwrap_or(0);
    if layers.is_empty() && owns(top) {
        let rtx_ssrc = d.get("rtx_ssrc").and_then(|v| v.as_u64()).map(|v| v as u32).filter(|s| owns(*s)).unwrap_or(top + 1);
        let known = assigned.iter().find(|l| l.ssrc == top);
        let quality = known.map(|l| l.quality).unwrap_or(100);
        let rid = known.map(|l| l.rid.clone()).unwrap_or_else(|| "100".into());
        streams.push(json!({"type": "video", "ssrc": top, "rtx_ssrc": rtx_ssrc, "rid": rid, "quality": quality, "active": true}));
        layers.push(Layer { rid, quality, ssrc: top, rtx_ssrc, active: true });
    }
    let video_ssrc = if layers.iter().any(|l| l.ssrc == top) {
        top
    } else {
        layers.iter().filter(|l| l.active).max_by_key(|l| l.quality).map(|l| l.ssrc).unwrap_or(0)
    };
    let out = json!({"user_id": user_id.to_string(), "audio_ssrc": audio_ssrc, "video_ssrc": video_ssrc, "streams": streams});
    (out, layers)
}

/// What one listener asked for with op 15: quality per primary SSRC, and a default.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Wants {
    pub any: Option<u8>,
    pub by_ssrc: HashMap<u32, u8>,
}

impl Wants {
    pub fn parse(d: &Value) -> Wants {
        let mut w = Wants::default();
        for (k, v) in d.as_object().into_iter().flatten() {
            let Some(q) = v.as_u64().or_else(|| v.as_f64().map(|f| f.max(0.0) as u64)).map(|q| q.min(100) as u8) else { continue };
            if k == "any" {
                w.any = Some(q);
            } else if let Ok(s) = k.parse::<u32>() {
                if w.by_ssrc.len() < MAX_WANTS {
                    w.by_ssrc.insert(s, q);
                }
            }
        }
        w
    }

    /// The quality this listener wants of a sender's video.
    pub fn quality_for(&self, layers: &[Layer]) -> u8 {
        layers.iter().filter_map(|l| self.by_ssrc.get(&l.ssrc).copied()).max().or(self.any).unwrap_or(100)
    }
}

/// The layer to send a listener who wants `quality`: the best one at or below
/// it, else the smallest. With `active_only`, layers the sender paused are
/// skipped (for forwarding); without, they count (for telling the sender what
/// to send).
pub fn pick(layers: &[Layer], quality: u8, active_only: bool) -> Option<&Layer> {
    if quality == 0 {
        return None;
    }
    let usable = || layers.iter().filter(move |l| !active_only || l.active);
    usable().filter(|l| l.quality <= quality).max_by_key(|l| l.quality).or_else(|| usable().min_by_key(|l| l.quality))
}

/// The op 15 a sender gets: for each of its layers, the quality to send it at
/// (its own quality if anyone is watching it, else 0).
pub fn sender_wants(layers: &[Layer], listeners: &[Wants]) -> Value {
    let mut out = Map::new();
    for l in layers {
        let wanted = listeners.iter().any(|w| pick(layers, w.quality_for(layers), false).is_some_and(|p| p.ssrc == l.ssrc));
        out.insert(l.ssrc.to_string(), json!(if wanted { l.quality } else { 0 }));
    }
    Value::Object(out)
}

/// A codec a client said it supports (Select Protocol or op 14).
#[derive(Clone, Debug, PartialEq)]
pub struct Codec {
    pub name: String,
    pub kind: String,
    pub priority: u64,
    pub payload_type: u8,
    pub rtx_payload_type: Option<u8>,
    pub encode: bool,
    pub decode: bool,
}

pub fn parse_codecs(v: Option<&Value>) -> Vec<Codec> {
    let mut out: Vec<Codec> = v
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .take(MAX_CODECS)
        .filter_map(|c| {
            Some(Codec {
                name: c.get("name")?.as_str().filter(|n| n.len() <= 32)?.to_string(),
                kind: c.get("type").and_then(|v| v.as_str()).unwrap_or("audio").to_string(),
                priority: c.get("priority").and_then(|v| v.as_u64()).unwrap_or(1000),
                payload_type: c.get("payload_type").and_then(|v| v.as_u64()).filter(|p| *p < 128)? as u8,
                rtx_payload_type: c.get("rtx_payload_type").and_then(|v| v.as_u64()).filter(|p| *p < 128).map(|p| p as u8),
                encode: c.get("encode").and_then(|v| v.as_bool()).unwrap_or(true),
                decode: c.get("decode").and_then(|v| v.as_bool()).unwrap_or(true),
            })
        })
        .collect();
    // With no audio codec given, the server assumes Opus on payload type 120.
    if !out.iter().any(|c| c.kind == "audio") {
        out.push(Codec { name: "opus".into(), kind: "audio".into(), priority: 1000, payload_type: 120, rtx_payload_type: None, encode: true, decode: true });
    }
    out.sort_by_key(|c| c.priority);
    out
}

/// The video codec a client should send, given what everyone else can decode:
/// its best encodable codec all of them decode, else its best encodable one,
/// else H264. Clients that listed no video codecs don't constrain anyone.
pub fn send_codec(mine: &[Codec], others: &[&[Codec]]) -> String {
    let enc: Vec<&Codec> = mine.iter().filter(|c| c.kind == "video" && c.encode).collect();
    let decodes = |o: &[Codec], name: &str| !o.iter().any(|c| c.kind == "video") || o.iter().any(|c| c.kind == "video" && c.decode && c.name.eq_ignore_ascii_case(name));
    enc.iter()
        .find(|c| others.iter().all(|o| decodes(o, &c.name)))
        .or(enc.first())
        .map(|c| c.name.clone())
        .unwrap_or_else(|| "H264".into())
}

/// Maps a sender's payload type to the listener's number for the same codec
/// (or its RTX), when both told us their numbers.
pub fn map_payload_type(from: &[Codec], to: &[Codec], pt: u8) -> Option<u8> {
    let (c, rtx) = from.iter().find_map(|c| if c.payload_type == pt { Some((c, false)) } else if c.rtx_payload_type == Some(pt) { Some((c, true)) } else { None })?;
    let t = to.iter().find(|t| t.kind == c.kind && t.name.eq_ignore_ascii_case(&c.name))?;
    if rtx {
        t.rtx_payload_type
    } else {
        Some(t.payload_type)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layers() -> Vec<Layer> {
        assign_streams(100, &json!({"video": true, "streams": [{"type": "video", "rid": "100", "quality": 100}, {"type": "video", "rid": "50", "quality": 50}]}))
            .into_iter()
            .map(|mut l| {
                l.active = true;
                l
            })
            .collect()
    }

    #[test]
    fn ready_assigns_ssrc_pairs_per_offered_stream() {
        let l = layers();
        assert_eq!((l[0].ssrc, l[0].rtx_ssrc, l[1].ssrc, l[1].rtx_ssrc), (101, 102, 103, 104));
        let screen = assign_streams(200, &json!({"streams": [{"type": "screen", "rid": "100", "quality": 100}]}));
        assert_eq!(ready_streams(&screen)[0]["type"], "video");
        assert_eq!(assign_streams(300, &json!({"video": true})).len(), 1);
        assert!(assign_streams(300, &json!({})).is_empty());
    }

    #[test]
    fn video_state_keeps_owned_streams_only() {
        let d = json!({"audio_ssrc": 5, "video_ssrc": 101, "rtx_ssrc": 102, "streams": [
            {"type": "video", "rid": "100", "ssrc": 101, "rtx_ssrc": 102, "active": true, "quality": 100, "max_bitrate": 9000000},
            {"type": "video", "rid": "50", "ssrc": 999, "active": true, "quality": 50}]});
        let (v, l) = video_state(7, 100, &layers(), &d);
        assert_eq!(v["audio_ssrc"], 100);
        assert_eq!(v["user_id"], "7");
        assert!(v.get("rtx_ssrc").is_none());
        assert_eq!(v["streams"].as_array().unwrap().len(), 1);
        assert!(v["streams"][0].get("max_bitrate").is_none());
        assert_eq!(l.len(), 1);
        let (cleared, l) = video_state(7, 100, &layers(), &json!({"audio_ssrc": 100, "video_ssrc": 0, "rtx_ssrc": 0, "streams": []}));
        assert_eq!(cleared["video_ssrc"], 0);
        assert!(l.is_empty());
    }

    #[test]
    fn wants_pick_layers() {
        let l = layers();
        let w = Wants::parse(&json!({"101": 50, "any": 100, "pixelCounts": {"101": 1000.0}}));
        assert_eq!(w.quality_for(&l), 50);
        assert_eq!(pick(&l, 50, true).unwrap().ssrc, 103);
        assert_eq!(pick(&l, 100, true).unwrap().ssrc, 101);
        assert_eq!(pick(&l, 20, true).unwrap().ssrc, 103);
        assert!(pick(&l, 0, true).is_none());
        let mut paused = l.clone();
        paused[0].active = false;
        assert_eq!(pick(&paused, 100, true).unwrap().ssrc, 103);
        assert_eq!(pick(&paused, 100, false).unwrap().ssrc, 101);
        assert_eq!(Wants::default().quality_for(&l), 100);
        let sw = sender_wants(&l, &[Wants::parse(&json!({"any": 50}))]);
        assert_eq!(sw, json!({"101": 0, "103": 50}));
        assert_eq!(sender_wants(&l, &[]), json!({"101": 0, "103": 0}));
    }

    #[test]
    fn codecs_negotiate_and_map() {
        let a = parse_codecs(Some(&json!([
            {"name": "opus", "type": "audio", "priority": 1000, "payload_type": 120},
            {"name": "AV1", "type": "video", "priority": 1000, "payload_type": 101, "rtx_payload_type": 102},
            {"name": "H264", "type": "video", "priority": 2000, "payload_type": 103, "rtx_payload_type": 104}])));
        let b = parse_codecs(Some(&json!([
            {"name": "opus", "type": "audio", "priority": 1000, "payload_type": 111},
            {"name": "H264", "type": "video", "priority": 1000, "payload_type": 105, "rtx_payload_type": 106}])));
        assert_eq!(send_codec(&a, &[]), "AV1");
        assert_eq!(send_codec(&a, &[&b]), "H264");
        assert_eq!(send_codec(&[], &[&b]), "H264");
        assert_eq!(map_payload_type(&a, &b, 103), Some(105));
        assert_eq!(map_payload_type(&a, &b, 104), Some(106));
        assert_eq!(map_payload_type(&a, &b, 120), Some(111));
        assert_eq!(map_payload_type(&a, &b, 101), None);
    }
}
