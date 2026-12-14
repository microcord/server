//! CDN role: serves stored avatars, icons and attachments at Discord's CDN paths,
//! takes direct attachment uploads, and draws the default avatars.

use axum::extract::{Path, State as AxState};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;

use crate::state::State;

pub fn router(state: State) -> Router {
    Router::new()
        .route("/embed/avatars/{file}", get(default_avatar))
        .route("/{kind}/{id}/{file}", get(image))
        .route("/emojis/{file}", get(emoji_image))
        .route("/soundboard-sounds/{file}", get(soundboard_sound))
        .route("/stickers/{file}", get(sticker_file))
        .route("/external/{sig}/{enc}/{name}", get(external))
        .route("/guilds/{guild}/users/{user}/{kind}/{file}", get(member_image))
        .route("/users/{user}/video-filter-assets/{id}/{file}", get(video_background))
        .route("/harvests/{user}/{token}/package.json", get(harvest))
        .route("/attachments/{channel}/{attachment}/{file}", get(attachment))
        .route("/ephemeral-attachments/{channel}/{attachment}/{file}", get(attachment))
        .route("/_upload/{token}", axum::routing::put(crate::api::uploads::receive))
        // The web client loads its game list from the CDN host; this server has none.
        .route("/detectables/{file}", get(detectables))
        .fallback(|| async { not_found() })
        .with_state(state)
}

const IMAGE_KINDS: [&str; 12] = ["app-icons", "app-assets", "team-icons", "avatars", "banners", "icons", "splashes", "discovery-splashes", "channel-icons", "role-icons", "guild-events", "stream-previews"];

fn serve(data: Vec<u8>) -> Response {
    let ct = crate::storage::sniff(&data);
    (
        [
            (header::CONTENT_TYPE, ct),
            (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
            // Stored files never run as a page on the CDN's origin, even PDFs.
            (header::CONTENT_SECURITY_POLICY, "default-src 'none'; sandbox"),
        ],
        data,
    )
        .into_response()
}

fn not_found() -> Response {
    // CORS on misses too, so a page on another origin sees the 404 and not a CORS error.
    (StatusCode::NOT_FOUND, [(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")], "Not found").into_response()
}

/// `games-v1.json` and `non-games-v1.json`: this server has no game catalog.
async fn detectables(Path(file): Path<String>) -> Response {
    if !matches!(file.as_str(), "games-v1.json" | "non-games-v1.json") {
        return not_found();
    }
    (
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
        ],
        "[]",
    )
        .into_response()
}

/// `/avatars/<user>/<hash>.<ext>` and friends. Files are stored once, by hash; whatever
/// extension the client asks for, it gets the original file.
async fn image(AxState(state): AxState<State>, Path((kind, id, file)): Path<(String, String, String)>) -> Response {
    if !IMAGE_KINDS.contains(&kind.as_str()) || id.parse::<u64>().is_err() {
        return not_found();
    }
    let hash = file.split('.').next().unwrap_or("");
    if hash.is_empty() || !hash.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return not_found();
    }
    match state.storage.get(&format!("{kind}/{id}/{hash}")).await {
        Ok(Some(d)) => serve(d),
        _ => not_found(),
    }
}

/// Per-guild member avatars and banners.
async fn member_image(AxState(state): AxState<State>, Path((guild, user, kind, file)): Path<(String, String, String, String)>) -> Response {
    let hash = file.split('.').next().unwrap_or("");
    if guild.parse::<u64>().is_err() || user.parse::<u64>().is_err() || !matches!(kind.as_str(), "avatars" | "banners") {
        return not_found();
    }
    if hash.is_empty() || !hash.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return not_found();
    }
    match state.storage.get(&format!("guilds/{guild}/users/{user}/{kind}/{hash}")).await {
        Ok(Some(d)) => serve(d),
        _ => not_found(),
    }
}

/// Custom video call backgrounds.
async fn video_background(AxState(state): AxState<State>, Path((user, id, file)): Path<(String, String, String)>) -> Response {
    let hash = file.split('.').next().unwrap_or("");
    if user.parse::<u64>().is_err() || id.parse::<u64>().is_err() || hash.is_empty() || !hash.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return not_found();
    }
    match state.storage.get(&format!("video-filter-assets/{user}/{id}/{hash}")).await {
        Ok(Some(d)) => serve(d),
        _ => not_found(),
    }
}

/// A user's data export. The token in the path is the only key to it.
async fn harvest(AxState(state): AxState<State>, Path((user, token)): Path<(String, String)>) -> Response {
    if user.parse::<u64>().is_err() || token.len() != 32 || !token.chars().all(|c| c.is_ascii_hexdigit()) {
        return not_found();
    }
    match state.storage.get(&format!("harvests/{user}/{token}")).await {
        Ok(Some(d)) => ([(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "private, no-store")], d).into_response(),
        _ => not_found(),
    }
}

/// Media proxy for link previews.
async fn external(AxState(state): AxState<State>, Path((sig, enc, _name)): Path<(String, String, String)>) -> Response {
    let Some(u) = state.unfurler.clone() else { return not_found() };
    match u.proxy_fetch(&sig, &enc).await {
        Some((ctype, data)) => (
            [
                (header::CONTENT_TYPE, ctype),
                (header::CACHE_CONTROL, "public, max-age=86400".to_string()),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
                (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*".to_string()),
                (header::CONTENT_SECURITY_POLICY, "default-src 'none'; sandbox".to_string()),
            ],
            data,
        )
            .into_response(),
        None => not_found(),
    }
}

async fn sticker_file(AxState(state): AxState<State>, Path(file): Path<String>) -> Response {
    let Ok(id) = file.split('.').next().unwrap_or("").parse::<u64>() else { return not_found() };
    if id == crate::api::stickers::WAVE_STICKER_ID as u64 {
        return ([(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "public, max-age=86400"), (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")], crate::api::stickers::WAVE_LOTTIE).into_response();
    }
    match state.storage.get(&format!("stickers/{id}")).await {
        Ok(Some(d)) => serve(d),
        _ => not_found(),
    }
}

async fn soundboard_sound(AxState(state): AxState<State>, Path(file): Path<String>) -> Response {
    let Ok(id) = file.split('.').next().unwrap_or("").parse::<u64>() else { return not_found() };
    match state.storage.get(&format!("soundboard-sounds/{id}")).await {
        Ok(Some(d)) => {
            let mut r = serve(d);
            // MP3 frames without an ID3 tag aren't recognised by sniffing.
            if r.headers().get(header::CONTENT_TYPE).is_some_and(|v| v == "application/octet-stream") {
                r.headers_mut().insert(header::CONTENT_TYPE, header::HeaderValue::from_static("audio/mpeg"));
            }
            r
        }
        _ => not_found(),
    }
}

async fn emoji_image(AxState(state): AxState<State>, Path(file): Path<String>) -> Response {
    let Ok(id) = file.split('.').next().unwrap_or("").parse::<u64>() else { return not_found() };
    match state.storage.get(&format!("emojis/{id}")).await {
        Ok(Some(d)) => serve(d),
        _ => not_found(),
    }
}

async fn attachment(AxState(state): AxState<State>, Path((channel, attachment, file)): Path<(String, String, String)>) -> Response {
    if channel.parse::<u64>().is_err() || attachment.parse::<u64>().is_err() || file != crate::storage::clean_filename(&file) {
        return not_found();
    }
    match state.storage.get(&format!("attachments/{channel}/{attachment}/{file}")).await {
        Ok(Some(d)) => serve(d),
        _ => not_found(),
    }
}

/// Discord's default avatar colours.
const COLOURS: [[u8; 3]; 6] = [[0x58, 0x65, 0xf2], [0x75, 0x7e, 0x8a], [0x3b, 0xa5, 0x5c], [0xfa, 0xa6, 0x1a], [0xed, 0x42, 0x45], [0xeb, 0x45, 0x9f]];

async fn default_avatar(Path(file): Path<String>) -> Response {
    let idx = file.trim_end_matches(".png").parse::<usize>().unwrap_or(0) % COLOURS.len();
    let png = solid_png(128, 128, COLOURS[idx]);
    ([(header::CONTENT_TYPE, "image/png"), (header::CACHE_CONTROL, "public, max-age=86400")], png).into_response()
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for b in data {
        crc ^= *b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let crc = crc32(&out[start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

/// A minimal RGB PNG of one colour.
pub fn solid_png(w: u32, h: u32, rgb: [u8; 3]) -> Vec<u8> {
    use std::io::Write;
    let mut raw = Vec::with_capacity(((w * 3 + 1) * h) as usize);
    // Each row: filter type 0, then the colour repeated across.
    let row: Vec<u8> = std::iter::once(0).chain(rgb.iter().copied().cycle().take(w as usize * 3)).collect();
    for _ in 0..h {
        raw.extend_from_slice(&row);
    }
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(&raw).unwrap();
    let idat = z.finish().unwrap();
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"IDAT", &idat);
    chunk(&mut out, b"IEND", &[]);
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn crc_matches_known_value() {
        assert_eq!(super::crc32(b"IEND"), 0xae42_6082);
        assert!(super::solid_png(2, 2, [1, 2, 3]).starts_with(b"\x89PNG"));
    }
}
