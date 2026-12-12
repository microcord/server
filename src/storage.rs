//! File storage for avatars, icons and attachments, plus the small amount of
//! image handling that needs (data URIs, type sniffing, dimensions).
//!
//! Keys look like Discord CDN paths, for example `avatars/<user>/<hash>` or
//! `attachments/<channel>/<attachment>/<filename>`, so the CDN can serve them directly.

use std::path::{Component, Path, PathBuf};

use async_trait::async_trait;
use base64::Engine;
use sha2::{Digest, Sha256};

use crate::config::CdnConfig;
use crate::error::ApiError;

#[async_trait]
pub trait Storage: Send + Sync {
    async fn put(&self, key: &str, data: &[u8]) -> anyhow::Result<()>;
    async fn get(&self, key: &str) -> anyhow::Result<Option<Vec<u8>>>;
    async fn delete(&self, key: &str) -> anyhow::Result<()>;
    async fn rename(&self, from: &str, to: &str) -> anyhow::Result<()>;
    /// Deletes files directly under `prefix` older than `age`; returns how many.
    async fn sweep(&self, _prefix: &str, _age: std::time::Duration) -> anyhow::Result<usize> {
        Ok(0)
    }
}

pub fn from_config(cfg: &CdnConfig) -> anyhow::Result<std::sync::Arc<dyn Storage>> {
    match cfg.storage.as_str() {
        "local" => Ok(std::sync::Arc::new(LocalStorage { root: PathBuf::from(&cfg.local_path) })),
        "s3" => Ok(std::sync::Arc::new(crate::s3::S3Storage::new(&cfg.s3)?)),
        other => anyhow::bail!("cdn.storage must be \"local\" or \"s3\", not {other:?}"),
    }
}

pub struct LocalStorage {
    root: PathBuf,
}

impl LocalStorage {
    fn path(&self, key: &str) -> anyhow::Result<PathBuf> {
        let rel = Path::new(key);
        // Keys are built by the server, but refuse anything that could leave the root.
        if key.is_empty() || rel.components().any(|c| !matches!(c, Component::Normal(_))) {
            anyhow::bail!("bad storage key {key:?}");
        }
        Ok(self.root.join(rel))
    }
}

#[async_trait]
impl Storage for LocalStorage {
    async fn put(&self, key: &str, data: &[u8]) -> anyhow::Result<()> {
        let p = self.path(key)?;
        if let Some(dir) = p.parent() {
            tokio::fs::create_dir_all(dir).await?;
        }
        let tmp = p.with_extension("partial");
        tokio::fs::write(&tmp, data).await?;
        tokio::fs::rename(&tmp, &p).await?;
        Ok(())
    }
    async fn get(&self, key: &str) -> anyhow::Result<Option<Vec<u8>>> {
        let Ok(p) = self.path(key) else { return Ok(None) };
        match tokio::fs::read(p).await {
            Ok(d) => Ok(Some(d)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
    async fn delete(&self, key: &str) -> anyhow::Result<()> {
        match tokio::fs::remove_file(self.path(key)?).await {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }
    async fn sweep(&self, prefix: &str, age: std::time::Duration) -> anyhow::Result<usize> {
        let dir = self.path(prefix)?;
        let mut rd = match tokio::fs::read_dir(&dir).await {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e.into()),
        };
        let mut n = 0;
        while let Some(ent) = rd.next_entry().await? {
            let meta = ent.metadata().await?;
            if meta.is_file() && meta.modified()?.elapsed().unwrap_or_default() > age {
                tokio::fs::remove_file(ent.path()).await?;
                n += 1;
            }
        }
        Ok(n)
    }
    async fn rename(&self, from: &str, to: &str) -> anyhow::Result<()> {
        let (a, b) = (self.path(from)?, self.path(to)?);
        if let Some(dir) = b.parent() {
            tokio::fs::create_dir_all(dir).await?;
        }
        tokio::fs::rename(a, b).await?;
        Ok(())
    }
}

/// What a file's first bytes say it is.
pub fn sniff(data: &[u8]) -> &'static str {
    match data {
        [0x89, b'P', b'N', b'G', ..] => "image/png",
        [0xff, 0xd8, 0xff, ..] => "image/jpeg",
        [b'G', b'I', b'F', b'8', ..] => "image/gif",
        [b'R', b'I', b'F', b'F', _, _, _, _, b'W', b'E', b'B', b'P', ..] => "image/webp",
        [_, _, _, _, b'f', b't', b'y', b'p', ..] => "video/mp4",
        [0x1a, 0x45, 0xdf, 0xa3, ..] => "video/webm",
        [b'%', b'P', b'D', b'F', ..] => "application/pdf",
        [b'O', b'g', b'g', b'S', ..] => "audio/ogg",
        [b'I', b'D', b'3', ..] | [0xff, 0xfb, ..] => "audio/mpeg",
        _ if std::str::from_utf8(&data[..data.len().min(512)]).is_ok() => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Width and height of a PNG, GIF, JPEG or WebP image.
pub fn image_size(data: &[u8]) -> Option<(u32, u32)> {
    let be16 = |i: usize| data.get(i..i + 2).map(|b| u16::from_be_bytes([b[0], b[1]]) as u32);
    let le16 = |i: usize| data.get(i..i + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as u32);
    let be32 = |i: usize| data.get(i..i + 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
    match sniff(data) {
        "image/png" => Some((be32(16)?, be32(20)?)),
        "image/gif" => Some((le16(6)?, le16(8)?)),
        "image/jpeg" => {
            let mut i = 2;
            while i + 9 < data.len() {
                if data[i] != 0xff {
                    i += 1;
                    continue;
                }
                let marker = data[i + 1];
                // SOF0-SOF15 except DHT (C4), JPG (C8) and DAC (CC) carry the size.
                if (0xc0..=0xcf).contains(&marker) && !matches!(marker, 0xc4 | 0xc8 | 0xcc) {
                    return Some((be16(i + 7)?, be16(i + 5)?));
                }
                i += 2 + be16(i + 2)? as usize;
            }
            None
        }
        "image/webp" => {
            let chunk = data.get(12..16)?;
            let le24 = |i: usize| data.get(i..i + 3).map(|b| u32::from_le_bytes([b[0], b[1], b[2], 0]));
            match chunk {
                b"VP8X" => Some((le24(24)? + 1, le24(27)? + 1)),
                b"VP8 " => Some((le16(26)? & 0x3fff, le16(28)? & 0x3fff)),
                b"VP8L" => {
                    let b = data.get(21..25)?;
                    let bits = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                    Some(((bits & 0x3fff) + 1, ((bits >> 14) & 0x3fff) + 1))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// An image a client sent as a `data:` URI, decoded and checked.
pub struct Image {
    pub data: Vec<u8>,
    pub content_type: &'static str,
    /// Discord-style hash: 32 hex digits, `a_` in front for animated GIFs.
    pub hash: String,
}

/// Decodes `data:image/...;base64,...`. `field` names the form field in errors.
pub fn decode_image(field: &str, uri: &str, max_bytes: usize) -> Result<Image, ApiError> {
    let bad = || ApiError::field(field, "IMAGE_INVALID", "Invalid image data");
    let rest = uri.strip_prefix("data:").ok_or_else(bad)?;
    let (_, b64) = rest.split_once(";base64,").ok_or_else(bad)?;
    let data = base64::engine::general_purpose::STANDARD.decode(b64.trim()).map_err(|_| bad())?;
    if data.len() > max_bytes {
        return Err(ApiError::field(field, "BINARY_TYPE_MAX_SIZE", format!("File cannot be larger than {} kb.", max_bytes / 1024)));
    }
    let content_type = sniff(&data);
    if !matches!(content_type, "image/png" | "image/jpeg" | "image/gif" | "image/webp") {
        return Err(bad());
    }
    let digest = Sha256::digest(&data);
    let mut hash: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
    if content_type == "image/gif" {
        hash.insert_str(0, "a_");
    }
    Ok(Image { data, content_type, hash })
}

/// Stores an image from a PATCH body under `prefix` and returns its hash, or None
/// when the client cleared it.
pub async fn store_image(state: &crate::state::AppState, field: &str, prefix: &str, value: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(uri) = value.filter(|v| !v.is_empty()) else { return Ok(None) };
    let img = decode_image(field, uri, state.cfg.limits.image_max_bytes)?;
    state.storage.put(&format!("{prefix}/{}", img.hash), &img.data).await.map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Some(img.hash))
}

/// Makes an uploaded file name safe to use in a URL path, as Discord does.
pub fn clean_filename(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("");
    let mut out: String = base.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' }).collect();
    out = out.trim_start_matches('.').to_string();
    if out.is_empty() {
        out = "unknown".into();
    }
    out.truncate(200);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const PNG_1X1: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";

    #[test]
    fn data_uri_images() {
        let img = decode_image("avatar", &format!("data:image/png;base64,{PNG_1X1}"), 1 << 20).unwrap();
        assert_eq!(img.content_type, "image/png");
        assert_eq!(img.hash.len(), 32);
        assert_eq!(image_size(&img.data), Some((1, 1)));
        assert!(decode_image("avatar", "data:image/png;base64,aGVsbG8=", 1 << 20).is_err());
        assert!(decode_image("avatar", &format!("data:image/png;base64,{PNG_1X1}"), 10).is_err());
        let gif = b"GIF89a\x02\x00\x03\x00";
        assert_eq!(image_size(gif), Some((2, 3)));
    }

    #[test]
    fn filenames_and_keys() {
        assert_eq!(clean_filename("../../etc/pass wd.txt"), "pass_wd.txt");
        assert_eq!(clean_filename("..."), "unknown");
        let s = LocalStorage { root: "/tmp/x".into() };
        assert!(s.path("a/../b").is_err());
        assert!(s.path("/abs").is_err());
        assert!(s.path("avatars/1/abc").is_ok());
    }
}
