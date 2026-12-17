//! Attachments.
//!
//! Two ways in, as on Discord:
//! - The client asks for an upload slot (`POST /channels/{id}/attachments`), PUTs the
//!   file to the returned `upload_url` on the CDN, then sends the message with
//!   `attachments: [{id, filename, uploaded_filename}]`.
//! - Or it posts the message as multipart/form-data with `payload_json` and
//!   `files[n]` parts (bots and older clients do this).

use axum::body::Bytes;
use axum::extract::{FromRequest, Multipart, Path, Request, State as AxState};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::Sha256;

use super::channels::channel_access;
use super::{no_content, Auth};
use crate::error::{ApiError, ApiResult};
use crate::permissions as perm;
use crate::state::State;
use crate::storage::{clean_filename, image_size, sniff};

/// How long an upload slot stays valid.
const SLOT_SECS: i64 = 3600;

#[derive(Deserialize)]
pub struct SlotRequest {
    files: Vec<SlotFile>,
}

#[derive(Deserialize)]
struct SlotFile {
    #[serde(default)]
    id: Option<Value>,
    filename: String,
    #[serde(default)]
    file_size: Option<u64>,
}

fn sign(secret: &str, msg: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(msg.as_bytes());
    mac.finalize().into_bytes()[..16].iter().map(|b| format!("{b:02x}")).collect()
}

/// POST /channels/{channel_id}/attachments
pub async fn request_slots(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path(channel_id): Path<String>,
    Json(body): Json<SlotRequest>,
) -> ApiResult<Json<Value>> {
    let a = channel_access(&state, &channel_id, me.id).await?;
    a.require(perm::SEND_MESSAGES)?;
    a.require(perm::ATTACH_FILES)?;
    slot_limit(&state, me.id).await?;
    let max = state.cfg.limits.attachment_max_bytes as u64;
    if body.files.len() > state.cfg.limits.attachments_per_message {
        return Err(ApiError::field("files", "BASE_TYPE_MAX_LENGTH", format!("Must be {} or fewer in length.", state.cfg.limits.attachments_per_message)));
    }
    let cdn = state.cfg.cdn.public_url.trim_end_matches('/');
    let exp = chrono::Utc::now().timestamp() + SLOT_SECS;
    let mut out = vec![];
    for (i, f) in body.files.iter().enumerate() {
        let size = f.file_size.unwrap_or(max);
        if size > max {
            return Err(ApiError::coded(StatusCode::PAYLOAD_TOO_LARGE, 40005, "Request entity too large"));
        }
        let mut r = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut r);
        let key: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let slot = format!("{}-{key}", me.id);
        let payload = format!("{slot}.{exp}.{size}");
        let token = format!("{payload}.{}", sign(&state.cfg.security.token_secret, &payload));
        out.push(json!({
            "id": f.id.clone().unwrap_or(json!(i)),
            "upload_url": format!("{cdn}/_upload/{token}"),
            "upload_filename": format!("{slot}/{}", clean_filename(&f.filename)),
        }));
    }
    Ok(Json(json!({ "attachments": out })))
}

/// An upload slot not tied to a channel: (upload_url, upload_filename). The file lands
/// at `pending/{slot}` where slot is the part of upload_filename before the slash.
/// Upload slots per account per 10 minutes. Files wait in storage until the
/// pending sweep, so slots can't be handed out without end.
const SLOT_REQUESTS_PER_10_MIN: u32 = 60;

pub async fn slot_limit(state: &State, user_id: i64) -> ApiResult<()> {
    let window = std::time::Duration::from_secs(600);
    state.ratelimit.enforce("upload_slots", &user_id.to_string(), SLOT_REQUESTS_PER_10_MIN, window).await
}

pub fn slot_for(state: &State, user_id: i64, filename: &str, size: u64) -> (String, String) {
    let cdn = state.cfg.cdn.public_url.trim_end_matches('/');
    let exp = chrono::Utc::now().timestamp() + SLOT_SECS;
    let mut r = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut r);
    let key: String = r.iter().map(|b| format!("{b:02x}")).collect();
    let slot = format!("{user_id}-{key}");
    let payload = format!("{slot}.{exp}.{size}");
    let token = format!("{payload}.{}", sign(&state.cfg.security.token_secret, &payload));
    (format!("{cdn}/_upload/{token}"), format!("{slot}/{}", clean_filename(filename)))
}

/// PUT {cdn}/_upload/{token}: the file body for a slot.
pub async fn receive(AxState(state): AxState<State>, Path(token): Path<String>, body: axum::body::Body) -> Response {
    let refuse = |s: StatusCode| (s, "upload refused").into_response();
    let mut parts = token.rsplitn(2, '.');
    let (Some(sig), Some(payload)) = (parts.next(), parts.next()) else { return refuse(StatusCode::FORBIDDEN) };
    if !crate::auth::ct_eq(sign(&state.cfg.security.token_secret, payload).as_bytes(), sig.as_bytes()) {
        return refuse(StatusCode::FORBIDDEN);
    }
    let f: Vec<&str> = payload.split('.').collect();
    let (slot, exp, size) = match f.as_slice() {
        [slot, exp, size] => (*slot, exp.parse::<i64>().unwrap_or(0), size.parse::<usize>().unwrap_or(0)),
        _ => return refuse(StatusCode::FORBIDDEN),
    };
    if exp < chrono::Utc::now().timestamp() {
        return refuse(StatusCode::GONE);
    }
    let limit = size.min(state.cfg.limits.attachment_max_bytes);
    let data = match axum::body::to_bytes(body, limit).await {
        Ok(d) => d,
        Err(_) => return refuse(StatusCode::PAYLOAD_TOO_LARGE),
    };
    match state.storage.put(&format!("pending/{slot}"), &data).await {
        Ok(()) => (StatusCode::OK, [(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")]).into_response(),
        Err(e) => {
            tracing::error!("storing upload failed: {e}");
            refuse(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

/// DELETE /attachments/{uploaded_filename}: the client cancelled an upload.
pub async fn cancel(AxState(state): AxState<State>, Auth(me): Auth, Path(name): Path<String>) -> Response {
    let slot = name.split('/').next().unwrap_or("");
    if slot.starts_with(&format!("{}-", me.id)) && slot.len() < 64 {
        let _ = state.storage.delete(&format!("pending/{slot}")).await;
    }
    no_content()
}

/// A file sent inline with a multipart message.
pub struct InlineFile {
    pub index: usize,
    pub filename: String,
    pub data: Bytes,
}

/// A message body that is either JSON or multipart/form-data.
pub struct MessageBody<T> {
    pub payload: T,
    pub files: Vec<InlineFile>,
}

fn bad_body(e: impl std::fmt::Display) -> ApiError {
    ApiError::multipart(e)
}

impl<T: DeserializeOwned + Send> FromRequest<State> for MessageBody<T> {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &State) -> Result<Self, ApiError> {
        let ct = req.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_ascii_lowercase();
        if !ct.starts_with("multipart/form-data") {
            let bytes = axum::body::to_bytes(req.into_body(), 1 << 20)
                .await
                .map_err(|_| ApiError::coded(StatusCode::PAYLOAD_TOO_LARGE, 40005, "Request entity too large"))?;
            let payload = crate::error::from_slice(&bytes)?;
            return Ok(MessageBody { payload, files: vec![] });
        }
        let cfg = &state.cfg.limits;
        let mut mp = Multipart::from_request(req, state).await.map_err(bad_body)?;
        let mut payload: Option<Value> = None;
        let mut form = serde_json::Map::new();
        let mut files = vec![];
        let mut total = 0usize;
        while let Some(mut field) = mp.next_field().await.map_err(bad_body)? {
            let name = field.name().unwrap_or("").to_string();
            let filename = field.file_name().map(|s| s.to_string());
            let mut data = Vec::new();
            while let Some(chunk) = field.chunk().await.map_err(bad_body)? {
                data.extend_from_slice(&chunk);
                total += chunk.len();
                if data.len() > cfg.attachment_max_bytes || total > cfg.attachment_max_bytes * cfg.attachments_per_message + (1 << 20) {
                    return Err(ApiError::coded(StatusCode::PAYLOAD_TOO_LARGE, 40005, "Request entity too large"));
                }
            }
            // Plain JSON bodies stop at 1 MiB; the JSON part of a multipart body does too.
            if filename.is_none() && data.len() > 1 << 20 {
                return Err(ApiError::coded(StatusCode::PAYLOAD_TOO_LARGE, 40005, "Request entity too large"));
            }
            if name == "payload_json" {
                payload = Some(crate::error::from_slice(&data)?);
                continue;
            }
            // files[0], file, file1, ...: the number is what attachments[].id refers to.
            let index = name
                .trim_start_matches("files[")
                .trim_start_matches("file")
                .trim_end_matches(']')
                .parse::<usize>()
                .unwrap_or(files.len());
            if let Some(filename) = filename {
                if files.len() >= cfg.attachments_per_message {
                    return Err(ApiError::field("files", "BASE_TYPE_MAX_LENGTH", format!("Must be {} or fewer in length.", cfg.attachments_per_message)));
                }
                files.push(InlineFile { index, filename, data: data.into() });
            } else if matches!(name.as_str(), "content" | "nonce" | "tts") {
                // Some libraries send plain form fields instead of payload_json.
                let v = String::from_utf8_lossy(&data).to_string();
                form.insert(name.clone(), if name == "tts" { json!(v == "true") } else { json!(v) });
            }
        }
        let mut merged = payload.unwrap_or_else(|| json!({}));
        if let Some(obj) = merged.as_object_mut() {
            for (k, v) in form {
                obj.entry(k).or_insert(v);
            }
        }
        let payload = crate::error::from_value(merged)?;
        Ok(MessageBody { payload, files })
    }
}

/// An entry of `attachments` in a message body.
#[derive(Deserialize, Clone, Default)]
pub struct AttachmentRef {
    #[serde(default)]
    pub id: Option<Value>,
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub uploaded_filename: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

/// Stores a message's files and returns the attachment objects. Called only after
/// every other check on the message has passed.
pub async fn build_attachments(
    state: &State,
    user_id: i64,
    channel_id: i64,
    refs: Option<Vec<AttachmentRef>>,
    inline: Vec<InlineFile>,
) -> ApiResult<Vec<Value>> {
    build_attachments_as(state, user_id, channel_id, refs, inline, false).await
}

/// Like `build_attachments`; with `opaque`, every file is end-to-end encrypted, so
/// it is stored as `encrypted.bin` and nothing is read from it or kept about it
/// but its size.
pub async fn build_attachments_as(
    state: &State,
    user_id: i64,
    channel_id: i64,
    refs: Option<Vec<AttachmentRef>>,
    mut inline: Vec<InlineFile>,
    opaque: bool,
) -> ApiResult<Vec<Value>> {
    let mut refs = refs.unwrap_or_default();
    // Inline files that the payload doesn't mention still become attachments.
    for f in &inline {
        let named = refs.iter().any(|r| id_index(&r.id) == Some(f.index));
        if !named {
            refs.push(AttachmentRef { id: Some(json!(f.index)), ..Default::default() });
        }
    }
    if refs.len() > state.cfg.limits.attachments_per_message {
        return Err(ApiError::field("attachments", "BASE_TYPE_MAX_LENGTH", format!("Must be {} or fewer in length.", state.cfg.limits.attachments_per_message)));
    }
    let cdn = state.cfg.cdn.public_url.trim_end_matches('/');
    let mut out = vec![];
    for (i, r) in refs.into_iter().enumerate() {
        let (data, original): (Vec<u8>, String) = if let Some(up) = &r.uploaded_filename {
            let (slot, name) = up.split_once('/').unwrap_or((up, "unknown"));
            if !slot.starts_with(&format!("{user_id}-")) || slot.contains("..") || slot.len() > 64 {
                return Err(ApiError::field(&format!("attachments.{i}.uploaded_filename"), "ATTACHMENT_NOT_FOUND", "Unknown attachment"));
            }
            let key = format!("pending/{slot}");
            let data = state
                .storage
                .get(&key)
                .await
                .map_err(|e| ApiError::Internal(e.to_string()))?
                .ok_or_else(|| ApiError::field(&format!("attachments.{i}.uploaded_filename"), "ATTACHMENT_NOT_FOUND", "Unknown attachment"))?;
            let _ = state.storage.delete(&key).await;
            (data, r.filename.clone().unwrap_or_else(|| name.to_string()))
        } else if let Some(pos) = inline.iter().position(|f| Some(f.index) == id_index(&r.id)) {
            let f = inline.swap_remove(pos);
            (f.data.to_vec(), r.filename.clone().unwrap_or(f.filename))
        } else {
            return Err(ApiError::field(&format!("attachments.{i}"), "ATTACHMENT_NOT_FOUND", "Unknown attachment"));
        };
        let aid = state.next_id();
        let filename = if opaque { crate::e2ee::ATTACHMENT_NAME.to_string() } else { clean_filename(&original) };
        state
            .storage
            .put(&format!("attachments/{channel_id}/{aid}/{filename}"), &data)
            .await
            .map_err(|e| ApiError::Internal(e.to_string()))?;
        let url = format!("{cdn}/attachments/{channel_id}/{aid}/{filename}");
        let mut a = json!({
            "id": aid.to_string(),
            "filename": filename,
            "size": data.len(),
            "url": url,
            "proxy_url": url,
            "content_type": if opaque { "application/octet-stream" } else { sniff(&data).split(';').next().unwrap_or("application/octet-stream") },
        });
        if opaque {
            out.push(a);
            continue;
        }
        if let Some((w, h)) = image_size(&data) {
            a["width"] = json!(w);
            a["height"] = json!(h);
        }
        if let Some(d) = r.description.filter(|d| !d.is_empty()) {
            a["description"] = json!(d.chars().take(1024).collect::<String>());
        }
        if filename.starts_with("SPOILER_") {
            a["spoiler"] = json!(true);
        }
        out.push(a);
    }
    Ok(out)
}

fn id_index(v: &Option<Value>) -> Option<usize> {
    match v {
        Some(Value::Number(n)) => n.as_u64().map(|n| n as usize),
        Some(Value::String(s)) => s.parse().ok(),
        _ => None,
    }
}

/// Removes the stored files of attachments that are gone from a message.
pub async fn delete_files(state: &State, channel_id: i64, attachments: &[Value]) {
    for a in attachments {
        if let (Some(id), Some(name)) = (a["id"].as_str(), a["filename"].as_str()) {
            if let Err(e) = state.storage.delete(&format!("attachments/{channel_id}/{id}/{name}")).await {
                tracing::warn!("removing attachment file failed: {e}");
            }
        }
    }
}
