//! Routes for end-to-end encrypted group DMs, under `/microcord/e2ee/` so they
//! can't clash with anything Discord adds later. Encrypted channels themselves
//! use the normal channel and message routes; these carry only the MLS key
//! material and handshakes. Protocol: docs/e2ee.md.

use std::time::Duration;

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::{no_content, parse_id, Auth};
use crate::bus::Target;
use crate::e2ee::{self, b64, bad, code, mls, unb64, DeviceRow, DEVICE_COLUMNS};
use crate::error::{ApiError, ApiResult};
use crate::models::channel_type;
use crate::state::State;

pub fn routes() -> Router<State> {
    Router::new()
        .route("/microcord/e2ee/info", get(info))
        .route("/microcord/e2ee/users/{user_id}/identity", get(get_identity).put(put_identity))
        .route("/microcord/e2ee/users/{user_id}/devices", get(list_devices).post(add_device))
        .route("/microcord/e2ee/users/@me/devices/{device_id}", delete(delete_device))
        .route("/microcord/e2ee/users/@me/devices/{device_id}/key-packages", post(upload_key_packages))
        .route("/microcord/e2ee/users/@me/devices/{device_id}/key-packages/count", get(key_package_count))
        .route("/microcord/e2ee/key-packages/claim", post(claim))
        .route("/microcord/e2ee/channels/{channel_id}/commits", post(commit))
        .route("/microcord/e2ee/channels/{channel_id}/handshakes", get(handshakes))
        .route("/microcord/e2ee/channels/{channel_id}/group-info", get(group_info))
        .route("/microcord/e2ee/users/@me/welcomes", get(welcomes))
        .route("/microcord/e2ee/users/@me/welcomes/{welcome_id}", delete(delete_welcome))
}

fn disabled() -> ApiError {
    ApiError::coded(StatusCode::NOT_FOUND, code::DISABLED, "End-to-end encryption is turned off on this server.")
}

fn on(state: &State) -> ApiResult<()> {
    if e2ee::enabled(state) {
        Ok(())
    } else {
        Err(disabled())
    }
}

fn only_me(raw: &str) -> ApiResult<()> {
    if raw == "@me" {
        Ok(())
    } else {
        Err(ApiError::MethodNotAllowed)
    }
}

fn user_param(me: i64, raw: &str) -> ApiResult<i64> {
    if raw == "@me" {
        Ok(me)
    } else {
        parse_id("user_id", raw)
    }
}

async fn info(AxState(state): AxState<State>, Auth(_me): Auth) -> ApiResult<Json<Value>> {
    let c = &state.cfg.e2ee;
    let sender = e2ee::external_sender(&state);
    Ok(Json(json!({
        "enabled": c.enabled,
        "version": e2ee::VERSION,
        "ciphersuites": e2ee::allowed_suites(&state).iter().map(|s| json!({"id": s.id, "name": s.name, "post_quantum": s.post_quantum})).collect::<Vec<_>>(),
        "external_sender": {
            "signature_key": b64(&sender.public_key()),
            "credential_identity": b64(mls::SERVER_IDENTITY),
            "tls": b64(&sender.package()),
        },
        "placeholder_text": c.placeholder_text,
        "refuse_plaintext": c.refuse_plaintext,
        "require_devices_to_add": c.require_devices_to_add,
        "plaintext_mentions": c.plaintext_mentions,
        "limits": {
            "max_devices_per_user": c.max_devices_per_user,
            "key_packages_per_device": c.key_packages_per_device,
            "key_package_max_bytes": c.key_package_max_bytes,
            "handshake_max_bytes": c.handshake_max_bytes,
            "ciphertext_max_bytes": c.ciphertext_max_bytes,
            "max_past_epochs": 3,
        },
    })))
}

// ---- Identity ----

#[derive(Deserialize)]
struct PutIdentity {
    ed25519_public_key: String,
    mldsa65_public_key: String,
    ed25519_signature: String,
    mldsa65_signature: String,
    /// Needed to swap an existing identity; it removes every device.
    #[serde(default)]
    replace: bool,
}

async fn put_identity(AxState(state): AxState<State>, Auth(me): Auth, Path(user_id): Path<String>, Json(b): Json<PutIdentity>) -> ApiResult<Json<Value>> {
    on(&state)?;
    only_me(&user_id)?;
    let ed = unb64("ed25519_public_key", &b.ed25519_public_key)?;
    let pq = unb64("mldsa65_public_key", &b.mldsa65_public_key)?;
    if ed.len() != e2ee::ED25519_KEY_LEN {
        return Err(bad("ed25519_public_key", "must be 32 bytes"));
    }
    if pq.len() != e2ee::MLDSA65_KEY_LEN {
        return Err(bad("mldsa65_public_key", "must be 1952 bytes"));
    }
    let msg = e2ee::identity_message(me.id, &ed, &pq);
    if !e2ee::verify_ed25519(&ed, &msg, &unb64("ed25519_signature", &b.ed25519_signature)?) {
        return Err(bad("ed25519_signature", "Signature does not match."));
    }
    if !e2ee::verify_mldsa65(&pq, &msg, &unb64("mldsa65_signature", &b.mldsa65_signature)?) {
        return Err(bad("mldsa65_signature", "Signature does not match."));
    }
    let existing: Option<(Vec<u8>, Vec<u8>)> =
        sqlx::query_as("SELECT ed25519_key, mldsa65_key FROM e2ee_identities WHERE user_id = $1").bind(me.id).fetch_optional(&state.db).await?;
    let mut changed = existing.is_none();
    if let Some((old_ed, old_pq)) = existing {
        if old_ed != ed || old_pq != pq {
            if !b.replace {
                return Err(bad("replace", "You already have an identity key. Send replace: true to swap it; that removes all your devices."));
            }
            let gone: Vec<i64> = sqlx::query_scalar("SELECT id FROM e2ee_devices WHERE user_id = $1").bind(me.id).fetch_all(&state.db).await?;
            drop_devices(&state, me.id, &gone).await?;
            changed = true;
        }
    }
    sqlx::query(
        "INSERT INTO e2ee_identities (user_id, ed25519_key, mldsa65_key) VALUES ($1, $2, $3) \
         ON CONFLICT (user_id) DO UPDATE SET ed25519_key = EXCLUDED.ed25519_key, mldsa65_key = EXCLUDED.mldsa65_key, updated_at = now()",
    )
    .bind(me.id)
    .bind(&ed)
    .bind(&pq)
    .execute(&state.db)
    .await?;
    if changed {
        e2ee::devices_changed(&state, me.id).await;
    }
    Ok(Json(identity_json(me.id, &ed, &pq)))
}

fn identity_json(user_id: i64, ed: &[u8], pq: &[u8]) -> Value {
    json!({ "user_id": user_id.to_string(), "ed25519_public_key": b64(ed), "mldsa65_public_key": b64(pq) })
}

async fn get_identity(AxState(state): AxState<State>, Auth(me): Auth, Path(user_id): Path<String>) -> ApiResult<Json<Value>> {
    on(&state)?;
    let uid = user_param(me.id, &user_id)?;
    let row: Option<(Vec<u8>, Vec<u8>)> =
        sqlx::query_as("SELECT ed25519_key, mldsa65_key FROM e2ee_identities WHERE user_id = $1").bind(uid).fetch_optional(&state.db).await?;
    let (ed, pq) = row.ok_or_else(|| ApiError::coded(StatusCode::NOT_FOUND, code::NO_IDENTITY, "Unknown Identity"))?;
    Ok(Json(identity_json(uid, &ed, &pq)))
}

// ---- Devices ----

#[derive(Deserialize)]
struct AddDevice {
    signature_key: String,
    created_ms: Value,
    ed25519_signature: String,
    mldsa65_signature: String,
    #[serde(default)]
    name: String,
}

async fn add_device(AxState(state): AxState<State>, Auth(me): Auth, Path(user_id): Path<String>, Json(b): Json<AddDevice>) -> ApiResult<Response> {
    on(&state)?;
    only_me(&user_id)?;
    let ident: Option<(Vec<u8>, Vec<u8>)> =
        sqlx::query_as("SELECT ed25519_key, mldsa65_key FROM e2ee_identities WHERE user_id = $1").bind(me.id).fetch_optional(&state.db).await?;
    let (ed, pq) = ident.ok_or_else(|| ApiError::coded(StatusCode::BAD_REQUEST, code::NO_IDENTITY, "Upload an identity key first."))?;
    let key = unb64("signature_key", &b.signature_key)?;
    if key.len() != 32 || ed25519_dalek::VerifyingKey::from_bytes(&key.clone().try_into().unwrap()).is_err() {
        return Err(bad("signature_key", "must be a 32-byte Ed25519 public key"));
    }
    let created_ms = match &b.created_ms {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
    .filter(|n| *n >= 0)
    .ok_or_else(|| bad("created_ms", "must be milliseconds since 1970"))?;
    let name: String = b.name.chars().take(64).collect();
    let edsig = unb64("ed25519_signature", &b.ed25519_signature)?;
    let pqsig = unb64("mldsa65_signature", &b.mldsa65_signature)?;
    let msg = e2ee::device_message(me.id, &key, created_ms);
    if !e2ee::verify_ed25519(&ed, &msg, &edsig) {
        return Err(bad("ed25519_signature", "Signature does not match."));
    }
    if !e2ee::verify_mldsa65(&pq, &msg, &pqsig) {
        return Err(bad("mldsa65_signature", "Signature does not match."));
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM e2ee_devices WHERE user_id = $1").bind(me.id).fetch_one(&state.db).await?;
    if count >= state.cfg.e2ee.max_devices_per_user {
        return Err(ApiError::coded(
            StatusCode::BAD_REQUEST,
            code::MAX_DEVICES,
            format!("Maximum number of encryption devices reached ({})", state.cfg.e2ee.max_devices_per_user),
        ));
    }
    let id = state.next_id();
    let row: Option<DeviceRow> = sqlx::query_as(&format!(
        "INSERT INTO e2ee_devices (id, user_id, signature_key, name, created_ms, ed25519_signature, mldsa65_signature) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (signature_key) DO NOTHING RETURNING {DEVICE_COLUMNS}"
    ))
    .bind(id)
    .bind(me.id)
    .bind(&key)
    .bind(&name)
    .bind(created_ms)
    .bind(&edsig)
    .bind(&pqsig)
    .fetch_optional(&state.db)
    .await?;
    let row = row.ok_or_else(|| bad("signature_key", "That key is already registered."))?;
    e2ee::devices_changed(&state, me.id).await;
    Ok((StatusCode::CREATED, Json(row.json())).into_response())
}

async fn list_devices(AxState(state): AxState<State>, Auth(me): Auth, Path(user_id): Path<String>) -> ApiResult<Json<Value>> {
    on(&state)?;
    let uid = user_param(me.id, &user_id)?;
    crate::db::user(&state.db, uid).await?.ok_or_else(ApiError::unknown_user)?;
    let ident: Option<(Vec<u8>, Vec<u8>)> =
        sqlx::query_as("SELECT ed25519_key, mldsa65_key FROM e2ee_identities WHERE user_id = $1").bind(uid).fetch_optional(&state.db).await?;
    let devices = e2ee::devices_of(&state.db, &[uid]).await?;
    Ok(Json(json!({
        "user_id": uid.to_string(),
        "identity": ident.map(|(e, p)| identity_json(uid, &e, &p)),
        "devices": devices.iter().map(|d| d.json()).collect::<Vec<_>>(),
    })))
}

/// Deletes devices and proposes their removal from every group they're in.
async fn drop_devices(state: &State, user_id: i64, ids: &[i64]) -> ApiResult<()> {
    if ids.is_empty() {
        return Ok(());
    }
    let channels: Vec<i64> = sqlx::query_scalar(
        "SELECT g.channel_id FROM e2ee_groups g JOIN channel_recipients r ON r.channel_id = g.channel_id AND r.user_id = $1 WHERE g.leaves && $2",
    )
    .bind(user_id)
    .bind(ids)
    .fetch_all(&state.db)
    .await?;
    for cid in channels {
        let notify = e2ee::recipients(&state.db, cid).await?;
        e2ee::propose_removals(state, cid, ids, &notify).await?;
    }
    sqlx::query("DELETE FROM e2ee_devices WHERE user_id = $1 AND id = ANY($2)").bind(user_id).bind(ids).execute(&state.db).await?;
    Ok(())
}

async fn my_device(state: &State, me: i64, raw: &str) -> ApiResult<DeviceRow> {
    let id = parse_id("device_id", raw)?;
    match e2ee::device(&state.db, id).await? {
        Some(d) if d.user_id == me => Ok(d),
        _ => Err(ApiError::coded(StatusCode::NOT_FOUND, code::UNKNOWN_DEVICE, "Unknown Device")),
    }
}

async fn delete_device(AxState(state): AxState<State>, Auth(me): Auth, Path(device_id): Path<String>) -> ApiResult<Response> {
    on(&state)?;
    let d = my_device(&state, me.id, &device_id).await?;
    drop_devices(&state, me.id, &[d.id]).await?;
    e2ee::devices_changed(&state, me.id).await;
    Ok(no_content())
}

// ---- Key packages ----

#[derive(Deserialize)]
struct UploadKeyPackages {
    #[serde(default)]
    key_packages: Vec<String>,
    /// Handed out again and again once the others run out; replaces the old one.
    last_resort: Option<String>,
}

async fn upload_key_packages(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path(device_id): Path<String>,
    Json(b): Json<UploadKeyPackages>,
) -> ApiResult<Json<Value>> {
    on(&state)?;
    let dev = my_device(&state, me.id, &device_id).await?;
    let c = &state.cfg.e2ee;
    let allowed = e2ee::allowed_suites(&state);
    let want = DeviceIdentity { user_id: me.id, device_id: dev.id };
    let check = |field: &str, raw: &str| -> ApiResult<(i32, Vec<u8>)> {
        let data = unb64(field, raw)?;
        if data.len() > c.key_package_max_bytes {
            return Err(bad(field, "Key package is too large."));
        }
        let kp = mls::parse_key_package(&data).map_err(|e| bad(field, e))?;
        if kp.leaf.identity != want {
            return Err(bad(field, "the key package's credential must be this device: user id then device id"));
        }
        if kp.leaf.signature_key != dev.signature_key {
            return Err(bad(field, "the key package must be signed with this device's registered key"));
        }
        if !allowed.iter().any(|s| s.id == kp.ciphersuite) {
            return Err(bad(field, "This server doesn't allow that ciphersuite."));
        }
        Ok((kp.ciphersuite as i32, kp.message))
    };
    let mut fresh = vec![];
    for (i, raw) in b.key_packages.iter().enumerate() {
        fresh.push(check(&format!("key_packages.{i}"), raw)?);
    }
    let last = b.last_resort.as_deref().map(|r| check("last_resort", r)).transpose()?;
    let have: i64 = sqlx::query_scalar("SELECT count(*) FROM e2ee_key_packages WHERE device_id = $1 AND NOT last_resort")
        .bind(dev.id)
        .fetch_one(&state.db)
        .await?;
    if have + fresh.len() as i64 > c.key_packages_per_device {
        return Err(bad("key_packages", &format!("A device keeps at most {} unclaimed key packages.", c.key_packages_per_device)));
    }
    let mut tx = state.db.begin().await?;
    for (cs, data) in &fresh {
        sqlx::query("INSERT INTO e2ee_key_packages (device_id, ciphersuite, data) VALUES ($1, $2, $3)")
            .bind(dev.id)
            .bind(cs)
            .bind(data)
            .execute(&mut *tx)
            .await?;
    }
    if let Some((cs, data)) = &last {
        sqlx::query("DELETE FROM e2ee_key_packages WHERE device_id = $1 AND ciphersuite = $2 AND last_resort")
            .bind(dev.id)
            .bind(cs)
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO e2ee_key_packages (device_id, ciphersuite, data, last_resort) VALUES ($1, $2, $3, TRUE)")
            .bind(dev.id)
            .bind(cs)
            .bind(data)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    count_json(&state, dev.id).await.map(Json)
}

use crate::e2ee::mls::DeviceIdentity;

async fn count_json(state: &State, device_id: i64) -> ApiResult<Value> {
    let (count, last): (i64, bool) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE NOT last_resort), bool_or(last_resort) IS TRUE FROM e2ee_key_packages WHERE device_id = $1",
    )
    .bind(device_id)
    .fetch_one(&state.db)
    .await?;
    Ok(json!({ "device_id": device_id.to_string(), "count": count, "last_resort": last }))
}

async fn key_package_count(AxState(state): AxState<State>, Auth(me): Auth, Path(device_id): Path<String>) -> ApiResult<Json<Value>> {
    on(&state)?;
    let dev = my_device(&state, me.id, &device_id).await?;
    count_json(&state, dev.id).await.map(Json)
}

#[derive(Deserialize)]
struct Claim {
    channel_id: String,
    #[serde(default)]
    user_ids: Vec<String>,
    #[serde(default)]
    device_ids: Vec<String>,
}

/// Claims one key package per device of the named users (or the named devices),
/// who must all be in an encrypted channel with the caller.
async fn claim(AxState(state): AxState<State>, Auth(me): Auth, Json(b): Json<Claim>) -> ApiResult<Json<Value>> {
    on(&state)?;
    state.ratelimit.enforce("e2ee_claim", &me.id.to_string(), state.cfg.e2ee.claims_per_minute, Duration::from_secs(60)).await?;
    let a = encrypted_channel(&state, &b.channel_id, me.id).await?;
    let cs = a.ch.e2ee_ciphersuite.unwrap_or_default();
    let mut users = vec![];
    for (i, u) in b.user_ids.iter().enumerate() {
        let uid = parse_id(&format!("user_ids.{i}"), u)?;
        if !a.recipients.contains(&uid) {
            return Err(ApiError::field(&format!("user_ids.{i}"), "MICROCORD_E2EE_NOT_RECIPIENT", "That user isn't in this channel."));
        }
        users.push(uid);
    }
    let mut wanted_devices = vec![];
    for (i, d) in b.device_ids.iter().enumerate() {
        wanted_devices.push(parse_id(&format!("device_ids.{i}"), d)?);
    }
    let all = e2ee::devices_of(&state.db, &a.recipients).await?;
    let targets: Vec<&DeviceRow> = all.iter().filter(|d| users.contains(&d.user_id) || wanted_devices.contains(&d.id)).collect();
    if targets.len() > 100 {
        return Err(bad("device_ids", "Claim at most 100 key packages at once."));
    }
    let mut out = vec![];
    let mut missing = vec![];
    for d in targets {
        let one: Option<Vec<u8>> = sqlx::query_scalar(
            "DELETE FROM e2ee_key_packages WHERE id = (SELECT id FROM e2ee_key_packages WHERE device_id = $1 AND ciphersuite = $2 \
             AND NOT last_resort ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING data",
        )
        .bind(d.id)
        .bind(cs)
        .fetch_optional(&state.db)
        .await?;
        let data = match one {
            Some(x) => Some(x),
            None => sqlx::query_scalar("SELECT data FROM e2ee_key_packages WHERE device_id = $1 AND ciphersuite = $2 AND last_resort LIMIT 1")
                .bind(d.id)
                .bind(cs)
                .fetch_optional(&state.db)
                .await?,
        };
        match data {
            Some(data) => out.push(json!({
                "user_id": d.user_id.to_string(),
                "device_id": d.id.to_string(),
                "key_package": b64(&data),
            })),
            None => missing.push(d.id.to_string()),
        }
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM e2ee_key_packages WHERE device_id = $1 AND NOT last_resort")
            .bind(d.id)
            .fetch_one(&state.db)
            .await?;
        if left < state.cfg.e2ee.key_packages_low {
            state.dispatch(
                Target::User(d.user_id),
                "MICROCORD_E2EE_KEY_PACKAGES_LOW",
                json!({ "device_id": d.id.to_string(), "count": left }),
            );
        }
    }
    Ok(Json(json!({ "key_packages": out, "missing_device_ids": missing })))
}

// ---- Channels ----

async fn encrypted_channel(state: &State, channel_id: &str, me: i64) -> ApiResult<super::channels::Access> {
    let a = super::channels::channel_access(state, channel_id, me).await?;
    if a.ch.kind != channel_type::GROUP_DM || a.ch.e2ee_ciphersuite.is_none() {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, code::NOT_ENCRYPTED, "This channel isn't end-to-end encrypted."));
    }
    Ok(a)
}

#[derive(Deserialize)]
struct CommitBody {
    device_id: String,
    commit: String,
    welcome: Option<String>,
    group_info: String,
}

async fn commit(AxState(state): AxState<State>, Auth(me): Auth, Path(channel_id): Path<String>, Json(b): Json<CommitBody>) -> ApiResult<Response> {
    on(&state)?;
    let a = encrypted_channel(&state, &channel_id, me.id).await?;
    state.ratelimit.enforce("e2ee_commit", &a.ch.id.to_string(), state.cfg.e2ee.commits_per_10s, Duration::from_secs(10)).await?;
    let device_id = parse_id("device_id", &b.device_id)?;
    let max = state.cfg.e2ee.handshake_max_bytes;
    let read = |field: &str, raw: &str| -> ApiResult<Vec<u8>> {
        let d = unb64(field, raw)?;
        if d.len() > max {
            return Err(bad(field, "Too large."));
        }
        Ok(d)
    };
    let commit = read("commit", &b.commit)?;
    let welcome = b.welcome.as_deref().filter(|w| !w.is_empty()).map(|w| read("welcome", w)).transpose()?;
    let gi = read("group_info", &b.group_info)?;
    match e2ee::submit_commit(&state, me.id, a.ch.id, a.ch.e2ee_ciphersuite.unwrap_or_default(), device_id, &commit, welcome.as_deref(), &gi).await {
        Ok(r) => Ok(Json(json!({ "id": r.id.to_string(), "epoch": r.epoch })).into_response()),
        Err(e2ee::CommitError::Api(e)) => Err(e),
        Err(e2ee::CommitError::WrongEpoch(epoch)) => Ok((
            StatusCode::CONFLICT,
            Json(json!({
                "code": code::WRONG_EPOCH,
                "message": "The group has moved on to another epoch. Catch up on its handshakes and try again.",
                "epoch": epoch,
            })),
        )
            .into_response()),
    }
}

#[derive(Deserialize)]
struct HandshakeQuery {
    after: Option<String>,
    limit: Option<i64>,
}

async fn handshakes(
    AxState(state): AxState<State>,
    Auth(me): Auth,
    Path(channel_id): Path<String>,
    Query(q): Query<HandshakeQuery>,
) -> ApiResult<Json<Value>> {
    on(&state)?;
    let a = encrypted_channel(&state, &channel_id, me.id).await?;
    let after = q.after.as_deref().map(|s| parse_id("after", s)).transpose()?.unwrap_or(0);
    let limit = q.limit.unwrap_or(100).clamp(1, 100);
    let rows: Vec<(i64, i64, i16, Option<i64>, Vec<u8>)> = sqlx::query_as(
        "SELECT id, epoch, kind, sender_device, data FROM e2ee_handshakes WHERE channel_id = $1 AND id > $2 ORDER BY id LIMIT $3",
    )
    .bind(a.ch.id)
    .bind(after)
    .bind(limit)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(Value::Array(
        rows.into_iter()
            .map(|(id, epoch, kind, sender, data)| {
                json!({
                    "id": id.to_string(),
                    "channel_id": a.ch.id.to_string(),
                    "epoch": epoch,
                    "kind": if kind == 1 { "commit" } else { "proposal" },
                    "sender_device_id": sender.map(|d| d.to_string()),
                    "data": b64(&data),
                })
            })
            .collect(),
    )))
}

async fn group_info(AxState(state): AxState<State>, Auth(me): Auth, Path(channel_id): Path<String>) -> ApiResult<Json<Value>> {
    on(&state)?;
    let a = encrypted_channel(&state, &channel_id, me.id).await?;
    let row: Option<(i64, Vec<i64>, Option<Vec<u8>>)> =
        sqlx::query_as("SELECT epoch, leaves, group_info FROM e2ee_groups WHERE channel_id = $1").bind(a.ch.id).fetch_optional(&state.db).await?;
    let (epoch, leaves, gi) = row.unwrap_or((0, vec![], None));
    Ok(Json(json!({
        "channel_id": a.ch.id.to_string(),
        "ciphersuite": a.ch.e2ee_ciphersuite,
        "epoch": epoch,
        "group_info": gi.map(|g| b64(&g)),
        "leaves": leaves.iter().map(|d| if *d == 0 { Value::Null } else { json!(d.to_string()) }).collect::<Vec<_>>(),
    })))
}

// ---- Welcomes ----

#[derive(Deserialize)]
struct WelcomeQuery {
    device_id: Option<String>,
}

async fn welcomes(AxState(state): AxState<State>, Auth(me): Auth, Query(q): Query<WelcomeQuery>) -> ApiResult<Json<Value>> {
    on(&state)?;
    let ids: Vec<i64> = match q.device_id {
        Some(d) => vec![my_device(&state, me.id, &d).await?.id],
        None => sqlx::query_scalar("SELECT id FROM e2ee_devices WHERE user_id = $1").bind(me.id).fetch_all(&state.db).await?,
    };
    let rows: Vec<(i64, i64, i64, i64, Vec<u8>)> =
        sqlx::query_as("SELECT id, device_id, channel_id, epoch, data FROM e2ee_welcomes WHERE device_id = ANY($1) ORDER BY id LIMIT 100")
            .bind(&ids)
            .fetch_all(&state.db)
            .await?;
    Ok(Json(Value::Array(rows.into_iter().map(|(id, d, c, e, data)| e2ee::welcome_json(id, d, c, e, &data)).collect())))
}

async fn delete_welcome(AxState(state): AxState<State>, Auth(me): Auth, Path(welcome_id): Path<String>) -> ApiResult<Response> {
    on(&state)?;
    let id = parse_id("welcome_id", &welcome_id)?;
    let n = sqlx::query("DELETE FROM e2ee_welcomes WHERE id = $1 AND device_id IN (SELECT id FROM e2ee_devices WHERE user_id = $2)")
        .bind(id)
        .bind(me.id)
        .execute(&state.db)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::coded(StatusCode::NOT_FOUND, 10_000, "Unknown Welcome"));
    }
    Ok(no_content())
}
